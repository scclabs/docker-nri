/*
Copyright 2026 scclabs.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package nri

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/containerd/nri/pkg/api"
)

const resViewFSType = "fuse.resview"

var allowedResViewContainerPaths = map[string]struct{}{
	"/proc/meminfo":            {},
	"/proc/cpuinfo":            {},
	"/proc/stat":               {},
	"/proc/uptime":             {},
	"/proc/loadavg":            {},
	"/proc/diskstats":          {},
	"/proc/swaps":              {},
	"/proc/partitions":         {},
	"/proc/pressure/cpu":       {},
	"/proc/pressure/memory":    {},
	"/proc/pressure/io":        {},
	"/sys/devices/system/cpu":  {},
	"/sys/devices/system/node": {},
	"/sys/block":               {},
}

// IsAllowedResViewContainerPath reports whether dst is one of the canonical
// /proc or /sys paths virtualized by resview-nri.
func IsAllowedResViewContainerPath(dst string) bool {
	if !strings.HasPrefix(dst, "/") {
		return false
	}
	cleaned := path.Clean(dst)
	if cleaned != dst {
		return false
	}
	_, ok := allowedResViewContainerPaths[cleaned]
	return ok
}

// HasResViewOCIHook reports whether an earlier NRI plugin (such as 05-resview-nri)
// already attached a resview-nri OCI CreateContainer hook to the container.
func HasResViewOCIHook(hooks *api.Hooks) bool {
	if hooks == nil {
		return false
	}
	for _, h := range hooks.GetCreateContainer() {
		if h == nil {
			continue
		}
		if strings.Contains(filepath.Base(h.GetPath()), "resview-nri") {
			return true
		}
		hasOCIHook := false
		hasCtrKey := false
		for _, a := range h.GetArgs() {
			if a == "--oci-hook" {
				hasOCIHook = true
			}
			if strings.HasPrefix(a, "--container-key=") {
				hasCtrKey = true
			}
		}
		if hasOCIHook && hasCtrKey {
			return true
		}
	}
	return false
}

// DiscoverPodResView snapshots active resview-nri fuse.resview mounts from the
// outer workload container's mount table and checks whether single-process OOM
// (memory.oom.group=0) is configured on containerCgroup.
func DiscoverPodResView(procRoot, hostRoot, cgroupRoot, containerCgroup string, pid int) ([]ResViewMount, bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if hostRoot == "" {
		hostRoot = "/proc/1/root"
	}
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}

	singleOOM := isCgroupSingleProcessOOM(cgroupRoot, containerCgroup)
	if pid <= 1 {
		return nil, singleOOM
	}

	hostMI, err := os.Open(filepath.Join(procRoot, "1", "mountinfo"))
	if err != nil {
		return nil, singleOOM
	}
	defer func() { _ = hostMI.Close() }()

	ctrMI, err := os.Open(filepath.Join(procRoot, strconv.Itoa(pid), "mountinfo"))
	if err != nil {
		return nil, singleOOM
	}
	defer func() { _ = ctrMI.Close() }()

	return ParseResViewMounts(hostMI, ctrMI, hostRoot), singleOOM
}

func isCgroupSingleProcessOOM(cgroupRoot, containerCgroup string) bool {
	if strings.TrimSpace(containerCgroup) == "" || containerCgroup == "/" {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(cgroupRoot, strings.TrimPrefix(containerCgroup, "/"), "memory.oom.group"))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "0"
}

// ParseResViewMounts correlates the host's fuse.resview root mount in
// hostMountInfo with per-container fuse.resview bind mounts in ctrMountInfo.
func ParseResViewMounts(hostMountInfo, ctrMountInfo io.Reader, hostRoot string) []ResViewMount {
	fuseRoots := map[string]string{} // devID ("0:<minor>") -> host mountPoint (e.g. "/run/resview-nri/fuse")
	scanResViewMountInfo(hostMountInfo, func(devID, rootField, mountPoint string) {
		if rootField != "/" || !strings.HasPrefix(mountPoint, "/") {
			return
		}
		cleaned := path.Clean(mountPoint)
		if cleaned == "/" {
			return
		}
		probePath := filepath.Join(cleaned, "meminfo")
		if hostRoot != "" && hostRoot != "/" {
			probePath = filepath.Join(hostRoot, strings.TrimPrefix(cleaned, "/"), "meminfo")
		}
		if fi, err := os.Stat(probePath); err != nil || fi.IsDir() {
			return
		}
		fuseRoots[devID] = cleaned
	})
	if len(fuseRoots) == 0 {
		return nil
	}

	seen := map[string]struct{}{}
	var out []ResViewMount
	scanResViewMountInfo(ctrMountInfo, func(devID, rootField, mountPoint string) {
		hostFuseRoot, ok := fuseRoots[devID]
		if !ok {
			return
		}
		dst := path.Clean(mountPoint)
		if !IsAllowedResViewContainerPath(dst) {
			return
		}
		if _, dup := seen[dst]; dup {
			return
		}
		if strings.Contains(rootField, "..") {
			return
		}
		rel := path.Clean("/" + rootField)
		if rel == "/" {
			return
		}
		hostSrc := filepath.Clean(filepath.Join(hostFuseRoot, strings.TrimPrefix(rel, "/")))
		if hostSrc == hostFuseRoot || !strings.HasPrefix(hostSrc, hostFuseRoot+string(filepath.Separator)) {
			return
		}
		seen[dst] = struct{}{}
		out = append(out, ResViewMount{
			HostPath:      hostSrc,
			ContainerPath: dst,
		})
	})

	slices.SortFunc(out, func(a, b ResViewMount) int {
		return strings.Compare(a.ContainerPath, b.ContainerPath)
	})
	return out
}

// ResViewFuseRoot derives the common host FUSE root directory (e.g.
// "/run/resview-nri/fuse") from a slice of discovered ResViewMounts, supporting
// both global /proc/* files (<fuseRoot>/<leaf>) and per-container
// /proc/partitions or /sys/* mounts (<fuseRoot>/c/<key>/<leaf> or
// <fuseRoot>/.sys/<key>/<leaf>).
func ResViewFuseRoot(mounts []ResViewMount) string {
	for _, m := range mounts {
		if strings.HasPrefix(m.ContainerPath, "/proc/") && m.ContainerPath != "/proc/partitions" {
			if root := deriveResViewFuseRootFromHostPath(m.HostPath, true); root != "" {
				return root
			}
		}
	}
	for _, m := range mounts {
		if m.ContainerPath == "/proc/partitions" || strings.HasPrefix(m.ContainerPath, "/sys/") {
			if root := deriveResViewFuseRootFromHostPath(m.HostPath, false); root != "" {
				return root
			}
		}
	}
	return ""
}

func deriveResViewFuseRootFromHostPath(hostPath string, allowDirectChild bool) string {
	cleaned := filepath.Clean(strings.TrimSpace(hostPath))
	if cleaned == "" || cleaned == "/" || cleaned == "." {
		return ""
	}
	d1 := filepath.Dir(cleaned)
	d2 := filepath.Dir(d1)
	d3 := filepath.Dir(d2)
	if (filepath.Base(d2) == "c" || filepath.Base(d2) == ".sys") && d3 != "" && d3 != "/" && d3 != "." {
		return d3
	}
	if allowDirectChild && d1 != "" && d1 != "/" && d1 != "." {
		return d1
	}
	return ""
}

func scanResViewMountInfo(r io.Reader, fn func(devID, rootField, mountPoint string)) {
	if r == nil {
		return
	}
	marker := []byte(resViewFSType)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		lineBytes := sc.Bytes()
		if !bytes.Contains(lineBytes, marker) {
			continue
		}
		devID, rootField, mountPoint, fsType, ok := parseResViewMountLine(string(lineBytes))
		if !ok || fsType != resViewFSType {
			continue
		}
		fn(devID, rootField, mountPoint)
	}
}

func parseResViewMountLine(line string) (devID, rootField, mountPoint, fsType string, ok bool) {
	before, after, found := strings.Cut(line, " - ")
	if !found {
		return "", "", "", "", false
	}
	left := strings.Fields(before)
	if len(left) < 5 {
		return "", "", "", "", false
	}
	right := strings.Fields(after)
	if len(right) < 1 {
		return "", "", "", "", false
	}
	return left[2], UnescapeMountPath(left[3]), UnescapeMountPath(left[4]), right[0], true
}
