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
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// ResolvePodCgroups finds the ground-truth host cgroup v2 paths for pid under
// cgroupRoot (default /sys/fs/cgroup), returning (podCgroup, containerCgroup)
// as leading-slash paths relative to cgroupRoot.
func ResolvePodCgroups(pid int, cgroupRoot string) (string, string, error) {
	return ResolvePodCgroupsWithProc(pid, "/proc", cgroupRoot)
}

// ResolvePodCgroupsWithProc resolves (podCgroup, containerCgroup) in O(1) via
// <procRoot>/<pid>/cgroup when available, falling back to walking cgroupRoot
// for synthetic test hierarchies.
func ResolvePodCgroupsWithProc(pid int, procRoot, cgroupRoot string) (string, string, error) {
	if pid <= 1 {
		return "", "", fmt.Errorf("invalid PID %d", pid)
	}
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	if procRoot == "" {
		procRoot = "/proc"
	}

	if podCg, ctrCg, ok := resolveCgroupsFromProcFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"), cgroupRoot); ok {
		return podCg, ctrCg, nil
	}

	target := strconv.Itoa(pid)
	searchRoots := []string{
		filepath.Join(cgroupRoot, "kubepods.slice"),
		filepath.Join(cgroupRoot, "kubepods"),
		cgroupRoot,
	}
	visited := map[string]struct{}{}
	for _, sr := range searchRoots {
		if _, err := os.Stat(sr); err != nil {
			continue
		}
		var found string
		_ = filepath.WalkDir(sr, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			if _, seen := visited[p]; seen {
				return nil
			}
			visited[p] = struct{}{}
			procsFile := filepath.Join(p, "cgroup.procs")
			data, readErr := os.ReadFile(procsFile)
			if readErr != nil || len(data) == 0 {
				return nil
			}
			for line := range strings.SplitSeq(string(data), "\n") {
				if strings.TrimSpace(line) == target {
					found = p
					return fs.SkipAll
				}
			}
			return nil
		})
		if found != "" {
			rel, relErr := filepath.Rel(cgroupRoot, found)
			if relErr != nil {
				return "", "", relErr
			}
			ctrCg := "/" + filepath.ToSlash(rel)
			podCg := path.Dir(ctrCg)
			if podCg == "." || podCg == "" {
				podCg = "/"
			}
			return podCg, ctrCg, nil
		}
	}
	return "", "", fmt.Errorf("could not locate PID %d under %s", pid, cgroupRoot)
}

func resolveCgroupsFromProcFile(procCgroupFile, cgroupRoot string) (string, string, bool) {
	data, err := os.ReadFile(procCgroupFile)
	if err != nil || len(data) == 0 {
		return "", "", false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		after, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		rel := path.Clean("/" + strings.TrimPrefix(strings.TrimSpace(after), "/"))
		if rel == "/" || rel == "." {
			return "", "", false
		}
		cgDir := filepath.Join(cgroupRoot, strings.TrimPrefix(rel, "/"))
		if fi, sErr := os.Stat(cgDir); sErr != nil || !fi.IsDir() {
			return "", "", false
		}
		podCg := path.Dir(rel)
		if podCg == "." || podCg == "" {
			podCg = "/"
		}
		return podCg, rel, true
	}
	return "", "", false
}

// PreparePodCgroups creates the sibling <podCgroup>/docker-daemon leaf cgroup
// and <podCgroup>/docker parent cgroup, enables subtree controllers, and
// converges Burstable container memory/cpu/pids limits onto BOTH <podCgroup>
// (for a unified 1x Pod budget) and <podCgroup>/docker.
func PreparePodCgroups(cgroupRoot, podCgroup, containerCgroup string) (string, error) {
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	podDir := filepath.Join(cgroupRoot, strings.TrimPrefix(podCgroup, "/"))
	ctrDir := filepath.Join(cgroupRoot, strings.TrimPrefix(containerCgroup, "/"))
	daemonDir := filepath.Join(podDir, "docker-daemon")
	dockerDir := filepath.Join(podDir, "docker")

	for _, dir := range []string{daemonDir, dockerDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", fmt.Errorf("mkdir cgroup %s: %w", dir, err)
		}
	}
	enableSubtreeControllers(podDir)
	enableSubtreeControllers(dockerDir)

	for _, limitFile := range []string{"memory.max", "cpu.max", "pids.max"} {
		podVal, _ := os.ReadFile(filepath.Join(podDir, limitFile))
		trimmedPod := strings.TrimSpace(string(podVal))
		if trimmedPod == "" || trimmedPod == "max" || strings.HasPrefix(trimmedPod, "max ") {
			if ctrVal, err := os.ReadFile(filepath.Join(ctrDir, limitFile)); err == nil {
				trimmedCtr := strings.TrimSpace(string(ctrVal))
				if trimmedCtr != "" && trimmedCtr != "max" && !strings.HasPrefix(trimmedCtr, "max ") {
					payload := []byte(trimmedCtr + "\n")
					_ = os.WriteFile(filepath.Join(podDir, limitFile), payload, 0o644)
					_ = os.WriteFile(filepath.Join(dockerDir, limitFile), payload, 0o644)
				}
			}
		}
	}
	const maxDockerSubtreePids = DefaultInnerPidsLimit * 4
	if curPids := readPositiveInt64File(filepath.Join(dockerDir, "pids.max")); curPids <= 0 || curPids > maxDockerSubtreePids {
		_ = os.WriteFile(filepath.Join(dockerDir, "pids.max"), []byte(strconv.FormatInt(maxDockerSubtreePids, 10)+"\n"), 0o644)
	}
	return daemonDir, nil
}

func enableSubtreeControllers(cgDir string) {
	raw, err := os.ReadFile(filepath.Join(cgDir, "cgroup.controllers"))
	if err != nil {
		return
	}
	available := strings.Fields(string(raw))
	wanted := []string{"cpu", "cpuset", "io", "memory", "pids"}
	var tokens []string
	for _, w := range wanted {
		if slices.Contains(available, w) {
			tokens = append(tokens, "+"+w)
		}
	}
	if len(tokens) > 0 {
		_ = os.WriteFile(filepath.Join(cgDir, "cgroup.subtree_control"), []byte(strings.Join(tokens, " ")+"\n"), 0o644)
	}
}

// ResolveActiveLXCFSProcDir returns the host path to <lxcfsRoot>/proc (e.g.
// "/var/lib/lxcfs/proc") only when LXCFS is mounted and responsive (not ENOTCONN).
func ResolveActiveLXCFSProcDir(lxcfsRoot, hostMountInfoPath, hostRoot string) string {
	cleaned := path.Clean(strings.TrimSpace(lxcfsRoot))
	if cleaned == "" || cleaned == "." || cleaned == "/" || !strings.HasPrefix(cleaned, "/") {
		return ""
	}
	if hostMountInfoPath != "" {
		if !isLXCFSMounted(hostMountInfoPath, cleaned) {
			return ""
		}
	}
	probeBase := cleaned
	if hostRoot != "" && hostRoot != "/" {
		probeBase = filepath.Join(hostRoot, strings.TrimPrefix(cleaned, "/"))
	}
	meminfoPath := filepath.Join(probeBase, "proc", "meminfo")
	if fi, err := os.Stat(meminfoPath); err != nil || fi.IsDir() {
		return ""
	}
	return path.Join(cleaned, "proc")
}

// AvailableLXCFSProcFiles returns the subset of LXCFSProcFiles currently served
// under lxcfsProcDir (resolved via hostRoot when non-empty).
func AvailableLXCFSProcFiles(lxcfsProcDir, hostRoot string) []string {
	if lxcfsProcDir == "" {
		return nil
	}
	probeDir := lxcfsProcDir
	if hostRoot != "" && hostRoot != "/" {
		probeDir = filepath.Join(hostRoot, strings.TrimPrefix(lxcfsProcDir, "/"))
	}
	var out []string
	for _, name := range LXCFSProcFiles {
		if fi, err := os.Stat(filepath.Join(probeDir, name)); err == nil && !fi.IsDir() {
			out = append(out, name)
		}
	}
	return out
}

func isLXCFSMounted(mountInfoPath, targetMountPoint string) bool {
	f, err := os.Open(mountInfoPath)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	fuseBytes := []byte("fuse")
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	found := false
	for sc.Scan() {
		lineBytes := sc.Bytes()
		if !bytes.Contains(lineBytes, fuseBytes) {
			continue
		}
		_, mp, fsType, _, ok := ParseMountInfoLine(string(lineBytes))
		if !ok || mp != targetMountPoint {
			continue
		}
		if strings.Contains(fsType, "fuse") {
			found = true
		}
	}
	return found
}
