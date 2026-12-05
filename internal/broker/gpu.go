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

package broker

import (
	"bufio"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

var primaryNvidiaCardRe = regexp.MustCompile(`^/dev/nvidia[0-9]+$`)

// DiscoverPodGPU inspects <procRoot>/<pid>/root/dev and <procRoot>/<pid>/mountinfo
// to snapshot the exact NVIDIA GPU device nodes and host driver mounts assigned
// to the Pod's main container.
func DiscoverPodGPU(procRoot, hostRoot string, pid int) ([]GPUDevice, []DriverMount) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if hostRoot == "" {
		hostRoot = "/proc/1/root"
	}
	pidStr := itoa(pid)
	devRoot := filepath.Join(procRoot, pidStr, "root", "dev")
	hostDevRoot := filepath.Join(hostRoot, "dev")
	devices := scanGPUDevices(devRoot, hostDevRoot)

	mountInfoPath := filepath.Join(procRoot, pidStr, "mountinfo")
	f, err := os.Open(mountInfoPath)
	if err != nil {
		return devices, nil
	}
	defer func() { _ = f.Close() }()

	containerRoot := filepath.Join(procRoot, pidStr, "root")
	mounts := parseNvidiaDriverMounts(f, hostRoot, containerRoot)
	return devices, mounts
}

func scanGPUDevices(devRoot, hostDevRoot string) []GPUDevice {
	hostByDevNum := indexHostNvidiaDevs(hostDevRoot)
	var out []GPUDevice
	entries, err := os.ReadDir(devRoot)
	if err != nil {
		return nil
	}
	collect := func(hostEntryPath, containerDevPath string) {
		info, err := os.Lstat(hostEntryPath)
		if err != nil {
			return
		}
		if info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice == 0 {
			return
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return
		}
		major, minor := splitRdev(uint64(st.Rdev)) //nolint:unconvert
		hostPath := hostByDevNum[[2]int64{major, minor}]
		if hostPath == "" {
			hostPath = containerDevPath
		}
		out = append(out, GPUDevice{
			HostPath:      hostPath,
			Path:          containerDevPath,
			Major:         major,
			Minor:         minor,
			FileMode:      uint32(info.Mode().Perm()),
			UID:           st.Uid,
			GID:           st.Gid,
			IsPrimaryCard: primaryNvidiaCardRe.MatchString(containerDevPath),
		})
	}

	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "nvidia") {
			full := filepath.Join(devRoot, name)
			if e.IsDir() && name == "nvidia-caps" {
				subEntries, subErr := os.ReadDir(full)
				if subErr == nil {
					for _, sub := range subEntries {
						collect(filepath.Join(full, sub.Name()), "/dev/nvidia-caps/"+sub.Name())
					}
				}
				continue
			}
			collect(full, "/dev/"+name)
		}
	}
	slices.SortFunc(out, func(a, b GPUDevice) int {
		return strings.Compare(a.Path, b.Path)
	})
	return out
}

func splitRdev(rdev uint64) (int64, int64) {
	major := int64((rdev >> 8) & 0xfff) | int64((rdev>>32)&^uint64(0xfff))
	minor := int64(rdev&0xff) | int64((rdev>>12)&^uint64(0xff))
	return major, minor
}

func indexHostNvidiaDevs(hostDevRoot string) map[[2]int64]string {
	idx := map[[2]int64]string{}
	entries, err := os.ReadDir(hostDevRoot)
	if err != nil {
		return idx
	}
	record := func(p, canonical string) {
		info, sErr := os.Lstat(p)
		if sErr != nil || info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice == 0 {
			return
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			maj, minNum := splitRdev(uint64(st.Rdev)) //nolint:unconvert
			idx[[2]int64{maj, minNum}] = canonical
		}
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "nvidia") {
			continue
		}
		full := filepath.Join(hostDevRoot, name)
		if e.IsDir() && name == "nvidia-caps" {
			if subs, sErr := os.ReadDir(full); sErr == nil {
				for _, sub := range subs {
					record(filepath.Join(full, sub.Name()), "/dev/nvidia-caps/"+sub.Name())
				}
			}
			continue
		}
		record(full, "/dev/"+name)
	}
	return idx
}

func parseNvidiaDriverMounts(r io.Reader, hostRoot, containerRoot string) []DriverMount {
	var out []DriverMount
	seen := map[string]struct{}{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		rootField, mountPoint, fsType, ok := parseMountInfoFields(sc.Text())
		if !ok {
			continue
		}
		if strings.HasPrefix(mountPoint, "/dev/") {
			// Character devices are already handled via HostConfig.Devices.
			continue
		}
		if !isNvidiaDriverMountPath(mountPoint, rootField) {
			continue
		}
		if _, dup := seen[mountPoint]; dup {
			continue
		}
		hostPath := resolveHostDriverSource(hostRoot, containerRoot, rootField, mountPoint, fsType)
		if hostPath == "" {
			continue
		}
		seen[mountPoint] = struct{}{}
		out = append(out, DriverMount{
			HostPath:      hostPath,
			ContainerPath: mountPoint,
		})
	}
	slices.SortFunc(out, func(a, b DriverMount) int {
		return strings.Compare(a.ContainerPath, b.ContainerPath)
	})
	return out
}

func parseMountInfoFields(line string) (rootField, mountPoint, fsType string, ok bool) {
	before, after, found := strings.Cut(line, " - ")
	if !found {
		return "", "", "", false
	}
	left := strings.Fields(before)
	right := strings.Fields(after)
	if len(left) < 5 || len(right) < 2 {
		return "", "", "", false
	}
	return unescapeMountPath(left[3]), unescapeMountPath(left[4]), right[0], true
}

func unescapeMountPath(s string) string {
	s = strings.ReplaceAll(s, `\040`, " ")
	s = strings.ReplaceAll(s, `\011`, "\t")
	s = strings.ReplaceAll(s, `\012`, "\n")
	s = strings.ReplaceAll(s, `\134`, `\`)
	return s
}

func isNvidiaDriverMountPath(mountPoint, rootField string) bool {
	lowerMP := strings.ToLower(mountPoint)
	lowerRoot := strings.ToLower(rootField)
	base := strings.ToLower(path.Base(mountPoint))
	switch {
	case strings.HasPrefix(lowerMP, "/proc/driver/nvidia"):
		return true
	case strings.HasPrefix(lowerMP, "/run/nvidia"):
		return true
	case strings.HasPrefix(lowerMP, "/usr/lib/firmware/nvidia"):
		return true
	case strings.Contains(base, "nvidia") ||
		strings.HasPrefix(base, "libcuda.") ||
		strings.HasPrefix(base, "libcudadebugger.") ||
		strings.HasPrefix(base, "libnvcuvid.") ||
		strings.HasPrefix(base, "libnvoptix.") ||
		strings.HasPrefix(base, "libglx_nvidia.") ||
		strings.HasPrefix(base, "libegl_nvidia.") ||
		strings.HasPrefix(base, "libglesv1_cm_nvidia.") ||
		strings.HasPrefix(base, "libglesv2_nvidia.") ||
		(strings.HasPrefix(base, "gsp_") && strings.HasSuffix(base, ".bin")):
		return true
	case strings.Contains(lowerRoot, "nvidia"):
		return true
	default:
		return false
	}
}

func resolveHostDriverSource(hostRoot, containerRoot, rootField, mountPoint, fsType string) string {
	if fsType == "proc" && strings.HasPrefix(mountPoint, "/proc/driver/nvidia") {
		cand := filepath.Join(hostRoot, strings.TrimPrefix(mountPoint, "/"))
		if _, err := os.Stat(cand); err == nil {
			return mountPoint
		}
	}
	ctrTarget := filepath.Join(containerRoot, strings.TrimPrefix(mountPoint, "/"))
	ctrInfo, err := os.Stat(ctrTarget)
	if err != nil {
		return ""
	}
	candidates := []string{
		mountPoint,
		rootField,
		path.Join("/run", strings.TrimPrefix(rootField, "/")),
		path.Join("/usr", strings.TrimPrefix(rootField, "/")),
	}
	for _, cand := range candidates {
		if !strings.HasPrefix(cand, "/") {
			continue
		}
		cleaned := path.Clean(cand)
		hostCandidate := filepath.Join(hostRoot, strings.TrimPrefix(cleaned, "/"))
		hostInfo, statErr := os.Stat(hostCandidate)
		if statErr == nil && sameInode(hostInfo, ctrInfo) {
			return cleaned
		}
	}
	return ""
}

func sameInode(a, b fs.FileInfo) bool {
	if os.SameFile(a, b) {
		return true
	}
	sa, oka := a.Sys().(*syscall.Stat_t)
	sb, okb := b.Sys().(*syscall.Stat_t)
	if oka && okb {
		return sa.Dev == sb.Dev && sa.Ino == sb.Ino
	}
	return false
}

// SelectGPUDevices resolves a Docker DeviceRequest (Count == -1 for "all",
// Count > 0, or explicit DeviceIDs like ["0"]) against the Pod's GPU snapshot.
func SelectGPUDevices(all []GPUDevice, count int, deviceIDs []string) ([]GPUDevice, error) {
	var cards, control []GPUDevice
	for _, d := range all {
		if d.IsPrimaryCard {
			cards = append(cards, d)
		} else {
			control = append(control, d)
		}
	}
	if len(cards) == 0 {
		return nil, os.ErrNotExist
	}
	var chosen []GPUDevice
	switch {
	case len(deviceIDs) > 0:
		for _, id := range deviceIDs {
			id = strings.TrimSpace(id)
			if id == "all" {
				chosen = cards
				break
			}
			idx, err := strconvAtoi(id)
			if err != nil || idx < 0 || idx >= len(cards) {
				// Also allow matching by exact /dev/nvidiaN suffix if the user passed device=/dev/nvidia2
				matched := false
				for _, c := range cards {
					if c.Path == id || strings.TrimPrefix(c.Path, "/dev/nvidia") == id {
						chosen = append(chosen, c)
						matched = true
						break
					}
				}
				if !matched {
					return nil, os.ErrInvalid
				}
				continue
			}
			chosen = append(chosen, cards[idx])
		}
	case count < 0:
		chosen = cards
	case count > 0:
		if count > len(cards) {
			return nil, os.ErrInvalid
		}
		chosen = cards[:count]
	default:
		return nil, nil
	}
	out := make([]GPUDevice, 0, len(chosen)+len(control))
	out = append(out, chosen...)
	out = append(out, control...)
	return out, nil
}

func itoa(v int) string {
	return strconvFormatInt(int64(v))
}

func strconvFormatInt(v int64) string {
	const digits = "0123456789"
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = digits[v%10]
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func strconvAtoi(s string) (int, error) {
	if s == "" {
		return 0, os.ErrInvalid
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, os.ErrInvalid
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, nil
}
