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
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var (
	primaryNvidiaCardRe = regexp.MustCompile(`^/dev/nvidia[0-9]+$`)
	mountInfoBufPool    = sync.Pool{
		New: func() any {
			b := make([]byte, 0, 64*1024)
			return &b
		},
	}
)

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
	pidStr := strconv.Itoa(pid)
	devRoot := filepath.Join(procRoot, pidStr, "root", "dev")
	hostDevRoot := filepath.Join(hostRoot, "dev")
	devices := scanGPUDevices(devRoot, hostDevRoot)
	if len(devices) > 0 {
		minorToUUID := readNvidiaMinorUUIDMap(procRoot)
		for i := range devices {
			if devices[i].IsPrimaryCard {
				if uuid, ok := minorToUUID[devices[i].Minor]; ok {
					devices[i].UUID = uuid
				}
			}
		}
	}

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
	entries, err := os.ReadDir(devRoot)
	if err != nil {
		return nil
	}
	var hostByDevNum map[[2]int64]string
	var out []GPUDevice
	collect := func(hostEntryPath, containerDevPath string) {
		info, lErr := os.Lstat(hostEntryPath)
		if lErr != nil {
			return
		}
		if info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice == 0 {
			return
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return
		}
		if hostByDevNum == nil {
			hostByDevNum = indexHostNvidiaDevs(hostDevRoot)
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
			IsMIGCap:      strings.HasPrefix(containerDevPath, "/dev/nvidia-caps/"),
		})
	}

	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "nvidia") {
			continue
		}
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
	slices.SortFunc(out, func(a, b GPUDevice) int {
		return strings.Compare(a.Path, b.Path)
	})
	return out
}

func splitRdev(rdev uint64) (int64, int64) {
	major := int64((rdev>>8)&0xfff) | int64((rdev>>32)&^uint64(0xfff))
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
	var seen map[string]struct{}
	bufPtr := mountInfoBufPool.Get().(*[]byte)
	buf := (*bufPtr)[:0]
	defer func() {
		if cap(buf) <= 256*1024 {
			*bufPtr = buf[:0]
			mountInfoBufPool.Put(bufPtr)
		}
	}()

	sc := bufio.NewScanner(r)
	sc.Buffer(buf, 1024*1024)
	for sc.Scan() {
		lineBytes := sc.Bytes()
		if !lineHasNvidiaHint(lineBytes) {
			continue
		}
		rootField, mountPoint, fsType, _, ok := ParseMountInfoLine(string(lineBytes))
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
		if seen == nil {
			seen = make(map[string]struct{})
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

func lineHasNvidiaHint(line []byte) bool {
	n := len(line)
	for i := 0; i < n; i++ {
		switch line[i] | 0x20 {
		case 'n':
			if i+6 <= n && matchFoldAt(line[i:], "nvidia") {
				return true
			}
		case 'l':
			if i+5 <= n && matchFoldAt(line[i:], "libnv") {
				return true
			}
			if i+7 <= n && matchFoldAt(line[i:], "libcuda") {
				return true
			}
			if i+6 <= n && matchFoldAt(line[i:], "libglx") {
				return true
			}
			if i+6 <= n && matchFoldAt(line[i:], "libegl") {
				return true
			}
			if i+8 <= n && matchFoldAt(line[i:], "libglesv") {
				return true
			}
		case 'g':
			if i+4 <= n && matchFoldAt(line[i:], "gsp_") {
				return true
			}
		}
	}
	return false
}

func matchFoldAt(b []byte, lower string) bool {
	for j := range len(lower) {
		c := b[j]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[j] {
			return false
		}
	}
	return true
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
	candidates := [4]string{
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

func readNvidiaMinorUUIDMap(procRoot string) map[int64]string {
	pattern := filepath.Join(procRoot, "driver", "nvidia", "gpus", "*", "information")
	files, err := filepath.Glob(pattern)
	if err != nil || len(files) == 0 {
		return nil
	}
	out := make(map[int64]string, len(files))
	for _, fpath := range files {
		raw, rErr := os.ReadFile(fpath)
		if rErr != nil {
			continue
		}
		var uuid string
		var minor int64
		var hasMinor bool
		for line := range strings.SplitSeq(string(raw), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			key := strings.TrimSpace(k)
			val := strings.TrimSpace(v)
			switch {
			case strings.EqualFold(key, "GPU UUID"):
				uuid = val
			case strings.EqualFold(key, "Device Minor"):
				if m, pErr := strconv.ParseInt(val, 10, 64); pErr == nil && m >= 0 {
					minor = m
					hasMinor = true
				}
			}
		}
		if uuid != "" && hasMinor {
			out[minor] = uuid
		}
	}
	return out
}

// SelectGPUDevices resolves a Docker DeviceRequest (Count == -1 for "all",
// Count > 0, or explicit DeviceIDs like ["0"], GPU UUIDs, or MIG IDs) against
// the Pod's GPU snapshot.
func SelectGPUDevices(all []GPUDevice, count int, deviceIDs []string) ([]GPUDevice, error) {
	var cards, migCaps, control []GPUDevice
	for _, d := range all {
		switch {
		case d.IsPrimaryCard:
			cards = append(cards, d)
		case d.IsMIGCap:
			migCaps = append(migCaps, d)
		default:
			control = append(control, d)
		}
	}
	if len(cards) == 0 && len(migCaps) == 0 {
		return nil, os.ErrNotExist
	}

	var chosen []GPUDevice
	includeAllMIGCaps := false
	explicitMIGSelected := false
	primarySelected := false

	switch {
	case len(deviceIDs) > 0:
		for _, rawID := range deviceIDs {
			id := strings.TrimSpace(rawID)
			if len(id) >= len("nvidia.com/gpu=") && strings.EqualFold(id[:len("nvidia.com/gpu=")], "nvidia.com/gpu=") {
				id = strings.TrimSpace(id[len("nvidia.com/gpu="):])
			}
			if id == "" {
				return nil, os.ErrInvalid
			}
			if strings.EqualFold(id, "all") {
				chosen = append(chosen, cards...)
				includeAllMIGCaps = true
				primarySelected = len(cards) > 0
				break
			}
			if idx, err := strconv.Atoi(id); err == nil && idx >= 0 && idx < len(cards) {
				chosen = append(chosen, cards[idx])
				primarySelected = true
				continue
			}

			matched := false
			for _, c := range cards {
				if (c.UUID != "" && strings.EqualFold(c.UUID, id)) ||
					c.Path == id ||
					strings.TrimPrefix(c.Path, "/dev/nvidia") == id {
					chosen = append(chosen, c)
					primarySelected = true
					matched = true
					break
				}
			}
			if !matched {
				for _, m := range migCaps {
					if (m.UUID != "" && strings.EqualFold(m.UUID, id)) ||
						m.Path == id ||
						strings.TrimPrefix(m.Path, "/dev/nvidia-caps/") == id {
						chosen = append(chosen, m)
						explicitMIGSelected = true
						matched = true
						break
					}
				}
			}
			if !matched {
				return nil, os.ErrInvalid
			}
		}
	case count == -1:
		chosen = append(chosen, cards...)
		includeAllMIGCaps = true
	case count < -1:
		return nil, os.ErrInvalid
	case count > 0:
		if count > len(cards) {
			return nil, os.ErrInvalid
		}
		chosen = append(chosen, cards[:count]...)
		primarySelected = true
	default:
		return nil, nil
	}

	if (includeAllMIGCaps || (primarySelected && !explicitMIGSelected)) && len(migCaps) > 0 {
		chosen = append(chosen, migCaps...)
	}

	out := make([]GPUDevice, 0, len(chosen)+len(control))
	seenPaths := make(map[string]struct{}, len(chosen)+len(control))
	appendUnique := func(d GPUDevice) {
		if _, dup := seenPaths[d.Path]; dup {
			return
		}
		seenPaths[d.Path] = struct{}{}
		out = append(out, d)
	}
	for _, d := range chosen {
		appendUnique(d)
	}
	for _, d := range control {
		appendUnique(d)
	}
	return out, nil
}

var builtinExtraDevicePatterns = []string{
	"/dev/infiniband/uverbs*",
	"/dev/infiniband/rdma_cm",
	"/dev/kfd",
	"/dev/dri/renderD*",
	"/dev/davinci*",
	"/dev/davinci_manager",
	"/dev/devmm_svm",
	"/dev/hisi_hdc",
}

type devNodeMeta struct {
	Major    int64
	Minor    int64
	FileMode uint32
	UID      uint32
	GID      uint32
}

type devStatFunc func(fullPath string) (devNodeMeta, bool)

func defaultDevStat(fullPath string) (devNodeMeta, bool) {
	info, err := os.Lstat(fullPath)
	if err != nil {
		return devNodeMeta{}, false
	}
	if info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice == 0 {
		return devNodeMeta{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return devNodeMeta{}, false
	}
	major, minor := splitRdev(uint64(st.Rdev)) //nolint:unconvert
	return devNodeMeta{
		Major:    major,
		Minor:    minor,
		FileMode: uint32(info.Mode().Perm()),
		UID:      st.Uid,
		GID:      st.Gid,
	}, true
}

// DiscoverPodExtraDevices scans <procRoot>/<pid>/root/dev (including dri,
// infiniband, net, and any subdirectories referenced by adminAllowedPatterns)
// for non-NVIDIA character devices matching known accelerators (InfiniBand/RDMA,
// AMD ROCm /dev/kfd, Intel/AMD /dev/dri/renderD*, Huawei Ascend /dev/davinci*)
// or adminAllowedPatterns. Devices are strictly resolved from nodes already
// present inside the outer Pod's /dev.
func DiscoverPodExtraDevices(procRoot, hostRoot string, pid int, adminAllowedPatterns []string) []AllowedDevice {
	if pid <= 0 {
		return nil
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	if hostRoot == "" {
		hostRoot = "/proc/1/root"
	}
	devRoot := filepath.Join(procRoot, strconv.Itoa(pid), "root", "dev")
	hostDevRoot := filepath.Join(hostRoot, "dev")
	return discoverPodExtraDevices(devRoot, hostDevRoot, adminAllowedPatterns, defaultDevStat)
}

func discoverPodExtraDevices(devRoot, hostDevRoot string, adminAllowedPatterns []string, statFn devStatFunc) []AllowedDevice {
	cleanAdminPats, extraSubdirs := normalizeAllowedDevicePatterns(adminAllowedPatterns)
	subdirs := []string{"", "dri", "infiniband", "net"}
	for _, sub := range extraSubdirs {
		if !slices.Contains(subdirs, sub) {
			subdirs = append(subdirs, sub)
		}
	}

	var hostByDevNum map[[2]int64]string
	var out []AllowedDevice
	seen := make(map[string]struct{})

	for _, sub := range subdirs {
		scanDir := devRoot
		devPrefix := "/dev/"
		if sub != "" {
			scanDir = filepath.Join(devRoot, sub)
			devPrefix = "/dev/" + sub + "/"
		}
		entries, err := os.ReadDir(scanDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
				continue
			}
			containerDevPath := devPrefix + name
			if isBlockedKernelDevPath(containerDevPath) {
				continue
			}
			if !matchesExtraDevicePattern(containerDevPath, cleanAdminPats) {
				continue
			}
			if _, dup := seen[containerDevPath]; dup {
				continue
			}
			meta, ok := statFn(filepath.Join(scanDir, name))
			if !ok {
				continue
			}
			if hostByDevNum == nil {
				hostByDevNum = indexHostExtraDevs(hostDevRoot, subdirs, statFn)
			}
			hostPath := hostByDevNum[[2]int64{meta.Major, meta.Minor}]
			if hostPath == "" {
				hostPath = containerDevPath
			}
			seen[containerDevPath] = struct{}{}
			out = append(out, AllowedDevice{
				HostPath: hostPath,
				Path:     containerDevPath,
				Major:    meta.Major,
				Minor:    meta.Minor,
				FileMode: meta.FileMode,
				UID:      meta.UID,
				GID:      meta.GID,
			})
		}
	}

	slices.SortFunc(out, func(a, b AllowedDevice) int {
		return strings.Compare(a.Path, b.Path)
	})
	return out
}

func normalizeAllowedDevicePatterns(raw []string) (patterns []string, subdirs []string) {
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || !strings.HasPrefix(trimmed, "/dev/") || hasDotDotSegment(trimmed) {
			continue
		}
		cleaned := path.Clean(trimmed)
		if !strings.HasPrefix(cleaned, "/dev/") {
			continue
		}
		if _, err := path.Match(cleaned, "/dev/x"); err != nil {
			continue
		}
		patterns = append(patterns, cleaned)

		rel := strings.TrimPrefix(cleaned, "/dev/")
		if sub, _, hasSlash := strings.Cut(rel, "/"); hasSlash {
			if sub != "" && sub != "." && sub != ".." && !strings.ContainsAny(sub, "*?[") && !isSkippedDevSubdir(sub) {
				subdirs = append(subdirs, sub)
			}
		}
	}
	return patterns, subdirs
}

func isSkippedDevSubdir(sub string) bool {
	switch sub {
	case "fd", "pts", "shm", "mqueue", "hugepages", "char", "block", "disk", "mapper":
		return true
	default:
		return false
	}
}

func isBlockedKernelDevPath(devPath string) bool {
	switch devPath {
	case "/dev/mem", "/dev/kmem", "/dev/port", "/dev/nvram":
		return true
	default:
		return false
	}
}

func matchesExtraDevicePattern(devPath string, adminPatterns []string) bool {
	for _, pat := range builtinExtraDevicePatterns {
		if ok, err := path.Match(pat, devPath); err == nil && ok {
			return true
		}
	}
	for _, pat := range adminPatterns {
		if ok, err := path.Match(pat, devPath); err == nil && ok {
			return true
		}
	}
	return false
}

func indexHostExtraDevs(hostDevRoot string, subdirs []string, statFn devStatFunc) map[[2]int64]string {
	idx := map[[2]int64]string{}
	for _, sub := range subdirs {
		scanDir := hostDevRoot
		devPrefix := "/dev/"
		if sub != "" {
			scanDir = filepath.Join(hostDevRoot, sub)
			devPrefix = "/dev/" + sub + "/"
		}
		entries, err := os.ReadDir(scanDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			meta, ok := statFn(filepath.Join(scanDir, name))
			if !ok {
				continue
			}
			key := [2]int64{meta.Major, meta.Minor}
			if _, exists := idx[key]; !exists {
				idx[key] = devPrefix + name
			}
		}
	}
	return idx
}
