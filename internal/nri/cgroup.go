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
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/containerd/nri/pkg/api"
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
	return PreparePodCgroupsWithLimit(cgroupRoot, podCgroup, containerCgroup, DefaultInnerPidsLimit)
}

// PreparePodCgroupsWithLimit is like PreparePodCgroups, allowing callers to
// configure a higher DefaultInnerPidsLimit floor for the <podCgroup>/docker subtree.
func PreparePodCgroupsWithLimit(cgroupRoot, podCgroup, containerCgroup string, defaultInnerPidsLimit int64) (string, error) {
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

	var ctrBase string
	if strings.TrimSpace(containerCgroup) != "" && containerCgroup != "/" {
		ctrBase = filepath.Base(ctrDir)
	}
	hasSibling := hasSiblingContainerCgroup(podDir, ctrBase)

	for _, limitFile := range []string{"memory.max", "cpu.max", "pids.max"} {
		podVal, _ := os.ReadFile(filepath.Join(podDir, limitFile))
		trimmedPod := strings.TrimSpace(string(podVal))
		if trimmedPod == "" || trimmedPod == "max" || strings.HasPrefix(trimmedPod, "max ") {
			if ctrVal, err := os.ReadFile(filepath.Join(ctrDir, limitFile)); err == nil {
				trimmedCtr := strings.TrimSpace(string(ctrVal))
				if trimmedCtr != "" && trimmedCtr != "max" && !strings.HasPrefix(trimmedCtr, "max ") {
					payload := []byte(trimmedCtr + "\n")
					if !hasSibling {
						_ = os.WriteFile(filepath.Join(podDir, limitFile), payload, 0o644)
					}
					_ = os.WriteFile(filepath.Join(dockerDir, limitFile), payload, 0o644)
				}
			}
		}
	}
	for _, cpusetFile := range []string{"cpuset.cpus", "cpuset.mems"} {
		podVal, _ := os.ReadFile(filepath.Join(podDir, cpusetFile))
		if strings.TrimSpace(string(podVal)) == "" {
			if ctrVal, err := os.ReadFile(filepath.Join(ctrDir, cpusetFile)); err == nil {
				if trimmedCtr := strings.TrimSpace(string(ctrVal)); trimmedCtr != "" {
					payload := []byte(trimmedCtr + "\n")
					_ = os.WriteFile(filepath.Join(podDir, cpusetFile), payload, 0o644)
					_ = os.WriteFile(filepath.Join(dockerDir, cpusetFile), payload, 0o644)
				}
			}
		}
	}
	if oomVal, err := os.ReadFile(filepath.Join(ctrDir, "memory.oom.group")); err == nil && strings.TrimSpace(string(oomVal)) == "0" {
		_ = os.WriteFile(filepath.Join(podDir, "memory.oom.group"), []byte("0\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dockerDir, "memory.oom.group"), []byte("0\n"), 0o644)
	}
	maxDockerSubtreePids := effectiveMaxDockerSubtreePids(defaultInnerPidsLimit)
	if curPids := readPositiveInt64File(filepath.Join(dockerDir, "pids.max")); curPids <= 0 || curPids > maxDockerSubtreePids {
		_ = os.WriteFile(filepath.Join(dockerDir, "pids.max"), []byte(strconv.FormatInt(maxDockerSubtreePids, 10)+"\n"), 0o644)
	}
	return daemonDir, nil
}

func effectiveMaxDockerSubtreePids(defaultInnerPidsLimit int64) int64 {
	base := DefaultInnerPidsLimit
	if defaultInnerPidsLimit > base {
		base = defaultInnerPidsLimit
	}
	return base * 4
}

// SyncPodCgroupLimits propagates In-Place Pod Resize resource changes (from res
// when non-nil and/or current <podCgroup> and <containerCgroup> files) onto
// <podCgroup> and <podCgroup>/docker, handling both scale-up and scale-down.
func SyncPodCgroupLimits(cgroupRoot, podCgroup, containerCgroup string, res *api.LinuxResources) error {
	return SyncPodCgroupLimitsWithCap(cgroupRoot, podCgroup, containerCgroup, res, DefaultInnerPidsLimit)
}

// SyncPodCgroupLimitsWithCap behaves like SyncPodCgroupLimits while respecting a
// configured defaultInnerPidsLimit cap when higher than DefaultInnerPidsLimit.
func SyncPodCgroupLimitsWithCap(cgroupRoot, podCgroup, containerCgroup string, res *api.LinuxResources, defaultInnerPidsLimit int64) error {
	return SyncPodCgroupLimitsManaged(cgroupRoot, podCgroup, containerCgroup, nil, res, defaultInnerPidsLimit)
}

// SyncPodCgroupLimitsManaged behaves like SyncPodCgroupLimitsWithCap and, when
// the Pod dockerd serves several managed (attached) containers, sizes
// <podCgroup>/docker memory.max and cpu.max as the SUM of the managed
// containers' limits ("max" if any is unlimited), capped at the Pod cgroup's
// own limits. containerCgroup is the container whose limits res describes;
// managedCgroups lists every managed container cgroup (containerCgroup may or
// may not be included; duplicates and unmanaged siblings are ignored).
func SyncPodCgroupLimitsManaged(cgroupRoot, podCgroup, containerCgroup string, managedCgroups []string, res *api.LinuxResources, defaultInnerPidsLimit int64) error {
	if strings.TrimSpace(podCgroup) == "" || podCgroup == "/" {
		return nil
	}
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	podDir := filepath.Join(cgroupRoot, strings.TrimPrefix(podCgroup, "/"))
	if _, err := os.Stat(podDir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat pod cgroup %s: %w", podDir, err)
	}

	dockerDir := filepath.Join(podDir, "docker")
	if err := os.MkdirAll(dockerDir, 0o755); err != nil {
		return fmt.Errorf("mkdir cgroup %s: %w", dockerDir, err)
	}
	enableSubtreeControllers(podDir)
	enableSubtreeControllers(dockerDir)

	var ctrDir, ctrBase string
	if strings.TrimSpace(containerCgroup) != "" && containerCgroup != "/" {
		ctrDir = filepath.Join(cgroupRoot, strings.TrimPrefix(containerCgroup, "/"))
		ctrBase = filepath.Base(ctrDir)
	}

	hasSibling := hasSiblingContainerCgroup(podDir, ctrBase)

	dirs := managedContainerDirs(cgroupRoot, podDir, ctrDir, managedCgroups)
	multiManaged := len(dirs) > 1

	var resMem int64
	var hasResMem, unlimitResMem bool
	if res != nil && res.GetMemory() != nil && res.GetMemory().GetLimit() != nil {
		v := res.GetMemory().GetLimit().GetValue()
		if v > 0 {
			resMem = v
			hasResMem = true
		} else if v < 0 {
			hasResMem = true
			unlimitResMem = true
		}
	}
	if multiManaged {
		aggregateDockerMemoryMax(podDir, dockerDir, ctrDir, dirs, resMem, hasResMem, unlimitResMem)
	} else {
		syncPodScalarLimit(podDir, ctrDir, dockerDir, "memory.max",
			hasSibling, resMem, hasResMem, unlimitResMem, 0)
	}

	var resCPU *api.LinuxCPU
	if res != nil {
		resCPU = res.GetCpu()
	}
	if multiManaged {
		aggregateDockerCPUMax(podDir, dockerDir, ctrDir, dirs, resCPU)
	} else {
		syncPodCPULimit(podDir, ctrDir, dockerDir, hasSibling, resCPU)
	}
	syncPodCpusetLimits(podDir, ctrDir, dockerDir, resCPU)

	var resPids int64
	var hasResPids, unlimitResPids bool
	if pVal, ok := extractNRIResPidsLimit(res); ok {
		if pVal > 0 {
			resPids = pVal
			hasResPids = true
		} else if pVal < 0 {
			hasResPids = true
			unlimitResPids = true
		}
	}
	syncPodScalarLimit(podDir, ctrDir, dockerDir, "pids.max",
		hasSibling, resPids, hasResPids, unlimitResPids, effectiveMaxDockerSubtreePids(defaultInnerPidsLimit))
	return nil
}

// syncPodCpusetLimits propagates cpuset.cpus and cpuset.mems updates onto
// <podCgroup> (when unset) and <podCgroup>/docker.
func syncPodCpusetLimits(podDir, ctrDir, dockerDir string, resCPU *api.LinuxCPU) {
	pairs := [2]struct {
		file string
		val  string
	}{
		{file: "cpuset.cpus"},
		{file: "cpuset.mems"},
	}
	if resCPU != nil {
		pairs[0].val = strings.TrimSpace(resCPU.GetCpus())
		pairs[1].val = strings.TrimSpace(resCPU.GetMems())
	}
	for _, p := range pairs {
		v := p.val
		if v == "" && ctrDir != "" {
			if raw, err := os.ReadFile(filepath.Join(ctrDir, p.file)); err == nil {
				v = strings.TrimSpace(string(raw))
			}
		}
		if v == "" {
			continue
		}
		payload := []byte(v + "\n")
		if podRaw, err := os.ReadFile(filepath.Join(podDir, p.file)); err == nil && strings.TrimSpace(string(podRaw)) == "" {
			_ = os.WriteFile(filepath.Join(podDir, p.file), payload, 0o644)
		}
		_ = os.WriteFile(filepath.Join(dockerDir, p.file), payload, 0o644)
	}
}

// managedContainerDirs returns the deduplicated absolute cgroup dirs of the
// managed containers (always including ctrDir when set) that are direct or
// nested children of podDir, excluding the docker subtrees.
func managedContainerDirs(cgroupRoot, podDir, ctrDir string, managed []string) []string {
	var out []string
	add := func(d string) {
		if d == "" || slices.Contains(out, d) {
			return
		}
		if !strings.HasPrefix(d, podDir+string(filepath.Separator)) {
			return
		}
		rel := strings.TrimPrefix(d, podDir+string(filepath.Separator))
		if first, _, _ := strings.Cut(rel, string(filepath.Separator)); first == "docker" || first == "docker-daemon" {
			return
		}
		out = append(out, d)
	}
	add(ctrDir)
	for _, cg := range managed {
		if strings.TrimSpace(cg) == "" || cg == "/" {
			continue
		}
		add(filepath.Join(cgroupRoot, strings.TrimPrefix(filepath.Clean(cg), "/")))
	}
	return out
}

// aggregateDockerMemoryMax writes sum(managed memory.max) capped at the Pod
// memory.max into dockerDir. The primary container (ctrDir) uses res when set.
func aggregateDockerMemoryMax(podDir, dockerDir, ctrDir string, dirs []string, resMem int64, hasRes, unlimitRes bool) {
	var sum int64
	unlimited := false
	for _, d := range dirs {
		var v int64
		if d == ctrDir && hasRes {
			if unlimitRes {
				unlimited = true
				break
			}
			v = resMem
		} else {
			cur, exists := readCgroupScalarLimit(filepath.Join(d, "memory.max"))
			if !exists || cur <= 0 {
				unlimited = true
				break
			}
			v = cur
		}
		if v <= 0 || sum > math.MaxInt64-v {
			unlimited = true
			break
		}
		sum += v
	}
	podVal, _ := readCgroupScalarLimit(filepath.Join(podDir, "memory.max"))
	switch {
	case podVal > 0 && (unlimited || sum > podVal):
		writeCgroupScalar(dockerDir, "memory.max", podVal)
	case unlimited:
		writeCgroupScalar(dockerDir, "memory.max", 0)
	default:
		writeCgroupScalar(dockerDir, "memory.max", sum)
	}
}

// aggregateDockerCPUMax writes sum(managed cpu.max) (normalized to a common
// period) capped at the Pod cpu.max into dockerDir.
func aggregateDockerCPUMax(podDir, dockerDir, ctrDir string, dirs []string, cpu *api.LinuxCPU) {
	const defaultPeriod = uint64(100000)
	period := defaultPeriod
	var resQ int64
	var resPer uint64
	hasResQ := false
	if cpu != nil && cpu.GetQuota() != nil {
		resQ = cpu.GetQuota().GetValue()
		hasResQ = resQ != 0
		resPer = defaultPeriod
		if cpu.GetPeriod() != nil && cpu.GetPeriod().GetValue() > 0 {
			resPer = cpu.GetPeriod().GetValue()
		}
	}
	podQ, podPer, podUnlimited, podExists := readCgroupCPUMax(filepath.Join(podDir, "cpu.max"))
	if podExists && podPer > 0 {
		period = podPer
	}
	// Sum CPU as a ratio (cores) to tolerate heterogeneous periods.
	var cores float64
	unlimited := false
	for _, d := range dirs {
		var q int64
		var per uint64
		if d == ctrDir && hasResQ {
			if resQ < 0 {
				unlimited = true
				break
			}
			q, per = resQ, resPer
		} else {
			cq, cper, cUnl, exists := readCgroupCPUMax(filepath.Join(d, "cpu.max"))
			if !exists || cUnl || cq <= 0 || cper == 0 {
				unlimited = true
				break
			}
			q, per = cq, cper
		}
		cores += float64(q) / float64(per)
	}
	podLimited := podExists && !podUnlimited && podQ > 0 && podPer > 0
	podCores := 0.0
	if podLimited {
		podCores = float64(podQ) / float64(podPer)
	}
	switch {
	case podLimited && (unlimited || cores > podCores):
		writeCgroupCPUMax(dockerDir, podQ, podPer)
	case unlimited:
		writeCgroupCPUMax(dockerDir, 0, period)
	default:
		q := int64(math.Ceil(cores * float64(period)))
		if q < 1000 {
			q = 1000
		}
		writeCgroupCPUMax(dockerDir, q, period)
	}
}

func extractNRIResPidsLimit(res *api.LinuxResources) (int64, bool) {
	if res == nil {
		return 0, false
	}
	p := res.GetPids()
	if p == nil {
		return 0, false
	}
	switch v := any(p).(type) {
	case interface{ GetValue() int64 }:
		return v.GetValue(), true
	case interface{ GetLimit() int64 }:
		return v.GetLimit(), true
	case interface{ GetLimit() *api.OptionalInt64 }:
		if lim := v.GetLimit(); lim != nil {
			return lim.GetValue(), true
		}
	}
	return 0, false
}

// hasSiblingContainerCgroup reports whether podDir contains any sibling
// container cgroup directory other than ctrBase (excluding docker and
// docker-daemon), regardless of whether the sibling's limit is numeric or "max".
func hasSiblingContainerCgroup(podDir, ctrBase string) bool {
	entries, err := os.ReadDir(podDir)
	if err != nil {
		return false
	}
	other := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if name == "docker" || name == "docker-daemon" {
			continue
		}
		if ctrBase != "" && name == ctrBase {
			continue
		}
		other++
	}
	if ctrBase == "" {
		return other > 1
	}
	return other > 0
}

func readCgroupScalarLimit(p string) (val int64, exists bool) {
	if p == "" {
		return 0, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, false
	}
	if s == "max" {
		return 0, true
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func readCgroupCPUMax(p string) (quota int64, period uint64, unlimited, exists bool) {
	if p == "" {
		return 0, 0, false, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return 0, 0, false, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, 0, false, false
	}
	period = 100000
	if len(fields) >= 2 {
		if per, pErr := strconv.ParseUint(fields[1], 10, 64); pErr == nil && per > 0 {
			period = per
		}
	}
	if fields[0] == "max" {
		return 0, period, true, true
	}
	q, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || q <= 0 {
		return 0, 0, false, false
	}
	return q, period, false, true
}

func writeCgroupScalar(dir, file string, val int64) {
	payload := "max\n"
	if val > 0 {
		payload = strconv.FormatInt(val, 10) + "\n"
	}
	_ = os.WriteFile(filepath.Join(dir, file), []byte(payload), 0o644)
}

func syncPodScalarLimit(
	podDir, ctrDir, dockerDir, file string,
	hasSibling bool,
	resVal int64, hasRes, unlimitRes bool,
	maxDockerCap int64,
) {
	curPod, podExists := readCgroupScalarLimit(filepath.Join(podDir, file))
	var curCtr int64
	var ctrExists bool
	if ctrDir != "" {
		curCtr, ctrExists = readCgroupScalarLimit(filepath.Join(ctrDir, file))
	}

	clampDocker := func(v int64) int64 {
		if maxDockerCap > 0 && (v <= 0 || v > maxDockerCap) {
			return maxDockerCap
		}
		return v
	}

	if hasRes {
		if unlimitRes {
			if !hasSibling && podExists {
				writeCgroupScalar(podDir, file, 0)
				curPod = 0
			}
			if hasSibling && curPod > 0 {
				writeCgroupScalar(dockerDir, file, clampDocker(curPod))
			} else {
				writeCgroupScalar(dockerDir, file, clampDocker(0))
			}
			return
		}
		if resVal > 0 {
			if !hasSibling && (!podExists || curPod <= 0 || curPod != resVal) {
				writeCgroupScalar(podDir, file, resVal)
			}
			dockerVal := resVal
			if hasSibling && curPod > 0 && curPod < dockerVal {
				dockerVal = curPod
			}
			writeCgroupScalar(dockerDir, file, clampDocker(dockerVal))
			return
		}
	}

	if ctrExists {
		if curCtr > 0 {
			if !hasSibling && (!podExists || curPod <= 0 || curPod != curCtr) {
				writeCgroupScalar(podDir, file, curCtr)
			}
			dockerVal := curCtr
			if hasSibling && curPod > 0 && curPod < dockerVal {
				dockerVal = curPod
			}
			writeCgroupScalar(dockerDir, file, clampDocker(dockerVal))
			return
		}
		// Container limit is explicitly "max".
		if !hasSibling && curPod > 0 {
			writeCgroupScalar(podDir, file, 0)
			curPod = 0
		}
		if curPod > 0 {
			writeCgroupScalar(dockerDir, file, clampDocker(curPod))
			return
		}
		if maxDockerCap > 0 {
			curDocker, dExists := readCgroupScalarLimit(filepath.Join(dockerDir, file))
			if !dExists || curDocker <= 0 || curDocker > maxDockerCap {
				writeCgroupScalar(dockerDir, file, maxDockerCap)
			}
		} else {
			writeCgroupScalar(dockerDir, file, 0)
		}
		return
	}

	if curPod > 0 {
		writeCgroupScalar(dockerDir, file, clampDocker(curPod))
	} else if maxDockerCap > 0 {
		curDocker, dExists := readCgroupScalarLimit(filepath.Join(dockerDir, file))
		if !dExists || curDocker <= 0 || curDocker > maxDockerCap {
			writeCgroupScalar(dockerDir, file, maxDockerCap)
		}
	}
}

func writeCgroupCPUMax(dir string, quota int64, period uint64) {
	if period == 0 {
		period = 100000
	}
	var payload string
	if quota > 0 {
		payload = strconv.FormatInt(quota, 10) + " " + strconv.FormatUint(period, 10) + "\n"
	} else {
		payload = "max " + strconv.FormatUint(period, 10) + "\n"
	}
	_ = os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(payload), 0o644)
}

func syncPodCPULimit(podDir, ctrDir, dockerDir string, hasSibling bool, cpu *api.LinuxCPU) {
	podQ, podPer, podUnlimited, podExists := readCgroupCPUMax(filepath.Join(podDir, "cpu.max"))
	var ctrQ int64
	var ctrPer uint64
	var ctrUnlimited, ctrExists bool
	if ctrDir != "" {
		ctrQ, ctrPer, ctrUnlimited, ctrExists = readCgroupCPUMax(filepath.Join(ctrDir, "cpu.max"))
	}

	var resPeriod uint64
	if cpu != nil && cpu.GetPeriod() != nil && cpu.GetPeriod().GetValue() > 0 {
		resPeriod = cpu.GetPeriod().GetValue()
	}
	effPer := resPeriod
	if effPer == 0 {
		if ctrPer > 0 {
			effPer = ctrPer
		} else if podPer > 0 {
			effPer = podPer
		} else {
			effPer = 100000
		}
	}

	if cpu != nil && cpu.GetQuota() != nil {
		q := cpu.GetQuota().GetValue()
		if q < 0 {
			if !hasSibling && podExists {
				writeCgroupCPUMax(podDir, 0, effPer)
				podUnlimited = true
			}
			if hasSibling && !podUnlimited && podQ > 0 && podPer > 0 {
				writeCgroupCPUMax(dockerDir, podQ, podPer)
			} else {
				writeCgroupCPUMax(dockerDir, 0, effPer)
			}
			return
		}
		if q > 0 {
			newRatio := float64(q) / float64(effPer)
			if !hasSibling && (podUnlimited || !podExists || (podQ > 0 && podPer > 0 && float64(podQ)/float64(podPer) != newRatio)) {
				writeCgroupCPUMax(podDir, q, effPer)
			}
			dQ, dPer := q, effPer
			if hasSibling && !podUnlimited && podQ > 0 && podPer > 0 && float64(podQ)/float64(podPer) < newRatio {
				dQ, dPer = podQ, podPer
			}
			writeCgroupCPUMax(dockerDir, dQ, dPer)
			return
		}
	}

	if ctrExists {
		if !ctrUnlimited && ctrQ > 0 && ctrPer > 0 {
			ctrRatio := float64(ctrQ) / float64(ctrPer)
			if !hasSibling && (podUnlimited || !podExists || (podQ > 0 && podPer > 0 && float64(podQ)/float64(podPer) != ctrRatio)) {
				writeCgroupCPUMax(podDir, ctrQ, ctrPer)
			}
			dQ, dPer := ctrQ, ctrPer
			if hasSibling && !podUnlimited && podQ > 0 && podPer > 0 && float64(podQ)/float64(podPer) < ctrRatio {
				dQ, dPer = podQ, podPer
			}
			writeCgroupCPUMax(dockerDir, dQ, dPer)
			return
		}
		if ctrUnlimited {
			if !hasSibling && !podUnlimited && podQ > 0 {
				writeCgroupCPUMax(podDir, 0, effPer)
				podUnlimited = true
			}
			if !podUnlimited && podQ > 0 && podPer > 0 {
				writeCgroupCPUMax(dockerDir, podQ, podPer)
			} else {
				writeCgroupCPUMax(dockerDir, 0, effPer)
			}
			return
		}
	}

	if podExists {
		if !podUnlimited && podQ > 0 && podPer > 0 {
			writeCgroupCPUMax(dockerDir, podQ, podPer)
		} else if podUnlimited {
			writeCgroupCPUMax(dockerDir, 0, effPer)
		}
	}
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

// ReadDockerCgroupActivity aggregates cumulative cgroup v2 CPU usage_usec and
// io.stat read+write bytes across <podCgroup>/docker and <podCgroup>/docker-daemon.
// Missing or unreadable files are treated as zero so callers degrade gracefully.
func ReadDockerCgroupActivity(cgroupRoot, podCgroup string) (cpuUsec int64, ioBytes uint64) {
	if podCgroup == "" {
		return 0, 0
	}
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	podDir := filepath.Join(cgroupRoot, strings.TrimPrefix(podCgroup, "/"))
	for _, sub := range []string{"docker", "docker-daemon"} {
		dir := filepath.Join(podDir, sub)
		cpuUsec += readCgroupCPUUsageUsec(filepath.Join(dir, "cpu.stat"))
		ioBytes += readCgroupIOStatBytes(filepath.Join(dir, "io.stat"))
	}
	return cpuUsec, ioBytes
}

func readCgroupCPUUsageUsec(path string) int64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "usage_usec" {
			v, err := strconv.ParseInt(fields[1], 10, 64)
			if err == nil && v > 0 {
				return v
			}
			return 0
		}
	}
	return 0
}

func readCgroupIOStatBytes(path string) uint64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var total uint64
	for _, line := range strings.Split(string(raw), "\n") {
		for _, f := range strings.Fields(line) {
			if v, ok := strings.CutPrefix(f, "rbytes="); ok {
				if n, err := strconv.ParseUint(v, 10, 64); err == nil {
					total += n
				}
			} else if v, ok := strings.CutPrefix(f, "wbytes="); ok {
				if n, err := strconv.ParseUint(v, 10, 64); err == nil {
					total += n
				}
			}
		}
	}
	return total
}
