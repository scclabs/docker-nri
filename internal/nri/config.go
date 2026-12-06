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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	// AnnotationMountPrefix enables per-Pod sandboxed Docker and mounts the
	// socket + static client bundle into container <c> at the specified path.
	AnnotationMountPrefix = "docker.nri.scclabs.dev/mount."
	// AnnotationStorageLimitPrefix sets the writable Docker storage limit for
	// container <c> in ephemeral mode (e.g. "50Gi", "512Mi").
	AnnotationStorageLimitPrefix = "docker.nri.scclabs.dev/storage-limit."
	// AnnotationDataMountPrefix adopts a persistent RWO ext4/xfs PVC mounted at
	// the specified container path as dockerd's overlay2 data-root and strips
	// the raw mount from the user container.
	AnnotationDataMountPrefix = "docker.nri.scclabs.dev/data-mount."
	// AnnotationPIDModePrefix controls default inner-container PID namespace topology:
	// "nested" (default, alias "pod") creates each inner container in a child PIDNS
	// beneath the workload container's PIDNS (one-way visibility: DevBox sees inner
	// processes in ps/nvidia-smi while inner containers run as isolated PID 1);
	// "isolated" creates sibling PID namespaces invisible even from the workload container.
	AnnotationPIDModePrefix = "docker.nri.scclabs.dev/pid-mode."

	// DefaultMountPath is the standard container mount path for docker-nri.
	DefaultMountPath = "/run/devbox-docker"
	// DefaultStorageLimitBytes is 50 GiB.
	DefaultStorageLimitBytes int64 = 50 * 1024 * 1024 * 1024

	// DefaultHostOptDir is where the DaemonSet installs dockerd, docker-nri-runc,
	// ctr, and static Docker CLI + plugins on the host.
	DefaultHostOptDir = "/opt/docker-nri"
	// DefaultRuntimeRoot is the host tmpfs directory holding per-Pod sockets,
	// policies, and openat2-staged bind mounts.
	DefaultRuntimeRoot = "/run/docker-nri"
	// DefaultDataRoot is the host directory holding per-Pod dockerd data-root.
	DefaultDataRoot = "/var/lib/docker-nri"
	// DefaultContainerdSock is the host containerd gRPC socket.
	DefaultContainerdSock = "/run/containerd/containerd.sock"
	// DefaultLXCFSRoot is the host FUSE mountpoint for LXCFS when deployed on the node.
	DefaultLXCFSRoot = "/var/lib/lxcfs"

	// PersistedBindsFilename stores active bindKey -> canonicalContainerPath
	// inside DataDir so persistent containers recover -v mounts across Pod restarts.
	PersistedBindsFilename = ".docker-nri-binds.json"
	// QuotaFilename is written inside GuestDir to expose live Docker storage quota metrics.
	QuotaFilename = "quota.json"

	// DefaultInnerPidsLimit bounds per-container tasks when --pids-limit is unset,
	// preventing inner fork bombs from starving the Pod or node PID space.
	DefaultInnerPidsLimit int64 = 8192

	// DefaultMaxNofile bounds per-process open file descriptors inside inner
	// containers so --ulimit nofile cannot exceed standard containerd defaults.
	DefaultMaxNofile uint64 = 65535

	// RlimitUnlimited represents RLIM_INFINITY in parsed /proc/<pid>/limits maps.
	RlimitUnlimited uint64 = ^uint64(0)
)

// LXCFSProcFiles lists the LXCFS virtualized /proc files permitted by runc >= 1.2 checkProcMount.
var LXCFSProcFiles = []string{
	"cpuinfo",
	"diskstats",
	"loadavg",
	"meminfo",
	"stat",
	"swaps",
	"uptime",
}

var validPodKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)

// ContainerConfig holds parsed docker.nri.scclabs.dev/* annotations for one container.
type ContainerConfig struct {
	MountPath         string
	DataMountPath     string
	StorageLimitBytes int64
	IsolatePID        bool
}

var forbiddenContainerMounts = map[string]struct{}{
	"/":      {},
	"/bin":   {},
	"/dev":   {},
	"/etc":   {},
	"/lib":   {},
	"/lib64": {},
	"/proc":  {},
	"/root":  {},
	"/run":   {},
	"/sbin":  {},
	"/sys":   {},
	"/usr":   {},
	"/var":   {},
}

// ParseContainerConfig extracts docker.nri.scclabs.dev/* annotations for containerName.
// Returns (nil, nil) when the container has not opted in.
func ParseContainerConfig(annotations map[string]string, containerName string) (*ContainerConfig, error) {
	if len(annotations) == 0 || containerName == "" {
		return nil, nil
	}
	rawMount, ok := annotations[AnnotationMountPrefix+containerName]
	if !ok || strings.TrimSpace(rawMount) == "" {
		return nil, nil
	}
	cleanedMount, err := validateAnnotationMountPath(rawMount, "mount")
	if err != nil {
		return nil, err
	}

	var cleanedDataMount string
	if rawData, hasData := annotations[AnnotationDataMountPrefix+containerName]; hasData && strings.TrimSpace(rawData) != "" {
		cleanedDataMount, err = validateAnnotationMountPath(rawData, "data-mount")
		if err != nil {
			return nil, err
		}
		if cleanedDataMount == cleanedMount ||
			strings.HasPrefix(cleanedDataMount, cleanedMount+"/") ||
			strings.HasPrefix(cleanedMount, cleanedDataMount+"/") {
			return nil, fmt.Errorf("docker-nri: data-mount %q cannot overlap mount %q", cleanedDataMount, cleanedMount)
		}
	}

	limitBytes := DefaultStorageLimitBytes
	if cleanedDataMount != "" {
		// Persistent block volume enforces a kernel-level filesystem quota directly.
		limitBytes = 0
	} else if rawLimit := strings.TrimSpace(annotations[AnnotationStorageLimitPrefix+containerName]); rawLimit != "" {
		parsed, pErr := ParseByteQuantity(rawLimit)
		if pErr != nil {
			return nil, fmt.Errorf("docker-nri: invalid storage-limit %q: %w", rawLimit, pErr)
		}
		limitBytes = parsed
	}
	isolatePID := false
	if rawPIDMode, hasPIDMode := annotations[AnnotationPIDModePrefix+containerName]; hasPIDMode {
		switch strings.ToLower(strings.TrimSpace(rawPIDMode)) {
		case "", "nested", "pod", "shared":
			isolatePID = false
		case "isolated", "private":
			isolatePID = true
		default:
			return nil, fmt.Errorf("docker-nri: invalid pid-mode %q (expected \"nested\" or \"isolated\")", rawPIDMode)
		}
	}

	return &ContainerConfig{
		MountPath:         cleanedMount,
		DataMountPath:     cleanedDataMount,
		StorageLimitBytes: limitBytes,
		IsolatePID:        isolatePID,
	}, nil
}

func validateAnnotationMountPath(rawVal, field string) (string, error) {
	trimmed := strings.TrimSpace(rawVal)
	if !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("docker-nri: %s path %q must be absolute", field, rawVal)
	}
	cleaned := path.Clean(trimmed)
	if cleaned != trimmed {
		return "", fmt.Errorf("docker-nri: %s path %q must be normalized", field, rawVal)
	}
	if _, bad := forbiddenContainerMounts[cleaned]; bad {
		return "", fmt.Errorf("docker-nri: %s path %q cannot shadow system directory", field, cleaned)
	}
	return cleaned, nil
}

// SanitizePodKey validates and normalizes a Pod UID (or sandbox ID fallback)
// for safe use in filesystem paths and containerd namespace names.
func SanitizePodKey(uid, sandboxID string) (string, error) {
	candidate := strings.TrimSpace(uid)
	if candidate == "" {
		candidate = strings.TrimSpace(sandboxID)
		if len(candidate) > 36 {
			candidate = candidate[:36]
		}
	}
	if !validPodKeyRe.MatchString(candidate) {
		return "", fmt.Errorf("invalid pod identifier %q", candidate)
	}
	return candidate, nil
}

// DeterministicPodKey computes a stable PodKey ("p-<16-hex>") from Pod
// namespace and name so host staging paths remain invariant across Pod restarts
// and cross-node migrations when persistent data-mount mode is enabled.
func DeterministicPodKey(namespace, podName string) (string, error) {
	ns := strings.TrimSpace(namespace)
	name := strings.TrimSpace(podName)
	if ns == "" || name == "" {
		return "", fmt.Errorf("docker-nri: persistent data-mount requires non-empty pod namespace/name (%q/%q)", ns, name)
	}
	sum := sha256.Sum256([]byte(ns + "/" + name))
	return "p-" + hex.EncodeToString(sum[:8]), nil
}

// CanonicalBindKey returns the deterministic 12-hex bind staging key for a
// normalized container-relative path.
func CanonicalBindKey(cleanedContainerPath string) string {
	sum := sha256.Sum256([]byte(path.Clean(cleanedContainerPath)))
	return hex.EncodeToString(sum[:12])
}

// ContainerdNamespace returns the isolated containerd namespace for podKey.
func ContainerdNamespace(podKey string) string {
	return "docker-nri-" + podKey
}

// ParseByteQuantity parses Kubernetes-style binary/decimal byte quantities
// such as "50Gi", "512Mi", "100M", "1073741824".
func ParseByteQuantity(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty quantity")
	}
	suffixes := []struct {
		suf  string
		mult int64
	}{
		{"Ti", 1 << 40},
		{"Gi", 1 << 30},
		{"Mi", 1 << 20},
		{"Ki", 1 << 10},
		{"T", 1_000_000_000_000},
		{"G", 1_000_000_000},
		{"M", 1_000_000},
		{"K", 1_000},
	}
	mult := int64(1)
	numPart := s
	for _, item := range suffixes {
		if strings.HasSuffix(s, item.suf) {
			mult = item.mult
			numPart = strings.TrimSpace(strings.TrimSuffix(s, item.suf))
			break
		}
	}
	val, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("invalid positive byte quantity %q", raw)
	}
	if val > (1<<62)/mult {
		return 0, fmt.Errorf("byte quantity %q overflows int64", raw)
	}
	return val * mult, nil
}

// GPUDevice describes a character device node allocated to the Pod.
type GPUDevice struct {
	// HostPath is the host /dev node matching (Major, Minor), e.g. /dev/nvidia2.
	HostPath string `json:"hostPath"`
	// Path is the container /dev path inside the Pod, e.g. /dev/nvidia0.
	Path     string `json:"path"`
	Major    int64  `json:"major"`
	Minor    int64  `json:"minor"`
	FileMode uint32 `json:"fileMode"`
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
	// IsPrimaryCard is true for /dev/nvidia[0-9]+ (counted by --gpus N).
	IsPrimaryCard bool `json:"isPrimaryCard,omitempty"`
}

// DriverMount describes a read-only host NVIDIA driver file/directory mounted
// into the target container by nvidia-container-runtime.
type DriverMount struct {
	HostPath      string `json:"hostPath"`
	ContainerPath string `json:"containerPath"`
}

// Policy is persisted at /run/docker-nri/<podKey>/private/policy.json and
// read by both the HTTP ReverseProxy and docker-nri-runc.
type Policy struct {
	PodKey            string        `json:"podKey"`
	PodNamespace      string        `json:"podNamespace"`
	PodName           string        `json:"podName"`
	SandboxID         string        `json:"sandboxId"`
	ContainerID       string        `json:"containerId"`
	ContainerName     string        `json:"containerName"`
	DevboxPID         int           `json:"devboxPid"`
	PodCgroup         string        `json:"podCgroup"`
	ContainerCgroup   string        `json:"containerCgroup"`
	MountPath         string        `json:"mountPath"`
	DataMountPath     string        `json:"dataMountPath,omitempty"`
	PersistentData    bool          `json:"persistentData,omitempty"`
	IsolatePID        bool          `json:"isolatePid,omitempty"`
	StorageLimitBytes int64         `json:"storageLimitBytes"`
	MemoryLimitBytes  int64         `json:"memoryLimitBytes,omitempty"`
	CPUQuota          int64         `json:"cpuQuota,omitempty"`
	CPUPeriod         uint64        `json:"cpuPeriod,omitempty"`
	PidsLimit         int64         `json:"pidsLimit,omitempty"`
	GuestDir          string        `json:"guestDir,omitempty"`
	PrivateDir        string        `json:"privateDir"`
	BindsDir          string        `json:"bindsDir"`
	DataDir           string        `json:"dataDir"`
	LXCFSProcDir      string        `json:"lxcfsProcDir,omitempty"`
	GPUDevices        []GPUDevice   `json:"gpuDevices,omitempty"`
	DriverMounts      []DriverMount `json:"driverMounts,omitempty"`
}

// QuotaStatus exposes live storage usage and limits at <GuestDir>/quota.json
// and via GET /info DriverStatus.
type QuotaStatus struct {
	Mode           string `json:"mode"`
	UsedBytes      int64  `json:"usedBytes"`
	LimitBytes     int64  `json:"limitBytes,omitempty"`
	AvailableBytes int64  `json:"availableBytes,omitempty"`
	UpdatedAt      string `json:"updatedAt"`
}

// PodState is persisted at /run/docker-nri/<podKey>/private/state.json so
// docker-nri can seamlessly recover active Pod proxies across DaemonSet restarts.
type PodState struct {
	Policy     Policy `json:"policy"`
	DockerdPID int    `json:"dockerdPid"`
	DaemonSock string `json:"daemonSock"`
	GuestSock  string `json:"guestSock"`
}

// ReadEffectivePodLimits inspects both the Pod slice cgroup and the DevBox
// container cgroup under cgroupRoot, returning the tightest positive memory,
// CPU quota/period, and PIDs limits across the two levels.
func ReadEffectivePodLimits(cgroupRoot, podCgroup, containerCgroup string) (memBytes int64, cpuQuota int64, cpuPeriod uint64, pidsMax int64) {
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	var dirs []string
	if strings.TrimSpace(podCgroup) != "" && podCgroup != "/" {
		dirs = append(dirs, filepath.Join(cgroupRoot, strings.TrimPrefix(podCgroup, "/")))
	}
	if strings.TrimSpace(containerCgroup) != "" && containerCgroup != "/" {
		dirs = append(dirs, filepath.Join(cgroupRoot, strings.TrimPrefix(containerCgroup, "/")))
	}
	for _, dir := range dirs {
		if m := readPositiveInt64File(filepath.Join(dir, "memory.max")); m > 0 && (memBytes == 0 || m < memBytes) {
			memBytes = m
		}
		if p := readPositiveInt64File(filepath.Join(dir, "pids.max")); p > 0 && (pidsMax == 0 || p < pidsMax) {
			pidsMax = p
		}
		if q, per := readCPUMaxFile(filepath.Join(dir, "cpu.max")); q > 0 && per > 0 {
			if cpuQuota == 0 || cpuPeriod == 0 || float64(q)/float64(per) < float64(cpuQuota)/float64(cpuPeriod) {
				cpuQuota = q
				cpuPeriod = per
			}
		}
	}
	return memBytes, cpuQuota, cpuPeriod, pidsMax
}

func readPositiveInt64File(p string) int64 {
	raw, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func readCPUMaxFile(p string) (int64, uint64) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return 0, 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 || fields[0] == "max" {
		return 0, 0
	}
	quota, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || quota <= 0 {
		return 0, 0
	}
	period := uint64(100000)
	if len(fields) >= 2 {
		if per, pErr := strconv.ParseUint(fields[1], 10, 64); pErr == nil && per > 0 {
			period = per
		}
	}
	return quota, period
}

// ReadProcessCapBnd parses CapBnd from <procRoot>/<pid>/status as a 64-bit mask.
func ReadProcessCapBnd(procRoot string, pid int) (uint64, bool) {
	if pid <= 0 {
		return 0, false
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return 0, false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if after, ok := strings.CutPrefix(line, "CapBnd:"); ok {
			hexStr := strings.TrimSpace(after)
			mask, pErr := strconv.ParseUint(hexStr, 16, 64)
			if pErr == nil {
				return mask, true
			}
		}
	}
	return 0, false
}

// MinInnerOomScoreAdj returns the minimum allowed oom_score_adj for inner
// containers: max(0, outerDevBoxOomScoreAdj). Guaranteed Pods (-997) get floor 0
// so inner containers never outrank the DevBox sshd/init or other Guaranteed Pods;
// Burstable/BestEffort Pods (+N) keep floor +N.
func MinInnerOomScoreAdj(procRoot string, pid int) int {
	if pid <= 0 {
		return 0
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "oom_score_adj"))
	if err != nil {
		return 0
	}
	val, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || val < 0 {
		return 0
	}
	if val > 1000 {
		return 1000
	}
	return val
}

var procLimitsToOCI = map[string]string{
	"max cpu time":          "RLIMIT_CPU",
	"max file size":         "RLIMIT_FSIZE",
	"max data size":         "RLIMIT_DATA",
	"max stack size":        "RLIMIT_STACK",
	"max core file size":    "RLIMIT_CORE",
	"max resident set":      "RLIMIT_RSS",
	"max processes":         "RLIMIT_NPROC",
	"max open files":        "RLIMIT_NOFILE",
	"max locked memory":     "RLIMIT_MEMLOCK",
	"max address space":     "RLIMIT_AS",
	"max file locks":        "RLIMIT_LOCKS",
	"max pending signals":   "RLIMIT_SIGPENDING",
	"max msgqueue size":     "RLIMIT_MSGQUEUE",
	"max nice priority":     "RLIMIT_NICE",
	"max realtime priority": "RLIMIT_RTPRIO",
	"max realtime timeout":  "RLIMIT_RTTIME",
}

// ReadProcessRlimits parses hard limits from <procRoot>/<pid>/limits keyed by
// OCI RLIMIT_* names, enforcing DefaultMaxNofile as an upper ceiling on NOFILE.
func ReadProcessRlimits(procRoot string, pid int) map[string]uint64 {
	out := map[string]uint64{
		"RLIMIT_NOFILE": DefaultMaxNofile,
		"RLIMIT_NICE":   0,
		"RLIMIT_RTPRIO": 0,
	}
	if pid <= 0 {
		return out
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "limits"))
	if err != nil {
		return out
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		for label, ociName := range procLimitsToOCI {
			if !strings.HasPrefix(lower, label) {
				continue
			}
			rest := strings.Fields(strings.TrimSpace(lower[len(label):]))
			if len(rest) < 2 {
				continue
			}
			hardTok := rest[1]
			var hard uint64
			if hardTok == "unlimited" {
				hard = RlimitUnlimited
			} else {
				parsed, pErr := strconv.ParseUint(hardTok, 10, 64)
				if pErr != nil {
					continue
				}
				hard = parsed
			}
			if ociName == "RLIMIT_NOFILE" && hard > DefaultMaxNofile {
				hard = DefaultMaxNofile
			}
			out[ociName] = hard
		}
	}
	return out
}
