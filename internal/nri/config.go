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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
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
	// "nested" (default) creates each inner container in a child PIDNS
	// beneath the workload container's PIDNS (one-way visibility: workload sees inner
	// processes in ps/nvidia-smi while inner containers run as isolated PID 1);
	// "isolated" creates sibling PID namespaces invisible even from the workload container.
	AnnotationPIDModePrefix = "docker.nri.scclabs.dev/pid-mode."
	// AnnotationLazyStartPrefix defers per-Pod dockerd startup until the first
	// request arrives on the guest docker.sock ("true" or "false").
	AnnotationLazyStartPrefix = "docker.nri.scclabs.dev/lazy-start."
	// AnnotationIdleTimeoutPrefix stops an idle per-Pod dockerd after the specified
	// duration with no running containers ("0" or "off" disables idle-stop).
	AnnotationIdleTimeoutPrefix = "docker.nri.scclabs.dev/idle-timeout."
	// AnnotationSocketUIDPrefix overrides the ownership UID of guest docker.sock.
	AnnotationSocketUIDPrefix = "docker.nri.scclabs.dev/socket-uid."
	// AnnotationSocketGIDPrefix overrides the ownership GID of guest docker.sock.
	AnnotationSocketGIDPrefix = "docker.nri.scclabs.dev/socket-gid."
	// AnnotationSocketModePrefix overrides the file permissions of guest docker.sock ("0600" or "0660").
	AnnotationSocketModePrefix = "docker.nri.scclabs.dev/socket-mode."

	// DefaultMountPath is the standard container mount path for docker-nri.
	DefaultMountPath = "/run/docker"
	// DefaultStorageLimitBytes is 50 GiB.
	DefaultStorageLimitBytes int64 = 50 * 1024 * 1024 * 1024

	// DefaultHostOptDir is where the DaemonSet installs dockerd, docker-nri-runc,
	// and static Docker CLI + plugins on the host.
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
	// StatusFilename is written inside GuestDir to expose live daemon lifecycle status.
	StatusFilename = "status.json"
	// ActivityFilename is written inside GuestDir to expose sibling docker/docker-daemon
	// cgroup CPU & IO counters and active Docker API activity for workload idle monitors.
	ActivityFilename = "activity.json"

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
	LazyStart         bool
	LazyStartSet      bool
	IdleTimeout       time.Duration
	IdleTimeoutSet    bool
	SocketUID         *int
	SocketGID         *int
	SocketMode        os.FileMode
}

// ParseConfigOptions supplies cluster-level defaults and caps when parsing
// container annotations.
type ParseConfigOptions struct {
	DefaultStorageLimitBytes int64
	MaxStorageLimitBytes     int64
	DefaultLazyStart         bool
	DefaultIdleTimeout       time.Duration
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
	return ParseContainerConfigWithOptions(annotations, containerName, ParseConfigOptions{})
}

// ParseContainerConfigWithOptions extracts docker.nri.scclabs.dev/* annotations
// for containerName, applying cluster defaults and limits from opts.
// Returns (nil, nil) when the container has not opted in.
func ParseContainerConfigWithOptions(annotations map[string]string, containerName string, opts ParseConfigOptions) (*ContainerConfig, error) {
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

	limitBytes := opts.DefaultStorageLimitBytes
	if limitBytes <= 0 {
		limitBytes = DefaultStorageLimitBytes
	}
	if cleanedDataMount != "" {
		// Persistent block volume enforces a kernel-level filesystem quota directly.
		limitBytes = 0
	} else if rawLimit := strings.TrimSpace(annotations[AnnotationStorageLimitPrefix+containerName]); rawLimit != "" {
		parsed, pErr := ParseByteQuantity(rawLimit)
		if pErr != nil {
			return nil, fmt.Errorf("docker-nri: invalid storage-limit %q: %w", rawLimit, pErr)
		}
		if opts.MaxStorageLimitBytes > 0 && parsed > opts.MaxStorageLimitBytes {
			return nil, fmt.Errorf("docker-nri: storage-limit %q (%d bytes) exceeds maximum allowed limit %d bytes", rawLimit, parsed, opts.MaxStorageLimitBytes)
		}
		limitBytes = parsed
	} else if opts.MaxStorageLimitBytes > 0 && limitBytes > opts.MaxStorageLimitBytes {
		limitBytes = opts.MaxStorageLimitBytes
	}

	isolatePID := false
	if rawPIDMode, hasPIDMode := annotations[AnnotationPIDModePrefix+containerName]; hasPIDMode {
		switch strings.ToLower(strings.TrimSpace(rawPIDMode)) {
		case "", "nested":
			isolatePID = false
		case "isolated":
			isolatePID = true
		default:
			return nil, fmt.Errorf("docker-nri: invalid pid-mode %q (expected \"nested\" or \"isolated\")", rawPIDMode)
		}
	}

	lazyStart := opts.DefaultLazyStart
	lazyStartSet := false
	if rawLazy, hasLazy := annotations[AnnotationLazyStartPrefix+containerName]; hasLazy && strings.TrimSpace(rawLazy) != "" {
		switch strings.ToLower(strings.TrimSpace(rawLazy)) {
		case "true":
			lazyStart = true
			lazyStartSet = true
		case "false":
			lazyStart = false
			lazyStartSet = true
		default:
			return nil, fmt.Errorf("docker-nri: invalid lazy-start %q (expected \"true\" or \"false\")", rawLazy)
		}
	}

	idleTimeout := opts.DefaultIdleTimeout
	idleTimeoutSet := false
	if rawIdle, hasIdle := annotations[AnnotationIdleTimeoutPrefix+containerName]; hasIdle && strings.TrimSpace(rawIdle) != "" {
		trimmedIdle := strings.TrimSpace(rawIdle)
		idleTimeoutSet = true
		if trimmedIdle == "0" || strings.EqualFold(trimmedIdle, "off") {
			idleTimeout = 0
		} else {
			d, dErr := time.ParseDuration(trimmedIdle)
			if dErr != nil {
				return nil, fmt.Errorf("docker-nri: invalid idle-timeout %q: %w", rawIdle, dErr)
			}
			if d < 0 {
				return nil, fmt.Errorf("docker-nri: invalid idle-timeout %q: must be non-negative", rawIdle)
			}
			idleTimeout = d
		}
	}

	socketUID, err := parseNonNegIntAnnotation(annotations[AnnotationSocketUIDPrefix+containerName], "socket-uid")
	if err != nil {
		return nil, err
	}
	socketGID, err := parseNonNegIntAnnotation(annotations[AnnotationSocketGIDPrefix+containerName], "socket-gid")
	if err != nil {
		return nil, err
	}

	var socketMode os.FileMode
	if rawMode := strings.TrimSpace(annotations[AnnotationSocketModePrefix+containerName]); rawMode != "" {
		parsedMode, mErr := strconv.ParseUint(rawMode, 8, 32)
		if mErr != nil {
			return nil, fmt.Errorf("docker-nri: invalid socket-mode %q (expected 0600 or 0660)", rawMode)
		}
		mode := os.FileMode(parsedMode)
		if mode != 0o600 && mode != 0o660 {
			return nil, fmt.Errorf("docker-nri: invalid socket-mode %q (expected 0600 or 0660)", rawMode)
		}
		socketMode = mode
	}

	return &ContainerConfig{
		MountPath:         cleanedMount,
		DataMountPath:     cleanedDataMount,
		StorageLimitBytes: limitBytes,
		IsolatePID:        isolatePID,
		LazyStart:         lazyStart,
		LazyStartSet:      lazyStartSet,
		IdleTimeout:       idleTimeout,
		IdleTimeoutSet:    idleTimeoutSet,
		SocketUID:         socketUID,
		SocketGID:         socketGID,
		SocketMode:        socketMode,
	}, nil
}

func parseNonNegIntAnnotation(raw, field string) (*int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	val, err := strconv.Atoi(trimmed)
	if err != nil || val < 0 {
		return nil, fmt.Errorf("docker-nri: invalid %s %q (expected non-negative integer)", field, raw)
	}
	return &val, nil
}

var forbiddenAnnotationPrefixes = []string{
	"/proc",
	"/sys",
	"/dev",
	"/var/lib/docker-nri",
	"/opt/docker-nri",
}

func validateAnnotationMountPath(rawVal, field string) (string, error) {
	trimmed := strings.TrimSpace(rawVal)
	if !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("docker-nri: %s path %q must be absolute", field, rawVal)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c < 0x20 || c == 0x7f || c == ' ' || c == '\t' || c == ':' || c == ',' {
			return "", fmt.Errorf("docker-nri: %s path %q contains invalid character", field, rawVal)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned != trimmed {
		return "", fmt.Errorf("docker-nri: %s path %q must be normalized", field, rawVal)
	}
	if _, bad := forbiddenContainerMounts[cleaned]; bad {
		return "", fmt.Errorf("docker-nri: %s path %q cannot shadow system directory", field, cleaned)
	}
	for _, pfx := range forbiddenAnnotationPrefixes {
		if cleaned == pfx || strings.HasPrefix(cleaned, pfx+"/") {
			return "", fmt.Errorf("docker-nri: %s path %q cannot shadow protected path %s", field, cleaned, pfx)
		}
	}
	return cleaned, nil
}

// builtinForbiddenBindPrefixes are always rejected as inner-container bind
// sources: kernel pseudo-filesystems, docker-nri's own runtime root, and the
// Kubernetes ServiceAccount token projections of the outer workload.
var builtinForbiddenBindPrefixes = []string{
	"/proc",
	"/sys",
	"/dev",
	DefaultRuntimeRoot,
	"/var/run/secrets/kubernetes.io/serviceaccount",
	"/run/secrets/kubernetes.io/serviceaccount",
}

// ValidateBindSourcePath rejects pseudo-filesystems, docker-nri runtime state,
// ServiceAccount tokens, and any dynamically forbidden prefix (the Pod's docker-nri
// mount paths, stripped data mounts, and policy.forbiddenBindPrefixes).
func ValidateBindSourcePath(rawSrc string, forbidden []string) (string, error) {
	if !strings.HasPrefix(rawSrc, "/") {
		return "", fmt.Errorf("bind source %q must be an absolute path", rawSrc)
	}
	cleaned := path.Clean(rawSrc)
	for _, pfx := range builtinForbiddenBindPrefixes {
		if pathHasPrefix(cleaned, pfx) {
			return "", fmt.Errorf("bind-mounting %q is forbidden", rawSrc)
		}
	}
	for _, pfx := range forbidden {
		if pfx == "" || pfx[0] != '/' {
			continue
		}
		if cp := path.Clean(pfx); cp != "/" && pathHasPrefix(cleaned, cp) {
			return "", fmt.Errorf("bind-mounting %q is forbidden", rawSrc)
		}
	}
	return cleaned, nil
}

// pathHasPrefix reports whether cleaned equals pfx or lies beneath it.
func pathHasPrefix(cleaned, pfx string) bool {
	return cleaned == pfx || (len(cleaned) > len(pfx) && cleaned[len(pfx)] == '/' && cleaned[:len(pfx)] == pfx)
}

// UnescapeMountPath decodes octal escapes (\040, \011, \012, \134) from Linux
// /proc/<pid>/mountinfo paths with zero allocations in the common unescaped case.
func UnescapeMountPath(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	s = strings.ReplaceAll(s, `\040`, " ")
	s = strings.ReplaceAll(s, `\011`, "\t")
	s = strings.ReplaceAll(s, `\012`, "\n")
	s = strings.ReplaceAll(s, `\134`, `\`)
	return s
}

// ParseMountInfoLine parses rootField, mountPoint, fsType, and whether the mount
// has a shared peer group from a single /proc/<pid>/mountinfo line without slice allocations.
func ParseMountInfoLine(line string) (rootField, mountPoint, fsType string, isShared, ok bool) {
	before, after, found := strings.Cut(line, " - ")
	if !found {
		return "", "", "", false, false
	}
	// Left side fields: 0:id 1:parent 2:major:minor 3:root 4:mountPoint 5:opts 6+:optional...
	pos := 0
	n := len(before)
	fieldIdx := 0
	for pos < n {
		for pos < n && (before[pos] == ' ' || before[pos] == '\t') {
			pos++
		}
		if pos >= n {
			break
		}
		start := pos
		for pos < n && before[pos] != ' ' && before[pos] != '\t' {
			pos++
		}
		tok := before[start:pos]
		switch fieldIdx {
		case 3:
			rootField = UnescapeMountPath(tok)
		case 4:
			mountPoint = UnescapeMountPath(tok)
		default:
			if fieldIdx >= 6 && strings.HasPrefix(tok, "shared:") {
				isShared = true
			}
		}
		fieldIdx++
	}
	if fieldIdx < 5 {
		return "", "", "", false, false
	}

	// Right side fields: 0:fsType 1:mountSource ...
	pos = 0
	n = len(after)
	rIdx := 0
	for pos < n {
		for pos < n && (after[pos] == ' ' || after[pos] == '\t') {
			pos++
		}
		if pos >= n {
			break
		}
		start := pos
		for pos < n && after[pos] != ' ' && after[pos] != '\t' {
			pos++
		}
		if rIdx == 0 {
			fsType = after[start:pos]
		}
		rIdx++
		if rIdx >= 2 {
			return rootField, mountPoint, fsType, isShared, true
		}
	}
	return "", "", "", false, false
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
	// UUID is the NVIDIA GPU or MIG instance UUID read from /proc/driver/nvidia/gpus/*/information.
	UUID string `json:"uuid,omitempty"`
	// IsMIGCap is true for /dev/nvidia-caps/* MIG capability device nodes.
	IsMIGCap bool `json:"isMigCap,omitempty"`
}

// AllowedDevice describes a non-GPU character device node already present in the
// outer Pod (e.g. RDMA, AMD/Intel GPU, NPU, or admin-allowlisted host devices).
type AllowedDevice struct {
	HostPath string `json:"hostPath"`
	Path     string `json:"path"`
	Major    int64  `json:"major"`
	Minor    int64  `json:"minor"`
	FileMode uint32 `json:"fileMode"`
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
}

// DriverMount describes a read-only host NVIDIA driver file/directory mounted
// into the target container by nvidia-container-runtime.
type DriverMount struct {
	HostPath      string `json:"hostPath"`
	ContainerPath string `json:"containerPath"`
}

// ResViewMount describes a read-only host resview-nri FUSE file or directory
// discovered from the Pod's workload container mount table.
type ResViewMount struct {
	HostPath      string `json:"hostPath"`
	ContainerPath string `json:"containerPath"`
}

// Policy is persisted at /run/docker-nri/<podKey>/private/policy.json and
// read by both the HTTP ReverseProxy and docker-nri-runc.
type Policy struct {
	PodKey                   string               `json:"podKey"`
	PodNamespace             string               `json:"podNamespace"`
	PodName                  string               `json:"podName"`
	SandboxID                string               `json:"sandboxId"`
	ContainerID              string               `json:"containerId"`
	ContainerName            string               `json:"containerName"`
	WorkloadPID              int                  `json:"workloadPid"`
	PodCgroup                string               `json:"podCgroup"`
	ContainerCgroup          string               `json:"containerCgroup"`
	MountPath                string               `json:"mountPath"`
	DataMountPath            string               `json:"dataMountPath,omitempty"`
	PersistentData           bool                 `json:"persistentData,omitempty"`
	IsolatePID               bool                 `json:"isolatePid,omitempty"`
	StorageLimitBytes        int64                `json:"storageLimitBytes"`
	MemoryLimitBytes         int64                `json:"memoryLimitBytes,omitempty"`
	CPUQuota                 int64                `json:"cpuQuota,omitempty"`
	CPUPeriod                uint64               `json:"cpuPeriod,omitempty"`
	PidsLimit                int64                `json:"pidsLimit,omitempty"`
	GuestDir                 string               `json:"guestDir,omitempty"`
	PrivateDir               string               `json:"privateDir"`
	BindsDir                 string               `json:"bindsDir"`
	DataDir                  string               `json:"dataDir"`
	LXCFSProcDir             string               `json:"lxcfsProcDir,omitempty"`
	GPUDevices               []GPUDevice          `json:"gpuDevices,omitempty"`
	DriverMounts             []DriverMount        `json:"driverMounts,omitempty"`
	AllowedDevices           []AllowedDevice      `json:"allowedDevices,omitempty"`
	LazyStart                bool                 `json:"lazyStart,omitempty"`
	IdleTimeoutSeconds       int64                `json:"idleTimeoutSeconds,omitempty"`
	SocketUID                *int                 `json:"socketUid,omitempty"`
	SocketGID                *int                 `json:"socketGid,omitempty"`
	SocketMode               os.FileMode          `json:"socketMode,omitempty"`
	AllowedRegistries        []string             `json:"allowedRegistries,omitempty"`
	BlockedRegistries        []string             `json:"blockedRegistries,omitempty"`
	MaxContainersPerPod      int                  `json:"maxContainersPerPod,omitempty"`
	AllowHostNetwork         *bool                `json:"allowHostNetwork,omitempty"`
	AllowHostPID             *bool                `json:"allowHostPid,omitempty"`
	DefaultInnerPidsLimit    int64                `json:"defaultInnerPidsLimit,omitempty"`
	DefaultMaxNofile         uint64               `json:"defaultMaxNofile,omitempty"`
	ExtraAllowedCapabilities []string             `json:"extraAllowedCapabilities,omitempty"`
	BuildKitGCKeepBytes      int64                `json:"buildkitGCKeepBytes,omitempty"`
	BuildKitGCDisabled       bool                 `json:"buildkitGCDisabled,omitempty"`
	Daemon                   *RuntimeDaemonConfig `json:"daemon,omitempty"`
	ProxyEnv                 []string             `json:"proxyEnv,omitempty"`
	PodExtraHosts            []string             `json:"podExtraHosts,omitempty"`

	// ForbiddenBindPrefixes lists container paths that inner containers may never
	// bind-mount: every docker-nri mount path and stripped data-mount in the Pod
	// plus cluster policy.forbiddenBindPrefixes.
	ForbiddenBindPrefixes []string `json:"forbiddenBindPrefixes,omitempty"`

	// WorkloadStartTicks is /proc/<WorkloadPID>/stat field 22 (starttime) captured
	// together with WorkloadPID so every consumer can reject recycled PIDs.
	WorkloadStartTicks uint64 `json:"workloadStartTicks,omitempty"`
	// ContainerUID/ContainerGID/ContainerGroups are the outer workload container's
	// process credentials used to create missing bind-source directories with
	// setfsuid/setfsgid/setgroups (never as host root) for non-root workloads.
	ContainerUID    uint32   `json:"containerUid,omitempty"`
	ContainerGID    uint32   `json:"containerGid,omitempty"`
	ContainerGroups []uint32 `json:"containerGroups,omitempty"`

	// Immutable outer-process boundary invariants snapshotted once by
	// preparePodEnvironment so the proxy and docker-nri-runc never re-read /proc.
	OuterCapBnd          *uint64           `json:"outerCapBnd,omitempty"`
	OuterCapPrm          *uint64           `json:"outerCapPrm,omitempty"`
	OuterAppArmorProfile string            `json:"outerAppArmorProfile,omitempty"`
	OuterSELinuxLabel    string            `json:"outerSELinuxLabel,omitempty"`
	MinInnerOomScoreAdj  *int              `json:"minInnerOomScoreAdj,omitempty"`
	OuterRlimits         map[string]uint64 `json:"outerRlimits,omitempty"`

	// SingleProcessOOM mirrors memory.oom.group=0 from the outer workload cgroup.
	SingleProcessOOM bool `json:"singleProcessOom,omitempty"`
	// ResViewMounts snapshots active resview-nri fuse.resview mounts from the
	// outer workload container so docker-nri-runc injects the same views via an
	// OCI CreateContainer hook.
	ResViewMounts []ResViewMount `json:"resViewMounts,omitempty"`

	// RuntimeHookBin and RuntimePolicyPath are populated in-memory by
	// docker-nri-runc before calling SanitizeOCISpec.
	RuntimeHookBin    string `json:"-"`
	RuntimePolicyPath string `json:"-"`
}

// UnmarshalJSON decodes a Policy while transparently upgrading v0.3 policy.json
// files (legacy "devboxPid" and "daemonTemplate" keys) written before a rolling
// DaemonSet upgrade. The compatibility branch is scheduled for removal in v0.5.0.
func (p *Policy) UnmarshalJSON(data []byte) error {
	type plain Policy
	aux := struct {
		*plain
		LegacyWorkloadPID int                  `json:"devboxPid"`
		LegacyDaemon      *RuntimeDaemonConfig `json:"daemonTemplate"`
	}{plain: (*plain)(p)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if p.WorkloadPID == 0 && aux.LegacyWorkloadPID > 0 {
		p.WorkloadPID = aux.LegacyWorkloadPID
	}
	if p.Daemon == nil && aux.LegacyDaemon != nil {
		p.Daemon = aux.LegacyDaemon
		var gc struct {
			DaemonTemplate struct {
				BuildKitGCEnabled *bool `json:"buildkitGCEnabled"`
			} `json:"daemonTemplate"`
		}
		if json.Unmarshal(data, &gc) == nil && gc.DaemonTemplate.BuildKitGCEnabled != nil && !*gc.DaemonTemplate.BuildKitGCEnabled {
			p.BuildKitGCDisabled = true
		}
	}
	return nil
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

// DaemonStatus exposes live per-Pod daemon lifecycle status at <GuestDir>/status.json.
type DaemonStatus struct {
	State        string `json:"state"`
	Mode         string `json:"mode,omitempty"`
	LazyStart    bool   `json:"lazyStart,omitempty"`
	DockerdAlive bool   `json:"dockerdAlive"`
	DockerdPID   int    `json:"dockerdPid,omitempty"`
	Restarts     int    `json:"restarts,omitempty"`
	LastError    string `json:"lastError,omitempty"`
	LastLogTail  string `json:"lastLogTail,omitempty"`
	UpdatedAt    string `json:"updatedAt"`
}

// DockerActivity is written periodically to <guestDir>/activity.json while the
// Pod's dockerd is active, enabling unprivileged workload-side idle monitors
// (such as devbox-init) to account for sibling docker/docker-daemon cgroup
// CPU & IO load and active Docker API sessions.
type DockerActivity struct {
	CPUUsec        int64  `json:"cpuUsec"`
	IOBytes        uint64 `json:"ioBytes"`
	ActiveRequests int64  `json:"activeRequests"`
	LastAPIAt      string `json:"lastApiAt,omitempty"`
	UpdatedAt      string `json:"updatedAt"`
}

// ContainerAttachmentState records an individual opted-in container sharing a
// Pod's sandboxed Docker instance.
type ContainerAttachmentState struct {
	ContainerID       string      `json:"containerId"`
	ContainerName     string      `json:"containerName"`
	MountPath         string      `json:"mountPath"`
	DataMountPath     string      `json:"dataMountPath,omitempty"`
	StorageLimitBytes int64       `json:"storageLimitBytes,omitempty"`
	IsolatePID        bool        `json:"isolatePid,omitempty"`
	PID               int         `json:"pid,omitempty"`
	SocketUID         *int        `json:"socketUid,omitempty"`
	SocketGID         *int        `json:"socketGid,omitempty"`
	SocketMode        os.FileMode `json:"socketMode,omitempty"`
	GuestDir          string      `json:"guestDir,omitempty"`
	GuestSock         string      `json:"guestSock,omitempty"`
	AttachedAt        string      `json:"attachedAt,omitempty"`
	// StartTicks is /proc/<PID>/stat starttime bound to PID (PID-reuse guard).
	StartTicks uint64 `json:"startTicks,omitempty"`
	// UID/GID are the container process credentials (from the CRI user spec).
	UID uint32 `json:"uid,omitempty"`
	GID uint32 `json:"gid,omitempty"`
	// BindsSubdir is the per-attachment staging subdirectory beneath
	// <privateDir>/binds ("" = legacy v0.3 shared directory).
	BindsSubdir string `json:"bindsSubdir,omitempty"`
	// IdleTimeoutSeconds/IdleTimeoutSet persist the per-container idle-timeout
	// annotation so DaemonSet restarts recover "off" (0, set) faithfully.
	IdleTimeoutSeconds int64 `json:"idleTimeoutSeconds,omitempty"`
	IdleTimeoutSet     bool  `json:"idleTimeoutSet,omitempty"`
}

// PodState is persisted at /run/docker-nri/<podKey>/private/state.json so
// docker-nri can seamlessly recover active Pod proxies across DaemonSet restarts.
// The Policy itself lives in the sibling policy.json and is written only when it
// changes; state.json carries lightweight runtime metadata only.
type PodState struct {
	Policy            Policy `json:"-"`
	PodKey            string `json:"podKey,omitempty"`
	SandboxID         string `json:"sandboxId,omitempty"`
	DockerdPID        int    `json:"dockerdPid"`
	DockerdStartTicks uint64 `json:"dockerdStartTicks,omitempty"`
	Epoch             uint64 `json:"epoch,omitempty"`
	DaemonSock        string `json:"daemonSock"`
	// NeverSpawned marks a sandbox whose dockerd never started (lazy and never
	// woken), so teardown can skip containerd namespace purging entirely.
	NeverSpawned bool                                `json:"neverSpawned,omitempty"`
	GuestSock    string                              `json:"guestSock"`
	Attachments  map[string]ContainerAttachmentState `json:"attachments,omitempty"`

	// LegacyPolicy is only decoded from v0.3 state.json files that embedded the
	// full Policy; it is never written.
	LegacyPolicy *Policy `json:"policy,omitempty"`
}

// ReadEffectivePodLimits inspects both the Pod slice cgroup and the workload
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

// ReadProcessStartTicks returns field 22 (starttime, in clock ticks since boot)
// of /proc/<pid>/stat. Together with the PID it uniquely identifies a process
// across PID-number reuse.
func ReadProcessStartTicks(procRoot string, pid int) (uint64, bool) {
	if pid <= 0 {
		return 0, false
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, false
	}
	return parseStatStartTicks(raw)
}

func parseStatStartTicks(raw []byte) (uint64, bool) {
	// comm (field 2) may contain spaces and ')' — fields after the LAST ')' are fixed.
	idx := -1
	for i := len(raw) - 1; i >= 0; i-- {
		if raw[i] == ')' {
			idx = i
			break
		}
	}
	if idx < 0 || idx+2 > len(raw) {
		return 0, false
	}
	rest := raw[idx+1:]
	// rest begins with " <state> <ppid> ..." — starttime is the 20th field after ')'.
	field := 0
	i := 0
	for i < len(rest) {
		for i < len(rest) && rest[i] == ' ' {
			i++
		}
		if i >= len(rest) {
			break
		}
		start := i
		for i < len(rest) && rest[i] != ' ' && rest[i] != '\n' {
			i++
		}
		field++
		if field == 20 {
			return parseUintBytes(rest[start:i])
		}
		if i < len(rest) && rest[i] == '\n' {
			break
		}
	}
	return 0, false
}

// ProcessMatches reports whether pid is alive and (when wantTicks != 0) still
// has the recorded starttime, i.e. the PID has not been recycled.
func ProcessMatches(procRoot string, pid int, wantTicks uint64) bool {
	got, ok := ReadProcessStartTicks(procRoot, pid)
	if !ok {
		return false
	}
	return wantTicks == 0 || got == wantTicks
}

// ReadProcessUIDGID returns the effective UID/GID of pid from /proc/<pid>/status.
func ReadProcessUIDGID(procRoot string, pid int) (uint32, uint32, bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return 0, 0, false
	}
	var uid, gid uint64
	var haveU, haveG bool
	for line := range strings.SplitSeq(string(raw), "\n") {
		if after, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(after); len(f) >= 2 {
				uid, _ = strconv.ParseUint(f[1], 10, 32)
				haveU = true
			}
		} else if after, ok := strings.CutPrefix(line, "Gid:"); ok {
			if f := strings.Fields(after); len(f) >= 2 {
				gid, _ = strconv.ParseUint(f[1], 10, 32)
				haveG = true
			}
		}
	}
	return uint32(uid), uint32(gid), haveU && haveG
}

// ForbiddenBindFSMagic lists kernel pseudo-filesystem superblock magics that are
// unconditionally rejected as bind sources (checked with fstatfs on the resolved
// O_PATH descriptor, so custom mountpoints cannot smuggle them in).
var ForbiddenBindFSMagic = map[int64]string{
	0x9fa0:     "proc",
	0x62656572: "sysfs",
	0x1cd1:     "devpts",
	0x27e0eb:   "cgroup",
	0x63677270: "cgroup2",
	0x64626720: "debugfs",
	0x74726163: "tracefs",
	0x73636673: "securityfs",
	0xcafe4a11: "bpf",
	0x6165676c: "pstore",
	0xde5e81e4: "efivarfs",
	0x6e736673: "nsfs",
}

// ReadProcessCapBnd parses CapBnd from <procRoot>/<pid>/status as a 64-bit mask.
func ReadProcessCapBnd(procRoot string, pid int) (uint64, bool) {
	return readProcessStatusCapField(procRoot, pid, "CapBnd:")
}

// ReadProcessCapPrm parses CapPrm from <procRoot>/<pid>/status as a 64-bit mask.
func ReadProcessCapPrm(procRoot string, pid int) (uint64, bool) {
	return readProcessStatusCapField(procRoot, pid, "CapPrm:")
}

func readProcessStatusCapField(procRoot string, pid int, prefix string) (uint64, bool) {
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
		if after, ok := strings.CutPrefix(line, prefix); ok {
			hexStr := strings.TrimSpace(after)
			mask, pErr := strconv.ParseUint(hexStr, 16, 64)
			if pErr == nil {
				return mask, true
			}
		}
	}
	return 0, false
}

// ReadProcessGroups parses supplementary group IDs from <procRoot>/<pid>/status.
func ReadProcessGroups(procRoot string, pid int) []uint32 {
	if pid <= 0 {
		return nil
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return nil
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if after, ok := strings.CutPrefix(line, "Groups:"); ok {
			fields := strings.Fields(after)
			if len(fields) == 0 {
				return nil
			}
			groups := make([]uint32, 0, len(fields))
			for _, f := range fields {
				if g, pErr := strconv.ParseUint(f, 10, 32); pErr == nil {
					groups = append(groups, uint32(g))
				}
			}
			return groups
		}
	}
	return nil
}

// ReadProcessSecurityLabels reads the outer workload's non-empty AppArmor
// profile and SELinux label from <procRoot>/<pid>/attr/*.
func ReadProcessSecurityLabels(procRoot string, pid int) (appArmor, selinux string) {
	if pid <= 0 {
		return "", ""
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	pidStr := strconv.Itoa(pid)
	if raw, err := os.ReadFile(filepath.Join(procRoot, pidStr, "attr", "apparmor", "current")); err == nil {
		appArmor = parseAppArmorAttr(string(raw))
	}
	if raw, err := os.ReadFile(filepath.Join(procRoot, pidStr, "attr", "current")); err == nil {
		val := strings.TrimRight(string(raw), "\x00\r\n ")
		if strings.Count(val, ":") >= 2 && !strings.EqualFold(val, "unconfined") {
			selinux = val
		} else if appArmor == "" {
			appArmor = parseAppArmorAttr(val)
		}
	}
	return appArmor, selinux
}

func parseAppArmorAttr(raw string) string {
	s := strings.TrimRight(raw, "\x00\r\n ")
	if s == "" || strings.EqualFold(s, "unconfined") {
		return ""
	}
	// Strip mode suffix such as " (enforce)" or " (complain)".
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = s[:idx]
	}
	if strings.EqualFold(s, "unconfined") {
		return ""
	}
	return s
}

// MinInnerOomScoreAdj returns the minimum allowed oom_score_adj for inner
// containers: max(0, outerWorkloadOomScoreAdj). Guaranteed Pods (-997) get floor 0
// so inner containers never outrank the workload init or other Guaranteed Pods;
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

// ReadProcessRlimits parses hard limits from <procRoot>/<pid>/limits keyed by
// OCI RLIMIT_* names, enforcing DefaultMaxNofile as an upper ceiling on NOFILE.
func ReadProcessRlimits(procRoot string, pid int) map[string]uint64 {
	if pid <= 0 {
		return map[string]uint64{
			"RLIMIT_NOFILE": DefaultMaxNofile,
			"RLIMIT_NICE":   0,
			"RLIMIT_RTPRIO": 0,
		}
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "limits"))
	if err != nil {
		return map[string]uint64{
			"RLIMIT_NOFILE": DefaultMaxNofile,
			"RLIMIT_NICE":   0,
			"RLIMIT_RTPRIO": 0,
		}
	}
	out := make(map[string]uint64, 16)
	out["RLIMIT_NOFILE"] = DefaultMaxNofile
	out["RLIMIT_NICE"] = 0
	out["RLIMIT_RTPRIO"] = 0
	for len(raw) > 0 {
		var line []byte
		if nl := indexByte(raw, '\n'); nl >= 0 {
			line = raw[:nl]
			raw = raw[nl+1:]
		} else {
			line = raw
			raw = nil
		}
		line = trimSpaceBytes(line)
		if len(line) < 5 || (line[0]|0x20) != 'm' || (line[1]|0x20) != 'a' || (line[2]|0x20) != 'x' || (line[3] != ' ' && line[3] != '\t') {
			continue
		}
		ociName, rest, ok := matchProcLimitLabelBytes(line[4:])
		if !ok {
			continue
		}
		hardTok := secondSpaceFieldBytes(rest)
		if len(hardTok) == 0 {
			continue
		}
		var hard uint64
		if equalFoldBytesASCII(hardTok, "unlimited") {
			hard = RlimitUnlimited
		} else {
			parsed, pOK := parseUintBytes(hardTok)
			if !pOK {
				continue
			}
			hard = parsed
		}
		if ociName == "RLIMIT_NOFILE" && hard > DefaultMaxNofile {
			hard = DefaultMaxNofile
		}
		out[ociName] = hard
	}
	return out
}

func indexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

func trimSpaceBytes(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r') {
		end--
	}
	return b[start:end]
}

func equalFoldBytesASCII(b []byte, lowerLiteral string) bool {
	if len(b) != len(lowerLiteral) {
		return false
	}
	for i := range b {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerLiteral[i] {
			return false
		}
	}
	return true
}

func parseUintBytes(b []byte) (uint64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		if v > (^uint64(0)-uint64(c-'0'))/10 {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
	}
	return v, true
}

func hasLimitPrefix(b []byte, lowerLabel string) ([]byte, bool) {
	if len(b) <= len(lowerLabel) {
		return nil, false
	}
	sep := b[len(lowerLabel)]
	if sep != ' ' && sep != '\t' {
		return nil, false
	}
	if !equalFoldBytesASCII(b[:len(lowerLabel)], lowerLabel) {
		return nil, false
	}
	return b[len(lowerLabel):], true
}

func matchProcLimitLabelBytes(afterMax []byte) (ociName string, rest []byte, ok bool) {
	switch afterMax[0] | 0x20 {
	case 'a':
		if r, hit := hasLimitPrefix(afterMax, "address space"); hit {
			return "RLIMIT_AS", r, true
		}
	case 'c':
		if r, hit := hasLimitPrefix(afterMax, "cpu time"); hit {
			return "RLIMIT_CPU", r, true
		}
		if r, hit := hasLimitPrefix(afterMax, "core file size"); hit {
			return "RLIMIT_CORE", r, true
		}
	case 'd':
		if r, hit := hasLimitPrefix(afterMax, "data size"); hit {
			return "RLIMIT_DATA", r, true
		}
	case 'f':
		if r, hit := hasLimitPrefix(afterMax, "file size"); hit {
			return "RLIMIT_FSIZE", r, true
		}
		if r, hit := hasLimitPrefix(afterMax, "file locks"); hit {
			return "RLIMIT_LOCKS", r, true
		}
	case 'l':
		if r, hit := hasLimitPrefix(afterMax, "locked memory"); hit {
			return "RLIMIT_MEMLOCK", r, true
		}
	case 'm':
		if r, hit := hasLimitPrefix(afterMax, "msgqueue size"); hit {
			return "RLIMIT_MSGQUEUE", r, true
		}
	case 'n':
		if r, hit := hasLimitPrefix(afterMax, "nice priority"); hit {
			return "RLIMIT_NICE", r, true
		}
	case 'o':
		if r, hit := hasLimitPrefix(afterMax, "open files"); hit {
			return "RLIMIT_NOFILE", r, true
		}
	case 'p':
		if r, hit := hasLimitPrefix(afterMax, "processes"); hit {
			return "RLIMIT_NPROC", r, true
		}
		if r, hit := hasLimitPrefix(afterMax, "pending signals"); hit {
			return "RLIMIT_SIGPENDING", r, true
		}
	case 'r':
		if r, hit := hasLimitPrefix(afterMax, "resident set"); hit {
			return "RLIMIT_RSS", r, true
		}
		if r, hit := hasLimitPrefix(afterMax, "realtime priority"); hit {
			return "RLIMIT_RTPRIO", r, true
		}
		if r, hit := hasLimitPrefix(afterMax, "realtime timeout"); hit {
			return "RLIMIT_RTTIME", r, true
		}
	case 's':
		if r, hit := hasLimitPrefix(afterMax, "stack size"); hit {
			return "RLIMIT_STACK", r, true
		}
	}
	return "", nil, false
}

func secondSpaceFieldBytes(b []byte) []byte {
	i := 0
	n := len(b)
	for i < n && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	for i < n && b[i] != ' ' && b[i] != '\t' {
		i++
	}
	for i < n && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	start := i
	for i < n && b[i] != ' ' && b[i] != '\t' {
		i++
	}
	return b[start:i]
}

func measureDirDiskBytes(root string) int64 {
	if root == "" {
		return 0
	}
	var total int64
	var seenInodes map[[2]uint64]struct{}
	stack := []string{filepath.Clean(root)}

	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		f, err := os.Open(dir)
		if err != nil {
			continue
		}
		for {
			entries, rErr := f.ReadDir(256)
			for _, d := range entries {
				full := dir + "/" + d.Name()
				typ := d.Type()
				if typ.IsDir() {
					stack = append(stack, full)
					continue
				}
				if typ != 0 && !typ.IsRegular() {
					continue
				}
				var st syscall.Stat_t
				if syscall.Lstat(full, &st) != nil {
					continue
				}
				if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
					stack = append(stack, full)
					continue
				}
				if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
					continue
				}
				if st.Nlink > 1 {
					inoKey := [2]uint64{uint64(st.Dev), uint64(st.Ino)} //nolint:unconvert
					if _, dup := seenInodes[inoKey]; dup {
						continue
					}
					if seenInodes == nil {
						seenInodes = make(map[[2]uint64]struct{})
					}
					seenInodes[inoKey] = struct{}{}
				}
				total += st.Blocks * 512
			}
			if rErr != nil {
				break
			}
		}
		_ = f.Close()
	}
	return total
}

// EffectiveClientUID returns the effective outer client UID accessing the guest
// Docker socket: when SocketUID overrides socket ownership to a non-root UID
// (> 0, e.g. a root init wrapper running user workloads as UID 1000), that
// non-root UID defines the outer privilege boundary; otherwise ContainerUID.
func (p Policy) EffectiveClientUID() uint32 {
	if p.SocketUID != nil && *p.SocketUID > 0 {
		return uint32(*p.SocketUID)
	}
	return p.ContainerUID
}

// EffectiveClientGID returns the effective outer client GID accessing the guest
// Docker socket: when SocketGID overrides socket ownership to a non-root GID
// (> 0), that GID is returned; otherwise ContainerGID.
func (p Policy) EffectiveClientGID() uint32 {
	if p.SocketGID != nil && *p.SocketGID > 0 {
		return uint32(*p.SocketGID)
	}
	return p.ContainerGID
}

// BoundaryCapBnd returns the outer workload's capability bounding set, using
// the immutable snapshot captured at environment preparation when present.
func (p *Policy) BoundaryCapBnd(procRoot string) (uint64, bool) {
	if p.OuterCapBnd != nil {
		return *p.OuterCapBnd, true
	}
	return ReadProcessCapBnd(procRoot, p.WorkloadPID)
}

// BoundaryCapPrm returns the outer workload's permitted capability set, using
// the immutable snapshot captured at environment preparation when present.
func (p *Policy) BoundaryCapPrm(procRoot string) (uint64, bool) {
	if p.OuterCapPrm != nil {
		return *p.OuterCapPrm, true
	}
	return ReadProcessCapPrm(procRoot, p.WorkloadPID)
}

// BoundaryMinOomScoreAdj returns the inner-container oom_score_adj floor.
func (p *Policy) BoundaryMinOomScoreAdj(procRoot string) int {
	if p.MinInnerOomScoreAdj != nil {
		return *p.MinInnerOomScoreAdj
	}
	return MinInnerOomScoreAdj(procRoot, p.WorkloadPID)
}

// BoundaryRlimits returns the outer workload's hard rlimits (read-only map).
func (p *Policy) BoundaryRlimits(procRoot string) map[string]uint64 {
	if len(p.OuterRlimits) > 0 {
		return p.OuterRlimits
	}
	return ReadProcessRlimits(procRoot, p.WorkloadPID)
}

// SnapshotProcessBoundary captures the immutable process boundary invariants
// (CapBnd, CapPrm, AppArmor/SELinux labels, supplementary groups, oom_score_adj
// floor, hard rlimits) of p.WorkloadPID into p.
func (p *Policy) SnapshotProcessBoundary(procRoot string) {
	p.OuterCapBnd, p.OuterCapPrm, p.MinInnerOomScoreAdj, p.OuterRlimits = nil, nil, nil, nil
	p.OuterAppArmorProfile, p.OuterSELinuxLabel = "", ""
	if p.WorkloadPID <= 1 {
		return
	}
	if mask, ok := ReadProcessCapBnd(procRoot, p.WorkloadPID); ok {
		p.OuterCapBnd = &mask
	}
	if prm, ok := ReadProcessCapPrm(procRoot, p.WorkloadPID); ok {
		p.OuterCapPrm = &prm
	}
	if groups := ReadProcessGroups(procRoot, p.WorkloadPID); len(groups) > 0 {
		p.ContainerGroups = groups
	}
	p.OuterAppArmorProfile, p.OuterSELinuxLabel = ReadProcessSecurityLabels(procRoot, p.WorkloadPID)
	minOom := MinInnerOomScoreAdj(procRoot, p.WorkloadPID)
	p.MinInnerOomScoreAdj = &minOom
	p.OuterRlimits = ReadProcessRlimits(procRoot, p.WorkloadPID)
}
