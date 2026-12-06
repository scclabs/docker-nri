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
	"path"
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

	// PersistedBindsFilename stores active bindKey -> canonicalContainerPath
	// inside DataDir so persistent containers recover -v mounts across Pod restarts.
	PersistedBindsFilename = ".docker-nri-binds.json"
)

var validPodKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)

// ContainerConfig holds parsed docker.nri.scclabs.dev/* annotations for one container.
type ContainerConfig struct {
	MountPath         string
	DataMountPath     string
	StorageLimitBytes int64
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
	return &ContainerConfig{
		MountPath:         cleanedMount,
		DataMountPath:     cleanedDataMount,
		StorageLimitBytes: limitBytes,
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
	StorageLimitBytes int64         `json:"storageLimitBytes"`
	PrivateDir        string        `json:"privateDir"`
	BindsDir          string        `json:"bindsDir"`
	DataDir           string        `json:"dataDir"`
	GPUDevices        []GPUDevice   `json:"gpuDevices,omitempty"`
	DriverMounts      []DriverMount `json:"driverMounts,omitempty"`
}

// PodState is persisted at /run/docker-nri/<podKey>/private/state.json so
// docker-nri can seamlessly recover active Pod proxies across DaemonSet restarts.
type PodState struct {
	Policy     Policy `json:"policy"`
	DockerdPID int    `json:"dockerdPid"`
	DaemonSock string `json:"daemonSock"`
	GuestSock  string `json:"guestSock"`
}
