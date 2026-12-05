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
	// container <c> (e.g. "50Gi", "512Mi").
	AnnotationStorageLimitPrefix = "docker.nri.scclabs.dev/storage-limit."

	// DefaultMountPath is the standard container mount path for docker-broker.
	DefaultMountPath = "/run/devbox-docker"
	// DefaultStorageLimitBytes is 50 GiB.
	DefaultStorageLimitBytes int64 = 50 * 1024 * 1024 * 1024

	// DefaultHostOptDir is where the DaemonSet installs dockerd, devbox-runc,
	// ctr, and static Docker CLI + plugins on the host.
	DefaultHostOptDir = "/opt/docker-broker"
	// DefaultRuntimeRoot is the host tmpfs directory holding per-Pod sockets,
	// policies, and openat2-staged bind mounts.
	DefaultRuntimeRoot = "/run/devbox-docker"
	// DefaultDataRoot is the host directory holding per-Pod dockerd data-root.
	DefaultDataRoot = "/var/lib/devbox-docker"
	// DefaultContainerdSock is the host containerd gRPC socket.
	DefaultContainerdSock = "/run/containerd/containerd.sock"
)

var validPodKeyRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$`)

// ContainerConfig holds parsed docker.nri.scclabs.dev/* annotations for one container.
type ContainerConfig struct {
	MountPath         string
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
	mountPath := strings.TrimSpace(rawMount)
	if !strings.HasPrefix(mountPath, "/") {
		return nil, fmt.Errorf("docker-broker: mount path %q must be absolute", rawMount)
	}
	cleaned := path.Clean(mountPath)
	if cleaned != mountPath {
		return nil, fmt.Errorf("docker-broker: mount path %q must be normalized", rawMount)
	}
	if _, bad := forbiddenContainerMounts[cleaned]; bad {
		return nil, fmt.Errorf("docker-broker: mount path %q cannot shadow system directory", cleaned)
	}

	limitBytes := DefaultStorageLimitBytes
	if rawLimit := strings.TrimSpace(annotations[AnnotationStorageLimitPrefix+containerName]); rawLimit != "" {
		parsed, err := ParseByteQuantity(rawLimit)
		if err != nil {
			return nil, fmt.Errorf("docker-broker: invalid storage-limit %q: %w", rawLimit, err)
		}
		limitBytes = parsed
	}
	return &ContainerConfig{
		MountPath:         cleaned,
		StorageLimitBytes: limitBytes,
	}, nil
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

// ContainerdNamespace returns the isolated containerd namespace for podKey.
func ContainerdNamespace(podKey string) string {
	return "devbox-" + podKey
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
// into the DevBox container by nvidia-container-runtime.
type DriverMount struct {
	HostPath      string `json:"hostPath"`
	ContainerPath string `json:"containerPath"`
}

// Policy is persisted at /run/devbox-docker/<podKey>/private/policy.json and
// read by both the HTTP ReverseProxy and devbox-runc.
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
	StorageLimitBytes int64         `json:"storageLimitBytes"`
	PrivateDir        string        `json:"privateDir"`
	BindsDir          string        `json:"bindsDir"`
	DataDir           string        `json:"dataDir"`
	GPUDevices        []GPUDevice   `json:"gpuDevices,omitempty"`
	DriverMounts      []DriverMount `json:"driverMounts,omitempty"`
}

// PodState is persisted at /run/devbox-docker/<podKey>/private/state.json so
// docker-broker can seamlessly recover active Pod proxies across DaemonSet restarts.
type PodState struct {
	Policy     Policy `json:"policy"`
	DockerdPID int    `json:"dockerdPid"`
	DaemonSock string `json:"daemonSock"`
	GuestSock  string `json:"guestSock"`
}
