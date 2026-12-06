# docker-nri

Pod-scoped sandboxed Docker Engine NRI daemon for Kubernetes under **Pod Security Admission `baseline`** (`hostUsers: true`, zero `CAP_SYS_ADMIN`, `RuntimeDefault` seccomp, zero `hostPath` in workload Pods).

## Overview

`docker-nri` connects to `containerd` via NRI (`20-docker-nri`, running after `10-overlay-nri`) and provides opted-in Pods with a dedicated upstream `dockerd` instance confined to the Pod's own Network Namespace and Cgroup hierarchy:

- **Ephemeral Fast Mode (default)**: backed by the host `containerd` content store (`docker-nri-<pod-uid>` namespace) for instant zero-copy reuse of pre-cached multi-GB base images, cleaned up completely on Pod termination.
- **Persistent Block Disk Mode (`data-mount.<container>`)**: adopts a dedicated `ReadWriteOnce` `ext4`/`xfs` PVC prepared by kubelet (stripping the raw mount from the user container) and switches `dockerd` to native `overlay2`, persisting images, build cache, volumes, and container `upperdir` layers across stops and cross-node scheduling.

Two defense-in-depth layers isolate every inner container (`docker run`, `docker compose`, `docker build`):

1. **Per-Pod HTTP ReverseProxy**: blocks `/plugins*`, `/swarm*`, `/nodes*`, `/services*`, `/secrets*`, and `/configs*`; enforces per-Pod storage quotas (`507 Insufficient Storage` without Pod eviction in ephemeral mode) and exposes live quota telemetry via `docker info` and `<mount>/quota.json`; resolves bind mounts strictly inside `/proc/<podPid>/root` via `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` (preserving native UID=0 throughput on OverlayFS, NFS, and IBM GPFS without UserNS `idmap` errors); rejects custom volume/log drivers, unsafe `Sysctls`, and case-variant JSON key bypasses; and expands `--gpus` strictly from the Pod's allocated NVIDIA GPU device & driver snapshot.
2. **`docker-nri-runc` OCI Wrapper**: intercepts `runc` / `buildkit-runc` before container creation to nest each inner container's PID namespace as a **child** of the workload container's PID namespace by default (`host_pid_ns -> devbox_pid_ns -> inner_ctr_pid_ns`, giving one-way visibility: DevBox `ps`/`htop`/`nvidia-smi` see inner containers natively while inner containers run as isolated `PID 1` unable to see DevBox or sibling processes); redirects explicit `--net=host` / `--pid=host` / `--ipc=host` / `--uts=host` to the Pod's own namespaces & `/dev/shm`; clamps capabilities to the 9-capability PSA baseline allowlist (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `NET_BIND_SERVICE`, `SETGID`, `SETUID`, `SYS_CHROOT`) intersected with the Pod's `CapBnd`; enforces `noNewPrivileges`, `OOMScoreAdj`, `RLIMIT_*`, `Seccomp`, and `net.ipv4.*`/`net.ipv6.*` sysctl allowlisting; locks `cgroupsPath` under `<podCgroup>/docker/<id>` (with unified Pod-level limit convergence and read-only `<mount>/cgroup` + LXCFS auto-injection); and verifies all bind/device sources against the Pod's policy.

## Pod Annotations

| Annotation | Example | Description |
| --- | --- | --- |
| `docker.nri.scclabs.dev/mount.<container>` | `/run/devbox-docker` | Mounts read-only static `docker`, `docker-buildx`, `docker-compose`, per-Pod `docker.sock`, read-only `cgroup`/`storage` views + `quota.json`, and injects `PATH` + `DOCKER_HOST` |
| `docker.nri.scclabs.dev/storage-limit.<container>` | `50Gi` | Optional writable image/snapshot/volume quota in ephemeral mode (returns `507` when exceeded, default `50Gi`) |
| `docker.nri.scclabs.dev/data-mount.<container>` | `/mnt/.devbox-docker` | Optional persistent `ext4`/`xfs` block volume mount path adopted as `overlay2` `data-root` (exposing read-only `<mount>/storage` for `df -h`) and stripped from the container mount table |
| `docker.nri.scclabs.dev/pid-mode.<container>` | `nested` | Default inner-container PID namespace topology: `nested` (default, aliases `pod`/`shared`, child PIDNS beneath workload container — one-way visibility with native `PID 1`; pass `--pid=host` per container to view DevBox processes) or `isolated` (alias `private`, sibling PIDNS invisible even from DevBox) |

## Installation

```bash
helm install docker-nri oci://ghcr.io/scclabs/charts/docker-nri \
  --namespace kube-system \
  --version 0.2.8
```

### Daemon Flags & Helm Values

| Flag | Helm Value | Default | Description |
| --- | --- | --- | --- |
| `--socket-path` | `nriSocketPath` | `/var/run/nri/nri.sock` | Host containerd NRI socket |
| `--containerd-sock` | `containerdSocketPath` | `/run/containerd/containerd.sock` | Host containerd gRPC socket |
| `--opt-dir` | `optDir` | `/opt/docker-nri` | Host install directory for `dockerd`, `docker-nri-runc`, and static clients |
| `--runtime-root` | `runtimeRoot` | `/run/docker-nri` | Host tmpfs directory for per-Pod sockets, policies, and staged binds |
| `--data-root` | `dataRoot` | `/var/lib/docker-nri` | Host directory for per-Pod `dockerd` `data-root` |
| `--lxcfs-root` | `lxcfsPath` | `/var/lib/lxcfs` | Host LXCFS FUSE mountpoint auto-injected read-only (`"-"` to disable) |
| `--plugin-name` | `pluginName` | `docker-nri` | NRI plugin name |
| `--plugin-idx` | `pluginIdx` | `20` | NRI plugin index (runs after `10-overlay-nri`) |

## License

Apache License 2.0
