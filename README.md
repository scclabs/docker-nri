# docker-nri

Pod-scoped sandboxed Docker Engine NRI daemon for Kubernetes under **Pod Security Admission `baseline`** (`hostUsers: true`, zero `CAP_SYS_ADMIN`, `RuntimeDefault` seccomp, zero `hostPath` in workload Pods).

## Overview

`docker-nri` connects to `containerd` via NRI (`20-docker-nri`, running after `10-overlay-nri`) and provides opted-in Pods with a dedicated upstream `dockerd` instance confined to the Pod's own Network Namespace and Cgroup hierarchy:

- **Ephemeral Fast Mode (default)**: backed by the host `containerd` content store (`docker-nri-<pod-uid>` namespace) for instant zero-copy reuse of pre-cached multi-GB base images, cleaned up completely on Pod termination.
- **Persistent Block Disk Mode (`data-mount.<container>`)**: adopts a dedicated `ReadWriteOnce` `ext4`/`xfs` PVC prepared by kubelet (stripping the raw mount from the user container) and switches `dockerd` to native `overlay2`, persisting images, build cache, volumes, and container `upperdir` layers across stops and cross-node scheduling.

Two defense-in-depth layers isolate every inner container (`docker run`, `docker compose`, `docker build`):

1. **Per-Pod HTTP ReverseProxy**: blocks `/plugins*`, `/swarm*`, `/nodes*`, `/services*`; enforces per-Pod storage quotas (`507 Insufficient Storage` without Pod eviction in ephemeral mode) and exposes live quota telemetry via `docker info` and `<mount>/quota.json`; shares the Pod's PID namespace by default (`ps` / `htop` / `nvidia-smi` visibility with `--pid=private` escape hatch); resolves bind mounts strictly inside `/proc/<podPid>/root` via `openat2(RESOLVE_IN_ROOT)` (preserving native UID=0 throughput on OverlayFS, NFS, and IBM GPFS without UserNS `idmap` errors); and expands `--gpus` strictly from the Pod's allocated NVIDIA GPU device & driver snapshot.
2. **`docker-nri-runc` OCI Wrapper**: intercepts `runc` / `buildkit-runc` before container creation to redirect `--net=host` / `--pid=host` / `--ipc=host` / `--uts=host` to the Pod's own namespaces & `/dev/shm`, strip `CAP_SYS_ADMIN` / `CAP_NET_ADMIN` / `CAP_MKNOD`, enforce `noNewPrivileges` and `Seccomp`, lock `cgroupsPath` under `<podCgroup>/docker/<id>` (with unified Pod-level limit convergence and read-only `<mount>/cgroup` + LXCFS auto-injection), and verify all bind/device sources against the Pod's policy.

## Pod Annotations

| Annotation | Example | Description |
| --- | --- | --- |
| `docker.nri.scclabs.dev/mount.<container>` | `/run/devbox-docker` | Mounts read-only static `docker`, `docker-buildx`, `docker-compose`, per-Pod `docker.sock`, read-only `cgroup`/`storage` views + `quota.json`, and injects `PATH` + `DOCKER_HOST` |
| `docker.nri.scclabs.dev/storage-limit.<container>` | `50Gi` | Optional writable image/snapshot/volume quota in ephemeral mode (returns `507` when exceeded) |
| `docker.nri.scclabs.dev/data-mount.<container>` | `/mnt/.devbox-docker` | Optional persistent `ext4`/`xfs` block volume mount path adopted as `overlay2` `data-root` (exposing read-only `<mount>/storage` for `df -h`) and stripped from the container mount table |
| `docker.nri.scclabs.dev/pid-mode.<container>` | `pod` | Default inner-container PID namespace mode: `pod` (default, shares workload PIDNS; pass `--pid=private` per container to isolate) or `isolated` |

## Installation

```bash
helm install docker-nri oci://ghcr.io/scclabs/charts/docker-nri \
  --namespace kube-system \
  --version 0.2.0
```

## License

Apache License 2.0
