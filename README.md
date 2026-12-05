# docker-broker

Pod-scoped sandboxed Docker Engine NRI daemon for Kubernetes under **Pod Security Admission `baseline`** (`hostUsers: true`, zero `CAP_SYS_ADMIN`, `RuntimeDefault` seccomp, zero `hostPath` in workload Pods).

## Overview

`docker-broker` connects to `containerd` via NRI (`20-docker-broker`, running after `10-overlay-nri`) and provides opted-in Pods with a dedicated upstream `dockerd` instance confined to the Pod's own Network Namespace and Cgroup hierarchy, backed by the host `containerd` content store (`devbox-<pod-uid>` namespace) for instant zero-copy reuse of pre-cached multi-GB base images.

Two defense-in-depth layers isolate every inner container (`docker run`, `docker compose`, `docker build`):

1. **Per-Pod HTTP ReverseProxy**: blocks `/plugins*`, `/swarm*`, `/nodes*`, `/services*`; enforces per-Pod storage quotas (`507 Insufficient Storage` without Pod eviction); resolves bind mounts strictly inside `/proc/<podPid>/root` via `openat2(RESOLVE_IN_ROOT)` (preserving native UID=0 throughput on OverlayFS, NFS, and IBM GPFS without UserNS `idmap` errors); and expands `--gpus` strictly from the Pod's allocated NVIDIA GPU device & driver snapshot.
2. **`devbox-runc` OCI Wrapper**: intercepts `runc` / `buildkit-runc` before container creation to redirect `--net=host` / `--pid=host` / `--ipc=host` / `--uts=host` to the Pod's own namespaces, strip `CAP_SYS_ADMIN` / `CAP_NET_ADMIN` / `CAP_MKNOD`, enforce `noNewPrivileges` and `Seccomp`, lock `cgroupsPath` under `<podCgroup>/docker/<id>`, and verify all bind/device sources against the Pod's policy.

## Pod Annotations

| Annotation | Example | Description |
| --- | --- | --- |
| `docker.nri.scclabs.dev/mount.<container>` | `/run/devbox-docker` | Mounts read-only static `docker`, `docker-buildx`, `docker-compose` and per-Pod `docker.sock`, and injects `PATH` + `DOCKER_HOST` |
| `docker.nri.scclabs.dev/storage-limit.<container>` | `50Gi` | Optional writable image/snapshot/volume quota (returns `507` when exceeded) |

## Installation

```bash
helm install docker-broker oci://ghcr.io/scclabs/charts/docker-broker \
  --namespace kube-system \
  --version 0.1.0
```

## License

Apache License 2.0
