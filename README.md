# docker-nri

Pod-scoped sandboxed Docker Engine NRI daemon for Kubernetes under **Pod Security Admission `baseline`** (`hostUsers: true`, zero `CAP_SYS_ADMIN`, `RuntimeDefault` seccomp, zero `hostPath` in workload Pods).

## Overview

`docker-nri` connects to `containerd` via NRI (`20-docker-nri`, running after rootfs/volume NRI plugins with a lower index) and provides opted-in Pods with a dedicated upstream `dockerd` instance confined to the Pod's own Network Namespace and Cgroup hierarchy:

- **Ephemeral Fast Mode (default)**: backed by the host `containerd` content store (`docker-nri-<pod-uid>` namespace) for instant zero-copy reuse of pre-cached multi-GB base images, cleaned up completely on Pod termination.
- **Persistent Block Disk Mode (`data-mount.<container>`)**: adopts a dedicated `ReadWriteOnce` `ext4`/`xfs` PVC prepared by kubelet (stripping the raw mount from the user container) and switches `dockerd` to native `overlay2`, persisting images, build cache, volumes, and container `upperdir` layers across stops and cross-node scheduling.
- **Multi-Container Pod Sharing**: multiple containers within the same Pod can opt in via `docker.nri.scclabs.dev/mount.<container>` (each with its own mount path, `DOCKER_NRI_CLI_PLUGINS_DIR` plugin search path, and optional `socket-uid`/`socket-gid`/`socket-mode`), safely sharing the Pod's `dockerd` lifecycle until the last attached container exits.
- **Lazy Start, Idle Stop & Watchdog**: `lazy-start.<container>` (or `lifecycle.defaultLazyStart`) defers spawning `dockerd` until the first Docker request; `idle-timeout.<container>` (or `lifecycle.defaultIdleTimeout`) stops idle `dockerd` instances while keeping the guest socket proxy alive for transparent wake-up; a background maintenance loop restarts crashed daemons within `watchdogMaxRestarts`/`watchdogWindow`, tracks in-place Pod cgroup resizes (`memory.max`, `cpu.max`, `pids.max`), and rotates oversized `dockerd.log` files without breaking open append descriptors.

Two defense-in-depth layers isolate every inner container (`docker run`, `docker compose`, `docker build`):

1. **Per-Pod HTTP ReverseProxy**: blocks `/plugins*`, `/swarm*`, `/nodes*`, `/services*`, `/secrets*`, and `/configs*`; enforces namespace, registry allow/blocklist, and `maxContainersPerPod` admission/creation policies with optional structured audit logging; enforces per-Pod storage quotas (`507 Insufficient Storage` without Pod eviction in ephemeral mode) and exposes live quota telemetry via `docker info` and `<mount>/quota.json`; resolves bind mounts strictly inside `/proc/<podPid>/root` via `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` (preserving native UID=0 throughput on OverlayFS, NFS, and IBM GPFS without UserNS `idmap` errors); rejects custom volume/log drivers, unsafe `Sysctls`, and case-variant JSON key bypasses; and expands `--gpus` and extended devices strictly from the Pod's allocated device snapshot.
2. **`docker-nri-runc` OCI Wrapper**: intercepts `runc` / `buildkit-runc` before container creation to nest each inner container's PID namespace as a **child** of the workload container's PID namespace by default (`host_pid_ns -> workload_pid_ns -> inner_ctr_pid_ns`, giving one-way visibility: the workload container's `ps`/`htop`/`nvidia-smi` see inner containers natively while inner containers run as isolated `PID 1` unable to see the workload or sibling processes); redirects explicit `--net=host` / `--pid=host` / `--ipc=host` / `--uts=host` (subject to `policy.allowHostNetwork` / `policy.allowHostPID`) to the Pod's own namespaces & `/dev/shm`; clamps capabilities to the 9-capability PSA baseline allowlist (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `NET_BIND_SERVICE`, `SETGID`, `SETUID`, `SYS_CHROOT`) plus any configured `policy.extraAllowedCapabilities` intersected with the Pod's `CapBnd`; enforces `noNewPrivileges`, `OOMScoreAdj`, `RLIMIT_*` (including `policy.defaultMaxNofile`), `pids.max` (`policy.defaultInnerPidsLimit`), `Seccomp`, and `net.ipv4.*`/`net.ipv6.*` sysctl allowlisting; locks `cgroupsPath` under `<podCgroup>/docker/<id>` (with unified Pod-level limit convergence and read-only `<mount>/cgroup` + LXCFS auto-injection); and verifies all bind/device sources against the Pod's policy.

### Extended Devices & Accelerators

Device exposure is strictly bounded to device nodes already allocated to the outer Pod's `/dev`:

- **NVIDIA GPU / MIG**: selects GPUs by count, index, `/dev/nvidiaN`, or GPU/MIG UUID (`nvidia.com/gpu=...` / `MIG-...`) mapped via `/proc/driver/nvidia/gpus/*/information`, including `/dev/nvidia-caps/*` MIG capability nodes and NVIDIA driver mounts.
- **RDMA / InfiniBand**: discovers `/dev/infiniband/uverbs*` and `/dev/infiniband/rdma_cm`.
- **AMD ROCm & Intel GPUs**: discovers `/dev/kfd` and `/dev/dri/renderD*`.
- **Ascend NPU**: discovers `/dev/davinci*`, `/dev/davinci_manager`, `/dev/devmm_svm`, and `/dev/hisi_hdc`.
- **Admin-Allowlisted Devices**: additional Pod character device globs can be permitted via `policy.allowedHostDevices`.

### Enterprise Networking, Certs, Mirrors, Proxy & BuildKit GC

- **Daemon Networking & DNS**: configurable `daemon.bip`, `daemon.defaultAddressPools`, `daemon.ipv6` / `daemon.fixedCidrV6`, `daemon.dns`, `daemon.dnsSearch`, and `daemon.defaultShmSize`.
- **Registry Mirrors & TLS Certs**: merges host containerd mirrors (`hosts.toml`) with `daemon.registryMirrors`, `daemon.insecureRegistries`, and per-registry CA/client certs staged from `registryCerts` (mounted at `/etc/docker-nri/certs.d`) or `daemon.registryCertsDir` (including `ca = "..."` entries in containerd `hosts.toml`).
- **Outbound Proxy**: supports cluster-wide `daemon.httpProxy`, `daemon.httpsProxy`, `daemon.noProxy`, and safe Pod proxy env inheritance (`daemon.inheritPodProxy`, sanitizing control chars and ensuring `localhost,127.0.0.1` in `NO_PROXY`).
- **BuildKit Garbage Collection**: controlled by `storage.buildkitGCEnabled` and `storage.buildkitGCKeepStorage` (auto-sized to 25% of quota clamped to `[512MiB, 10GiB]` in ephemeral mode, or `20GiB` in persistent mode when unset).

## Pod Annotations

| Annotation | Example | Description |
| --- | --- | --- |
| `docker.nri.scclabs.dev/mount.<container>` | `/run/docker` | Mounts read-only static `docker`, `docker-buildx`, `docker-compose`, per-Pod `docker.sock`, read-only `cgroup`/`storage` views + `quota.json`, and injects `PATH`, `DOCKER_HOST`, and `DOCKER_NRI_CLI_PLUGINS_DIR` |
| `docker.nri.scclabs.dev/storage-limit.<container>` | `50Gi` | Optional writable image/snapshot/volume quota in ephemeral mode (returns `507` when exceeded; bounded by `storage.maxLimit` if set; default `storage.defaultLimit`) |
| `docker.nri.scclabs.dev/data-mount.<container>` | `/mnt/docker-data` | Optional persistent `ext4`/`xfs` block volume mount path adopted as `overlay2` `data-root` (exposing read-only `<mount>/storage` for `df -h`) and stripped from the container mount table |
| `docker.nri.scclabs.dev/pid-mode.<container>` | `nested` | Default inner-container PID namespace topology: `nested` (default; child PIDNS beneath the workload container — one-way visibility with native `PID 1`; pass `--pid=host` per container to view workload processes) or `isolated` (sibling PIDNS invisible even from the workload container); any other value is rejected |
| `docker.nri.scclabs.dev/lazy-start.<container>` | `"true"` | Defers per-Pod `dockerd` startup until the first Docker request arrives on `docker.sock` (falls back to `lifecycle.defaultLazyStart`) |
| `docker.nri.scclabs.dev/idle-timeout.<container>` | `30m` | Stops an idle per-Pod `dockerd` after the given Go duration when no inner containers are running (`0` or `off` disables; falls back to `lifecycle.defaultIdleTimeout`) |
| `docker.nri.scclabs.dev/socket-uid.<container>` | `"1000"` | Non-negative UID applied to `docker.sock`; when unset, falls back to the container's CRI user UID if it is `> 0` |
| `docker.nri.scclabs.dev/socket-gid.<container>` | `"1000"` | Non-negative GID applied to `docker.sock`; when unset, falls back independently to the container's CRI user GID if it is `> 0` |
| `docker.nri.scclabs.dev/socket-mode.<container>` | `"0600"` | File permissions for `docker.sock` (`0600` or `0660`, default `0660`) |

Invalid annotation values fail the container's creation. See [docs/configuration.md](docs/configuration.md#pod-annotations-in-detail) for the exact validation rules.

## Guest Status Files

Every opted-in container's `<mount>` directory carries two JSON files (mode `0644`, written atomically by `docker-nri`) that the workload can poll without talking to `dockerd`:

- **`<mount>/status.json`**: per-Pod `dockerd` lifecycle — `state` (`idle`, `starting`, `ready`, `degraded`, `stopping`, `failed`), `dockerdAlive`, `dockerdPid`, watchdog `restarts`, `lastError`, a redacted `lastLogTail` of `dockerd.log`, and `updatedAt`.
- **`<mount>/quota.json`**: storage usage — `mode` (`ephemeral`/`persistent`), `usedBytes`, `limitBytes`, `availableBytes`, `updatedAt`; refreshed on `docker info` and after storage writes and cleanups.

Field-by-field schemas and state semantics are in [docs/configuration.md](docs/configuration.md#mountstatusjson).

## Installation

```bash
helm install docker-nri oci://ghcr.io/scclabs/charts/docker-nri \
  --namespace kube-system \
  --version 0.4.0
```

Enable Prometheus `ServiceMonitor` and custom registry CA certs:

```bash
helm upgrade --install docker-nri oci://ghcr.io/scclabs/charts/docker-nri \
  --namespace kube-system \
  --version 0.4.0 \
  --set metrics.serviceMonitor.enabled=true \
  --set audit.enabled=true \
  --set-file 'registryCerts.my-harbor\.local.ca\.crt=./harbor-ca.crt'
```

### Daemon Flags

| Flag | Helm Value | Default | Description |
| --- | --- | --- | --- |
| `--socket-path` | `nriSocketPath` | `/var/run/nri/nri.sock` | Host containerd NRI socket |
| `--containerd-sock` | `containerdSocketPath` | `/run/containerd/containerd.sock` | Host containerd gRPC socket |
| `--opt-dir` | `optDir` | `/opt/docker-nri` | Host install directory for `dockerd`, `docker-nri-runc`, and static clients |
| `--bundle-src` | — | `/bundle` | In-image bundle directory installed into `--opt-dir` at startup (skipped when its `.bundle-stamp` is unchanged) |
| `--runtime-root` | `runtimeRoot` | `/run/docker-nri` | Host tmpfs directory for per-Pod sockets, policies, and staged binds |
| `--data-root` | `dataRoot` | `/var/lib/docker-nri` | Host directory for per-Pod `dockerd` `data-root` |
| `--lxcfs-root` | `lxcfsPath` | `/var/lib/lxcfs` | Host LXCFS FUSE mountpoint auto-injected read-only (`"-"` to disable) |
| `--plugin-name` | `pluginName` | `docker-nri` | NRI plugin name |
| `--plugin-idx` | `pluginIdx` | `20` | NRI plugin index (must run after rootfs/volume NRI plugins with index < 20) |
| `--config-file` | — (chart passes `/etc/docker-nri/config.json` from ConfigMap `<release>-config`) | `""` (built-in defaults) | Path to `RuntimeConfig` JSON file (single source for logging, audit, metrics, storage, lifecycle, policy, and daemon settings) |
| `--version` | — | — | Print version and exit |
| `--spawn-daemon` | — | `false` | Internal: per-Pod `dockerd` spawn helper mode (not for direct use) |
| `--policy-file` | — | `""` | Internal: Pod `policy.json` path for `--spawn-daemon` |
| `--daemon-sock` | — | `""` | Internal: `dockerd` API socket path for `--spawn-daemon` |

The same binary acts as the `docker-nri-runc` OCI wrapper when invoked as `docker-nri-runc`, `runc`, or `buildkit-runc`, or with `--runc-wrapper` as its first argument.

### `config.json` & Helm Values

The Helm chart renders `<release>-config` (`config.json` mounted at `/etc/docker-nri/config.json` with automatic rollout checksums) and optional `<release>-certs` (mounted at `/etc/docker-nri/certs.d`):

| Helm Value / `config.json` Key | Default | Description |
| --- | --- | --- |
| `logging.level` | `info` | Structured log level (`debug`, `info`, `warn`, `error`) |
| `logging.format` | `text` | Structured log format (`text` or `json`) |
| `logging.dockerdLogMaxBytes` | `10485760` | Max `dockerd.log` size in bytes before rotation (`10 MiB`) |
| `logging.dockerdLogTailBytes` | `262144` | Trailing bytes preserved in `dockerd.log.1` on rotation (`256 KiB`) |
| `audit.enabled` | `false` | Emit structured audit records for admission, policy denials, and container creation |
| `health.port` | `9091` | Always-on in-process `/healthz` (liveness) and `/readyz` (ready after the first NRI Synchronize) for kubelet `httpGet` probes; renders `metrics.healthAddr: ":9091"` |
| `metrics.enabled` / `metrics.port` / `metrics.bindAddress` | `true` / `9090` / `0.0.0.0` | Renders `metrics.addr: "0.0.0.0:9090"`, container port `metrics`, and headless Service `<release>-metrics` (`metrics.addr: ""` disables) |
| `metrics.networkPolicy.enabled` / `allowedNamespaces` | `false` / `[]` | NetworkPolicy: `metrics` port reachable only from the listed namespaces; `health` port open |
| `metrics.serviceMonitor.enabled` | `false` | Creates a `monitoring.coreos.com/v1` `ServiceMonitor` scraping `/metrics` |
| `metrics.serviceMonitor.interval` | `30s` | Scrape interval for `ServiceMonitor` |
| `metrics.serviceMonitor.labels` | `{}` | Extra labels attached to `ServiceMonitor` metadata |
| `storage.defaultLimit` | `50Gi` | Default ephemeral storage quota per Pod |
| `storage.maxLimit` | `""` | Maximum allowed `storage-limit` annotation (`""` = unlimited) |
| `storage.buildkitGCEnabled` | `true` | Enable embedded BuildKit GC inside `dockerd` |
| `storage.buildkitGCKeepStorage` | `""` | Explicit BuildKit GC keep-storage threshold (`""` = auto-sized from quota/mode) |
| `lifecycle.defaultLazyStart` | `true` | Default lazy-start behavior when annotation is unset |
| `lifecycle.defaultIdleTimeout` | `15m` | Default idle-stop duration when annotation is unset (`""` = disabled) |
| `lifecycle.maintenanceInterval` | `15s` | Interval for idle-stop, log rotation, and crash watchdog checks |
| `lifecycle.watchdogMaxRestarts` | `5` | Max `dockerd` restarts within `watchdogWindow` |
| `lifecycle.watchdogWindow` | `5m` | Sliding window for `watchdogMaxRestarts` |
| `policy.allowedNamespaces` | `[]` | Namespace allowlist (empty = allow all non-denied namespaces) |
| `policy.deniedNamespaces` | `[]` | Namespace denylist (takes precedence over `allowedNamespaces`) |
| `policy.allowedRegistries` | `[]` | Image registry prefix/glob allowlist (empty = allow all non-blocked) |
| `policy.blockedRegistries` | `[]` | Image registry prefix/glob denylist (takes precedence over `allowedRegistries`) |
| `policy.maxContainersPerPod` | `0` | Max inner containers existing in the Pod at once, counting created, running, and exited ones (`/containers/json?all=1`); concurrent creates reserve slots Pod-wide; over the limit `docker create`/`run` fails with `429` and a hint to run `docker container prune -f` (`0` = unlimited) |
| `policy.allowHostNetwork` | `true` | Allow `--net=host` (redirected to the Pod NetNS) |
| `policy.allowHostPID` | `true` | Allow `--pid=host` (views outer workload container PIDNS) |
| `policy.defaultInnerPidsLimit` | `8192` | Default `pids.max` per inner container |
| `policy.defaultMaxNofile` | `65535` | Upper `RLIMIT_NOFILE` ceiling for inner containers |
| `policy.extraAllowedCapabilities` | `[]` | Extra capabilities permitted beyond PSA baseline (intersected with Pod `CapBnd`) |
| `policy.allowedHostDevices` | `[]` | Extra Pod `/dev` character device glob patterns permitted for inner containers |
| `policy.forbiddenBindPrefixes` | `[]` | Extra absolute container paths inner containers may never bind-mount |
| `daemon.bip` | `198.18.0.1/24` | Inner `docker0` bridge IPv4 CIDR |
| `daemon.defaultAddressPools` | `[{base: 198.19.0.0/16, size: 24}]` | Inner Docker bridge IPAM pools |
| `daemon.ipv6` / `daemon.fixedCidrV6` | `false` / `""` | Enable IPv6 and configure IPv6 subnet CIDR |
| `daemon.dns` / `daemon.dnsSearch` | `[]` / `[]` | Custom DNS servers and search domains |
| `daemon.defaultShmSize` | `""` | Default `/dev/shm` size for inner containers |
| `daemon.registryMirrors` | `[]` | Additional registry mirror URLs |
| `daemon.insecureRegistries` | `[]` | Insecure HTTP/self-signed registries |
| `daemon.registryCertsDir` | `""` | Host/container certs directory (auto-set to `/etc/docker-nri/certs.d` when `registryCerts` is non-empty) |
| `daemon.httpProxy` / `httpsProxy` / `noProxy` | `""` | Cluster proxy overrides for `dockerd` |
| `daemon.inheritPodProxy` | `true` | Inherit Pod proxy environment variables |
| `daemon.logMaxSize` / `daemon.logMaxFile` | `50m` / `"3"` | `json-file` log rotation settings for inner containers |
| `daemon.shutdownTimeout` | `5` | Graceful `dockerd` shutdown timeout in seconds |
| `daemon.maxConcurrentDownloads` / `daemon.maxConcurrentUploads` | `3` / `2` | Concurrent layer transfer limits (`0` = built-in default: `3` downloads, `2` uploads) |
| `registryCerts` | `{}` | Nested map `{"<host[:port]>": {"ca.crt": "..."}}` rendered into `<release>-certs` |

## Observability & Prometheus Metrics

When `metrics.enabled` is `true`, `docker-nri` exposes `/metrics` (Prometheus text exposition v0.0.4), `/healthz`, and `/readyz` on `metrics.port` (`9090`), backed by a headless Service `<release>-metrics` and an optional `ServiceMonitor`:

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `docker_nri_build_info` | Gauge | `version` | Build version info (`1`) |
| `docker_nri_active_pods` | Gauge | `mode`, `state` | Active sandboxed Pods by storage mode and lifecycle state |
| `docker_nri_active_daemons` | Gauge | — | Running per-Pod `dockerd` instances |
| `docker_nri_staged_binds` | Gauge | — | Active `openat2`-staged bind mounts across Pods |
| `docker_nri_pod_storage_used_bytes` | Gauge | `namespace`, `pod`, `mode` | Measured storage usage per Pod |
| `docker_nri_pod_storage_limit_bytes` | Gauge | `namespace`, `pod`, `mode` | Configured storage limit per Pod |
| `docker_nri_quota_rejections_total` | Counter | — | Storage-writing requests (`/images/create`, `/images/load`, `/build`, `/containers/create`, `/commit`, `/volumes/create`, `/grpc`, `/session`) rejected with `507` due to the ephemeral quota |
| `docker_nri_policy_denials_total` | Counter | `reason` | Requests denied by policy enforcement |
| `docker_nri_daemon_spawns_total` | Counter | `trigger`, `result` | Per-Pod `dockerd` spawn attempts |
| `docker_nri_daemon_restarts_total` | Counter | — | Watchdog-triggered `dockerd` restarts |
| `docker_nri_daemon_idle_stops_total` | Counter | — | Idle `dockerd` stops |
| `docker_nri_daemon_ready_duration_seconds` | Histogram | — | Time from `dockerd` spawn to `/_ping` readiness |
| `docker_nri_nri_callback_total` | Counter | `callback`, `result` | NRI callback invocations |
| `docker_nri_nri_callback_duration_seconds` | Histogram | `callback` | NRI callback latency distribution |
| `docker_nri_proxy_requests_total` | Counter | `method`, `status_class` | ReverseProxy HTTP requests by method and status class |
| `docker_nri_proxy_request_duration_seconds` | Histogram | `method` | End-to-end ReverseProxy request latency by HTTP method (`GET`, `POST`, `DELETE`, `PUT`, `HEAD`, `OPTIONS`, `PATCH`, `OTHER`), including readiness wait, policy checks, and streamed responses |
| `docker_nri_orphan_cleanups_total` | Counter | — | Orphaned Pod sandboxes garbage-collected |

The always-on health listener (`metrics.healthAddr`, default `:9091`) serves only `/healthz` and `/readyz` and keeps kubelet probes working when `metrics.addr` is empty. `/readyz` turns ready after the first NRI `Synchronize` on the current connection.

## Documentation

- [docs/configuration.md](docs/configuration.md): annotation validation, guest mount layout, `status.json` / `quota.json` schemas, storage quota enforcement, and `maxContainersPerPod` semantics
- [docs/architecture.md](docs/architecture.md): components, per-Pod lifecycle and readiness epoch, on-disk layout, bind staging engine, PID-reuse guard, and listeners
- [docs/security.md](docs/security.md): threat model, trusted computing base, and defence matrix

## License

Apache License 2.0
