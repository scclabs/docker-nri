# Configuration Reference

`docker-nri` is configured from two sources:

- **Pod annotations** (`docker.nri.scclabs.dev/<key>.<container>`) opt individual containers in and tune their sandbox. See the [annotation table](../README.md#pod-annotations) for the summary; this page documents the exact validation and fallback rules.
- **`config.json` (`RuntimeConfig`)**, passed with `--config-file` and rendered by the Helm chart from `values.yaml`. Every key, its default, and its Helm value are listed in the [README configuration table](../README.md#configjson--helm-values). An empty `--config-file` runs with built-in defaults.

The guest-visible status files (`<mount>/status.json`, `<mount>/quota.json`) and the semantics of the storage quota and `policy.maxContainersPerPod` are specified below.

## Pod Annotations in Detail

All annotations are keyed by container name. A container is opted in only when `docker.nri.scclabs.dev/mount.<container>` is present and non-empty; every other annotation for that container is ignored otherwise. An invalid value fails the container's `CreateContainer` NRI call (the container does not start) and, when auditing is enabled, logs a `pod_admission` `deny` record with reason `invalid_annotation` (or `storage_limit` when `storage-limit` exceeds `storage.maxLimit`).

| Annotation | Accepted values | Behaviour |
| --- | --- | --- |
| `mount.<container>` | Absolute, already-normalized path | Required to opt in. Path must not contain whitespace, control characters, `:` or `,`; must not be `/`, `/bin`, `/dev`, `/etc`, `/lib`, `/lib64`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr`, `/var`; must not be under `/proc`, `/sys`, `/dev`, `/var/lib/docker-nri`, or `/opt/docker-nri`. |
| `data-mount.<container>` | Same rules as `mount` | Must not equal, contain, or be contained in the `mount` path. Switches the Pod to persistent mode: the kubelet volume at this path is removed from the container, bind-mounted as the Pod's `dockerd` `data-root`, and the Pod key becomes deterministic (`p-` + 16 hex chars of `sha256(<namespace>/<name>)`) so a recreated Pod with the same name reuses the data. Overlay and NFS data roots are rejected when `dockerd` starts (an `ext4`/`xfs` block volume is required). |
| `storage-limit.<container>` | Byte quantity (e.g. `50Gi`, `512Mi`) | Ephemeral mode only (ignored when `data-mount` is set). Rejected if it exceeds `storage.maxLimit`. When unset, `storage.defaultLimit` applies, clamped to `storage.maxLimit`. |
| `pid-mode.<container>` | `nested` (default) or `isolated` | `nested`: each inner container gets a child PID namespace beneath the workload container's PID namespace (the workload sees inner processes; inner containers cannot see the workload). `isolated`: inner containers get sibling PID namespaces invisible to the workload. Any other value is rejected. |
| `lazy-start.<container>` | `true` or `false` | Falls back to `lifecycle.defaultLazyStart`. |
| `idle-timeout.<container>` | Go duration, `0`, or `off` | Falls back to `lifecycle.defaultIdleTimeout`. Negative durations are rejected. The Pod-wide effective timeout is disabled if any attached container sets `0`/`off`; otherwise it is the largest timeout among attached containers. |
| `socket-uid.<container>` | Non-negative integer | Owner UID of this container's `docker.sock`. When not annotated and the container's CRI user UID is `> 0`, that UID is used. |
| `socket-gid.<container>` | Non-negative integer | Owner GID of this container's `docker.sock`. Resolved independently of `socket-uid`: when not annotated and the container's CRI user GID is `> 0`, that GID is used. |
| `socket-mode.<container>` | `0600` or `0660` | Permissions of `docker.sock`; default `0660`. |

When neither an annotation nor a non-root CRI user supplies an owner, `docker.sock` keeps the ownership of the creating process (root).

## Guest Mount Layout

For each opted-in container, `<mount>` (the `mount.<container>` path) is a bind mount of a per-container host directory under `--runtime-root` (`<runtime-root>/<podKey>/guest` for the first container, `guest-<sanitized container name>` for additional containers). It contains:

| Path | Mode | Content |
| --- | --- | --- |
| `<mount>/docker.sock` | `socket-mode` | The container's guest socket, served by its own policy-enforcing proxy |
| `<mount>/bin/` | read-only | Static `docker` client binaries |
| `<mount>/cli-plugins/` | read-only | `docker-buildx`, `docker-compose` CLI plugins |
| `<mount>/cgroup/` | read-only | The Pod's cgroup v2 directory (present when the Pod cgroup is resolvable at create time) |
| `<mount>/storage/` | read-only | Persistent mode only: a view of the data volume so `df -h <mount>/storage` reports volume usage |
| `<mount>/status.json` | `0644` | Daemon lifecycle status (see below) |
| `<mount>/quota.json` | `0644` | Storage quota status (see below) |

The container environment is adjusted with `PATH` (prepended with `<mount>/bin`), `DOCKER_HOST=unix://<mount>/docker.sock`, and `DOCKER_NRI_CLI_PLUGINS_DIR=<mount>/cli-plugins`.

## `<mount>/status.json`

Written atomically (temp file + rename) into the guest directory of every attached container of the Pod whenever the per-Pod `dockerd` lifecycle changes: environment preparation, spawn success or failure, readiness, watchdog give-up, and idle stop.

| Field | Type | Always present | Description |
| --- | --- | --- | --- |
| `state` | string | yes | Lifecycle state (see table below) |
| `mode` | string | no | `ephemeral` or `persistent` |
| `lazyStart` | bool | no (omitted when `false`) | Whether the Pod's policy uses lazy start |
| `dockerdAlive` | bool | yes | `dockerd` is started and its PID is alive with the recorded start time |
| `dockerdPid` | int | no (omitted when `0`) | Host PID of the per-Pod `dockerd` |
| `restarts` | int | no (omitted when `0`) | Watchdog restarts recorded within the current `lifecycle.watchdogWindow` |
| `lastError` | string | no | Last spawn/preparation error, or the crash-loop message `dockerd crash-looping: exceeded N restarts in W` |
| `lastLogTail` | string | no | Up to the last 4 KiB of `dockerd.log` (starting at a line boundary) with sensitive host path prefixes redacted |
| `updatedAt` | string | yes | RFC 3339 UTC timestamp |

`state` values, evaluated in this order:

| `state` | Condition |
| --- | --- |
| `idle` | `dockerd` is not running by design: lazy start has not been triggered yet, or the daemon was stopped by the idle timeout. The next request on `docker.sock` wakes it. |
| `stopping` | An idle stop is terminating `dockerd`. |
| `failed` | A spawn or environment preparation error occurred, or the watchdog exceeded `watchdogMaxRestarts` within `watchdogWindow`; `lastError` holds the reason. The next Docker request on `docker.sock` retries the spawn, unless `watchdogMaxRestarts` restarts are still recorded within `watchdogWindow`, in which case it fails with `503`. |
| `starting` | `dockerd` is being spawned or has not yet been started. |
| `ready` | `dockerd` is started and alive. |
| `degraded` | `dockerd` is marked started but its process is no longer alive (the watchdog has not yet handled the exit). |

The same values label `docker_nri_active_pods{state}`.

Example:

```json
{
  "state": "ready",
  "mode": "ephemeral",
  "lazyStart": true,
  "dockerdAlive": true,
  "dockerdPid": 48213,
  "updatedAt": "2026-12-08T09:30:12Z"
}
```

## `<mount>/quota.json`

Written atomically into the container's guest directory every time the proxy refreshes the storage measurement: after environment preparation, on `GET /info` (`docker info`), and asynchronously after controlled storage writes and cleanups (see below) or when the cached sample is older than 2 s at a quota check.

| Field | Type | Always present | Description |
| --- | --- | --- | --- |
| `mode` | string | yes | `ephemeral` or `persistent` |
| `usedBytes` | int64 | yes | Measured usage in bytes |
| `limitBytes` | int64 | no (omitted when `0`) | Ephemeral: the Pod's `storage-limit`. Persistent: total volume size |
| `availableBytes` | int64 | no (omitted when `0`) | Ephemeral: `max(limitBytes - usedBytes, 0)`. Persistent: blocks available to unprivileged users |
| `updatedAt` | string | yes | RFC 3339 UTC timestamp |

Measurement by mode:

- **ephemeral**: allocated disk usage of the Pod's `data-root` (hard links and sparse holes de-duplicated) plus the usage of every `overlayfs` snapshot in the Pod's containerd namespace `docker-nri-<podKey>`, queried over containerd gRPC.
- **persistent**: `statfs(2)` of the data volume; `usedBytes = (blocks - free) * bsize`.

The same values are appended to `docker info` as `DriverStatus` rows `Quota Mode`, `Quota Used`, and (when a limit is set) `Quota Limit` and `Quota Available`.

## Storage Quota Enforcement

Applies only in ephemeral mode with a positive limit (persistent mode is bounded by the volume itself). Before forwarding any of these `POST` endpoints, the proxy compares the cached usage with the limit:

`/images/create`, `/images/load`, `/build`, `/containers/create`, `/commit`, `/volumes/create`, `/grpc`, `/session`

If `usedBytes >= limitBytes`, the request is rejected with `507 Insufficient Storage` and the message `Docker storage quota exceeded (<used> MiB / <limit> MiB); run 'docker system prune -af' to reclaim space`, `docker_nri_quota_rejections_total` is incremented, and a `storage_write` `deny` audit record is logged. The check never blocks on measurement: it reads an atomic cache and schedules an asynchronous refresh when the sample is missing or stale, so a write already in flight may overshoot the limit before the next refresh. Container/image/volume removals and `/images/prune`, `/volumes/prune`, `/build/prune`, `/system/prune`, `/containers/prune` trigger an asynchronous refresh so freed space is visible quickly.

## `policy.maxContainersPerPod`

`policy.maxContainersPerPod` (`0` = unlimited) caps the **total number of inner containers that may exist in the Pod at once**: created, running, and exited containers all count, because the proxy counts them with `GET /containers/json?all=1` against the Pod's `dockerd`. This bounds metadata and inode growth from piles of exited containers, not just concurrency.

- The limit is Pod-wide: all attached containers' proxies share one reservation counter.
- Each `POST /containers/create` reserves a slot before counting and holds it until `dockerd` answers, so concurrent creates cannot all observe `count < limit`; a create is admitted only when `existing + other in-flight creates < limit`.
- Over the limit, the request fails with `429 Too Many Requests` and the message `container limit exceeded (N/LIMIT containers in Pod, including stopped ones); remove unused containers with 'docker container prune -f'`. Running `docker container prune -f` (or `docker rm`) frees slots.
- If the count cannot be obtained from `dockerd`, the create fails closed with `503 Service Unavailable`.
- Denials increment `docker_nri_policy_denials_total{reason="max_containers"}`.
