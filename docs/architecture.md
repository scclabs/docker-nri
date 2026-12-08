# Architecture

This document describes how `docker-nri` is put together: the processes involved, the per-Pod lifecycle, the on-disk state, and the mechanisms that make bind staging and process tracking safe. Configuration keys are listed in the [README](../README.md) and in [configuration.md](configuration.md); the threat model is in [security.md](security.md).

## Components

| Component | Runs as | Role |
| --- | --- | --- |
| `docker-nri` (DaemonSet) | Privileged host container, `hostPID` | NRI plugin (`docker-nri`, index `20`) connected to containerd's NRI socket. Admits opted-in containers, owns per-Pod state, serves every guest `docker.sock` through an in-process proxy, and runs the maintenance loop. At startup it installs its bundle from `--bundle-src` into `--opt-dir` (skipped when the `.bundle-stamp` matches). |
| `docker-nri --spawn-daemon` | Short-lived child of the plugin | Prepares the per-Pod `dockerd` environment (Pod cgroup, Pod network/UTS namespaces, private mount namespace, `/etc` overlay, `daemon.json`, whitelisted environment) and `exec`s `dockerd`. Detached with `setsid`. |
| Per-Pod `dockerd` | Host process in `<podCgroup>/docker-daemon` | Upstream Docker Engine with its own `data-root`, using the host containerd under namespace `docker-nri-<podKey>` (ephemeral mode) or native `overlay2` on the data volume (persistent mode). Listens only on a private `daemon.sock`. |
| PodProxy | Goroutines inside the plugin | One HTTP reverse proxy per attached container, listening on that container's guest `docker.sock` and forwarding to `daemon.sock` after policy checks, request rewriting, bind staging, and quota checks. |
| `docker-nri-runc` | Symlink to the `docker-nri` binary (multicall) | Configured as `dockerd`'s runtime (also installed as `runc` / `buildkit-runc` in `shim-bin/`). Sanitizes each OCI bundle against the Pod policy, then executes `runc-real`. Also invoked as `docker-nri --runc-wrapper`. |
| `runc-real` | Patched `runc` | Creates inner containers; patched (`patches/runc-nested-pidns.patch`) to create the inner PID namespace as a child of the workload container's PID namespace. |
| `docker-nri-reaper` | Static C helper | Jailed PID-1 helper used by the nested-PID-namespace path; it drops all capabilities, sets `no_new_privs`, pivots into an empty read-only tmpfs, waits for its target, and propagates its exit status. |

`containerd` is reached two ways: NRI (via the `nri` stub library) and a minimal native gRPC client used for snapshot usage measurement and namespace purging.

## Container Admission

On `CreateContainer` for a container with `docker.nri.scclabs.dev/mount.<container>`:

1. Annotations are parsed and validated (see [configuration.md](configuration.md#pod-annotations-in-detail)); namespace policy is applied.
2. The Pod entry is created or joined. The first container gets `<runtime-root>/<podKey>/guest`, later containers `guest-<name>`. Each attachment gets its own guest socket proxy and its own binds directory.
3. The container spec is adjusted: guest directory, client binaries, CLI plugins, Pod cgroup view, persistent-mode storage view, and LXCFS `/proc` files are mounted read-only (guest directory `nosuid,nodev,noexec`); a `data-mount` volume is removed; `PATH`, `DOCKER_HOST`, and `DOCKER_NRI_CLI_PLUGINS_DIR` are injected.
4. `state.json` and `policy.json` are written.

`dockerd` is started (or prepared, for lazy start) from `PostCreateContainer`, `StartContainer`, or `PostStartContainer`. The workload's PID and its `/proc` start time are recorded as the Pod identity; the Pod's process boundary (capability bounding set, minimum OOM score adjustment, rlimits) is snapshotted at environment preparation.

## Per-Pod Lifecycle

```
           lazy start                first Docker request
 admitted ───────────► idle ◄───────────────────────────┐
    │                   │ wake (trigger "lazy")         │ idle timeout
    │ eager start       ▼                               │ (no running inner
    └─────────────► starting ──/_ping OK──► ready ──────┘  containers, no requests)
                        ▲                     │
                        │ watchdog restart    │ dockerd exits
                        └──── degraded ◄──────┘
                                 │ restarts > watchdogMaxRestarts in window
                                 ▼
                               failed
```

- **Spawn.** `spawnForEntryWithTrigger` prepares the environment, forks `--spawn-daemon`, and records `dockerdPid`, `dockerdStartTicks`, and an incremented `epoch` in `state.json`. Triggers recorded in `docker_nri_daemon_spawns_total{trigger}` are `nri`, `lazy`, and `watchdog`.
- **Readiness epoch.** Each proxy keeps a readiness flag tagged with an epoch. `ResetReady` (called before a watchdog restart and before an idle stop) bumps the epoch; a `/_ping` probe that started under an older epoch cannot mark the proxy ready. Readiness is probed with backoff (25 ms to 500 ms) for up to 35 s; until ready, requests wait or (when the daemon is idle) trigger an on-demand spawn, and fail with `503` if `dockerd` does not come up.
- **Exit detection.** Each spawned `dockerd` is watched with a `pidfd` (on Linux); its exit immediately runs maintenance for that Pod instead of waiting for the next tick.
- **Watchdog.** If `dockerd` is dead while the workload is alive, the Pod is restarted (trigger `watchdog`) as long as fewer than `watchdogMaxRestarts` restarts occurred within `watchdogWindow`; otherwise the entry is marked `failed` with a crash-loop `lastError`.
- **Idle stop.** When the effective idle timeout has elapsed since the last proxied request, no request is in flight, and `GET /containers/json?limit=1` (running containers) is empty, the proxies are reset, `dockerd` is terminated (5 s grace), `daemon.sock` is removed, idle upstream connections are closed, and the Pod returns to `idle`. Guest sockets stay open, so the next request wakes the daemon.
- **Cgroup tracking.** Maintenance re-syncs Pod-level limits (`memory.max`, `cpu.max`, `pids.max`) after in-place Pod resizes, aggregating limits of managed inner containers under the Pod cgroup.
- **Teardown.** On `StopPodSandbox`/`RemovePodSandbox` (or when the last attached container goes away), listeners are closed, `dockerd` is terminated, `cgroup.kill` is written to `<podCgroup>/docker` and `<podCgroup>/docker-daemon`, the containerd namespace is purged (tasks, containers, leases, images, snapshots, content, namespace) if `dockerd` was ever spawned, staged mounts under the runtime directory are unmounted, and the runtime directory is removed. A persistent data directory is never recursively deleted.
- **Restart of the plugin.** On DaemonSet shutdown, listeners are closed gracefully but `dockerd` keeps running. On startup, persisted Pods are recovered from disk: guest views are re-enforced read-only inside the container mount namespace, guest sockets are re-listened, persisted binds are re-staged, and orphaned states and containerd namespaces are swept (`docker_nri_orphan_cleanups_total`).

The state exposed to the workload is written to `<mount>/status.json`; see [configuration.md](configuration.md#mountstatusjson).

## On-Disk Layout

```
<runtime-root>/<podKey>/            (--runtime-root, tmpfs, default /run/docker-nri)
  guest/                            first attachment: docker.sock, status.json, quota.json
  guest-<name>/                     additional attachments
  private/
    daemon.sock                     dockerd API socket (proxy upstream only)
    state.json                      volatile Pod state (0600)
    policy.json                     immutable-ish Pod policy (0600)
    dockerd.log, dockerd.log.1      rotated per logging.dockerdLogMaxBytes / dockerdLogTailBytes
    binds/<attachment>/<key>        staged bind mounts, one directory per attachment
    shm                             clone of the workload's /dev/shm
    exec/, etc-ovl                  runtime scratch and the /etc overlay for dockerd
<data-root>/<podKey>/               (--data-root, default /var/lib/docker-nri) dockerd data-root
```

### `state.json` / `policy.json` split

`state.json` holds fields that change during the Pod's life (`dockerdPid`, `dockerdStartTicks`, `epoch`, `neverSpawned`, attachments with their workload PID/start ticks, UID/GID, binds subdirectory, and idle timeout). `policy.json` holds the Pod policy that `docker-nri-runc` loads for every OCI operation (identity, cgroup, devices, capability boundary, forbidden bind prefixes, and so on). `state.json` is rewritten on every state change; `policy.json` is rewritten only when its SHA-256 changes. Both are written atomically. The legacy v0.3 layout with the policy embedded in `state.json` is still read.

### Per-attachment binds directories

Each attached container has its own `binds/<BindsSubdir>` (sanitized container name, with a numeric suffix on clashes), persisted in `state.json` so it is stable across plugin restarts. Binds requested through a container's socket are resolved inside that container's mount namespace and staged in that container's directory, so different attachments (with different users or mounts) never share staged sources.

## Bind Staging Engine

Docker bind sources from the guest are paths inside the workload container, not host paths. For each bind (`HostConfig.Binds` and `Mounts` of type `bind`), the proxy stages the source and rewrites the request to point at the staged mount:

1. A pool of 2 resident worker threads, each locked to its OS thread with an unshared filesystem context, `setns`es into the workload container's mount namespace (after verifying `/proc/<pid>` start time through a pinned `/proc/<pid>` directory fd).
2. The path is opened with `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`; missing directories are created with `mkdirat` under `setfsuid`/`setfsgid` of the container's user when it is non-root.
3. The opened inode's filesystem magic is checked (`fstatfs`) against the forbidden list (`proc`, `sysfs`, `devpts`, `cgroup`, `cgroup2`, `debugfs`, `tracefs`, `securityfs`, `bpf`, `pstore`, `efivarfs`, `nsfs`).
4. A detached mount is cloned with `open_tree(OPEN_TREE_CLONE)` (recursive except for the container root, `/`, and `/run`), and the worker restores its original mount namespace, working directory, and fs credentials. If restoration fails, the worker is retired and replaced.
5. The resolved path is checked against the forbidden prefixes (built-in kernel/secret paths, `policy.forbiddenBindPrefixes`, every attachment's `mount` and `data-mount`), submounts are checked for forbidden filesystem types and protected prefixes, and host-side forbidden locations (`/opt/docker-nri`, `/var/lib/docker-nri`, the runtime root) are rejected.
6. The clone is attached with `move_mount` at `binds/<attachment>/<key>`.

Mount-point detection uses `statx` (`STATX_ATTR_MOUNT_ROOT`, then mount ID comparison with the parent) with a `mountinfo` fallback. Staged mounts are reference-counted in memory and reconciled after container removal; they are counted by `docker_nri_staged_binds`.

## PID-Reuse Guard

Every PID that `docker-nri` acts on is paired with its `/proc/<pid>/stat` start time (clock ticks):

- The workload PID and start ticks are stored per attachment; `--spawn-daemon`, `docker-nri-runc`, and the staging workers re-check them before entering `/proc/<pid>/ns/*` or `/proc/<pid>/root`, and fail closed on mismatch.
- `dockerdPid` is stored with `dockerdStartTicks`; liveness checks treat a PID whose start time differs, or that is a zombie, as dead.
- Termination uses `pidfd_send_signal` with `poll` on the pidfd (falling back to `kill(2)` only on kernels without pidfd support), so a signal is never delivered to a recycled PID once the pidfd is open.

## Sparse Maintenance

The maintenance loop (`lifecycle.maintenanceInterval`, plus `pidfd`-triggered runs) iterates only an index of *active* Pod entries (those with a running, spawning, or stopping daemon), not every known Pod; dormant entries are dropped from the index. Each pass rotates `dockerd.log`, runs the watchdog, re-syncs cgroup limits, and evaluates the idle timeout.

## Health vs Metrics Listeners

| Listener | Address | Paths | Notes |
| --- | --- | --- | --- |
| Health | `metrics.healthAddr` (default `:9091`) | `/healthz`, `/readyz` | Always started unless it equals `metrics.addr`. Used by kubelet `httpGet` probes. |
| Metrics | `metrics.addr` (Helm default `0.0.0.0:9090`; empty disables) | `/metrics`, `/healthz`, `/readyz` | Prometheus text exposition. |

`/healthz` reports process liveness. `/readyz` returns ready only after `Synchronize` completed on the current NRI connection and becomes unready on disconnect or shutdown. Metric counters and gauges are updated lock-free.
