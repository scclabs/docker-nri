# Security Model

`docker-nri` gives workload Pods that run under Pod Security Admission `baseline` (`hostUsers: true`, no `CAP_SYS_ADMIN`, `RuntimeDefault` seccomp, no `hostPath`) a Docker Engine without making those Pods privileged. This document states what is trusted, what is defended against, and which mechanism enforces each boundary. Component details are in [architecture.md](architecture.md).

## Threat Model

**Attacker.** Any code running in an opted-in workload container, with that container's credentials (possibly root inside the container, within the Pod's baseline capabilities), with full access to its guest `docker.sock`, and therefore able to send arbitrary Docker Engine API requests and run arbitrary inner containers and builds.

**Assets to protect.**

- The node: host filesystem, host namespaces, kernel attack surface, devices, and other Pods.
- `docker-nri` itself and its state (`/opt/docker-nri`, `/var/lib/docker-nri`, `/run/docker-nri`).
- Cluster credentials (service account tokens, kubelet secrets).
- Node resources outside the Pod's own cgroup and storage quota.

**Goal.** Inner containers must not obtain more privilege than the outer workload container already has: same or fewer capabilities, the Pod's own namespaces and cgroup, only the devices allocated to the Pod, and only files the workload can already reach.

**Out of scope.**

- Kernel vulnerabilities reachable from a baseline container (inner containers have the same, or smaller, kernel surface as the workload).
- Compromise of the node, containerd, kubelet, or the cluster administrator's configuration (`config.json`).
- Isolation between containers of the *same* Pod: all attached containers share one `dockerd` and see each other's inner containers.
- Denial of service against the Pod itself (an attacker can always exhaust its own Pod's resources).
- Confidentiality of images pulled into ephemeral mode from the shared host containerd content store beyond what containerd namespaces provide.

## Trusted Computing Base

| Component | Privilege | Why it is trusted |
| --- | --- | --- |
| `docker-nri` DaemonSet process | Privileged container, `hostPID`, read-only root filesystem, no service account token | Parses Pod annotations, decides admission, writes policy, stages binds, and proxies every API request. |
| `docker-nri --spawn-daemon` | Host root, short-lived | Joins the Pod's namespaces and cgroup and builds `dockerd`'s environment from the stored policy. |
| Per-Pod `dockerd` | Host root, confined to the Pod's network/UTS namespaces, a private mount namespace, and `<podCgroup>/docker-daemon` | Never exposed directly to the workload: it listens only on a private `daemon.sock` reached through the proxy. |
| `docker-nri-runc` | Host root | Final enforcement point: every OCI bundle is rewritten from `policy.json` before reaching `runc`, regardless of what `dockerd` produced. |
| `runc-real`, `docker-nri-reaper` | Host root (reaper jails itself) | Execute the sanitized bundle. |
| containerd, kernel | — | Underlying runtime. |

The untrusted side is everything reachable from the workload: the guest `docker.sock` request stream, bind source paths inside the container, files the container can modify (including symlinks and mounts it can see), and the content of images and Dockerfiles.

The proxy is the *first* layer; `docker-nri-runc` re-checks policy independently, so a request that slips past the proxy (or a `dockerd`/BuildKit code path the proxy does not see, such as `RUN` steps during `docker build`) is still sanitized. `docker-nri-runc` fails closed: a missing or mismatching policy aborts `create`, `run`, `exec`, and `update`.

## Defence Matrix

| Threat | Proxy (guest `docker.sock`) | `docker-nri-runc` (OCI bundle) | Other |
| --- | --- | --- | --- |
| Privileged containers / exec | Forces `Privileged=false` on create; drops `Privileged` on exec (audited as `privileged_exec_dropped`) | Capabilities reduced to the 9-capability baseline plus `policy.extraAllowedCapabilities`, intersected with the workload's `CapBnd`; `noNewPrivileges` | — |
| Seccomp / AppArmor bypass | Removes `SecurityOpt` | Applies a default seccomp profile when none (or allow-all) is given, denying `mount`, `setns`, `unshare`, `bpf`, `ptrace`, `keyctl`, `io_uring`, `kexec`, module loading, namespace-creating `clone`/`clone3` flags, `open_tree`, `move_mount`, and more; clears AppArmor `unconfined` | — |
| Host namespaces (`--net/--pid/--ipc/--uts=host`) | Denies `--net=host` when `policy.allowHostNetwork=false`; `--pid=host` only when `policy.allowHostPID=true` | Redirects host or unspecified namespaces to the workload's own `/proc/<pid>/ns/*` (or a fresh one when not allowed); strips user namespaces; always creates fresh mount and cgroup namespaces; `container:` references only within the Pod cgroup | `dockerd` itself runs inside the Pod network/UTS namespaces |
| Host filesystem via binds | Bind sources resolved inside the workload's mount namespace with `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)`, cloned with `open_tree`, forbidden filesystems/prefixes/submounts rejected (see [architecture.md](architecture.md#bind-staging-engine)) | Bind sources allowed only from the Pod's binds directory, Pod `/dev/shm` clone, data root, containerd snapshots, driver sources, or LXCFS; host `/dev/shm` redirected | `/opt/docker-nri`, `/var/lib/docker-nri`, and the runtime root are never stageable |
| Kernel interfaces (`/proc`, `/sys`, cgroupfs) | `MaskedPaths`/`ReadonlyPaths` removed from requests; `/proc`, `/sys`, `/dev` binds forbidden | Masked and read-only paths merged in; `sysfs`/`cgroup` mounts read-only; `tmpfs` forced `nosuid,nodev` and kept off `/proc`, `/sys`, and the guest mount | — |
| Devices | Device and `--gpus` requests expanded only from devices allocated to the Pod plus `policy.allowedHostDevices`; non-empty `DeviceCgroupRules` rejected | Only character devices from the same set; device cgroup default-deny | — |
| Sysctls | Only `net.ipv4.*`/`net.ipv6.*`, never with host or shared netns | Only `net.*` with a fresh netns | — |
| Escaping the Pod cgroup / resource limits | Removes `CgroupParent`, `Cgroup`, `OomKillDisable`, kernel-memory fields; clamps `ShmSize`, `OomScoreAdj`, `Ulimits` | `cgroupsPath` locked to `<podCgroup>/docker/<id>`; memory, CPU, and pids clamped to Pod limits; OOM score and rlimits clamped to the workload's | `dockerd` in `<podCgroup>/docker-daemon`; `cgroup.kill` on teardown |
| Plugins, Swarm, secrets/configs | `/plugins`, `/swarm`, `/nodes`, `/services`, `/secrets`, `/configs` return `403` | — | — |
| Volume / log drivers | Non-`local` volume drivers and options rejected; log drivers limited to `json-file`, `local`, `none` with bounded options | — | — |
| Registries | `policy.allowedRegistries` / `blockedRegistries` checked on pull, create, and build; remote build contexts denied when a registry policy is set | — | — |
| Storage exhaustion | `507` on controlled writes over the ephemeral quota ([configuration.md](configuration.md#storage-quota-enforcement)); `policy.maxContainersPerPod` (`429`) | — | Persistent mode bounded by the PVC; BuildKit GC |
| PID reuse / stale identity | — | Workload PID and start time re-verified before using `/proc/<pid>` | Start-time checks and `pidfd` signalling for `dockerd` and the workload ([architecture.md](architecture.md#pid-reuse-guard)) |
| Leaking node secrets to `dockerd` | — | — | `dockerd` gets a whitelisted environment and an `/etc` overlay; inherited file descriptors are closed before `exec`; DaemonSet has no service account token; service-account paths are forbidden bind sources |
| Tampering with guest tooling | — | — | `<mount>/bin`, `cli-plugins`, `cgroup`, `storage` are read-only and re-enforced read-only on recovery; guest directory is `nosuid,nodev,noexec` |
| Reaper as an attack surface | — | — | Reaper enters an empty read-only root, drops all capabilities, sets `no_new_privs` and non-dumpable |

## Auditing

With `audit.enabled`, admission decisions, policy denials, storage-quota denials, container create/exec, image pull/build, volume create, and daemon spawn/watchdog/idle events are logged as structured records (`audit=true`). Denials are also counted in `docker_nri_policy_denials_total{reason}` and `docker_nri_quota_rejections_total`.
