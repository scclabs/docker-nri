# 系统架构

本文档介绍 `docker-nri` 的内部构造：涉及的进程与组件、Per-Pod 生命周期、磁盘状态布局，以及保障绑定挂载暂存（Bind Staging）和进程跟踪安全的核心机制。配置项详见 [配置参考](configuration.md)，监控指标详见 [可观测性与监控](observability.md)，威胁模型详见 [安全模型](security.md)。

## 核心组件

| 组件 | 运行方式 | 职责 |
| --- | --- | --- |
| `docker-nri`（DaemonSet） | 特权宿主机容器，`hostPID` | 接入 containerd NRI Socket 的 NRI 插件（名称 `docker-nri`，索引 `20`）。负责纳管带注解的容器、维护每 Pod 状态、通过进程内代理服务所有容器内 `docker.sock` 以及运行维护循环。启动时将 `--bundle-src` 安装至 `--opt-dir`（`.bundle-stamp` 匹配时跳过）。 |
| `docker-nri --spawn-daemon` | 插件的短生命周期子进程 | 准备每 Pod `dockerd` 的运行环境（Pod cgroup、Pod 网络/UTS 命名空间、私有挂载命名空间、`/etc` overlay、`daemon.json`、白名单环境变量），在配置 map 形态 `daemon.registryMirrors` 时拉起伴生 `--mirror-proxy`，再 `exec` 启动 `dockerd`，通过 `setsid` 脱离会话。 |
| `docker-nri --mirror-proxy` | `dockerd` 的同 cgroup 轻量伴生子进程 | 仅在启用 map 形态 `daemon.registryMirrors` 时运行于 `<podCgroup>/docker-daemon` 与 Pod 网络命名空间内（`Pdeathsig=SIGTERM` + `pidfd` 退出同步），为 `dockerd` 与内嵌 BuildKit 提供多上游透明 OCI 镜像代理（非代理主机纯 TCP 透传，私有拉取与推送直连上游）。 |
| Per-Pod `dockerd` | 运行于 `<podCgroup>/docker-daemon` 的宿主机进程 | 拥有独立 `data-root` 的上游 Docker Engine：临时模式下使用宿主机 containerd 的独立命名空间 `docker-nri-<podKey>`；持久化模式下在数据卷上使用原生 `overlay2`。仅监听私有 `daemon.sock`。 |
| PodProxy | 插件内的 Goroutine | 每个附加容器对应一个 HTTP 反向代理，监听该容器的 `docker.sock`，在完成策略校验、请求改写、绑定挂载暂存与配额检查后转发至 `daemon.sock`。 |
| `docker-nri-runc` | 指向 `docker-nri` 二进制的符号链接（多入口二进制） | 配置为 `dockerd` 的运行时（同时在 `shim-bin/` 中安装为 `runc` / `buildkit-runc`）。依据 Pod 策略对每个 OCI Bundle 进行净化校验后再调用 `runc-real`；也可通过 `docker-nri --runc-wrapper` 触发。 |
| `runc-real` | 打过补丁的 `runc` | 创建内部容器；通过补丁（`patches/runc-nested-pidns.patch`）将内部容器的 PID 命名空间创建为工作负载容器 PID 命名空间的子命名空间。 |
| `docker-nri-reaper` | 静态 C 辅助程序 | 供嵌套 PID 命名空间路径使用的受限 PID-1 辅助进程：丢弃全部 Capabilities、设置 `no_new_privs`、`pivot_root` 进入空只读 tmpfs、等待目标进程并传递退出码。 |

`docker-nri` 通过两条通道与 `containerd` 交互：NRI（通过 `nri` stub 库）以及用于快照用量统计与命名空间清理的极简原生 gRPC 客户端。

## 容器准入

当带有 `docker.nri.scclabs.dev/mount.<container>` 注解的容器触发 `CreateContainer` 时：

1. 解析并校验注解（详见 [配置参考 — Pod 注解详解](configuration.md#pod-注解详解)），同时执行命名空间策略检查。
2. 创建或加入对应 Pod 条目。首个附加容器使用 `<runtime-root>/<podKey>/guest`，后续容器使用 `guest-<name>`。每个附加容器拥有独立的 guest Socket 代理和独立的 binds 暂存目录。
3. 调整容器 Spec：以只读方式挂载 guest 目录、客户端二进制、CLI 插件、Pod cgroup 视图、持久化模式存储视图及 LXCFS `/proc` 文件（guest 目录带 `nosuid,nodev,noexec`）；剥离 `data-mount` 对应的卷；注入 `PATH`、`DOCKER_HOST` 与 `DOCKER_NRI_CLI_PLUGINS_DIR`。
4. 原子写入 `state.json` 与 `policy.json`。

随后在 `PostCreateContainer`、`StartContainer` 或 `PostStartContainer` 阶段启动 `dockerd`（按需懒启动模式下仅做环境准备）。工作负载的 PID 及其 `/proc` 启动时间戳会被记录为 Pod 身份标识；并在环境准备阶段一次性快照 Pod 的进程边界（Capability Bounding Set、最小 OOM 分数调整值、rlimits）。

## Per-Pod 生命周期

```
           按需懒启动                 首个 Docker 请求
  admitted ───────────► idle ◄───────────────────────────┐
     │                   │ 唤醒（trigger "lazy"）        │ 空闲超时
     │ 立即启动          ▼                               │（无运行中内部容器
     └─────────────► starting ──/_ping OK──► ready ──────┘  且无在途请求）
                         ▲                     │
                         │ Watchdog 重启       │ dockerd 退出
                         └──── degraded ◄──────┘
                                  │ 窗口内重启次数 > watchdogMaxRestarts
                                  ▼
                                failed
```

- **拉起（Spawn）**：`spawnForEntryWithTrigger` 准备环境、拉起 `--spawn-daemon`，并在 `state.json` 中记录 `dockerdPid`、`dockerdStartTicks` 及递增后的 `epoch`。`docker_nri_daemon_spawns_total{trigger}` 记录的触发源包括 `nri`、`lazy` 与 `watchdog`。
- **就绪代次（Readiness Epoch）**：每个代理维护带代次标记的就绪状态。`ResetReady`（在 Watchdog 重启和空闲停止前调用）会推进代次；基于旧代次发起的 `/_ping` 探测无法将代理标记为就绪。就绪探测采用退避策略（25 ms 至 500 ms，最长 35 s）；就绪前请求会等待或在空闲态触发按需拉起，若 `dockerd` 未能启动则返回 `503`。
- **退出检测**：每个拉起的 `dockerd` 均通过 Linux `pidfd` 监听；进程退出时会立即触发该 Pod 的维护流程，无需等待下一次定时轮询。
- **Watchdog 自愈**：当工作负载存活而 `dockerd` 意外退出时，只要 `watchdogWindow` 窗口内重启次数未达到 `watchdogMaxRestarts`，便立即触发重启（trigger `watchdog`）；否则标记为 `failed` 并在 `lastError` 记录崩溃循环原因。
- **空闲停止（Idle Stop）**：当距离上次代理请求已超过生效空闲超时、当前无在途请求且 `GET /containers/json?limit=1`（运行中容器）为空时，重置代理状态、优雅终止 `dockerd`（5 秒宽限期）、移除 `daemon.sock`、关闭空闲上游连接并将 Pod 切回 `idle`。容器内 `docker.sock` 保持监听，下一次请求到来时自动唤醒。
- **Cgroup 跟踪**：维护流程会在 Pod 原地资源调整（In-Place Resize）后重新同步 Pod 级限额（`memory.max`、`cpu.max`、`pids.max`），聚合 Pod cgroup 下所有受管容器的限额。
- **销毁清理（Teardown）**：在 `StopPodSandbox`/`RemovePodSandbox`（或最后一个附加容器退出）时，关闭监听、终止 `dockerd`、向 `<podCgroup>/docker` 与 `<podCgroup>/docker-daemon` 写入 `cgroup.kill`；若曾拉起过 `dockerd`，则清理其 containerd 命名空间（Tasks、Containers、Leases、Images、Snapshots、Content、Namespace）；卸载运行时目录下的暂存挂载并删除运行时目录。持久化数据目录永不执行递归删除。
- **插件重启恢复**：DaemonSet 关闭时仅优雅关闭监听，`dockerd` 继续运行。重启后从磁盘恢复持久化状态：在容器挂载命名空间内重新加固只读视图、重新监听 guest Socket、重新暂存持久化绑定挂载，并清扫孤儿状态与孤儿 containerd 命名空间（计数于 `docker_nri_orphan_cleanups_total`）。

向工作负载暴露的生命周期状态写入 `<mount>/status.json`，详见 [配置参考 — `<mount>/status.json`](configuration.md#mountstatusjson)。

## 磁盘目录布局

```
<runtime-root>/<podKey>/            (--runtime-root，tmpfs，默认 /run/docker-nri)
  guest/                            首个附加容器：docker.sock、status.json、quota.json
  guest-<name>/                     其余附加容器
  private/
    daemon.sock                     dockerd API Socket（仅代理上游访问）
    state.json                      易变 Pod 运行状态（0600）
    policy.json                     准不可变 Pod 策略（0600）
    dockerd.log, dockerd.log.1      按 logging.dockerdLogMaxBytes / dockerdLogTailBytes 轮转
    binds/<attachment>/<key>        暂存绑定挂载，按附加容器隔离目录
    shm                             工作负载 /dev/shm 的克隆
    exec/, etc-ovl                  运行时临时目录及 dockerd 的 /etc overlay
<data-root>/<podKey>/               (--data-root，默认 /var/lib/docker-nri) dockerd data-root
```

### `state.json` 与 `policy.json` 拆分

`state.json` 仅保存 Pod 生命周期内的易变字段（`dockerdPid`、`dockerdStartTicks`、`epoch`、`neverSpawned` 以及各附加容器的工作负载 PID/启动时间戳、UID/GID、binds 子目录和空闲超时配置）。`policy.json` 保存 `docker-nri-runc` 每次执行 OCI 操作时加载的 Pod 策略（身份标识、cgroup、设备、Capability 边界、禁止绑定挂载前缀等）。`state.json` 在状态变更时原子重写，`policy.json` 仅在 SHA-256 变化时原子重写。系统仍向后兼容读取 v0.3 将策略内嵌在 `state.json` 中的旧格式。

### 按附加容器隔离的 Binds 目录

每个附加容器拥有独立的 `binds/<BindsSubdir>`（清理后的容器名，冲突时追加数字后缀）并持久化于 `state.json`，确保插件重启后路径稳定。通过某个容器 Socket 发起的绑定挂载仅在该容器的挂载命名空间内解析并暂存至其专属目录，不同用户或不同挂载视图的附加容器之间绝不共享暂存源。

## Bind Staging 引擎

容器内发起的 Docker 绑定挂载源路径是工作负载容器视角下的路径，而非宿主机路径。对于每个绑定挂载（`HostConfig.Binds` 以及类型为 `bind` 的 `Mounts`），代理会暂存该源路径并将请求改写为指向暂存挂载点：

1. 由 2 个常驻工作线程组成的线程池（各自锁定 OS 线程并 `unshare(CLONE_FS)`）在通过固定的 `/proc/<pid>` 目录句柄核验启动时间戳后，`setns` 进入工作负载容器的挂载命名空间。
2. 使用 `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` 打开目标路径；若目录不存在且容器为非 root 用户，则在 `setfsuid`/`setfsgid` 降权上下文下调用 `mkdirat` 创建目录。
3. 对打开的 inode 执行 `fstatfs` 校验文件系统魔数，拒绝内核伪文件系统（`proc`、`sysfs`、`devpts`、`cgroup`、`cgroup2`、`debugfs`、`tracefs`、`securityfs`、`bpf`、`pstore`、`efivarfs`、`nsfs`）。
4. 使用 `open_tree(OPEN_TREE_CLONE)` 克隆分离挂载（除容器根 `/` 与 `/run` 外均为递归克隆），随后恢复工作线程的原始挂载命名空间、工作目录与文件系统凭据；若恢复失败则淘汰并替换该工作线程。
5. 校验解析后的路径不得命中禁止前缀（内置内核/密钥路径、`policy.forbiddenBindPrefixes`、所有附加容器的 `mount` 与 `data-mount`），检查子挂载不得包含禁止文件系统类型或受保护前缀，并拒绝宿主机侧敏感位置（`/opt/docker-nri`、`/var/lib/docker-nri`、运行时根目录）。
6. 通过 `move_mount` 将克隆挂载附加到 `binds/<attachment>/<key>`。

挂载点判定优先使用 `statx`（`STATX_ATTR_MOUNT_ROOT`，再比对父目录挂载 ID），不支持时回退至 `mountinfo`。暂存挂载在内存中维护引用计数并在容器移除后自动回收，活跃数量统计于 `docker_nri_staged_binds`。

## PID 回绕防护

`docker-nri` 操作的每一个 PID 均绑定其 `/proc/<pid>/stat` 启动时间（时钟滴答数）：

- 每个附加容器均保存工作负载 PID 与启动时间戳；`--spawn-daemon`、`docker-nri-runc` 与暂存工作线程在访问 `/proc/<pid>/ns/*` 或 `/proc/<pid>/root` 前会重新核验，不匹配即 Fail-Closed 拒绝。
- `dockerdPid` 与 `dockerdStartTicks` 成对存储；存活检查会将启动时间戳不匹配或处于僵尸态的 PID 判定为已死亡。
- 终止进程优先使用 `pidfd_send_signal` 配合 `poll`（仅在不支持 pidfd 的内核上回退至 `kill(2)`），确保 pidfd 打开后信号绝不会误发给复用后的新进程。

## 稀疏维护循环

维护循环（按 `lifecycle.maintenanceInterval` 定时运行，并由 `pidfd` 事件即时唤醒）仅遍历**活跃** Pod 条目索引（拥有运行中、启动中或停止中 `dockerd` 的 Pod），而非全量扫描所有已知 Pod；休眠条目会被移出该索引。每次遍历依次执行 `dockerd.log` 轮转、Watchdog 检查、cgroup 限额重同步与空闲超时判定。

## 健康监听与指标监听分离

健康检查监听（默认 `:9091`）与 Prometheus 指标监听（Helm 默认 `0.0.0.0:9090`）默认分离，详细端口、路径与指标说明请参阅 [可观测性与监控](observability.md#健康检查与指标监听端口)。
