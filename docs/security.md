# 安全模型

`docker-nri` 在无需授予工作负载特权的前提下，为运行在 Pod Security Admission `baseline` 约束下（`hostUsers: true`、无 `CAP_SYS_ADMIN`、`RuntimeDefault` seccomp、无 `hostPath`）的 Pod 提供独立 Docker Engine。本文档明确信任边界、防护目标及每道边界对应的强制执行机制。组件实现细节请参阅 [系统架构](architecture.md)。

## 威胁模型

**攻击者**：运行在纳管工作负载容器内的任意代码，拥有该容器的凭据（可能是容器内 root，但受限于 Pod baseline Capabilities），可完全访问其容器内 `docker.sock`，从而发送任意 Docker Engine API 请求并运行任意内部容器与镜像构建。

**保护资产**：

- 宿主机节点：宿主机文件系统、宿主机命名空间、内核攻击面、宿主机设备及其他 Pod。
- `docker-nri` 自身及其状态目录（`/opt/docker-nri`、`/var/lib/docker-nri`、`/run/docker-nri`）。
- 集群凭据（ServiceAccount Token、kubelet 密钥）。
- Pod 自身 cgroup 与存储配额之外的节点资源。

**安全目标**：内部容器不得获得高于外层工作负载容器已有的权限——Capabilities 不得超出外层容器，命名空间与 cgroup 严格限定在 Pod 自身范围内，仅能访问已分配给该 Pod 的设备，且仅能访问外层工作负载本身即可触及的文件。

**非保护范围（Out of Scope）**：

- 可从普通 `baseline` 容器直接触发的 Linux 内核漏洞（内部容器的内核攻击面不大于外层工作负载）。
- 节点、containerd、kubelet 或集群管理员配置（`config.json`）本身已被攻陷的场景。
- **同一 Pod 内**多个容器之间的隔离：同一 Pod 的所有附加容器共享同一个 `dockerd`，彼此可见各自创建的内部容器。
- 针对 Pod 自身的拒绝服务攻击（攻击者本就可以耗尽其自身 Pod 的配额资源）。
- 临时模式下共享宿主机 containerd 内容存储中已拉取镜像在 containerd 命名空间隔离之外的机密性。

## 可信计算基（TCB）

| 组件 | 权限级别 | 信任原因 |
| --- | --- | --- |
| `docker-nri` DaemonSet 进程 | 特权容器、`hostPID`、只读根文件系统、不挂载 ServiceAccount Token | 负责解析 Pod 注解、准入决策、写入策略、暂存绑定挂载以及代理全部 API 请求。 |
| `docker-nri --spawn-daemon` | 宿主机 root，短生命周期 | 加入 Pod 命名空间与 cgroup，并依据持久化策略构造 `dockerd` 运行环境。 |
| `docker-nri --mirror-proxy` | 受限于硬化只读挂载命名空间、Pod 网络命名空间及 `<podCgroup>/docker-daemon` | 仅在配置 map 形态 `daemon.registryMirrors` 时随 `dockerd` 伴生运行（`Pdeathsig=SIGTERM` + `pidfd` 退出同步）；经匿名管道接收内存态临时 CA 私钥与随机 `Proxy-Authorization` Token，零落盘凭据，仅对白名单上游域名签发叶子证书，非代理主机纯 TCP 透传，私有拉取与推送直连上游。 |
| Per-Pod `dockerd` | 宿主机 root，受限于 Pod 网络/UTS 命名空间、私有挂载命名空间及 `<podCgroup>/docker-daemon` | 永不直接暴露给工作负载，仅监听只能经由代理访问的私有 `daemon.sock`。 |
| `docker-nri-runc` | 宿主机 root | 最终强制执行点：无论 `dockerd` 生成何种配置，所有 OCI Bundle 在到达 `runc` 前均会依据 `policy.json` 重写净化。 |
| `runc-real`、`docker-nri-reaper` | 宿主机 root（reaper 自限沙箱） | 执行经过净化的 OCI Bundle。 |
| containerd、Linux 内核 | — | 底层容器运行时与操作系统内核。 |

非可信侧包括工作负载可触及的一切输入：容器内 `docker.sock` 请求流、容器内的绑定挂载源路径、容器可修改的文件（含符号链接及其可见挂载点），以及镜像与 Dockerfile 内容。

Proxy 是**第一道**防线；`docker-nri-runc` 会独立复核策略，因此即便存在绕过 Proxy 的请求，或 Proxy 不可见的 `dockerd`/BuildKit 内部路径（例如 `docker build` 中的 `RUN` 步骤），依然会受到严格净化。`docker-nri-runc` 严格遵循 Fail-Closed：策略缺失或不匹配时立即中止 `create`、`run`、`exec` 与 `update`。

## 纵深防御矩阵

| 威胁类型 | Proxy（容器内 `docker.sock`） | `docker-nri-runc`（OCI Bundle） | 其他防线 |
| --- | --- | --- | --- |
| 特权容器 / 特权 exec | 创建容器强制 `Privileged=false`；exec 剥离 `Privileged`（审计记录为 `privileged_exec_dropped`） | Capabilities 裁剪至 9 项 baseline 集合叠加 `policy.extraAllowedCapabilities`，再与工作负载 `CapBnd` 取交集；强制 `noNewPrivileges` | — |
| Seccomp / AppArmor 绕过 | 移除 `SecurityOpt` | 未指定或全放行时应用默认 seccomp 配置，拒绝 `mount`、`setns`、`unshare`、`bpf`、`ptrace`、`keyctl`、`io_uring`、`kexec`、模块加载、创建命名空间的 `clone`/`clone3` 标志、`open_tree`、`move_mount` 等；清除 AppArmor `unconfined` | — |
| 宿主机命名空间逃逸（`--net/--pid/--ipc/--uts=host`） | 当 `policy.allowHostNetwork=false` 时拒绝 `--net=host`；仅在 `policy.allowHostPID=true` 时允许 `--pid=host` | 将 host 或未指定命名空间重定向至工作负载自身的 `/proc/<pid>/ns/*`（不允许时创建新命名空间）；剥离 UserNS；始终创建新的 MountNS 与 CgroupNS；`container:` 引用限定在同一 Pod cgroup 内 | `dockerd` 自身运行在 Pod 网络/UTS 命名空间内 |
| 通过绑定挂载访问宿主机文件系统 | 在工作负载挂载命名空间内以 `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_MAGICLINKS)` 解析挂载源，经 `open_tree` 克隆，拒绝禁止的文件系统/前缀/子挂载（见 [系统架构 — Bind Staging 引擎](architecture.md#bind-staging-引擎)） | 仅允许来自该 Pod binds 目录、Pod `/dev/shm` 克隆、`data-root`、containerd 快照、驱动源或 LXCFS 的绑定源；重定向宿主机 `/dev/shm` | `/opt/docker-nri`、`/var/lib/docker-nri` 与运行时根目录永不可暂存 |
| 内核接口滥用（`/proc`、`/sys`、cgroupfs） | 移除请求中的 `MaskedPaths`/`ReadonlyPaths`；禁止绑定 `/proc`、`/sys`、`/dev` | 合并强制屏蔽路径与只读路径；`sysfs`/`cgroup` 强制只读；`tmpfs` 强制 `nosuid,nodev` 且禁止挂载在 `/proc`、`/sys` 与 guest 挂载点 | — |
| 设备越权访问 | 设备与 `--gpus` 仅从已分配给 Pod 的设备及 `policy.allowedHostDevices` 展开；拒绝非空 `DeviceCgroupRules` | 仅放行同一集合内的字符设备；设备 cgroup 默认拒绝 | — |
| Sysctls 滥用 | 仅允许 `net.ipv4.*`/`net.ipv6.*`，且不得与 host 或共享网络命名空间并用 | 仅在新网络命名空间中允许 `net.*` | — |
| 逃逸 Pod cgroup / 资源限额 | 移除 `CgroupParent`、`Cgroup`、`OomKillDisable` 及内核内存字段；钳制 `ShmSize`、`OomScoreAdj`、`Ulimits` | `cgroupsPath` 锁定至 `<podCgroup>/docker/<id>`；内存、CPU 与 pids 钳制在 Pod 限额内；OOM 分数与 rlimits 钳制在工作负载范围内 | `dockerd` 运行于 `<podCgroup>/docker-daemon`；销毁时执行 `cgroup.kill` |
| 插件、Swarm、Secrets/Configs | `/plugins`、`/swarm`、`/nodes`、`/services`、`/secrets`、`/configs` 直接返回 `403` | — | — |
| 卷驱动 / 日志驱动滥用 | 拒绝非 `local` 卷驱动及选项；日志驱动仅限 `json-file`、`local`、`none` 且参数受限 | — | — |
| 非受控镜像仓库 | 在拉取、创建与构建时校验 `policy.allowedRegistries` / `blockedRegistries`；配置仓库策略时拒绝远程构建上下文 | — | `--mirror-proxy` 在 OCI 令牌与拉取路径上按原始逻辑仓库名复核白/黑名单 |
| 同 Pod 探测或滥用镜像代理 | — | — | `--mirror-proxy` 强制恒定时间 `Proxy-Authorization` 校验（无令牌返回 `407`），面向内嵌 BuildKit 提供的回环令牌端点路径嵌入仅经已认证 TLS 隧道下发的 256-bit 随机 capability secret（恒定时间比对，不匹配返回 `407`）；所有出向连接均在工作负载 Pod NetNS 内发起（100% 受租户 `NetworkPolicy` 约束）；临时 CA 嵌入关键 RFC 5280 X.509 Name Constraints（`PermittedDNSDomainsCritical=true` 严格限定为 `daemon.registryMirrors` 白名单上游域名，且在无 IP 镜像目标时排除全部 IPv4/IPv6 地址段），仅写入 `dockerd` 私有 `/etc` overlay 并通过 `SSL_CERT_FILE` 仅向 `dockerd` 自身生效，绝不影响工作负载容器或宿主机全局信任库；禁止镜像目标自环/回环/链式映射；跨域 Blob 重定向自动剥离 `Authorization` 头 |
| 存储耗尽 | 临时模式超限时对受控写接口返回 `507`（见 [配置参考 — 存储配额强制执行](configuration.md#存储配额强制执行)）；`policy.maxContainersPerPod` 返回 `429` | — | 持久化模式由 PVC 限制容量；内置 BuildKit GC |
| PID 回绕 / 陈旧身份 | — | 使用 `/proc/<pid>` 前重新核验工作负载 PID 与启动时间戳 | 对 `dockerd` 与工作负载均实施启动时间戳校验与 `pidfd` 发信号（见 [系统架构 — PID 回绕防护](architecture.md#pid-回绕防护)） |
| 节点密钥泄露给 `dockerd` | — | — | `dockerd` 仅获得白名单环境变量与 `/etc` overlay；`exec` 前关闭继承的文件描述符；DaemonSet 不挂载 ServiceAccount Token；ServiceAccount 路径禁止绑定挂载 |
| 篡改容器内工具链 | — | — | `<mount>/bin`、`cli-plugins`、`cgroup`、`storage` 均为只读并在恢复时重新加固；guest 目录带 `nosuid,nodev,noexec` |
| Reaper 成为攻击面 | — | — | Reaper 切换至空只读根目录、丢弃所有 Capabilities、设置 `no_new_privs` 与 `non-dumpable` |

## 审计

启用 `audit.enabled` 后，以下事件会以结构化日志形式记录（包含 `audit=true` 字段）：准入决策、策略拒绝、存储配额拒绝、容器创建/exec、镜像拉取/构建、卷创建，以及守护进程拉起/Watchdog/空闲停止事件。所有拒绝事件同时累计在 `docker_nri_policy_denials_total{reason}` 与 `docker_nri_quota_rejections_total` 指标中。
