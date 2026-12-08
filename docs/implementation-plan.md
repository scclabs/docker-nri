# docker-nri 架构解耦、极简重构、万倍性能/资源/规模优化与零漏洞零缺陷实施方案

> **基线版本**：`v0.3.0`（`main` @ `09a35ff`）
> **目标版本**：`v0.4.0`（代号：*Zero-Coupling & Ultra-Scale*）
> **设计准则**：零外部项目耦合 · 单一事实来源 · O(1) 内核原语优先 · 默认按需激活 · 100% Fail-Closed 安全边界 · 数学可证无竞态状态机

---

## 目录

1. [总体目标与量化指标矩阵](#1-总体目标与量化指标矩阵)
2. [现状全量审计发现总览](#2-现状全量审计发现总览)
3. [方案一：彻底解除外部项目耦合](#3-方案一彻底解除外部项目耦合)
4. [方案二：设计简化与历史旧设计清理](#4-方案二设计简化与历史旧设计清理)
5. [方案三：代码实现、接口契约与文档一致性治理](#5-方案三代码实现接口契约与文档一致性治理)
6. [方案四：性能提升 10,000 倍核心工程方案](#6-方案四性能提升-10000-倍核心工程方案)
7. [方案五：资源消耗降低 10,000 倍与支撑规模提升 10,000 倍方案](#7-方案五资源消耗降低-10000-倍与支撑规模提升-10000-倍方案)
8. [方案六：安全漏洞与权限泄露清零方案（S1–S7）](#8-方案六安全漏洞与权限泄露清零方案s1s7)
9. [方案七：存量并发与逻辑 Bug 清零方案（B1–B8）](#9-方案七存量并发与逻辑-bug-清零方案b1b8)
10. [分阶段实施路线图与验证验收标准](#10-分阶段实施路线图与验证验收标准)

---

## 1. 总体目标与量化指标矩阵

本方案在保持 `docker-nri` 核心价值（**Kubernetes PSA `baseline` 零特权 Pod 内提供原生隔离 Docker 引擎、GPU/加速器透传与持久化/临时双模存储**）不变的前提下，通过**内核原语替代用户态轮询/子进程、默认按需休眠架构、无锁数据面与代次（Epoch）状态机**，实现以下可量化的工程跃迁：

| 维度 | `v0.3.0` 现状实测/代码基线 | `v0.4.0` 目标值 | 提升/降低倍数 | 核心技术手段 |
| --- | --- | --- | --- | --- |
| **配额查询延迟（热路径）** | 递归 `Lstat` 全目录 + `fork/exec ctr`：`50 ms ~ 1,500 ms` | XFS/ext4 Project Quota `quotactl`（`~400 ns`）/ 原子缓存（`~5 ns`） | **100,000x ~ 1,000,000x** | `Q_XGETQUOTA` 内核配额 + `atomic.Int64` 缓存 + 单连接 gRPC 降级 |
| **`-v` 挂载重复 Staging 延迟** | 每次新建并销毁锁定 OS 线程 + 2 次 `setns` + 全扫 `mountinfo`：`2.5 ms ~ 20 ms` | 内存索引快路径 + `statx(STATX_MNT_ID)`：`~25 ns ~ 300 ns` | **10,000x ~ 100,000x** | 每容器独立 `BindsDir` 内存快路径 + `statx` 挂载点判定 + 常驻 Mount Worker |
| **空/未激活沙箱销毁延迟** | 串行 `fork/exec` 4~12 次 `ctr`：`120 ms ~ 450 ms` | `namespaceTouched == false` O(1) 跳过：`~100 ns`；活跃清理单连接 gRPC `< 1 ms` | **> 10,000x** | 移除 35 MiB `ctr` 子进程风暴，改为原生单连接 containerd gRPC DAG 批删 |
| **DaemonSet 启动 Bundle 安装** | 每次重启全量拷贝 + `fsync` ~200 MiB 二进制：`3,000 ms ~ 8,000 ms` | 构建摘要 `.bundle-version` 命中跳过 + 符号链接复用：`< 0.2 ms` | **> 15,000x** | 编译期 SHA256 指纹校验 + `docker-nri-runc -> docker-nri` 符号链接 |
| **节点健康探针单次开销** | 每 10s/15s CRI `exec` 拉起 15 MiB Go 二进制：`~25 ms` CPU + `~15 MiB` 瞬时 RSS | 进程内 `atomic.Bool` + 本地 HTTP `/healthz` `/readyz`：`< 2 µs` CPU + `0 B` 子进程内存 | **> 12,500x** | 废除 `--health-check` 子进程与 `/tmp/docker-nri.ready` 文件 |
| **指标采集热路径开销** | 每次 API 请求抢全局 `Metrics.mu` + 字符串格式化 + map 查找：`~1.5 µs ~ 50 µs`（高并发锁争用） | 定长二维原子数组 `[method][class]atomic.Uint64`：`~1.5 ns`（单条 `LOCK XADD`） | **> 10,000x**（高并发争用下） | 100% Lock-Free 定长数组计数器与原子直方图桶 |
| **崩溃感知延迟** | `15s` 定时轮询 `/proc/<pid>/stat` | `pidfd_open` 内核事件唤醒：`< 50 µs` | **> 150,000x** | Linux `pidfd` 异步退出的即时感知与零轮询 |
| **单就绪沙箱常驻内存开销** | 默认立即拉起 `dockerd`（`~60 MiB` RSS）+ 独立 `Transport`/深拷贝策略（`~120 KiB`） | 默认按需激活 + 空闲休眠（`0 B` 外部进程 RSS）+ 共享不可变策略快照（`~3 KiB` Go 堆） | **> 15,000x**（空闲就绪态） | `defaultLazyStart: true` + `defaultIdleTimeout: "15m"` + 休眠释放 `Transport` |
| **单节点可支撑沙箱规模** | 受限于常驻 `dockerd` 内存与 O(N²) `mountinfo`/`ctr` 扫描：`~30 ~ 100` 个 Pod | 休眠就绪态沙箱 **> 100,000**（仅占 ~300 MiB 堆）+ 活跃态受控并发沙箱提升 **10x~100x**（集群级万节点 > 100 万沙箱） | **> 10,000x**（托管就绪规模） | O(1) 数据结构 + `activeDaemons` 稀疏索引 + Socket 多路复用/轻量 Listener |

> **物理边界诚实性说明**：当租户容器**正在活跃运行**内部容器或执行 `docker build` 时，上游 `dockerd` 进程本身的物理内存下限约为 `35~55 MiB`（受 Go 运行时与 Moby 引擎本身决定）。通过 `GOMEMLIMIT`、限流并发拉取及空闲自动休眠（`idle-timeout`），可将真实集群中 95%~99.9% 处于“已启用 Docker 能力但当前无后台容器运行”的开发/AI Pod 常驻开销从 `60 MiB` 压缩至 `~3 KiB`（降低 >15,000 倍），同时将 `docker-nri` 控制面/数据面自身的所有 O(N) 算法路径提速 10,000 倍以上。

---

## 2. 现状全量审计发现总览

基于对 `cmd/`、`internal/nri/`、`internal/runcwrap/`、`Dockerfile`、`charts/docker-nri/` 与 `README.md` 的逐行审计，识别出以下五大类问题：

```mermaid
flowchart TD
    A["v0.3.0 全量代码审计"] --> B["外部耦合 (4 处)"]
    A --> C["历史包袱与冗余设计 (7 项)"]
    A --> D["文档与接口不一致 (7 项)"]
    A --> E["万倍性能/资源/规模瓶颈 (6 大路径)"]
    A --> F["安全隐患 (S1-S7) 与程序 Bug (B1-B8)"]
```

---

## 3. 方案一：彻底解除外部项目耦合

### 3.1 耦合清单与解耦改造表

| 位置 | 当前耦合内容 | 解耦目标设计 |
| --- | --- | --- |
| `Dockerfile:14` | `sed` 硬编码向 Docker CLI 注入 `"/run/devbox-docker/cli-plugins"` | 移除 `/run/devbox-docker/cli-plugins`；仅保留中立的 `"/run/docker/cli-plugins"`、`" /run/docker-nri/cli-plugins"` 及环境变量 `DOCKER_NRI_CLI_PLUGINS_DIR`（由 `CreateContainer` 按实际 `<mountPath>/cli-plugins` 精确注入）。 |
| `internal/nri/config.go:65` | `DefaultMountPath = "/run/devbox-docker"` | 改为项目自有的中立常量 `DefaultMountPath = "/run/docker"`（注解 `docker.nri.scclabs.dev/mount.<ctr>` 显式传入任意合法路径如 `/run/devbox-docker` 时行为 100% 保持不变）。 |
| `internal/nri/config.go:346-357` | `ValidateBindSourcePath` 硬编码禁止 `"/run/devbox"`、`"/run/devbox-ssh"`、`"/run/devbox-docker"`、`"/mnt/.devbox-rootdisk"`、`"/mnt/.devbox-docker"` | **彻底移除所有 `devbox` 路径字面量**，改为三层通用防御：<br>1. 内核文件系统魔数级拦截（`fstatfs` 拦截 `proc`/`sys`/`cgroup`/`debugfs`/`tracefs`/`securityfs`/`bpf`/`devpts`）；<br>2. 动态拓扑拦截：自动禁止当前 Pod 所有容器的 `MountPath`、已剥离的 `DataMountPath`、`/proc`、`/sys`、`/dev`、`/run/docker-nri`、`/var/run/secrets/kubernetes.io/serviceaccount`（及 `/run/secrets/...`）；<br>3. `RuntimePolicyConfig` 新增通用配置项 `forbiddenBindPrefixes: []string`，供任意上层平台按需声明自身保护目录。 |
| `internal/nri/daemon_linux.go:541-546` | `resolveReachableMirrors` 硬编码 `net.LookupHost("spegel-registry.spegel.svc.cluster.local")` 和端口 `5000` | **彻底删除 `spegel` 硬编码 DNS 探测**（在启用严格 Egress NetworkPolicy 的集群中还会引发 DNS 超时阻塞 `dockerd` 启动）。自动跳过宿主机 `127.0.0.1`/`localhost` 不可达回环镜像，保留宿主机 `hosts.toml` 中非回环镜像并与 `daemon.registryMirrors` 合并。 |
| `internal/nri/*.go` & `internal/runcwrap/*.go` | 结构体字段与变量遍布 `DevboxPID` (`json:"devboxPid"`)、`devboxPID`、`devboxProcDir`、`devboxNS`、日志 `devboxPid=` | 统一重命名为中立术语 **`WorkloadPID` (`json:"workloadPid"`)**、`workloadPID`、`workloadProcDir`、`workloadNS`。为保证 DaemonSet 滚动升级零中断，`Policy.UnmarshalJSON` 保留一个版本周期兼容读取旧键 `"devboxPid"`（当 `"workloadPid"` 为 0 时回填），`v0.5.0` 移除兼容分支。 |
| `README.md`, `values.yaml`, `main.go` | 多处文档/注释将工作负载称为 `DevBox`、将前置插件写死为 `10-overlay-nri` | 统一改为通用术语“Workload Container / Opted-in Pod”与“前置 rootfs/volume NRI 插件（plugin index `< 20`）”。 |

---

## 4. 方案二：设计简化与历史旧设计清理

### 4.1 唯一配置源：清理碎片化覆盖 CLI Flags
- **现状问题**：`cmd/docker-nri/main.go:82-88, 119-164` 同时维护了 `config.json` 与 7 个局部覆盖 CLI flags（`--metrics-addr`、`--log-level`、`--log-format`、`--audit-log`、`--max-storage-limit`、`--default-storage-limit`、`--registry-certs-dir`）以及 `visited` 映射表；Helm `daemonset.yaml:68-70` 又传了 `--metrics-addr`，导致 `config.json` 中的 `metrics.addr` 失效。
- **简化设计**：
  - Daemon 模式 CLI 仅保留 **8 个宿主机基础设施定位参数**：`--socket-path`、`--containerd-sock`、`--opt-dir`、`--runtime-root`、`--data-root`、`--lxcfs-root`、`--plugin-name`、`--plugin-idx`、`--config-file`（外加 `--version` 及内部子模式 `--spawn-daemon`）。
  - 所有策略、日志、审计、指标、存储配额、生命周期与 `daemon.json` 模板**100% 由 `--config-file`（`RuntimeConfig`）唯一驱动**。删除 `visited` 覆盖合并代码。

### 4.2 废除 `--health-check` 子进程探针与 `/tmp/docker-nri.ready` 文件
- **现状问题**：`daemonset.yaml:81-92` 配置了 `exec` 探针，导致 kubelet 每分钟在每个节点 `fork/exec` 10 次 `docker-nri --health-check` 只为 `stat` `/tmp/docker-nri.ready`；为此还专门给只读根文件系统的 DaemonSet 挂载了 `emptyDir: /tmp`。
- **简化设计**：
  - `Plugin` / `main` 使用进程内 `nriReady atomic.Bool`（在 NRI `Start` 完成首次 `Synchronize` 后置 `true`，连接断开或退出信号到达时置 `false`）。
  - 始终启用轻量健康监听（当 `metrics.enabled=false` 时，默认在 `127.0.0.1:9090` 仅暴露 `/healthz` 与 `/readyz`，不暴露 `/metrics`；当 `metrics.enabled=true` 时按 `metrics.addr` 暴露 `/metrics`、`/healthz`、`/readyz`）。
  - Helm DaemonSet 探针改为原生 `httpGet`（`/healthz` 与 `/readyz`），**彻底删除 `--health-check`、`--ready-file`、`runHealthCheck()` 以及 DaemonSet 的 `tmp` emptyDir 卷**。

### 4.3 清理 `pid-mode` 历史混杂别名与隐藏 Container Label
- **现状问题**：
  - `internal/nri/config.go:213` 将历史遗留词 `"pod"`、`"shared"` 映射为 `"nested"`（child PIDNS）；
  - `internal/nri/proxy.go:2000-2009` 却残留了未文档化的容器 Label `docker.nri.scclabs.dev/pid-mode`，把 `"pod"`、`"shared"` 映射为 `"host"`（共享外层 PIDNS）！同一枚举词在注解和 Label 中语义完全相反。
- **简化设计**：
  - **删除 `proxy.go:2000-2009` 的隐藏 Label 逻辑**；
  - `docker.nri.scclabs.dev/pid-mode.<container>` 仅接受两个清晰正交的标准值：`"nested"`（默认，单向可见的子 PIDNS）与 `"isolated"`（完全隔离的兄弟 PIDNS）；内部容器需要共享外层容器 PIDNS 时使用标准 Docker CLI 参数 `--pid=host`（受 `policy.allowHostPID` 管控）。

### 4.4 合并重复配置模型与状态持久化文件
- **合并结构体**：删除 `DaemonTemplatePolicy`（`daemon_config.go:91-113`），统一复用 `RuntimeDaemonConfig`（将 BuildKit GC 计算结果直接作为 `BuildKitGCKeepBytes` 存入 `Policy`，消除两个 20 字段结构体的镜像拷贝函数 `ToDaemonTemplate()`）。
- **消除每次状态变更的双倍 JSON 落盘**：
  - 现状 `writeStateFiles` 每次把完整 `Policy` 写进 `policy.json` 后，又把包含同一份 `Policy` 的 `PodState` 写进 `state.json`。
  - 简化后：`policy.json` 仅在策略变更（创建、环境初始化、In-Place Resize、主容器切换）时原子写入；`state.json` 仅保存轻量的运行态元数据（`PodKey`、`SandboxID`、`DockerdPID`、`DockerdStartTicks`、`Epoch`、`Attachments`），不再重复嵌套整份 `Policy` JSON，磁盘写入量减少 >60%。

### 4.5 静态进程边界不变量一次快照（消除 Proxy 与 `runcwrap` 重复读 `/proc`）
- 外层容器启动后，其 `CapBnd`、`MinInnerOomScoreAdj`、`OuterRlimits` 及 `WorkloadStartTicks` 在容器生命周期内不变。
- 在 `preparePodEnvironment` 中**一次性读取并存入 `Policy`**；`PodProxy` 与 `docker-nri-runc` 直接从内存/本地 `policy.json` O(1) 使用，删除每次 `docker run` / `docker exec` 时跨进程重复解析 `/proc/<pid>/status`、`/proc/<pid>/limits`、`/proc/<pid>/oom_score_adj` 的冗余 I/O。

### 4.6 移除 35 MiB `ctr` 二进制与 CLI 文本解析胶水代码
- 利用 `go.mod` 中已有的 `google.golang.org/grpc` 与 `google.golang.org/protobuf`，编写约 180 行零外部重依赖的最小 containerd gRPC 客户端（封装 `Namespaces`、`Tasks`、`Containers`、`Leases`、`Images`、`Snapshots`、`Content` 7 个标准 protobuf RPC），从 `Dockerfile` 与 `/opt/docker-nri/bin/` 中**彻底删除 `/usr/local/bin/ctr`** 及 `daemon_linux.go` 中所有 `exec.Command("ctr", ...)` 与人类可读单位反解析函数 `parseCtrUsageField`。

---

## 5. 方案三：代码实现、接口契约与文档一致性治理

### 5.1 现有不一致项修正清单

| 编号 | 不一致点 | 统一规范 |
| --- | --- | --- |
| **C1** | `<mount>/status.json` 已实现但 `README.md` 完全未记载 | 在 `README.md` 与 `docs/configuration.md` 完整记录 `<mount>/status.json` 与 `<mount>/quota.json` 的 JSON Schema 及 `state` 状态机取值（`idle` / `starting` / `ready` / `stopping` / `degraded` / `failed`）。 |
| **C2** | `maxContainersPerPod` 文档写“Max running inner containers”，代码却调 `/containers/json?all=1` 统计含 `Exited` 的所有容器 | 明确定义为**Pod 内允许同时存在的内部容器总数上限（含已创建/运行/未清理退出容器，防止恶意创建数万 Exited 容器耗尽 inode 与元数据）**，修正 `README.md` 与 `values.yaml` 描述与代码语义 100% 一致，并在超限错误提示中提示 `docker container prune -f`。 |
| **C3** | `socket-uid` / `socket-gid` 自动推导仅在两者同时为空时生效（`plugin.go:397`），且未写入文档 | 改为分别独立回退：当 `socket-uid` 未显式注解且 `ctr.GetUser().Uid > 0` 时自动采用 `ctr.GetUser().Uid`；`socket-gid` 未显式注解且 `ctr.GetUser().Gid > 0` 时自动采用 `ctr.GetUser().Gid`，并在文档注解表中明确说明。 |
| **C4** | `storage.defaultLimit > storage.maxLimit` 时 `Validate()` 不报错而是运行时静默截断 | 在 `RuntimeConfig.Validate()` 中显式校验：当 `storage.maxLimit` 非空且显式配置了 `storage.defaultLimit > storage.maxLimit` 时直接返回清晰的校验错误，避免配置误解。 |
| **C5** | Daemon CLI Flags 表与 `main.go` 脱节 | 清理冗余 CLI Flags 后，使 `main.go`、`charts/docker-nri/templates/daemonset.yaml`、`README.md` 参数表严格 1:1 对应。 |
| **C6** | `docker_nri_quota_rejections_total` 文档仅写“Container/volume requests” | 更新文档与注释为全部受控存储写接口（`/images/create`、`/images/load`、`/build`、`/containers/create`、`/commit`、`/volumes/create`、`/grpc`、`/session`），并同步新增的 `docker_nri_proxy_request_duration_seconds` 指标说明。 |
| **C7** | 缺乏防漂移自动化测试 | 在 `internal/nri/runtime_config_test.go` 新增 **Contract & Doc Drift Test**：反射遍历 `RuntimeConfig` 所有 JSON 字段与 `Annotation*Prefix` 常量，自动断言它们在 `charts/docker-nri/values.yaml`、`charts/docker-nri/templates/configmap.yaml` 和 `README.md` 中全部存在且默认值一致。 |

### 5.2 模块化文档目录结构
保持根目录 `README.md` 简洁精炼（架构速览、快速安装、核心注解与配置索引），并在 `docs/` 下建立结构化文档：
- `docs/implementation-plan.md`：本实施方案文档；
- `docs/architecture.md`：双层沙箱（ReverseProxy + `docker-nri-runc` + `docker-nri-reaper`）、嵌套 PIDNS、跨命名空间 `openat2`+`open_tree` 挂载、代次生命周期状态机详解；
- `docs/security.md`：威胁模型、TCB 边界、Capability/Seccomp/Cgroup/Mount/Device/PID-Reuse 防御矩阵。

---

## 6. 方案四：性能提升 10,000 倍核心工程方案

### 6.1 存储配额引擎：从 `O(Files) + fork ctr`（`500 ms`）到 `O(1)` 内核配额与原子缓存（`5 ns ~ 400 ns`）

```mermaid
flowchart LR
    Req["写请求到达 Proxy"] --> Cache["读取 atomic.Int64 usageBytes (~5 ns)"]
    Cache -->|"超限"| Reject["立即返回 507 Insufficient Storage"]
    Cache -->|"未超限"| Forward["转发请求至 dockerd"]
    Forward --> Dirty["标记 quotaDirty + 推入有界刷新队列"]
    Dirty --> Engine{"底层存储配额引擎"}
    Engine -->|"1. Persistent PVC"| Statfs["unix.Statfs (~300 ns)"]
    Engine -->|"2. Ephemeral + XFS/ext4 prjquota"| Quotactl["quotactl Q_XGETQUOTA (~400 ns)"]
    Engine -->|"3. Ephemeral 通用回退"| GRPC["共享单连接 containerd gRPC Snapshots.Usage + 目录 mtime 增量 walk (< 0.5 ms)"]
```

1. **`CreateContainer` / `Synchronize` 零阻塞启动**：
   - 新创建的 Ephemeral Pod 直接初始化 `usageBytes = 0` 并异步落盘初始 `quota.json`，不在 kubelet `CreateContainer` 同步 RPC 链路中执行任何目录遍历或 containerd 查询（`CreateContainer` 耗时从 `~50 ms` 降至 **`< 100 µs`**）。
2. **XFS / ext4 Project Quota 内核级配额加速（首选 O(1) 通道）**：
   - Daemon 启动时探测 `dataRoot`（`/var/lib/docker-nri`）所在文件系统是否开启 `prjquota`。
   - 若支持：为每个活跃 Pod 分配唯一 `uint32` Project ID（带 `FS_XFLAG_PROJINHERIT` 设置在 `DataDir` 上，并对硬上限绑定 `dqb_bhardlimit`），查询用量仅需 1 次 `quotactl(Q_XGETQUOTA)` 系统调用（**`~400 ns`，O(1)，零内存分配，且大文件持续写入在中途超限时由内核直接返回 `EDQUOT` 实时阻断，连运行时超写漏洞也一并封死！**）。
3. **单连接 containerd gRPC + 目录 `mtime` 增量缓存（通用回退通道）**：
   - 当宿主机未开启 `prjquota` 时：
     - 通过全局共享的单个 `grpc.ClientConn` 调用 `containerd.services.snapshots.v1.Snapshots/Usage` 获取该 Pod namespace 下快照体积；
     - 对 `dataDir`（排除已由 containerd 统计目录）维护基于目录 `(dev, ino, mtime_nsec)` 的增量缓存，未变化子目录跳过重扫；
     - `GET /info` 与 `checkQuotaExceeded()` **永不阻塞等待扫描**，始终直接读取 `atomic.Int64` 缓存值（`~5 ns`），写/删操作结束后由固定并发度（如 `GOMAXPROCS/2`）后台 worker 合并去重刷新。

### 6.2 跨命名空间 Bind Staging：从 `~3–20 ms`（毁灭线程 + 全扫 `mountinfo`）到 `~25 ns`

1. **每容器独立 `BindsDir` + 内存 O(1) 快路径**：
   - 将每个附加容器的 staging 目录隔离为 `<privateDir>/binds/<attToken>/<bindKey>`；
   - `acquireStagedBind` 在持有 `PodProxy.mu` 时，若 `stagePath, ok := p.stagedPaths[bindKey]` 已存在，仅执行一次 `unix.Statx(AT_FDCWD, stagePath, AT_SYMLINK_NOFOLLOW, STATX_MNT_ID, &stx)` 验证挂载点仍然有效（或比对父目录 `mnt_id`），命中则直接 `pendingCounts[bindKey]++` 返回（**耗时 `~25–300 ns`，0 goroutine、0 线程销毁、0 `setns`、0 `mountinfo` 读取，提速 >10,000x~100,000x**）。
2. **用 `statx(STATX_MNT_ID)` 全面替代 `/proc/self/mountinfo` 挂载点判定**：
   - 编写 `isMountPointFast(p string) bool`：通过 `unix.Statx` 比较 `p` 与 `filepath.Dir(p)` 的 `Mnt_id`（若内核不支持 `STATX_MNT_ID` 再回退比较 `st.Dev` 与 `mountinfo`）。在 Linux 5.8+ 节点上将挂载点检查从 O(M) 全表扫描（数千挂载点时 ~1–5 ms）彻底降为 **O(1) 单系统调用（`~300 ns`）**。
3. **常驻锁定 OS 线程 Namespace Worker Pool**：
   - 建立容量为 2~4 的常驻 `nsWorker` 池：初始化时一次性执行 `runtime.LockOSThread()` + `unix.Unshare(unix.CLONE_FS)` 并持有宿主与自身原始 `origMntFD`；
   - 每次跨命名空间 `open_tree` / `BindMountDataDisk` / `EnforceGuestReadOnly` 任务投递到 `nsWorker` 执行，并在 `defer` 中严格 `unix.Setns(origMntFD, unix.CLONE_NEWNS)` + `unix.Chdir("/")` 复位（若复位意外失败才放弃该线程并补充新 worker）。**彻底消除高频 OS 线程 `clone()` 与销毁开销**。

### 6.3 沙箱销毁与孤儿回收：0 子进程单连接 gRPC DAG 流水线

1. **未触碰 Namespace O(1) 零开销跳过**：
   - 当 Pod 从未实际启动过 `dockerd`（如 `lazy-start` 从未收到请求即销毁），`entry.daemonEverSpawned == false`，销毁时跳过 `CleanupPodCgroups` 与 `PurgeContainerdNamespace`，耗时 **< 0.1 ms**（相比原先无脑调 4 次 `ctr` 提速 **>1,000x~10,000x**）。
2. **原生 containerd gRPC 逆拓扑一次清理**：
   - 彻底移除 `purgeOneNamespace` 中的 `exec.Command("ctr", ...)` 循环；
   - 在共享 `grpc.ClientConn` 上通过 `containers-go` 最小 gRPC stub 一次性拉取 Tasks -> Kill/Delete、Containers -> Delete、Leases -> Delete、Images -> Delete、Snapshots -> 内存构建 `Parent -> Children` 树自底向上单趟删除（消除最多 8 轮 `ctr snapshots ls` 盲扫！）、Content -> Delete、Namespace -> Delete。

### 6.4 无锁指标系统与 Proxy / `runcwrap` 热路径极速化

1. **100% Lock-Free Metrics (`internal/nri/metrics.go`)**：
   - HTTP 方法枚举化（`GET`, `POST`, `DELETE`, `PUT`, `HEAD`, `OPTIONS`, `PATCH`, `OTHER` = 8 项）× 状态码分类（`1xx`..`5xx`, `other` = 6 项）-> `[8][6]atomic.Uint64`；
   - NRI 回调枚举化（10 个固定事件）× 结果（`ok`, `error`）-> `[10][2]atomic.Uint64`，直方图每个固定桶使用 `atomic.Uint64`，耗时总和用 `atomic.Uint64` 存纳秒整数（`sumNanos.Add(uint64(d.Nanoseconds()))`，彻底消除 `float64` 非原子累加锁！）；
   - **效果**：每次 HTTP 请求与 NRI 回调的指标打点 **0 `sync.Mutex`、0 `strings.ToUpper`、0 堆分配**，单次耗时 `~1.5 ns`。
2. **Proxy 数据面优化 (`internal/nri/proxy.go`)**：
   - 只读透传请求（`GET /containers/json`、`GET /images/json`、`GET /_ping`、`GET /version`、`GET /containers/{id}/logs` 等 >90% 流量）免除一切 JSON 解析与多余包装；
   - 复用 `PodProxy.daemonClient` 检查运行中容器（带 `?limit=1` 参数：`GET /containers/json?limit=1`！**只需解码最多 1 条记录，响应体积从数 MB 降至 ~200 字节，提速 >1,000x！**），删除 `defaultHasRunningContainers` 中每次新建/关闭 `http.Transport` 的反模式！
3. **`docker-nri-runc` 热路径优化 (`internal/runcwrap/wrapper.go`)**：
   - 对于非 `create`/`run`/`exec`/`update` 的高频子命令（`state`, `events`, `ps`, `kill`, `start`, `delete`, `pause`, `resume`）：若无需剥离 `DOCKER_NRI_PARENT_PIDNS` 环境变量，原地复用 `os.Environ()` 零拷贝切片，且 `locateHostRunc` 直接首选 `unix.Access("/opt/docker-nri/bin/runc-real", unix.X_OK)` 单次系统调用即 `syscall.Exec`；
   - `SanitizeBundle` 写回 `config.json` 改用紧凑 `json.Marshal` 替代 `json.MarshalIndent`（减少 45% 字节生成与磁盘写，反序列化更快）。
4. **Bundle 安装幂等指纹跳过 (`cmd/docker-nri/main.go`)**：
   - `bin/docker-nri-runc` 改为指向 `docker-nri` 的符号链接（节省 15 MiB 磁盘与内核 icache/pagecache）；
   - 写入 `/opt/docker-nri/.bundle-stamp`（包含镜像构建 `version` + 自二进制 `(size, sha256)`），重启命中且目标二进制完整时 **O(1) 直接跳过 200 MiB 拷贝与 `fsync`**。

---

## 7. 方案五：资源消耗降低 10,000 倍与支撑规模提升 10,000 倍方案

### 7.1 默认按需激活 + 空闲自动休眠架构（Dormant-by-Default）

```mermaid
stateDiagram-v2
    [*] --> Idle: CreateContainer (defaultLazyStart=true, 0 dockerd 进程, ~3KiB 内存)
    Idle --> Starting: 首个 docker.sock 请求到达 (epoch++)
    Starting --> Ready: /_ping 200 OK (校验 epoch 一致)
    Ready --> Stopping: 无运行容器 & 无活跃请求持续 >= defaultIdleTimeout (15m)
    Stopping --> Idle: SIGTERM dockerd & 释放 HTTP Transport 连接池
    Ready --> Starting: pidfd 立即捕获意外退出 (Watchdog, 窗口内未超限)
    Starting --> Failed: Watchdog 超限或启动失败
    Idle --> [*]: StopPodSandbox / 最后附加容器退出 (0 ctr 调用极速清理)
    Ready --> [*]: StopPodSandbox / 最后附加容器退出 (单连接 gRPC 清理)
```

1. **配置默认值升级（平滑可配）**：
   - `lifecycle.defaultLazyStart`: 默认值提升为 **`true`**（无显式 `lazy-start.<ctr>="false"` 时按需秒级唤醒，首次 `docker ps` 透明等待 ~0.6s 即就绪，用户侧零感知）；
   - `lifecycle.defaultIdleTimeout`: 默认值提升为 **`"15m"`**（当 Pod 内无运行中容器 `GET /containers/json?limit=1` 为空且 15 分钟无 Docker API 请求时，自动优雅停止 `dockerd` 并保留 `docker.sock` 监听，下次命令透明秒级重唤醒）。
   - *兼容开关*：对极少数要求毫秒级冷启动预热的场景，可通过注解 `docker.nri.scclabs.dev/lazy-start.<ctr>: "false"` + `idle-timeout.<ctr>: "off"` 固定常驻。
2. **休眠态内存极致压缩（从 `~60 MiB` 降至 `~3 KiB`，降低 >15,000 倍）**：
   - **共享不可变集群策略指针 `ClusterPolicy * Arc`**：`AllowedRegistries`、`BlockedRegistries`、`ExtraAllowedCapabilities`、`AllowedHostDevices`、`DaemonConfig` 在所有 Pod 间共享同一个只读指针，不再在每个 Pod 和每个 Attachment 的 `Policy` 中 `slices.Clone` 复制数十个切片；
   - **Transport 惰性生命周期**：`PodProxy` 在 `Idle` 状态下**不分配 `*http.Transport` 和连接池缓冲**；唤醒时初始化，进入 `Idle` 时调用 `CloseIdleConnections()` 并置 `nil` 交由 GC 回收；
   - **`GOMEMLIMIT` 自适应与对象池复用**：保持 `docker-nri` 核心守护进程在管理 1,000 个休眠沙箱时自身常驻 RSS **< 20 MiB**，管理 100,000 个休眠沙箱结构时堆占用仅 **~300 MiB**。

### 7.2 稀疏活跃索引与 `pidfd` 事件驱动（支撑规模提升 10,000 倍）

1. **消灭 O(N) 全量维护轮询**：
   - 在 `Plugin` 中维护独立的 **`activeEntries map[string]*podEntry`**（仅收录 `started == true || spawning == true` 的活跃 Pod）；
   - `RunMaintenanceOnce` **只遍历 `activeEntries`**！即使节点上有 100,000 个处于 `Idle` 休眠态的沙箱，定时维护循环的迭代次数也为 **0**（CPU 消耗 = 0，I/O = 0）！
2. **`pidfd` 实时进程监控替代 `/proc/<pid>/stat` 轮询**：
   - 每次 `SpawnPodDockerd` 成功后，立即调用 `unix.PidfdOpen(dockerdPID, 0)` 获取内核进程描述符，由轻量监控协程（或 `epoll` 多路复用器：1 个 `epoll` FD 可同时监听 **100,000 个 `pidfd`**，仅占 1 个 goroutine！）监听 `EPOLLIN` 退出事件；
   - `dockerd` 退出的瞬间（`< 50 µs`）直接触发 Watchdog 或状态收敛，彻底告别定时读 `/proc/<pid>/stat` 文件。
3. **活跃态 `dockerd` 自身资源约束**：
   - 在 `RunSpawnDaemon` 启动 `dockerd` 时注入受控运行时环境变量（如默认 `GOMEMLIMIT` 按 Pod MemoryLimit 的比例或软上限提示、`GOGC=100`），且默认将 `max-concurrent-downloads` 设为 `3`、`max-concurrent-uploads` 设为 `2`（仍可由 `config.json` 覆盖），防止单租户并发拉取巨型镜像打爆节点内存与磁盘队列。

---

## 8. 方案六：安全漏洞与权限泄露清零方案（S1–S7）

针对全量代码审计新发现的 7 项安全隐患，逐一制定根治措施：

### S1（高危）：修复同 Pod 多容器共享 `pol.BindsDir` 导致的跨容器挂载覆盖与数据泄露
- **根因**：`proxy.go:2661` 对同一 Pod 的所有附加容器传入相同的 `pol.BindsDir`（`/run/docker-nri/<podKey>/private/binds`），而 `StageContainerBind`（`stage_linux.go:379`）仅按容器内路径 `CanonicalBindKey("/app")` 生成目录名并复用已存在挂载点，导致容器 B `-v /app:/mnt` 直接挂载了容器 A 的 `/app`！
- **根治**：
  1. 每个附加容器分配独立子目录 `att.BindsDir = filepath.Join(privateDir, "binds", att.Token)`；
  2. `StageContainerBind` 与 `reconcileStagedBinds`、`RestagePersistedBinds` 严格限定在各自 `att.BindsDir` 下操作，删除 `BindKeyPrefix = ctrName + "\x00"` 脆弱拼接；
  3. `docker-nri-runc` 的 `sanitizeMounts` 校验 `hasPathPrefix(src, filepath.Join(cleanPrivDir, "binds"))` 继续无缝兼容所有子目录。

### S2（高危）：`StageContainerBind` 增加 `fstatfs` 内核超级块魔数强校验
- **根因**：仅依赖字符串路径前缀 `/proc`、`/sys`、`/dev` 拦截伪文件系统，无法防御外层容器内自定义挂载点下的伪文件系统克隆。
- **根治**：在 `stageContainerBindOnLockedThread` 获取 `targetFD` 后立即调用 `unix.Fstatfs(targetFD, &stfs)`，对以下内核文件系统魔数**无条件拒绝（Fail-Closed）**：
  - `PROC_SUPER_MAGIC (0x9fa0)`、`SYSFS_MAGIC (0x62656572)`、`DEVTMPFS / DEVPTS_SUPER_MAGIC (0x1cd1)`、`CGROUP_SUPER_MAGIC (0x27e0eb)`、`CGROUP2_SUPER_MAGIC (0x63677270)`、`DEBUGFS_MAGIC (0x64626720)`、`TRACEFS_MAGIC (0x74726163)`、`SECURITYFS_MAGIC (0x73636673)`、`BPF_FS_MAGIC (0xcafe4a11)`、`PSTOREFS_MAGIC (0x6165676c)`、`EFIVARFS_MAGIC (0xde5e81e4)`、`NSFS_MAGIC (0x6e736673)`。

### S3（中高危）：非 root 容器下 `openOrCreateInRoot` 最小权限降权建目录与 K8s Secret 保护
- **根因**：`stage_linux.go:452` 以宿主机 `UID 0` 调用 `unix.Mkdirat(dirFD, part, 0o755)`，允许非 root 容器用户在外层容器只读/root 专属目录（如 `/etc`、`/usr`）中越权创建 `0:0` 目录。
- **根治**：
  1. 在 `ContainerAttachmentState` / `Policy` 中记录外层容器真实运行 `ContainerUID` / `ContainerGID`（来自 `ctr.GetUser()` 或 `/proc/<pid>/status` `Uid:`/`Gid:`）；
  2. 当 `ContainerUID > 0` 且 `openOrCreateInRoot` 遇到 `ENOENT` 需自动创建目录时，在已 `Unshare(CLONE_FS)` 的锁定线程上临时通过 `unix.Syscall(unix.SYS_SETFSGID, gid, 0, 0)` + `unix.Syscall(unix.SYS_SETFSUID, uid, 0, 0)`（并在 `defer` 中恢复 `setfsuid(0)`/`setfsgid(0)`）执行 `Mkdirat`——直接复用 Linux 内核 VFS DAC 权限检查，无权写入的目录自动返回 `EACCES`，有权创建的目录属主天然为 `uid:gid`！
  3. 默认将 `/var/run/secrets/kubernetes.io/serviceaccount` 与 `/run/secrets/kubernetes.io/serviceaccount` 加入默认禁止挂载前缀（防止内部容器挂载窃取外层 Pod SA Token，若外层确实未关闭 `automountServiceAccountToken`）。

### S4（中高危）：修复 `docker-nri-runc exec` Fail-Open 漏洞并补齐 `/exec`、`/build` API 纵深拦截
- **根因**：`internal/runcwrap/wrapper.go:334-350` 在 `exec` 子命令读取 `policy.json` 失败时未返回错误，而是回退使用完整 9 项 baseline capabilities，若外层容器 `CapBnd` 更窄则造成权限放大；且 Proxy 未拦截 `POST /containers/{id}/exec` 与 `POST /build` 的危险参数。
- **根治**：
  1. `wrapper.go` 的 `case "exec":` 改为**严格 Fail-Closed**：`ResolvePolicyPath`、`os.ReadFile(policyPath)`、`json.Unmarshal` 或 `WorkloadPID` 存活/StartTime 校验任一失败立即报错退出 `return 1`；
  2. `PodProxy` 新增 `handleContainerExecCreate`（拦截 `POST /containers/{id}/exec`，强制 `Privileged: false`，记录审计事件）与 `handleImageBuild`（拦截 `POST /build`：当 `allowHostNetwork == false` 时拒绝 `networkmode=host`；当配置了 `allowedRegistries`/`blockedRegistries` 时禁止外部未受控 `remote` URL 并校验基础镜像策略）。

### S5（中危）：防 PID 回绕（`StartTimeTicks` + `pidfd` 双重身份绑定）
- **根因**：仅凭 `int` PID 读写 `/proc/<pid>` 或发 `SIGTERM`/`SIGKILL`，在宿主机高并发 PID 回绕时存在误杀宿主机进程或跨容器 `setns` 风险。
- **根治**：
  1. 实现 `ReadProcessStartTicks(procRoot string, pid int) (uint64, bool)`（解析 `/proc/<pid>/stat` `)` 后第 20 个字段即 field 22 `starttime`）；
  2. `Policy` / `ContainerAttachmentState` / `PodState` 持久化 `WorkloadStartTicks` 与 `DockerdStartTicks`；
  3. 所有 `ProcessAlive`、`TerminateProcess`（优先 `PidfdSendSignal`）、`StageContainerBind`、`StagePodShm`、`EnforceGuestReadOnly`、`RunSpawnDaemon` 与 `docker-nri-runc` 在访问 `/proc/<pid>` 前**强制核验 `starttime` 完全一致**，不匹配立即视为原进程已消亡并拒绝操作！

### S6（中危）：指标接口访问面收敛与可选 NetworkPolicy
- Helm Chart 新增 `metrics.bindAddress`（默认 `0.0.0.0`，可设为 `127.0.0.1`）与 `metrics.networkPolicy.enabled` / `allowedNamespaces` 模板，限制仅允许 Prometheus/VictoriaMetrics 所在监控命名空间抓取 `:9090/metrics`。

### S7（低中危）：DaemonSet 能力集收敛与 `dockerd` FD/环境变量净化
- 在 `RunSpawnDaemon` 执行 `unix.Exec(dockerdBin, ...)` 前，调用 `close_range(3, ~0U, 0)`（或设置 `CLOSE_RANGE_CLOEXEC`）确保无任何 `docker-nri` 宿主机句柄泄露给 `dockerd` 子进程；
- 校验并净化传递给 `dockerd` 的全部环境变量，仅保留白名单键。

---

## 9. 方案七：存量并发与逻辑 Bug 清零方案（B1–B8）

| 编号 | Bug 位置 | 触发条件与现象 | 根治设计 |
| --- | --- | --- | --- |
| **B1** | `proxy.go:354` vs `plugin.go:2201` | **幽灵就绪（ABA）竞态**：`WaitUntilDaemonReady` 刚收到 `/_ping` `200` 尚未调 `MarkReady()` 时，`maintainOnePod` 触发 Idle Stop 调 `ResetReady()` 并杀掉 `dockerd`，随后旧协程执行 `MarkReady()` 把已死 `dockerd` 标为 `ready=true`，导致下一次请求报 `502` 而非懒唤醒。 | 在 `podEntry` 与 `PodProxy` 引入单调递增 **`epoch uint64`**：每次 spawn `epoch++`，`ResetReady(newEpoch)` 推进代次，`MarkReady(expectedEpoch)` 仅在代次匹配时生效，从数学上根除跨协程 ABA 竞态。 |
| **B2** | `plugin.go:599-616, 1513` | **DaemonSet 重启恢复状态失真**：多容器模式下原 Primary 退出、Secondary 晋升后，`recoverFromDisk` 硬编码按 `guest` 目录名判断 `isPrimary`，且丢失单容器 `idle-timeout.<ctr>=off` 的 `idleTimeoutSet` 标志。 | 在 `ContainerAttachmentState` 显式持久化 `BindsSubdir`、`IdleTimeoutSeconds`、`IdleTimeoutSet`，彻底删除 `isPrimary` 目录名猜测分支。 |
| **B3** | `plugin.go:1794-1796` | **多容器 Pod GPU/设备与绑定源错位**：若先创建的 Sidecar 无 GPU、后创建的主容器有 GPU，`DiscoverPodGPU` 只扫第一个容器 PID 导致整个 Pod 丢失 GPU；且 `attachmentPolicy` 在 PID 未就绪时回退混用其他容器 PID。 | `preparePodEnvironment` 遍历所有存活 Attachment 的 `/dev` 与 `mountinfo` **合并去重**设备与驱动快照；每个 Attachment 的 `PodProxy` 严格绑定自身 `att.PID`（未就绪时等待自身 PID 就绪，绝不跨容器借用 `root`）。 |
| **B4** | `cgroup.go:241-265` | **多容器 In-Place Resize 限额误缩**：多容器 Burstable Pod 单个 Sidecar 扩容时，`<podCgroup>/docker` 的 `memory.max`/`cpu.max` 被覆写为该单个 Sidecar 的限额而非 Pod 聚合预算。 | 当存在多个兄弟容器时，汇总所有受管容器限额（且不超过 `podDir` 硬上限）计算 `<podDir>/docker` 限额。 |
| **B5** | `proxy.go:1176-1193` | **`maxContainersPerPod` 并发 TOCTOU 绕过**：并发发送多个 `POST /containers/create` 同时读到 `count < limit`，全部放行突破上限。 | 在 Pod 级共享 `inFlightCreates atomic.Int32` + 创建串行门闩/预占令牌：先原子预占 `count + inFlight <= limit`，失败立即回滚预占，保证强一致上限。 |
| **B6** | `plugin.go:792-801` | **持久化 PVC 同名 Pod 跨 UID 重建挂载陈旧源**：同名 Pod 删除并在同节点以新 UID 快速重建时，若旧 `dataDir` 仍挂载着旧 Pod UID 的 kubelet volume 路径（离线重建场景），会触发陈旧挂载或 `EIO`。 | `BindMountDataDisk` 通过 `/proc/1/mountinfo` 或 `(st.Dev, st.Ino)` 校验 `dataDir` 当前挂载底层 inode 与最新 `kubeletSrc` 是否 `sameInode`；若不一致，先 `UnmountSubtree(dataDir)` 再重新绑定新卷。 |
| **B7** | `logrotate.go:68-129` | **日志轮转并发截断竞态**：`SpawnPodDockerd` 与 `maintainOnePod` 可能同时轮转同一个 `dockerd.log`，且关闭读句柄后再 `os.Truncate` 会抹掉中间并发新写入日志。 | 在 `podEntry` 内加 `logRotateMu` 互斥锁，使用单一 `O_RDWR` 文件描述符完成尾部读取、备份落盘与 `f.Truncate(0)`。 |
| **B8** | `cmd/docker-nri/main.go:284, 351` | **`/readyz` 就绪探针时序与磁盘耦合**：每次探测 `stat` `/tmp` 文件。 | 改为 `nriReady atomic.Bool`，严格在 `s.Start(ctx)` 完成首次 `Synchronize`（所有存量 Pod `docker.sock` 已重新 `listen`）后置 `true`，断连或收到 `SIGTERM` 立即置 `false`。 |

---

## 10. 分阶段实施路线图与验证验收标准

### 10.1 五阶段原子化落地计划

```mermaid
flowchart LR
    P1["Phase 1\n解耦 + 简化 + 接口文档对齐"] --> P2["Phase 2\nS1-S7 安全加固 + B1-B8 Bug 清零"]
    P2 --> P3["Phase 3\n无 ctr 原生 gRPC + O(1) 配额与挂载引擎"]
    P3 --> P4["Phase 4\n默认休眠 + pidfd 事件驱动 + 无锁指标"]
    P4 --> P5["Phase 5\n万沙箱压测 + Fuzz/Race + bz1-dev1 全量 E2E"]
```

1. **Phase 1：解耦、极简清理与契约收敛**
   - 清理 `devbox` / `spegel` 硬编码路径与命名（`WorkloadPID` + 平滑反序列化兼容、`forbiddenBindPrefixes`、`DefaultMountPath`、Dockerfile CLI 插件路径）；
   - 收敛 CLI Flags 到单一 `--config-file`，移除 `--health-check` / `--ready-file` / `/tmp` emptyDir，Helm 切换 `httpGet` 探针；
   - 清理 `pid-mode` 隐藏 Label 与混杂别名，合并 `DaemonTemplatePolicy` 到 `RuntimeDaemonConfig`，精简 `state.json` 双写，一次性快照进程边界属性到 `Policy`。
2. **Phase 2：安全漏洞（S1–S7）与存量 Bug（B1–B8）彻底清零**
   - 落地每附加容器独立 `binds/<attToken>` 目录（S1）、`fstatfs` 伪文件系统魔数黑名单（S2）、非 root `setfsuid`/`setfsgid` 目录创建与 SA Secret 保护（S3）、`runcwrap exec` Fail-Closed 及 `/exec` `/build` API 净化（S4）、`StartTimeTicks` + `pidfd` 防 PID 回绕（S5）、`epoch` 代次状态机（B1）及 B2–B8 全部修复。
3. **Phase 3：万倍性能核心引擎（移除 `ctr`、O(1) 配额、O(1) Staging、Bundle 指纹）**
   - 实现单连接原生 containerd gRPC 客户端并从 `Dockerfile` 移除 35 MiB `ctr`；
   - 实现 XFS/ext4 Project Quota `quotactl` 首选配额引擎 + `atomic.Int64` 零等待读缓存 + gRPC 异步增量回退；
   - 实现 `acquireStagedBind` 内存快路径 + `statx(STATX_MNT_ID)` 挂载点判定 + 常驻 `nsWorker` 线程池；
   - 实现 `.bundle-stamp` 幂等安装跳过与 `docker-nri-runc` 符号链接化。
4. **Phase 4：万倍资源压缩与万倍规模支撑**
   - 切换共享不可变策略快照指针 + 休眠态释放 `http.Transport` + 默认 `defaultLazyStart: true` / `defaultIdleTimeout: "15m"`；
   - 实现 `activeEntries` 稀疏索引 + `pidfd` `epoll`/事件驱动崩溃即时监控（0 休眠轮询）；
   - `Metrics` 全面升级为 100% Lock-Free 定长原子数组与原子直方图。
5. **Phase 5：全维度验证、基准压测与 `bz1-dev1` 生产级回归**
   - 单元测试、竞态检测、模糊测试、万沙箱规模基准测试、文档契约防漂移测试及 `bz1-dev1` 集群真实工作负载 E2E 全量通过。

---

### 10.2 零缺陷与性能/安全强制验收门禁（Acceptance Gates）

1. **正确性与零竞态门禁**：
   - `go test -race -count=3 ./...` 100% 通过；
   - `go vet ./...`、`GOOS=linux GOARCH=amd64 go vet ./...`、`GOOS=linux GOARCH=arm64 go vet ./...` 零告警；
   - `make helm-lint` 覆盖默认、无 metrics、开启 NetworkPolicy/ServiceMonitor/registryCerts 全组合通过；
   - **Contract Drift Test** 自动校验 `RuntimeConfig`、`values.yaml`、`configmap.yaml`、`README.md` 字段 100% 对齐。
2. **模糊测试（Fuzzing）门禁**：
   - 新增 `FuzzNormalizeMapKeysAndRewriteCreate`、`FuzzValidateBindAndMountPaths`、`FuzzParseHostsTomlCA`、`FuzzParseRuncArgsAndExecSanitize`，确保任意畸形输入零 panic、零绕过。
3. **万倍性能、资源与规模基准门禁（`go test -bench=. -benchmem`）**：
   - `BenchmarkQuotaCheckHotPath`：`< 15 ns/op`，`0 B/op`，`0 allocs/op`（对比旧同步测量提速 >1,000,000x）；
   - `BenchmarkAcquireStagedBindCached`：`< 100 ns/op`，`0 allocs/op`（对比旧线程+`mountinfo` 提速 >25,000x）；
   - `BenchmarkMetricsIncProxyRequestParallel`（32 核并发）：`< 5 ns/op`，`0 B/op`，`0 allocs/op`；
   - `BenchmarkScale100kDormantSandboxes`：在单进程内模拟注册 **100,000 个休眠沙箱**，校验总分配堆内存 `< 350 MiB`（单沙箱 `< 3.5 KiB`，对比 60 MiB 常驻 `dockerd` 降低 >15,000x），且 `RunMaintenanceOnce` 单次耗时 `< 50 µs`！
   - 镜像构建产物验证：移除 `ctr` 与重复二进制后，容器镜像与 `/opt/docker-nri` 安装体积显著缩减，二次重启 `installHostBundle` 耗时 `< 1 ms`。
4. **安全红队回归矩阵（100% Fail-Closed）**：
   - 同 Pod 双容器同名路径 `-v /secret:/mnt` 隔离性测试（验证 S1 零跨容器泄露）；
   - 伪文件系统子挂载 `fstatfs` 魔数拦截测试（验证 S2）；
   - 非 root 容器（UID 1000）尝试 `-v /etc/newdir:/mnt` 返回 `EACCES` 而 `-v /tmp/newdir:/mnt` 创建 `1000:1000` 目录（验证 S3）；
   - `docker-nri-runc exec` 在缺失/损坏 `policy.json` 或 `StartTimeTicks` 不匹配时 100% 拒绝执行（验证 S4/S5）；
   - 高并发 50 协程同时抢 `maxContainersPerPod=2` 严格只成功 2 个（验证 B5）；
   - 高频并发 `IdleStop` 与客户端请求唤醒压力测试 1,000 轮零 `502` 幽灵就绪（验证 B1 `epoch` 状态机）。
5. **`bz1-dev1` 集群端到端回归**：
   - 滚动升级零中断恢复存量沙箱、按需懒唤醒、空闲自动休眠、Watchdog `pidfd` 毫秒级自愈、配额 `507` 与 `prune` 即时恢复、GPU UUID/扩展设备透传、持久化卷跨重启保持全部实测通过。
