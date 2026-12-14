# 配置参考

`docker-nri` 通过两种途径进行配置：

- **Pod 注解（`docker.nri.scclabs.dev/<key>.<container>`）**：按容器粒度开启沙箱 Docker 并调整其运行参数。
- **`config.json`（`RuntimeConfig`）**：通过 `--config-file` 传入，并由 Helm Chart 根据 `values.yaml` 渲染到 ConfigMap `<release>-config`（挂载路径 `/etc/docker-nri/config.json`，附带自动滚动更新校验和）。当 `--config-file` 为空时，使用内置默认值运行。

本文档同时说明 Daemon 启动参数、扩展设备与企业网络能力、容器内挂载布局与状态文件（`<mount>/status.json`、`<mount>/quota.json`），以及存储配额和 `policy.maxContainersPerPod` 的具体语义。

## Pod 注解详解

所有注解均以容器名为后缀。仅当 `docker.nri.scclabs.dev/mount.<container>` 存在且非空时，该容器才会被纳管；否则该容器的其他注解都会被忽略。任何非法注解值都会导致容器的 `CreateContainer` NRI 调用失败（容器不会启动）；若已开启审计日志，将记录一条 `pod_admission` 的 `deny` 审计事件，原因为 `invalid_annotation`（当 `storage-limit` 超出 `storage.maxLimit` 时为 `storage_limit`）。

| 注解 | 示例 | 允许取值 | 行为与校验规则 |
| --- | --- | --- | --- |
| `docker.nri.scclabs.dev/mount.<container>` | `/run/docker` | 已规范化的绝对路径 | 必填，用于纳管容器。路径不得包含空白字符、控制字符、`:` 或 `,`；不得为 `/`、`/bin`、`/dev`、`/etc`、`/lib`、`/lib64`、`/proc`、`/root`、`/run`、`/sbin`、`/sys`、`/usr`、`/var`；不得位于 `/proc`、`/sys`、`/dev`、`/var/lib/docker-nri` 或 `/opt/docker-nri` 之下。 |
| `docker.nri.scclabs.dev/data-mount.<container>` | `/mnt/docker-data` | 同 `mount` 规则 | 不得与 `mount` 路径相同或互为包含关系。设置后将 Pod 切换为持久化模式：kubelet 挂载在该路径的卷会从用户容器挂载表中移除，并绑定挂载为 Pod `dockerd` 的 `data-root`；Pod Key 变为确定性值（`p-` + `sha256(<namespace>/<name>)` 的前 16 位十六进制字符），使同名重建的 Pod 可复用原有数据。启动 `dockerd` 时若底层为 Overlay 或 NFS 数据目录将被拒绝（要求 `ext4`/`xfs` 块设备卷）。 |
| `docker.nri.scclabs.dev/storage-limit.<container>` | `50Gi` | 字节容量（如 `50Gi`、`512Mi`） | 仅在临时模式下生效（设置 `data-mount` 时忽略）。超过 `storage.maxLimit` 将被拒绝；未设置时采用 `storage.defaultLimit`（并受 `storage.maxLimit` 约束）。 |
| `docker.nri.scclabs.dev/pid-mode.<container>` | `nested` | `nested`（默认）或 `isolated` | `nested`：每个内部容器获得嵌套在工作负载容器 PID 命名空间之下的子 PID 命名空间（工作负载可见内部进程，内部容器以独立 `PID 1` 运行且不可见工作负载；如需查看工作负载进程可按容器传入 `--pid=host`）。`isolated`：内部容器获得兄弟 PID 命名空间，连工作负载也不可见。其他取值均会被拒绝。 |
| `docker.nri.scclabs.dev/lazy-start.<container>` | `"true"` | `true` 或 `false` | 延迟启动每 Pod `dockerd`，直至首个 Docker 请求到达 `docker.sock`；未设置时回退至 `lifecycle.defaultLazyStart`。 |
| `docker.nri.scclabs.dev/idle-timeout.<container>` | `30m` | Go 时长字符串、`0` 或 `off` | 未设置时回退至 `lifecycle.defaultIdleTimeout`，负值将被拒绝。Pod 级生效超时策略：只要任意附加容器设置为 `0`/`off` 即禁用空闲停止；否则取所有附加容器中的最大超时时间。 |
| `docker.nri.scclabs.dev/socket-uid.<container>` | `"1000"` | 非负整数 | 该容器 `docker.sock` 的属主 UID。未注解且容器 CRI 用户 UID `> 0` 时，自动采用该 CRI 用户 UID。 |
| `docker.nri.scclabs.dev/socket-gid.<container>` | `"1000"` | 非负整数 | 该容器 `docker.sock` 的属组 GID。与 `socket-uid` 独立解析：未注解且容器 CRI 用户 GID `> 0` 时，自动采用该 CRI 用户 GID。 |
| `docker.nri.scclabs.dev/socket-mode.<container>` | `"0600"` | `0600` 或 `0660` | `docker.sock` 文件权限，默认 `0660`。 |

当注解与非 root CRI 用户均未提供属主信息时，`docker.sock` 保留创建进程（root）的属主与属组。

## Daemon 启动参数

| 参数 | Helm 配置项 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--socket-path` | `nriSocketPath` | `/var/run/nri/nri.sock` | 宿主机 containerd NRI Socket 路径 |
| `--containerd-sock` | `containerdSocketPath` | `/run/containerd/containerd.sock` | 宿主机 containerd gRPC Socket 路径 |
| `--opt-dir` | `optDir` | `/opt/docker-nri` | 宿主机安装目录，存放 `dockerd`、`docker-nri-runc` 及静态客户端二进制 |
| `--bundle-src` | — | `/bundle` | 镜像内包目录，启动时安装至 `--opt-dir`（`.bundle-stamp` 未变化时跳过拷贝） |
| `--runtime-root` | `runtimeRoot` | `/run/docker-nri` | 宿主机 tmpfs 目录，存放每 Pod 的 Socket、策略文件与暂存绑定挂载 |
| `--data-root` | `dataRoot` | `/var/lib/docker-nri` | 宿主机目录，存放每 Pod `dockerd` 的 `data-root` |
| `--lxcfs-root` | `lxcfsPath` | `/var/lib/lxcfs` | 宿主机 LXCFS FUSE 挂载点，自动以只读方式注入（设为 `"-"` 禁用） |
| `--plugin-name` | `pluginName` | `docker-nri` | NRI 插件名称 |
| `--plugin-idx` | `pluginIdx` | `20` | NRI 插件索引（必须排在索引 `< 20` 的 rootfs/volume NRI 插件之后） |
| `--config-file` | —（Chart 通过 ConfigMap `<release>-config` 传入 `/etc/docker-nri/config.json`） | `""`（内置默认值） | `RuntimeConfig` JSON 配置文件路径（日志、审计、指标、存储、生命周期、策略与 daemon 设置的唯一配置源） |
| `--version` | — | — | 打印版本信息并退出 |
| `--spawn-daemon` | — | `false` | 内部参数：每 Pod `dockerd` 启动辅助模式（请勿直接调用） |
| `--mirror-proxy` | — | `false` | 内部参数：每 Pod 透明 OCI 镜像代理辅助模式，由 `--spawn-daemon` 在启用 map 形态 `daemon.registryMirrors` 时自动拉起（请勿直接调用） |
| `--policy-file` | — | `""` | 内部参数：供 `--spawn-daemon` 使用的 Pod `policy.json` 路径 |
| `--daemon-sock` | — | `""` | 内部参数：供 `--spawn-daemon` 使用的 `dockerd` API Socket 路径 |

同一个二进制文件在以 `docker-nri-runc`、`runc` 或 `buildkit-runc` 名称调用（或首个参数为 `--runc-wrapper`）时，将作为 `docker-nri-runc` OCI 包装器运行。

## `config.json` 与 Helm Values

Helm Chart 会渲染 `<release>-config`（挂载到 `/etc/docker-nri/config.json`）以及可选的 `<release>-certs`（挂载到 `/etc/docker-nri/certs.d`）：

| Helm Value / `config.json` 键 | 默认值 | 说明 |
| --- | --- | --- |
| `logging.level` | `info` | 结构化日志级别（`debug`、`info`、`warn`、`error`） |
| `logging.format` | `text` | 结构化日志格式（`text` 或 `json`） |
| `logging.dockerdLogMaxBytes` | `10485760` | 触发 `dockerd.log` 轮转的最大字节数（`10 MiB`） |
| `logging.dockerdLogTailBytes` | `262144` | 轮转时保留到 `dockerd.log.1` 的尾部字节数（`256 KiB`） |
| `audit.enabled` | `false` | 是否输出准入、策略拒绝与容器创建等结构化审计日志 |
| `health.port` | `9091` | 常驻进程内健康监听端口，提供 `/healthz`（存活）与 `/readyz`（首次 NRI `Synchronize` 后就绪）供 kubelet `httpGet` 探针使用；渲染为 `metrics.healthAddr: ":9091"` |
| `metrics.enabled` / `metrics.port` / `metrics.bindAddress` | `true` / `9090` / `0.0.0.0` | 渲染 `metrics.addr: "0.0.0.0:9090"`、容器端口 `metrics` 与 Headless Service `<release>-metrics`（`metrics.addr: ""` 表示禁用） |
| `metrics.networkPolicy.enabled` / `allowedNamespaces` | `false` / `[]` | NetworkPolicy：仅允许指定命名空间访问 `metrics` 端口，`health` 端口保持开放 |
| `metrics.serviceMonitor.enabled` | `false` | 创建 `monitoring.coreos.com/v1` `ServiceMonitor` 抓取 `/metrics` |
| `metrics.serviceMonitor.interval` | `30s` | `ServiceMonitor` 抓取间隔 |
| `metrics.serviceMonitor.labels` | `{}` | 附加在 `ServiceMonitor` 元数据上的额外标签 |
| `storage.defaultLimit` | `50Gi` | 每个 Pod 的默认临时存储配额 |
| `storage.maxLimit` | `""` | `storage-limit` 注解允许设置的最大上限（`""` 表示不限制） |
| `storage.buildkitGCEnabled` | `true` | 是否启用 `dockerd` 内置的 BuildKit 垃圾回收 |
| `storage.buildkitGCKeepStorage` | `""` | 显式指定 BuildKit GC 保留存储阈值（`""` 时自动计算：临时模式取配额的 25% 并限制在 `[512MiB, 10GiB]`，持久化模式默认 `20GiB`） |
| `lifecycle.defaultLazyStart` | `true` | 未设置注解时的默认按需懒启动行为 |
| `lifecycle.defaultIdleTimeout` | `15m` | 未设置注解时的默认空闲停止时长（`""` 表示禁用） |
| `lifecycle.maintenanceInterval` | `15s` | 空闲停止、日志轮转与崩溃 Watchdog 检查周期 |
| `lifecycle.watchdogMaxRestarts` | `5` | `watchdogWindow` 滑动窗口内允许的最大 `dockerd` 重启次数 |
| `lifecycle.watchdogWindow` | `5m` | `watchdogMaxRestarts` 的统计滑动窗口 |
| `policy.allowedNamespaces` | `[]` | 命名空间白名单（为空表示允许所有未在黑名单中的命名空间） |
| `policy.deniedNamespaces` | `[]` | 命名空间黑名单（优先级高于 `allowedNamespaces`） |
| `policy.allowedRegistries` | `[]` | 镜像仓库前缀/通配符白名单（为空表示允许所有未在黑名单中的仓库） |
| `policy.blockedRegistries` | `[]` | 镜像仓库前缀/通配符黑名单（优先级高于 `allowedRegistries`） |
| `policy.maxContainersPerPod` | `0` | 单个 Pod 内允许同时存在的内部容器总数上限，包含已创建、运行中及已退出容器（`/containers/json?all=1`）；并发创建在 Pod 级预占名额，超限时 `docker create`/`run` 返回 `429` 并提示执行 `docker container prune -f`（`0` 表示不限制） |
| `policy.allowHostNetwork` | `true` | 是否允许 `--net=host`（重定向至 Pod 自身的网络命名空间） |
| `policy.allowHostPID` | `true` | 是否允许 `--pid=host`（可见外层工作负载容器的 PID 命名空间） |
| `policy.defaultInnerPidsLimit` | `8192` | 单个内部容器默认的 `pids.max` 上限 |
| `policy.defaultMaxNofile` | `65535` | 内部容器的 `RLIMIT_NOFILE` 上限 |
| `policy.extraAllowedCapabilities` | `[]` | 在 PSA baseline 基础集合之外额外允许的 Capabilities（仍与 Pod `CapBnd` 取交集） |
| `policy.allowedHostDevices` | `[]` | 额外允许暴露给内部容器的 Pod `/dev` 字符设备通配模式 |
| `policy.forbiddenBindPrefixes` | `[]` | 额外禁止内部容器绑定挂载的绝对容器路径前缀 |
| `daemon.bip` | `198.18.0.1/24` | 内部 `docker0` 网桥 IPv4 CIDR |
| `daemon.defaultAddressPools` | `[{base: 198.19.0.0/16, size: 24}]` | 内部 Docker 网桥 IPAM 地址池 |
| `daemon.ipv6` / `daemon.fixedCidrV6` | `false` / `""` | 启用 IPv6 并配置 IPv6 子网 CIDR |
| `daemon.dns` / `daemon.dnsSearch` | `[]` / `[]` | 自定义 DNS 服务器与搜索域 |
| `daemon.defaultShmSize` | `""` | 内部容器默认的 `/dev/shm` 大小 |
| `daemon.registryMirrors` | `{}` | 镜像仓库代理映射（推荐 map 形态，与 `devbox` `defaults.registryMirrors` 对齐，如 `{"docker.io": "cr.example.com/proxy/docker.io", "nvcr.io": "cr.example.com/proxy/nvcr.io"}`；向后兼容旧版 `[]string` Docker Hub URL 列表） |
| `daemon.registryMirrorFallback` | `true` | map 形态镜像代理失败（网络错误、`5xx`/`404`）时是否对匿名拉取回退直连上游（纯离线环境建议设 `false` 快速失败） |
| `daemon.registryMirrorAuthSecret` | `""` | 可选：释放命名空间内 `kubernetes.io/dockerconfigjson` Secret 名，仅用于拉取非公开的镜像代理目标仓库（渲染为 `daemon.registryMirrorAuthFile` 并只读挂载至 `/etc/docker-nri/mirror-auth/.dockerconfigjson`，绝不暴露至工作负载或上游） |
| `daemon.insecureRegistries` | `[]` | 非安全 HTTP 或自签名镜像仓库列表 |
| `daemon.registryCertsDir` | `""` | 宿主机/容器内证书目录（当 `registryCerts` 非空时自动设为 `/etc/docker-nri/certs.d`） |
| `daemon.httpProxy` / `httpsProxy` / `noProxy` | `""` | 面向 `dockerd` 的集群级代理配置 |
| `daemon.inheritPodProxy` | `true` | 是否继承 Pod 自身的代理环境变量（自动过滤控制字符并确保 `NO_PROXY` 包含 `localhost,127.0.0.1`） |
| `daemon.logMaxSize` / `daemon.logMaxFile` | `50m` / `"3"` | 内部容器 `json-file` 日志驱动的轮转配置 |
| `daemon.shutdownTimeout` | `5` | `dockerd` 优雅关闭超时时间（秒） |
| `daemon.maxConcurrentDownloads` / `daemon.maxConcurrentUploads` | `3` / `2` | 并发镜像层下载/上传限制（`0` 使用内置默认值：下载 `3`、上传 `2`） |
| `registryCerts` | `{}` | 嵌套映射 `{"<host[:port]>": {"ca.crt": "..."}}`，渲染至 `<release>-certs` 并挂载到 `/etc/docker-nri/certs.d` |

### 扩展设备与加速器支持

设备暴露严格限制在已经分配给外层 Pod `/dev` 的设备节点范围内：

- **NVIDIA GPU / MIG**：支持按数量、索引、`/dev/nvidiaN` 或 GPU/MIG UUID（`nvidia.com/gpu=...` / `MIG-...`）选择设备，通过 `/proc/driver/nvidia/gpus/*/information` 完成映射，同时包含 `/dev/nvidia-caps/*` MIG 能力节点与 NVIDIA 驱动挂载。
- **RDMA / InfiniBand**：自动发现 `/dev/infiniband/uverbs*` 与 `/dev/infiniband/rdma_cm`。
- **AMD ROCm 与 Intel GPU**：自动发现 `/dev/kfd` 与 `/dev/dri/renderD*`。
- **昇腾（Ascend）NPU**：自动发现 `/dev/davinci*`、`/dev/davinci_manager`、`/dev/devmm_svm` 与 `/dev/hisi_hdc`。
- **管理员白名单设备**：可通过 `policy.allowedHostDevices` 放行更多 Pod 字符设备通配路径。

### 镜像加速、TLS 证书与出向代理

- **多上游镜像代理（map 形态 `daemon.registryMirrors`）**：与 `devbox` 的 `defaults.registryMirrors` 保持 1:1 语义一致，支持将 `docker.io`、`nvcr.io`、`ghcr.io`、`quay.io`、`registry.k8s.io` 等上游仓库映射至内网 Harbor Proxy Cache 路径前缀（如 `cr.example.com/proxy/nvcr.io`）。启用后，`--spawn-daemon` 会为该 Pod 的 `dockerd` 在 `<podCgroup>/docker-daemon` 与 Pod 网络命名空间内拉起伴生 `--mirror-proxy`：
  - 同时透明覆盖临时模式（`containerd-snapshotter`）、持久化模式（`overlay2`）及内嵌 BuildKit（`docker build` / `docker buildx`），保留容器内原始镜像名与摘要，无需改写 Dockerfile 或 Compose；
  - 匿名公网拉取直接命中内网代理（零公网依赖）；携带 `docker login` 凭据的私有镜像拉取与 `docker push` 自动绕过公共代理直连真实上游；
  - 未配置代理的仓库走纯 TCP `CONNECT` 盲透传，自动级联 `daemon.httpProxy`/`httpsProxy`/`noProxy` 与 `inheritPodProxy`。
- **兼容模式与 TLS 证书**：仍兼容旧版 `daemon.registryMirrors: ["https://..."]` 数组形态（合并宿主机 containerd 根路径 `hosts.toml` 写入 `daemon.json`）；并从 `registryCerts`（挂载在 `/etc/docker-nri/certs.d`）或 `daemon.registryCertsDir`（含 containerd `hosts.toml` 中的 `ca = "..."` 条目）暂存按仓库隔离的 CA/客户端证书，供 `dockerd` 与 `--mirror-proxy` 共同信任。
- **出向代理**：支持集群级 `daemon.httpProxy`、`daemon.httpsProxy`、`daemon.noProxy`，并支持安全继承 Pod 代理环境变量（`daemon.inheritPodProxy`）。

## 容器内挂载布局

对于每个纳管容器，`<mount>`（即 `mount.<container>` 指定路径）是 `--runtime-root` 下每容器宿主机目录的绑定挂载（首个容器为 `<runtime-root>/<podKey>/guest`，其余容器为 `guest-<清理后的容器名>`），内部包含：

| 路径 | 权限/模式 | 内容 |
| --- | --- | --- |
| `<mount>/docker.sock` | `socket-mode` | 该容器专属的 `docker.sock`，由独立的策略代理提供服务 |
| `<mount>/bin/` | 只读 | 静态编译的 `docker` 客户端二进制 |
| `<mount>/cli-plugins/` | 只读 | `docker-buildx`、`docker-compose` CLI 插件 |
| `<mount>/cgroup/` | 只读 | Pod 的 cgroup v2 目录（当创建时可解析出 Pod cgroup 时存在） |
| `<mount>/storage/` | 只读 | 仅持久化模式：数据卷的只读视图，便于通过 `df -h <mount>/storage` 查看卷用量 |
| `<mount>/status.json` | `0644` | 守护进程生命周期状态文件（见下文） |
| `<mount>/quota.json` | `0644` | 存储配额状态文件（见下文） |

同时会向容器环境变量注入 `PATH`（前置 `<mount>/bin`）、`DOCKER_HOST=unix://<mount>/docker.sock` 以及 `DOCKER_NRI_CLI_PLUGINS_DIR=<mount>/cli-plugins`。

## `<mount>/status.json`

每当每 Pod `dockerd` 生命周期状态发生变化（环境准备、启动成功或失败、就绪、Watchdog 放弃重启、空闲停止）时，`docker-nri` 会以原子方式（临时文件 + rename）将其写入该 Pod 所有附加容器的 guest 目录中，供工作负载在不访问 `dockerd` 的情况下直接轮询。

| 字段 | 类型 | 是否恒存在 | 说明 |
| --- | --- | --- | --- |
| `state` | string | 是 | 生命周期状态（见下表） |
| `mode` | string | 否 | `ephemeral`（临时模式）或 `persistent`（持久化模式） |
| `lazyStart` | bool | 否（`false` 时省略） | Pod 策略是否启用了按需懒启动 |
| `dockerdAlive` | bool | 是 | `dockerd` 已启动且其 PID 在记录的启动时间戳下仍然存活 |
| `dockerdPid` | int | 否（`0` 时省略） | 每 Pod `dockerd` 的宿主机 PID |
| `restarts` | int | 否（`0` 时省略） | 当前 `lifecycle.watchdogWindow` 窗口内记录的 Watchdog 重启次数 |
| `lastError` | string | 否 | 最近一次启动/环境准备错误，或崩溃循环提示 `dockerd crash-looping: exceeded N restarts in W` |
| `lastLogTail` | string | 否 | `dockerd.log` 末尾最多 4 KiB 内容（从行边界截断），并脱敏敏感宿主机路径前缀 |
| `updatedAt` | string | 是 | RFC 3339 UTC 时间戳 |

`state` 取值按如下优先级判定：

| `state` | 含义 |
| --- | --- |
| `idle` | `dockerd` 按设计处于未运行状态：按需懒启动尚未触发，或已被空闲超时停止。下一次访问 `docker.sock` 时会自动唤醒。 |
| `stopping` | 空闲停止流程正在终止 `dockerd`。 |
| `failed` | 发生启动或环境准备错误，或 Watchdog 在 `watchdogWindow` 内重启次数超过 `watchdogMaxRestarts`；具体原因见 `lastError`。下一次对 `docker.sock` 的请求会重试拉起，除非窗口内仍处于重启次数上限（此时返回 `503`）。 |
| `starting` | `dockerd` 正在启动或尚未完成启动。 |
| `ready` | `dockerd` 已启动且存活。 |
| `degraded` | `dockerd` 标记为已启动但进程已不再存活（Watchdog 尚未处理该退出事件）。 |

上述状态值同样作为 Prometheus 指标 `docker_nri_active_pods{state}` 的标签值。

示例：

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

每当代理刷新存储用量统计时（环境准备完成后、执行 `GET /info` 即 `docker info` 时、受控存储写/清理操作结束后异步刷新、或配额检查发现缓存超过 2 秒过期时），都会以原子方式写入容器的 guest 目录：

| 字段 | 类型 | 是否恒存在 | 说明 |
| --- | --- | --- | --- |
| `mode` | string | 是 | `ephemeral` 或 `persistent` |
| `usedBytes` | int64 | 是 | 实测已用字节数 |
| `limitBytes` | int64 | 否（`0` 时省略） | 临时模式：Pod 的 `storage-limit`；持久化模式：数据卷总容量 |
| `availableBytes` | int64 | 否（`0` 时省略） | 临时模式：`max(limitBytes - usedBytes, 0)`；持久化模式：非特权用户可用块容量 |
| `updatedAt` | string | 是 | RFC 3339 UTC 时间戳 |

不同模式的计量方式：

- **临时模式（`ephemeral`）**：Pod `data-root` 的实际分配磁盘占用（对硬链接与稀疏文件空洞去重），加上通过 containerd gRPC 查询到的该 Pod 命名空间 `docker-nri-<podKey>` 下全部 `overlayfs` 快照占用。
- **持久化模式（`persistent`）**：对数据卷执行 `statfs(2)`，计算 `usedBytes = (blocks - free) * bsize`。

相同的配额信息也会附加在 `docker info` 的 `DriverStatus` 中，展示为 `Quota Mode`、`Quota Used` 以及（在存在上限时）`Quota Limit` 和 `Quota Available`。

## 存储配额强制执行

仅在配置了正数上限的临时模式下生效（持久化模式由底层 PVC 卷本身限制容量）。在转发以下 `POST` 接口前，代理会比较缓存用量与配额上限：

`/images/create`、`/images/load`、`/build`、`/containers/create`、`/commit`、`/volumes/create`、`/grpc`、`/session`

若 `usedBytes >= limitBytes`，请求将被拒绝并返回 `507 Insufficient Storage`，错误信息为 `Docker storage quota exceeded (<used> MiB / <limit> MiB); run 'docker system prune -af' to reclaim space`，同时递增 `docker_nri_quota_rejections_total` 并记录一条 `storage_write` `deny` 审计日志。配额检查永不阻塞等待磁盘扫描：它直接读取原子缓存，并在样本缺失或过期时调度异步刷新，因此正在进行中的写入可能在下次刷新前短暂超出上限。容器/镜像/卷删除以及 `/images/prune`、`/volumes/prune`、`/build/prune`、`/system/prune`、`/containers/prune` 均会触发异步刷新，使释放的空间尽快可见。

## `policy.maxContainersPerPod`

`policy.maxContainersPerPod`（`0` 表示不限制）限制**单个 Pod 内同一时刻允许存在的内部容器总数**：已创建、运行中与已退出的容器全部计入（代理通过向 Pod 的 `dockerd` 请求 `GET /containers/json?all=1` 进行统计）。该限制不仅控制并发，还防止大量已退出容器堆积耗尽元数据与 inode。

- 限制在 Pod 级别生效：同一 Pod 内所有附加容器的代理共享同一个预占计数器。
- 每次 `POST /containers/create` 都会在统计前先预占一个名额并持有至 `dockerd` 响应完成，防止并发创建同时看到 `count < limit`；仅当 `existing + other in-flight creates < limit` 时才放行。
- 超限时请求返回 `429 Too Many Requests`，提示 `container limit exceeded (N/LIMIT containers in Pod, including stopped ones); remove unused containers with 'docker container prune -f'`。执行 `docker container prune -f`（或 `docker rm`）即可释放名额。
- 若无法从 `dockerd` 获取当前容器数，则采取 Fail-Closed 策略返回 `503 Service Unavailable`。
- 每次超限拒绝都会递增 `docker_nri_policy_denials_total{reason="max_containers"}`。
