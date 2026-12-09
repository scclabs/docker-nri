# docker-nri

面向 Kubernetes 的 Pod 级沙箱化 Docker Engine NRI 守护进程，可在 **Pod Security Admission `baseline`** 约束下（`hostUsers: true`、无 `CAP_SYS_ADMIN`、`RuntimeDefault` seccomp、工作负载 Pod 无 `hostPath`）为工作负载安全提供原生 Docker 能力。

## 核心特性

`docker-nri` 通过 NRI（`20-docker-nri`，在更低索引的 rootfs/volume NRI 插件之后运行）接入宿主机 `containerd`，为显式声明注解的 Pod 分配受限于该 Pod 自身网络命名空间与 Cgroup 层级的独立上游 `dockerd` 实例：

- **临时快速模式（默认）**：基于宿主机 `containerd` 内容存储（独立命名空间 `docker-nri-<pod-uid>`），实现多 GB 预缓存基础镜像的零拷贝瞬时复用，并在 Pod 终止时彻底清理。
- **持久化块盘模式（`data-mount.<container>`）**：接管 kubelet 准备好的专用 `ReadWriteOnce` `ext4`/`xfs` PVC（并从用户容器挂载表中剥离原始挂载点），将 `dockerd` 切换为原生 `overlay2`，支持跨停止与跨节点调度持久保存镜像、构建缓存、卷及容器 `upperdir` 层。
- **同 Pod 多容器共享**：同一 Pod 内的多个容器均可通过 `docker.nri.scclabs.dev/mount.<container>` 接入（各自拥有独立挂载路径、`DOCKER_NRI_CLI_PLUGINS_DIR` 插件搜索路径以及可选的 `socket-uid`/`socket-gid`/`socket-mode`），安全共享同一个 `dockerd` 生命周期，直至最后一个附加容器退出。
- **按需懒启动、空闲自动休眠与 Watchdog 自愈**：默认开启按需启动（`lazy-start.<container>` / `lifecycle.defaultLazyStart`），直到收到首个 Docker 请求才拉起 `dockerd`；空闲超时（`idle-timeout.<container>` / `lifecycle.defaultIdleTimeout`）时自动停止 `dockerd` 同时保留容器内 `docker.sock` 代理监听以支持透明唤醒；后台维护循环在 `watchdogMaxRestarts`/`watchdogWindow` 窗口内自动拉起崩溃的守护进程、跟踪 Pod 原地资源调整（`memory.max`、`cpu.max`、`pids.max`），并在不中断追加句柄的情况下轮转过大的 `dockerd.log`。
- **双层纵深隔离**：
  1. **Per-Pod HTTP ReverseProxy**：拦截 `/plugins*`、`/swarm*`、`/nodes*`、`/services*`、`/secrets*`、`/configs*`；执行命名空间、镜像仓库白/黑名单与 `maxContainersPerPod` 策略及可选结构化审计日志；在临时模式下强制执行存储配额（超限时返回 `507 Insufficient Storage` 而非驱逐 Pod）并通过 `docker info` 与 `<mount>/quota.json` 暴露实时用量；通过 `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` 在 `/proc/<podPid>/root` 内严格解析绑定挂载；拒绝非白名单卷/日志驱动、不安全 `Sysctls` 及大小写变体 JSON 键绕过；并严格按 Pod 已分配设备快照展开 `--gpus` 与扩展设备。
  2. **`docker-nri-runc` OCI 包装器**：在容器创建前拦截 `runc` / `buildkit-runc`，默认将内部容器的 PID 命名空间嵌套为工作负载容器 PID 命名空间的**子命名空间**（单向可见：工作负载的 `ps`/`htop`/`nvidia-smi` 原生可见内部容器，内部容器则以隔离的 `PID 1` 运行）；将显式 `--net=host`/`--pid=host`/`--ipc=host`/`--uts=host` 重定向至 Pod 自身命名空间与 `/dev/shm`；将 Capabilities 裁剪至 9 项 PSA baseline 白名单（叠加与 Pod `CapBnd` 取交集后的 `policy.extraAllowedCapabilities`）；强制 `noNewPrivileges`、`OOMScoreAdj`、`RLIMIT_*`、`pids.max`、`Seccomp` 及 `net.ipv4.*`/`net.ipv6.*` sysctl 白名单；将 `cgroupsPath` 锁定在 `<podCgroup>/docker/<id>` 并自动注入只读 `<mount>/cgroup` 与 LXCFS。
- **GPU / 加速器与企业网络**：严格限定在已分配给外层 Pod 的 `/dev` 范围内支持 NVIDIA GPU/MIG、RDMA/InfiniBand、AMD ROCm/Intel GPU、昇腾 NPU 及管理员白名单设备；支持自定义网桥/IPv6/DNS、容器运行时镜像仓库镜像与 TLS 证书、出向代理（含安全继承 Pod 代理环境变量）以及嵌入式 BuildKit 自动垃圾回收。

## 快速安装

使用 Helm 安装到 `kube-system` 命名空间：

```bash
helm install docker-nri oci://ghcr.io/scclabs/charts/docker-nri \
  --namespace kube-system \
  --version 0.4.0
```

启用 Prometheus `ServiceMonitor`、结构化审计日志与私有镜像仓库 CA 证书：

```bash
helm upgrade --install docker-nri oci://ghcr.io/scclabs/charts/docker-nri \
  --namespace kube-system \
  --version 0.4.0 \
  --set metrics.serviceMonitor.enabled=true \
  --set audit.enabled=true \
  --set-file 'registryCerts.my-harbor\.local.ca\.crt=./harbor-ca.crt'
```

## 快速使用

在需要启用 Docker 能力的 Pod 上添加 `docker.nri.scclabs.dev/mount.<容器名>` 注解即可（无需特权模式或 `hostPath`）：

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: my-dev-pod
  annotations:
    docker.nri.scclabs.dev/mount.main: "/run/docker"
    docker.nri.scclabs.dev/storage-limit.main: "50Gi"
spec:
  containers:
    - name: main
      image: ubuntu:24.04
      command: ["sleep", "infinity"]
```

容器启动后会自动注入 `PATH`、`DOCKER_HOST` 与 `DOCKER_NRI_CLI_PLUGINS_DIR`，可直接执行 `docker`、`docker buildx` 与 `docker compose`。

### 常用 Pod 注解速览

| 注解 | 示例 | 说明 |
| --- | --- | --- |
| `docker.nri.scclabs.dev/mount.<container>` | `/run/docker` | 必填，启用沙箱 Docker 并挂载只读客户端、`docker.sock`、`cgroup`/`storage` 视图及状态文件 |
| `docker.nri.scclabs.dev/storage-limit.<container>` | `50Gi` | 临时模式下的可写存储配额上限（超限返回 `507`） |
| `docker.nri.scclabs.dev/data-mount.<container>` | `/mnt/docker-data` | 持久化 `ext4`/`xfs` 块卷挂载路径，接管为 `overlay2` `data-root` 并从容器挂载表中剥离 |
| `docker.nri.scclabs.dev/pid-mode.<container>` | `nested` | 内部容器默认 PID 命名空间拓扑：`nested`（默认，子 PIDNS 单向可见）或 `isolated`（兄弟 PIDNS） |
| `docker.nri.scclabs.dev/lazy-start.<container>` | `"true"` | 是否延迟至首个 Docker 请求到达时再启动 `dockerd` |
| `docker.nri.scclabs.dev/idle-timeout.<container>` | `30m` | 无运行容器且无请求持续该时长后自动停止 `dockerd`（`0` 或 `off` 禁用） |
| `docker.nri.scclabs.dev/socket-uid.<container>` | `"1000"` | `docker.sock` 属主 UID（未设置时独立回退至非 root CRI 用户 UID） |
| `docker.nri.scclabs.dev/socket-gid.<container>` | `"1000"` | `docker.sock` 属组 GID（未设置时独立回退至非 root CRI 用户 GID） |
| `docker.nri.scclabs.dev/socket-mode.<container>` | `"0600"` | `docker.sock` 权限模式（`0600` 或 `0660`，默认 `0660`） |

完整的注解校验规则、容器内状态文件（`<mount>/status.json` 与 `<mount>/quota.json`）、Daemon 启动参数以及 `config.json` / Helm Values 配置项请参阅 [配置参考](docs/configuration.md)。

## 文档目录

- [配置参考（docs/configuration.md）](docs/configuration.md)：Pod 注解完整校验规则、Daemon 启动参数、`config.json` 与 Helm Values 全部配置项、扩展设备与企业网络说明、容器内挂载布局、`status.json` / `quota.json` 字段规范、存储配额与 `maxContainersPerPod` 语义
- [可观测性与监控（docs/observability.md）](docs/observability.md)：Prometheus 指标参考、健康检查与指标监听端口、`ServiceMonitor` / `NetworkPolicy` 集成与审计日志说明
- [系统架构（docs/architecture.md）](docs/architecture.md)：核心组件、容器准入流程、Per-Pod 生命周期与代次状态机、磁盘目录布局、Bind Staging 引擎、PID 回绕防护与稀疏维护循环
- [安全模型（docs/security.md）](docs/security.md)：威胁模型、可信计算基（TCB）、纵深防御矩阵与审计事件
- [v0.4.0 实施方案（docs/implementation-plan.md）](docs/implementation-plan.md)：架构解耦、性能/规模优化与安全加固设计文档

## 许可证

Apache License 2.0
