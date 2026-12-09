# 可观测性与监控

`docker-nri` 提供进程内健康探针、无锁 Prometheus 指标导出、结构化审计日志以及容器内只读状态文件，覆盖集群运维与工作负载自观测两类场景。

## 健康检查与指标监听端口

| 监听器 | 地址配置 | 暴露路径 | 说明 |
| --- | --- | --- | --- |
| 健康监听（Health） | `metrics.healthAddr`（默认 `:9091`，对应 Helm `health.port`） | `/healthz`、`/readyz` | 只要不与 `metrics.addr` 相同即始终启用，供 kubelet `httpGet` 探针使用，即使 `metrics.addr` 为空也能保证探针正常工作。 |
| 指标监听（Metrics） | `metrics.addr`（Helm 默认 `0.0.0.0:9090`，为空时禁用） | `/metrics`、`/healthz`、`/readyz` | 以 Prometheus 文本格式 v0.0.4 暴露指标，由 Headless Service `<release>-metrics` 与可选的 `ServiceMonitor` 暴露。 |

- **`/healthz`**：报告进程存活状态。
- **`/readyz`**：仅在当前 NRI 连接完成首次 `Synchronize` 后返回就绪，连接断开或进入关闭流程时立即转为未就绪。
- 指标计数器与仪表盘采用无锁原子操作更新，高并发请求下不产生锁竞争。

## Prometheus 指标参考

当 `metrics.enabled` 为 `true` 时，`/metrics` 暴露以下指标：

| 指标名称 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `docker_nri_build_info` | Gauge | `version` | 构建版本信息（恒为 `1`） |
| `docker_nri_active_pods` | Gauge | `mode`, `state` | 按存储模式与生命周期状态分组的活跃沙箱 Pod 数量 |
| `docker_nri_active_daemons` | Gauge | — | 当前正在运行的每 Pod `dockerd` 实例数 |
| `docker_nri_staged_binds` | Gauge | — | 跨 Pod 处于活跃状态的 `openat2` 暂存绑定挂载数量 |
| `docker_nri_pod_storage_used_bytes` | Gauge | `namespace`, `pod`, `mode` | 每个 Pod 实测已用存储字节数 |
| `docker_nri_pod_storage_limit_bytes` | Gauge | `namespace`, `pod`, `mode` | 每个 Pod 配置的存储配额上限字节数 |
| `docker_nri_quota_rejections_total` | Counter | — | 因触发临时存储配额而被 `507` 拒绝的写请求次数（涵盖 `/images/create`、`/images/load`、`/build`、`/containers/create`、`/commit`、`/volumes/create`、`/grpc`、`/session`） |
| `docker_nri_policy_denials_total` | Counter | `reason` | 被策略引擎拒绝的请求次数 |
| `docker_nri_daemon_spawns_total` | Counter | `trigger`, `result` | 每 Pod `dockerd` 拉起尝试次数（`trigger` 为 `nri`、`lazy`、`watchdog`） |
| `docker_nri_daemon_restarts_total` | Counter | — | 由 Watchdog 触发的 `dockerd` 重启次数 |
| `docker_nri_daemon_idle_stops_total` | Counter | — | 因空闲超时停止的 `dockerd` 次数 |
| `docker_nri_daemon_ready_duration_seconds` | Histogram | — | 从拉起 `dockerd` 到 `/_ping` 就绪的耗时分布 |
| `docker_nri_nri_callback_total` | Counter | `callback`, `result` | NRI 回调调用次数 |
| `docker_nri_nri_callback_duration_seconds` | Histogram | `callback` | NRI 回调执行延迟分布 |
| `docker_nri_proxy_requests_total` | Counter | `method`, `status_class` | 按 HTTP 方法与状态码分类统计的 ReverseProxy 请求数 |
| `docker_nri_proxy_request_duration_seconds` | Histogram | `method` | 按 HTTP 方法（`GET`、`POST`、`DELETE`、`PUT`、`HEAD`、`OPTIONS`、`PATCH`、`OTHER`）统计的 ReverseProxy 端到端请求延迟（含就绪等待、策略校验与流式响应） |
| `docker_nri_orphan_cleanups_total` | Counter | — | 已垃圾回收的孤儿 Pod 沙箱数量 |

## Helm 监控与网络策略集成

通过 Helm 开启 `ServiceMonitor`、`NetworkPolicy`（仅放行监控命名空间抓取 `metrics` 端口）与结构化审计日志：

```bash
helm upgrade --install docker-nri oci://ghcr.io/scclabs/charts/docker-nri \
  --namespace kube-system \
  --version 0.4.0 \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.serviceMonitor.interval=30s \
  --set metrics.networkPolicy.enabled=true \
  --set 'metrics.networkPolicy.allowedNamespaces={monitoring}' \
  --set audit.enabled=true
```

相关配置项的完整说明请参阅 [配置参考](configuration.md#configjson-与-helm-values)。

## 审计日志与容器内状态文件

- **结构化审计日志**：开启 `audit.enabled: true` 后，准入决策、策略拒绝、存储配额拒绝、容器创建/执行、镜像拉取/构建、卷创建以及守护进程拉起/Watchdog/空闲停止事件均会输出带 `audit=true` 的结构化日志；详见 [安全模型 — 审计](security.md#审计)。
- **容器内状态文件**：每个纳管容器的 `<mount>` 目录下均提供原子写入的 `<mount>/status.json`（生命周期状态与脱敏日志尾部）和 `<mount>/quota.json`（实时存储用量），无需访问 `dockerd` 即可直接读取；完整字段规范请参阅 [配置参考 — `<mount>/status.json`](configuration.md#mountstatusjson) 与 [`<mount>/quota.json`](configuration.md#mountquotajson)。
