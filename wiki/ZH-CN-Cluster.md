# 集群运行

**语言 / Languages:** [English](Cluster) · [Русский](RU-Cluster) · **中文** · [Español](ES-Cluster) · [Français](FR-Cluster) · [Deutsch](DE-Cluster) · [Português](PT-BR-Cluster) · [العربية](AR-Cluster) · [हिन्दी](HI-Cluster) · [日本語](JA-Cluster) · [한국어](KO-Cluster)

集群由一台中心服务器和一个或多个本地优先的边缘代理组成。

```mermaid
flowchart LR
  Agent1["edge-01"] -->|心跳与上报| Server["中心服务器"]
  Agent2["edge-02"] -->|心跳与上报| Server
  Agent3["edge-03"] -->|心跳与上报| Server
  Server -->|封禁增量| Agent1
  Server -->|封禁增量| Agent2
  Server -->|封禁增量| Agent3
  Server -->|签名规则包清单| Agent1
```

## 服务器

服务器负责注册代理节点、根据防投毒规则校验上报的封禁、维护 `ban_seq`，并将每一条服务器自动封禁发布到增量日志中。

## 代理

即使中心服务器不可用，代理也会立即在本地执行检测与拦截。它会定期上报事件与本地封禁，并拉取增量封禁更新。

## 认证

所有集群调用均使用 `ATTACK_ANALYZER_AGENT_TOKEN`：

- `Authorization: Bearer <agent-token>`
- 管理 Web UI 使用 `ATTACK_ANALYZER_TOKEN`
- 已被吊销的代理会收到 `403 Forbidden`

切勿将管理员令牌复用作集群令牌。

## 同步机制

封禁增量端点接受 `since_seq=N` 参数：

- `add`：新增或替换封禁
- `remove`：移除封禁
- `full_sync=true`：当超出增量窗口时替换代理视图

服务器同时提供签名规则包清单和规则包下载端点。代理在热加载规则包之前会校验 Ed25519 签名。

## 防投毒机制

在接受上报的封禁之前，服务器会：

- 校验 IP 或 CIDR 格式
- 拒绝与白名单重叠的目标
- 拒绝已注册的代理 IP
- 保护现有永久封禁免遭 TTL 降级

## 代理健康状态与 PPS 遥测

服务器根据心跳新鲜度将代理分类为 `online` 或 `offline`，并为每个节点保存最近 60 个采样点的滚动 `pps_history`。心跳同时携带最新的 `wave` 摘要（`peak_at`、`total_wave_packets`、`heavy_hitters_seen`、`smokescreen_events`、`wave_bans`、`top_proto_ports`、`top_sources`）。

UI 在代理卡片上展示内联迷你折线图、合并的实时 PPS 图表，以及将节点 PNG 图表手动发送到 Telegram 的按钮（`POST /api/v1/cluster/agents/{id}/send-chart`）。
