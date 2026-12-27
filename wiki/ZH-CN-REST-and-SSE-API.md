# REST 与 SSE API

**语言 / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · **中文** · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

API 使用 JSON 格式，由与 Web UI 相同的 Axum 进程提供服务。

## 认证

- 管理端点需要 `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>`
- 集群端点需要 `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`
- `/api/v1/health` 为公开端点
- `/` 与 `/index.html` 公开提供内置 Web UI
- `GET /api/v1/stream` 也接受 `?token=<token>` 以兼容 EventSource

## 主要端点

| 端点 | 用途 |
|---|---|
| `GET /api/v1/health` | 存活检查 |
| `GET /api/v1/status` | 运行时摘要 |
| `GET /api/v1/honeypot` | 状态快照 |
| `PUT /api/v1/honeypot/config` | 运行时配置 |
| `POST /api/v1/honeypot/block` | 封禁单个 IP 或 CIDR |
| `POST /api/v1/honeypot/block-batch` | 批量封禁目标 |
| `DELETE /api/v1/honeypot/unblock/{target}` | 移除封禁 |
| `POST /api/v1/inspect` | Nginx/Angie 镜像检测 |
| `GET /api/v1/stream` | SSE 事件流 |

## 特征库 API

- `GET /api/v1/sigdb/stats`
- `GET /api/v1/sigdb/rules`
- `POST /api/v1/sigdb/test`
- `GET /api/v1/sigdb/bundle`
- `GET/PUT /api/v1/sigdb/feeds`
- `GET/PUT /api/v1/sigdb/overrides`
- `POST /api/v1/sigdb/reload`
- `POST /api/v1/sigdb/rollback`
- `POST /api/v1/sigdb/promote`
- `POST /api/v1/sigdb/update`

## 学习 API

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## 集群 API

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay`（接受可选的 `photo_b64` 和 `caption`）
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## 传感器与 FastNetMon API

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Nginx 镜像行为

镜像检测最多接受 64 KiB 数据，且在故障开放（fail-open）处理完成后始终返回 `204 No Content`。请求检测不得增加延迟或阻塞源站响应。

有关确切契约、请求示例、集群 JSON 以及数据文件格式，请参阅 [docs/protocols.md](../docs/protocols.md)。
