# REST and SSE API

**Languages:** **English** · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

The API uses JSON and is served by the same Axum process as the Web UI.

## Authentication

- Administrative endpoints require `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>`
- Cluster endpoints require `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`
- `/api/v1/health` is public
- `/` and `/index.html` serve the built-in UI publicly
- `GET /api/v1/stream` also accepts `?token=<token>` for EventSource

## Primary endpoints

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/health` | Liveness |
| `GET /api/v1/status` | Runtime summary |
| `GET /api/v1/honeypot` | State snapshot |
| `PUT /api/v1/honeypot/config` | Runtime configuration |
| `POST /api/v1/honeypot/block` | Ban one IP or CIDR |
| `POST /api/v1/honeypot/block-batch` | Ban multiple targets |
| `DELETE /api/v1/honeypot/unblock/{target}` | Remove a ban |
| `POST /api/v1/inspect` | Nginx/Angie mirror inspection |
| `GET /api/v1/stream` | SSE event stream |

## Signature API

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

## Learning API

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## Cluster API

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay` (accepts optional `photo_b64` and `caption`)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## Sensor and FastNetMon API

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Nginx mirror behavior

Mirror inspection accepts at most 64 KiB, and the endpoint always answers `204 No Content` after fail-open processing. Inspecting the request must not add latency or block the origin response.

For the exact contract, request examples, cluster JSON, and data-file formats, use [docs/protocols.md](../docs/protocols.md).
