# REST- und SSE-API

**Sprachen / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · **Deutsch** · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

Die API verwendet JSON und wird von demselben Axum-Prozess wie die Web-UI bereitgestellt.

## Authentifizierung

- Administrative Endpunkte erfordern `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>`
- Cluster-Endpunkte erfordern `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`
- `/api/v1/health` ist öffentlich
- `/` und `/index.html` liefern die integrierte UI öffentlich aus
- `GET /api/v1/stream` akzeptiert zusätzlich `?token=<token>` für EventSource

## Zentrale Endpunkte

| Endpunkt | Zweck |
|---|---|
| `GET /api/v1/health` | Erreichbarkeit (Liveness) |
| `GET /api/v1/status` | Laufzeitzusammenfassung |
| `GET /api/v1/honeypot` | Zustands-Snapshot |
| `PUT /api/v1/honeypot/config` | Laufzeitkonfiguration |
| `POST /api/v1/honeypot/block` | Einzelne IP oder CIDR sperren |
| `POST /api/v1/honeypot/block-batch` | Mehrere Ziele sperren |
| `DELETE /api/v1/honeypot/unblock/{target}` | Sperre aufheben |
| `POST /api/v1/inspect` | Nginx/Angie-Spiegelinspektion |
| `GET /api/v1/stream` | SSE-Ereignisstrom |

## Signatur-API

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

## Lern-API

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## Cluster-API

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay` (akzeptiert optional `photo_b64` und `caption`)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## Sensor- und FastNetMon-API

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Verhalten des Nginx-Mirrors

Die Spiegelinspektion akzeptiert maximal 64 KiB, und der Endpunkt antwortet nach der Fail-Open-Verarbeitung immer mit `204 No Content`. Die Inspektion darf keine Latenz hinzufügen oder die Antwort des Origin-Servers blockieren.

Für den genauen Vertrag, Anfragebeispiele, Cluster-JSON und Datendateiformate siehe [docs/protocols.md](../docs/protocols.md).
