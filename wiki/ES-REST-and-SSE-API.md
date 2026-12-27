# API REST y SSE

**Idiomas / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · **Español** · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

La API utiliza JSON y es servida por el mismo proceso Axum que la UI web.

## Autenticación

- Los endpoints administrativos requieren `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>`
- Los endpoints de clúster requieren `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`
- `/api/v1/health` es público
- `/` y `/index.html` sirven la UI integrada públicamente
- `GET /api/v1/stream` también acepta `?token=<token>` para EventSource

## Endpoints principales

| Endpoint | Propósito |
|---|---|
| `GET /api/v1/health` | Comprobación de actividad |
| `GET /api/v1/status` | Resumen de ejecución |
| `GET /api/v1/honeypot` | Instantánea de estado |
| `PUT /api/v1/honeypot/config` | Configuración en tiempo de ejecución |
| `POST /api/v1/honeypot/block` | Bloquear una IP o CIDR |
| `POST /api/v1/honeypot/block-batch` | Bloquear múltiples objetivos |
| `DELETE /api/v1/honeypot/unblock/{target}` | Eliminar un bloqueo |
| `POST /api/v1/inspect` | Inspección espejo de Nginx/Angie |
| `GET /api/v1/stream` | Flujo de eventos SSE |

## API de firmas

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

## API de aprendizaje

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## API de clúster

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay` (acepta `photo_b64` y `caption` opcionales)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## API del sensor y FastNetMon

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Comportamiento del espejo de Nginx

La inspección espejo acepta como máximo 64 KiB y el endpoint siempre responde `204 No Content` tras el procesamiento *fail-open*. Inspeccionar la solicitud no debe añadir latencia ni bloquear la respuesta del origen.

Para el contrato exacto, ejemplos de solicitudes, JSON de clúster y formatos de archivos de datos, consulta [docs/protocols.md](../docs/protocols.md).
