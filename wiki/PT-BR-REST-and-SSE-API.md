# API REST e SSE

**Idiomas / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · **Português** · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

A API usa JSON e é servida pelo mesmo processo Axum que a UI web.

## Autenticação

- Endpoints administrativos exigem `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>`
- Endpoints de cluster exigem `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`
- `/api/v1/health` é público
- `/` e `/index.html` servem a UI integrada publicamente
- `GET /api/v1/stream` também aceita `?token=<token>` para EventSource

## Endpoints principais

| Endpoint | Finalidade |
|---|---|
| `GET /api/v1/health` | Verificação de disponibilidade |
| `GET /api/v1/status` | Resumo de execução |
| `GET /api/v1/honeypot` | Instantâneo de estado |
| `PUT /api/v1/honeypot/config` | Configuração em tempo de execução |
| `POST /api/v1/honeypot/block` | Bloquear um IP ou CIDR |
| `POST /api/v1/honeypot/block-batch` | Bloquear múltiplos alvos |
| `DELETE /api/v1/honeypot/unblock/{target}` | Remover um bloqueio |
| `POST /api/v1/inspect` | Inspeção de espelho Nginx/Angie |
| `GET /api/v1/stream` | Fluxo de eventos SSE |

## API de assinaturas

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

## API de aprendizado

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## API de cluster

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay` (aceita `photo_b64` e `caption` opcionais)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## API do sensor e FastNetMon

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Comportamento do espelho Nginx

A inspeção de espelho aceita no máximo 64 KiB e o endpoint sempre responde `204 No Content` após o processamento *fail-open*. Inspecionar a requisição não deve adicionar latência nem bloquear a resposta de origem.

Para o contrato exato, exemplos de requisições, JSON de cluster e formatos de arquivos de dados, consulte [docs/protocols.md](../docs/protocols.md).
