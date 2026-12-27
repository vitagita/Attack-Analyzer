# REST и SSE API

**Языки / Languages:** [English](REST-and-SSE-API) · **Русский** · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

API использует формат JSON и обслуживается тем же процессом Axum, что и веб-интерфейс.

## Аутентификация

- Административные эндпоинты требуют `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>`
- Кластерные эндпоинты требуют `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`
- `/api/v1/health` является публичным
- `/` и `/index.html` публично отдают встроенный веб-интерфейс
- `GET /api/v1/stream` также принимает `?token=<token>` для EventSource

## Основные эндпоинты

| Эндпоинт | Назначение |
|---|---|
| `GET /api/v1/health` | Проверка работоспособности |
| `GET /api/v1/status` | Сводка о работе процесса |
| `GET /api/v1/honeypot` | Снимок состояния |
| `PUT /api/v1/honeypot/config` | Конфигурация во время выполнения |
| `POST /api/v1/honeypot/block` | Заблокировать один IP или CIDR |
| `POST /api/v1/honeypot/block-batch` | Заблокировать несколько целей |
| `DELETE /api/v1/honeypot/unblock/{target}` | Удалить блокировку |
| `POST /api/v1/inspect` | Инспекция зеркала Nginx/Angie |
| `GET /api/v1/stream` | Поток событий SSE |

## API базы сигнатур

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

## API обучения

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## API кластера

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay` (принимает необязательные `photo_b64` и `caption`)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## API сенсора и FastNetMon

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Поведение зеркала Nginx

Инспекция зеркала принимает не более 64 KiB, и эндпоинт всегда отвечает `204 No Content` после обработки по принципу fail-open. Инспекция запроса не должна добавлять задержку или блокировать ответ основного сервера.

Точный контракт, примеры запросов, JSON-схемы кластера и форматы файлов данных описаны в [docs/protocols.md](../docs/protocols.md).
