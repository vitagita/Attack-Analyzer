# API REST et SSE

**Langues / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · **Français** · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · [한국어](KO-REST-and-SSE-API)

L'API utilise JSON et est servie par le même processus Axum que l'interface Web.

## Authentification

- Les points de terminaison d'administration exigent `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>`
- Les points de terminaison de cluster exigent `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`
- `/api/v1/health` est public
- `/` et `/index.html` servent l'interface intégrée publiquement
- `GET /api/v1/stream` accepte aussi `?token=<token>` pour EventSource

## Points de terminaison principaux

| Point de terminaison | Rôle |
|---|---|
| `GET /api/v1/health` | Disponibilité (liveness) |
| `GET /api/v1/status` | Résumé d'exécution |
| `GET /api/v1/honeypot` | Instantané de l'état |
| `PUT /api/v1/honeypot/config` | Configuration à chaud |
| `POST /api/v1/honeypot/block` | Bannir une IP ou un CIDR |
| `POST /api/v1/honeypot/block-batch` | Bannir plusieurs cibles |
| `DELETE /api/v1/honeypot/unblock/{target}` | Supprimer un bannissement |
| `POST /api/v1/inspect` | Inspection du miroir Nginx/Angie |
| `GET /api/v1/stream` | Flux d'événements SSE |

## API des signatures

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

## API d'apprentissage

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
- `POST /api/v1/cluster/telegram/relay` (accepte `photo_b64` et `caption` en option)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## API du capteur et de FastNetMon

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Comportement du miroir Nginx

L'inspection du miroir accepte au maximum 64 KiB, et le point de terminaison répond toujours `204 No Content` après un traitement fail-open. L'inspection de la requête ne doit ni ajouter de latence ni bloquer la réponse d'origine.

Pour le contrat exact, les exemples de requêtes, le JSON du cluster et les formats de fichiers de données, consultez [docs/protocols.md](../docs/protocols.md).
