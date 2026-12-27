# REST および SSE API

**言語 / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · **日本語** · [한국어](KO-REST-and-SSE-API)

API は JSON 形式を使用し、Web UI と同じ Axum プロセスから提供されます。

## 認証

- 管理エンドポイントには `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>` が必要
- クラスターエンドポイントには `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>` が必要
- `/api/v1/health` は公開エンドポイント
- `/` および `/index.html` は組み込み UI を公開配信
- `GET /api/v1/stream` は EventSource 用に `?token=<token>` も受理

## 主要エンドポイント

| エンドポイント | 用途 |
|---|---|
| `GET /api/v1/health` | 死活監視 |
| `GET /api/v1/status` | ランタイム概要 |
| `GET /api/v1/honeypot` | 状態スナップショット |
| `PUT /api/v1/honeypot/config` | ランタイム設定 |
| `POST /api/v1/honeypot/block` | 単一 IP または CIDR を遮断 |
| `POST /api/v1/honeypot/block-batch` | 複数対象を一括遮断 |
| `DELETE /api/v1/honeypot/unblock/{target}` | 遮断を解除 |
| `POST /api/v1/inspect` | Nginx/Angie ミラー検査 |
| `GET /api/v1/stream` | SSE イベントストリーム |

## シグネチャ API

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

## 学習 API

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## クラスター API

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay`（任意の `photo_b64` と `caption` を受理）
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## センサーおよび FastNetMon API

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Nginx ミラー動作

ミラー検査は最大 64 KiB を受け取り、フェイルオープン処理後に常に `204 No Content` を返します。リクエストの検査がレイテンシを追加したり、オリジンレスポンスをブロックしたりしてはいけません。

正確な契約、リクエスト例、クラスター JSON、データファイル形式については [docs/protocols.md](../docs/protocols.md) を参照してください。
