# REST 및 SSE API

**언어 / Languages:** [English](REST-and-SSE-API) · [Русский](RU-REST-and-SSE-API) · [中文](ZH-CN-REST-and-SSE-API) · [Español](ES-REST-and-SSE-API) · [Français](FR-REST-and-SSE-API) · [Deutsch](DE-REST-and-SSE-API) · [Português](PT-BR-REST-and-SSE-API) · [العربية](AR-REST-and-SSE-API) · [हिन्दी](HI-REST-and-SSE-API) · [日本語](JA-REST-and-SSE-API) · **한국어**

API는 JSON을 사용하며 웹 UI와 동일한 Axum 프로세스에서 제공됩니다.

## 인증

- 관리자 엔드포인트는 `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>` 필요
- 클러스터 엔드포인트는 `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>` 필요
- `/api/v1/health`는 공개
- `/` 및 `/index.html`은 내장 UI를 공개로 제공
- `GET /api/v1/stream`은 EventSource용 `?token=<token>`도 허용

## 주요 엔드포인트

| 엔드포인트 | 용도 |
|---|---|
| `GET /api/v1/health` | 상태 확인(Liveness) |
| `GET /api/v1/status` | 런타임 요약 |
| `GET /api/v1/honeypot` | 상태 스냅샷 |
| `PUT /api/v1/honeypot/config` | 런타임 설정 |
| `POST /api/v1/honeypot/block` | 단일 IP 또는 CIDR 차단 |
| `POST /api/v1/honeypot/block-batch` | 여러 대상 차단 |
| `DELETE /api/v1/honeypot/unblock/{target}` | 차단 해제 |
| `POST /api/v1/inspect` | Nginx/Angie 미러 검사 |
| `GET /api/v1/stream` | SSE 이벤트 스트림 |

## 시그니처 API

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

## 학습 API

- `GET /api/v1/learning/status`
- `POST /api/v1/learning/mode`
- `GET/PUT /api/v1/learning/allow-paths`
- `GET /api/v1/learning/clean-corpus`
- `POST /api/v1/learning/not-an-attack`
- `POST /api/v1/learning/confirm-attack`
- `POST /api/v1/learning/calibrate`
- `GET/PUT /api/v1/learning/log-watches`

## 클러스터 API

- `POST /api/v1/cluster/heartbeat`
- `POST /api/v1/cluster/reports`
- `GET /api/v1/cluster/bans/delta`
- `GET /api/v1/cluster/bundle/manifest`
- `GET /api/v1/cluster/bundle/download`
- `POST /api/v1/cluster/telegram/relay` (선택적 `photo_b64` 및 `caption` 허용)
- `POST /api/v1/cluster/fastnetmon/relay`
- `GET /api/v1/cluster/agents`
- `POST /api/v1/cluster/agents/{id}/send-chart`
- `DELETE /api/v1/cluster/agents/{id}`
- `GET/PUT /api/v1/cluster/settings`
- `POST /api/v1/cluster/settings/generate-token`
- `POST /api/v1/cluster/deploy-ssh`

## 센서 및 FastNetMon API

- `GET /api/v1/sensor/status`
- `POST /api/v1/integrations/fastnetmon/webhook`
- `GET/PUT /api/v1/integrations/fastnetmon/settings`
- `GET /api/v1/integrations/fastnetmon/status`
- `POST /api/v1/integrations/fastnetmon/blackhole`
- `DELETE /api/v1/integrations/fastnetmon/blackhole/{ip}`

## Nginx 미러 동작

미러 검사는 최대 64 KiB를 허용하며, fail-open 처리 후 엔드포인트는 항상 `204 No Content`로 응답합니다. 요청 검사는 지연을 추가하거나 원본 응답을 차단해서는 안 됩니다.

정확한 규약, 요청 예제, 클러스터 JSON 및 데이터 파일 형식은 [docs/protocols.md](../docs/protocols.md)를 참고하세요.
