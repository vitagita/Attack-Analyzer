# Telegram 알림

**언어 / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · **한국어**

Telegram 전송은 직접 Bot API 호출, 클러스터 릴레이, 경로별 정책 및 시간별 요약을 지원합니다.

## 직접 설정

다음을 설정하세요:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

기본 API 베이스 URL은 `https://api.telegram.org`입니다. 토큰은 로그에서 가려집니다.

## 전송 정책

정책은 카테고리별로 설정됩니다:

- `immediate`: 즉시 전송
- `digest`: 다음 플러시까지 누적
- `off`: 전송 안 함
- `inherit`: 기본 카테고리 동작 따름

요약 전송은 반복 스캐너 및 `dropped_by_nft` 이벤트에 유용합니다.

## 클러스터 릴레이

에이전트는 `POST /api/v1/cluster/telegram/relay`를 사용하여 중앙 서버나 접근 가능한 다른 노드로 Telegram 요청을 릴레이할 수 있습니다. 이를 통해 모든 엣지 노드에 직접 Telegram 또는 외부 네트워크 접근 권한이 필요하지 않습니다.

## 수동 작업

- 전송 테스트: `POST /api/v1/telegram/test`
- 요약 즉시 전송: `POST /api/v1/telegram/digest/flush`

UI에서 현재 정책과 대기 중인 요약 버킷을 확인할 수 있습니다.
