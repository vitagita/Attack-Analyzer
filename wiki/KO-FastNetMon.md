# FastNetMon 연동

**언어 / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · [Español](ES-FastNetMon) · [Français](FR-FastNetMon) · [Deutsch](DE-FastNetMon) · [Português](PT-BR-FastNetMon) · [العربية](AR-FastNetMon) · [हिन्दी](HI-FastNetMon) · [日本語](JA-FastNetMon) · **한국어**

통신사급 연동은 FastNetMon Community 및 Advanced 신호를 수신하고 운영자 소유 차단 또는 신호 전용 처리를 적용합니다.

[상세 연동 가이드](../docs/fastnetmon-integration.md)를 참고하세요.

## 모드

- `signal_only`: 로컬 차단 조치 없이 인시던트만 기록
- `sync_bans`: 동기화된 블랙리스트 상태 유지
- `blackhole`: 업스트림 또는 FastNetMon Advanced 블랙홀 조치 게시
- `unban`: FastNetMon 소유 차단 제거

## 설정

다음을 설정하세요:

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- 분석기 설정의 보호 프리픽스 및 모드별 정책

## 소유권

FastNetMon 소유로 표시된 항목만 해당 연동에 의해 제거되어야 합니다. 분석기 소유 차단은 FastNetMon 차단 해제 요청으로 덮어쓰여서는 안 됩니다.

## 속도 제한 및 재전송 방지

웹훅 토큰, 요청 제한 및 보호 프리픽스 검사를 적용하세요. 통신사 신호는 인증된 클러스터 엔드포인트를 통해서만 에이전트로 릴레이하세요.
