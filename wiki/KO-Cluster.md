# 클러스터 운영

**언어 / Languages:** [English](Cluster) · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · [Español](ES-Cluster) · [Français](FR-Cluster) · [Deutsch](DE-Cluster) · [Português](PT-BR-Cluster) · [العربية](AR-Cluster) · [हिन्दी](HI-Cluster) · [日本語](JA-Cluster) · **한국어**

클러스터는 하나의 중앙 서버와 하나 이상의 로컬 우선(local-first) 엣지 에이전트로 구성됩니다.

```mermaid
flowchart LR
  Agent1[edge-01] -->|하트비트 및 보고서| Server[중앙 서버]
  Agent2[edge-02] -->|하트비트 및 보고서| Server
  Agent3[edge-03] -->|하트비트 및 보고서| Server
  Server -->|차단 델타| Agent1
  Server -->|차단 델타| Agent2
  Server -->|차단 델타| Agent3
  Server -->|서명된 번들 매니페스트| Agent1
```

## 서버

서버는 에이전트를 등록하고, 보고된 차단 항목을 오염 방지(anti-poisoning) 규칙에 따라 검증하며, `ban_seq`를 유지하고 모든 서버 자동 차단을 델타 저널에 게시합니다.

## 에이전트

에이전트는 중앙 서버를 사용할 수 없는 경우에도 로컬 탐지 및 차단을 즉시 적용합니다. 주기적으로 이벤트와 로컬 차단을 보고하고 증분 차단 델타를 가져옵니다.

## 인증

모든 클러스터 호출에는 `ATTACK_ANALYZER_AGENT_TOKEN`을 사용하세요:

- `Authorization: Bearer <agent-token>`
- 관리 UI는 `ATTACK_ANALYZER_TOKEN` 사용
- 해지된 에이전트는 `403 Forbidden`을 수신

관리자 토큰을 클러스터 토큰으로 재사용하지 마세요.

## 동기화

차단 델타 엔드포인트는 `since_seq=N`을 받습니다:

- `add`: 차단 추가 또는 교체
- `remove`: 차단 제거
- `full_sync=true`: 델타 윈도를 초과한 후 에이전트 상태 전체 교체

서버는 또한 서명된 번들 매니페스트와 번들 다운로드 엔드포인트를 제공합니다. 에이전트는 번들을 핫 로드하기 전에 Ed25519 서명을 검증합니다.

## 오염 방지(Anti-poisoning)

보고된 차단을 수락하기 전에 서버는 다음을 수행합니다:

- IP 또는 CIDR 유효성 검사
- 화이트리스트와 겹치는 대상 거부
- 등록된 에이전트 IP 거부
- 기존 영구 차단을 TTL 하향 조정으로부터 보호

## 에이전트 상태 및 PPS 텔레메트리

서버는 하트비트 최신성을 기준으로 에이전트를 `online` 또는 `offline`으로 분류하고 노드별 최근 60개 샘플의 `pps_history`를 유지합니다. 하트비트에는 최신 `wave` 요약(`peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `smokescreen_events`, `wave_bans`, `top_proto_ports`, `top_sources`)도 포함됩니다.

UI는 에이전트 카드의 인라인 스파크라인, 통합 실시간 PPS 차트, 그리고 노드의 PNG 차트를 Telegram으로 수동 전송하는 버튼(`POST /api/v1/cluster/agents/{id}/send-chart`)을 제공합니다.
