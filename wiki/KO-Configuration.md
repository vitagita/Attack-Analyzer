# 설정

**언어 / Languages:** [English](Configuration) · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · **한국어**

설정은 CLI 옵션과 `ATTACK_ANALYZER_*` 환경 변수에서 가져옵니다. CLI 값과 환경 변수는 `clap`으로 파싱되며, 영구 상태는 `state.json`에 별도로 저장됩니다.

비밀 값이 없는 설정 템플릿으로 `.env.example`을 사용하세요:

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

값이 채워진 파일은 커밋하지 마세요.

## 핵심 설정

| 설정 | 용도 |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`, `server` 또는 `agent` |
| `ATTACK_ANALYZER_HTTP` | REST, SSE, UI 및 트랩 수신 주소 |
| `ATTACK_ANALYZER_STATE` | 원자적 상태 파일 경로 |
| `ATTACK_ANALYZER_TOKEN` | 관리자용 Bearer 토큰 |
| `ATTACK_ANALYZER_AGENT_TOKEN` | 클러스터 에이전트용 Bearer 토큰 |
| `ATTACK_ANALYZER_SERVER_URL` | 에이전트 모드의 중앙 서버 URL |
| `ATTACK_ANALYZER_AGENT_ID` | 고유한 엣지 노드 식별자 |
| `ATTACK_ANALYZER_REGION` | 선택적 노드 리전 레이블 |

## 센서 및 방화벽

| 설정 | 용도 |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | 패시브 `AF_PACKET` 캡처 활성화 |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | 확인된 스캐너 탐지 대상을 24시간 차단 |
| `ATTACK_ANALYZER_IFACE` | 인터페이스 이름; 비어 있거나 `all`이면 모든 인터페이스에서 수신 |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | `UNDER_ATTACK` 및 PNG 차트 알림을 발생시키는 PPS 임계값 (기본값 `5000`) |
| `ATTACK_ANALYZER_AUTO_AGG_24` | `/24`를 차단하기 전 60초 내 고유 IPv4 공격자 수 (`0`이면 비활성화) |
| `ATTACK_ANALYZER_DECOY_TCP` | 쉼표로 구분된 활성 TCP 디코이 포트 |
| `ATTACK_ANALYZER_DECOY_UDP` | 쉼표로 구분된 활성 UDP 디코이 포트 |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | NetFlow v5/v9 UDP 수신 주소 (예: `0.0.0.0:2055`) |
| `ATTACK_ANALYZER_IPFIX_ADDR` | IPFIX UDP 수신 주소 (예: `0.0.0.0:4739`) |
| `ATTACK_ANALYZER_FIREWALL` | 차단 집합을 `nftables` 또는 `iptables`와 동기화 |
| `ATTACK_ANALYZER_FW_TABLE` | nftables 테이블 이름 |
| `ATTACK_ANALYZER_FW_CHAIN` | iptables 폴백 체인 이름 |
| `ATTACK_ANALYZER_UDP` | 선택적 독립형 UDP 프로브 센서 주소 |

## 네트워크 보호

`ATTACK_ANALYZER_WHITELIST`는 쉼표로 구분된 IP 및 CIDR을 허용합니다. 루프백 및 사설 대역은 항상 보호됩니다. `ATTACK_ANALYZER_TRUSTED_IPS`는 이벤트 수집 및 전달된 IP 규칙에서 신뢰 대상으로 취급해야 할 인프라를 표시합니다.

보호 대역이나 등록된 클러스터 에이전트 주소와 겹치는 CIDR은 절대 추가하지 마세요. 화이트리스트와 겹치는 CIDR 차단은 거부됩니다.

## 시그니처 번들

| 설정 | 용도 |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | 다운로드된 피드 및 ETag 캐시 |
| `ATTACK_ANALYZER_BUNDLE_DIR` | 활성 번들 및 롤백 저장소 |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | 서버에서만 사용하는 Ed25519 개인 키 |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | 번들 검증에 사용하는 Ed25519 공개 키 |
| `ATTACK_ANALYZER_CANARY_AGENTS` | 단계적 승격을 위한 쉼표로 구분된 에이전트 ID |

키는 한 번만 생성하고 개인 키는 Git 외부에 보관하며 에이전트에는 공개 키만 배포하세요.

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`, `ATTACK_ANALYZER_TG_CHAT`, `ATTACK_ANALYZER_TG_API_BASE`는 직접 Bot API 전송을 설정합니다. 클러스터 에이전트는 중앙 서버나 접근 가능한 다른 노드를 통해 알림을 릴레이할 수 있습니다.

## 상태 파일

`state.json`은 `0600` 권한으로 원자적으로 기록됩니다. 여기에는 설정, 차단 기록, 신뢰 IP, Telegram 설정 및 시그니처/학습 상태가 포함됩니다. 절대 외부에 제공하거나 소스 제어에 복사해서는 안 됩니다.
