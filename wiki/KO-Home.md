# OBWG Attack Analyzer 위키

**언어 / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · **한국어**

OBWG Attack Analyzer는 네트워크 스캐너, 흔한 웹 익스플로잇, 무차별 대입 시도를 탐지하고 공격 주소를 `nftables`(`iptables` 폴백 포함)로 차단하는 Rust 서비스입니다. Python 의존성 없는 단일 바이너리로 빌드되며 독립형, 중앙 서버 또는 엣지 에이전트로 실행됩니다.

| 커버 | 아키텍처 |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## 문서 구성

- [설치](KO-Installation) — 바이너리 설치 및 서비스 모드
- [설정](KO-Configuration) — CLI 플래그, 환경 변수, 비밀 값 및 `state.json`
- [아키텍처](KO-Architecture) — 패킷 흐름, 모듈 및 불변식
- [클러스터](KO-Cluster) — 서버/에이전트 동기화, 파동 텔레메트리 및 PPS 차트
- [REST 및 SSE API](KO-REST-and-SSE-API) — 엔드포인트 및 인증
- [시그니처 데이터베이스](KO-Signature-Database) — 피드, 서명된 번들, 오버라이드 및 테스트
- [센서 및 방화벽](KO-Sensor-and-Firewall) — `AF_PACKET`, `nftables`, PPS 급증 및 디코이
- [학습 및 로그](KO-Learning-and-Logs) — 오탐 피드백 및 로그 보정
- [Telegram](KO-Telegram) — Bot API, 릴레이, 요약 및 PNG PPS 차트 알림
- [FastNetMon](KO-FastNetMon) — 100–400 Gbps 웹훅 연동
- [문제 해결](KO-Troubleshooting) — 일반적인 점검 및 해결 방법
- [개발](KO-Development) — 빌드, 테스트 및 벤치마크 명령

## 범위 및 제한

- 볼류메트릭 회선 포화를 단독으로 막지 못합니다. FastNetMon(BGP RTBH/FlowSpec) 또는 제공업체 스크러빙과 함께 사용하세요.
- 높은 PPS만으로는 주소를 차단하지 않으며, 시그니처나 L4 휴리스틱에 일치하는 트래픽만 차단합니다.
- `AF_PACKET`과 `nftables`는 Linux 전용입니다.

## 보안 참고 사항

`.env`, `/etc/attack-analyzer*.env`, `state.json`, Telegram 토큰 또는 번들 서명용 개인 키를 절대 커밋하지 마세요. 관리자용 및 에이전트용 Bearer 토큰은 분리하여 보관하세요. 루프백 및 RFC1918 대역은 항상 화이트리스트에 포함되며, 공개 운영자 네트워크는 `ATTACK_ANALYZER_WHITELIST`를 통해 명시적으로 추가하세요.
