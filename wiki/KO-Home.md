# OBWG Attack Analyzer 위키

**언어 / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · **한국어**

OBWG Attack Analyzer는 Pure Rust로 작성된 자율형 고성능 네트워크 공격 분석기입니다. Python 런타임 의존성이 없으며 독립형(standalone) 노드, 중앙 서버 또는 엣지 에이전트로 동작할 수 있습니다.

| 커버 | 아키텍처 |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## 문서 구성

- [설치](KO-Installation) - 바이너리 설치 및 서비스 설정
- [설정](KO-Configuration) - CLI 플래그, 환경 변수, 비밀 값 및 상태 파일
- [아키텍처](KO-Architecture) - 처리 흐름 및 시스템 불변식
- [클러스터](KO-Cluster) - 서버/에이전트 운영 및 차단 동기화
- [REST 및 SSE API](KO-REST-and-SSE-API) - 엔드포인트 및 인증
- [시그니처 데이터베이스](KO-Signature-Database) - 피드, 번들, 카나리 롤아웃 및 시그니처 테스트
- [센서 및 방화벽](KO-Sensor-and-Firewall) - AF_PACKET, nftables, 카운터 및 디코이 서비스
- [학습 및 로그](KO-Learning-and-Logs) - 오탐 피드백 및 로그 보정
- [Telegram](KO-Telegram) - 직접 알림, 릴레이, 정책 및 요약 전송
- [FastNetMon](KO-FastNetMon) - 통신사급 웹훅 연동
- [문제 해결](KO-Troubleshooting) - 진단 및 복구
- [개발](KO-Development) - 빌드, 테스트, 벤치마크 및 기여 워크플로

## 원본 문서

- [아키텍처](../docs/architecture.md)
- [기술 스택](../docs/tech-stack.md)
- [프로토콜 및 API](../docs/protocols.md)
- [Nginx/Angie/Apache HTTPS 노트](../docs/agent-https-protection-notes.md)
- [레거시 OS 호환성](../docs/legacy-os-compatibility-plan.md)
- [FastNetMon 가이드](../docs/fastnetmon-integration.md)

## 보안 참고 사항

`.env`, `/etc/attack-analyzer*.env`, `state.json`, Telegram 자격 증명 또는 번들 서명용 개인 키를 절대 커밋하지 마세요. 관리자용 및 클러스터용 Bearer 토큰은 분리하여 보관하세요. 내장 루프백 및 RFC1918 대역은 항상 화이트리스트에 포함되며, 운영자 및 모니터링 네트워크는 `ATTACK_ANALYZER_WHITELIST`를 통해 명시적으로 추가하세요.
