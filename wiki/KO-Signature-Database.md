# 시그니처 데이터베이스

**언어 / Languages:** [English](Signature-Database) · [Русский](RU-Signature-Database) · [中文](ZH-CN-Signature-Database) · [Español](ES-Signature-Database) · [Français](FR-Signature-Database) · [Deutsch](DE-Signature-Database) · [Português](PT-BR-Signature-Database) · [العربية](AR-Signature-Database) · [हिन्दी](HI-Signature-Database) · [日本語](JA-Signature-Database) · **한국어**

컴파일된 시그니처 데이터베이스는 큐레이션된 규칙, 가져온 위협 피드 및 추가 위협 인텔리전스를 결합합니다. 엔진은 빠른 1단계로 SIMD 다중 패턴 매칭을 사용하고 최종 검증에 선형 정규식 검증을 사용합니다.

## 피드 소스

이 프로젝트는 다음을 지원합니다:

- CISA KEV
- ProjectDiscovery Nuclei templates
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- 내장 큐레이션 규칙

활성 규칙 수와 번들 버전은 `/api/v1/sigdb/stats` 및 `/api/v1/sigdb/bundle`을 통해 보고됩니다.

## 번들 수명 주기

1. 피드를 가져와 `bundle.json`을 다시 빌드합니다.
2. 오탐 안전 게이트를 실행합니다.
3. Ed25519로 번들에 서명합니다.
4. zstd로 압축합니다.
5. 매니페스트를 게시합니다.
6. 선택적으로 지정된 에이전트 ID에 카나리 배포를 진행합니다.
7. 클러스터 전체로 승격하거나 이전 번들로 롤백합니다.

서명용 개인 키를 에이전트에 게시하거나 배포하지 마세요. 에이전트에는 `ATTACK_ANALYZER_BUNDLE_PUBKEY`만 필요합니다.

## 로컬 오버라이드

`overrides.json`은 원본 번들을 수정하지 않고 규칙 동작을 변경할 수 있습니다. 조사 시에는 감사 모드를, 명확히 검증된 오탐에는 비활성화 모드를 사용하세요.

## 규칙 테스트

원시 요청과 함께 `POST /api/v1/sigdb/test`를 사용하여 어떤 규칙이 매칭되었는지와 측정된 지연을 확인하세요.

컴파일된 규칙을 검색하려면 `GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>`를 사용하세요.

## 안전 게이트

활성 규칙 수 감소가 설정된 임계값을 초과하면 게시가 차단됩니다. 제거된 규칙 세트가 의도된 것임을 확인한 후에만 `--force-bundle`을 사용하세요.

설계 세부 정보 및 벤치마크 데이터는 [성능 아키텍처](../specs/002-exploit-signature-db/performance-architecture.md)를 참고하세요.
