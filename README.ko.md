# OBWG Attack Analyzer

**언어 / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · **한국어**

네트워크 스캐너, 주요 웹 익스플로잇, 무차별 대입 시도를 탐지하고 `nftables`(`nft`가 없으면 `iptables`로 폴백)로 출발지 주소를 차단하는 Rust 서비스입니다. Python이나 외부 런타임 의존성 없이 약 7–8 MB 단일 바이너리로 컴파일됩니다.

| 개요 | 클러스터 구성 |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![클러스터 개요](docs/images/architecture-overview.jpg) |

## 동작 방식

동일한 바이너리가 세 가지 모드(`--mode`) 중 하나로 실행됩니다.

- `standalone` — 탐지, 방화벽, API, 웹 UI를 단일 프로세스에서 실행합니다.
- `server` — 공유 차단 목록을 유지하고 에이전트 보고를 수신하며, 시그니처 번들을 배포하고 Telegram 알림을 전송하며 웹 UI를 제공하는 중앙 노드입니다.
- `agent` — 로컬 트래픽을 검사하고 중앙 서버에 일시적으로 연결할 수 없더라도 로컬에서 `nftables`를 갱신하는 엣지 에이전트입니다.

## 구성 요소

- **시그니처 데이터베이스(`sigdb`)**: 내장 70개 규칙과 외부 피드(CISA KEV, Nuclei, ET Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base). 매칭은 `aho-corasick`과 선형 시간 `regex-automata`(ReDoS 없음)를 사용합니다. 번들은 `Ed25519`로 서명되고 `zstd`로 압축되며 로컬 `overrides.json`, 카나리 배포, 롤백을 지원합니다.
- **패킷 센서(`AF_PACKET`, Linux)**: 모든 인터페이스 또는 지정한 `--iface`에서 패시브 캡처를 수행합니다. TCP 스캔(SYN, XMAS, NULL, SYN+FIN), UDP 프로브(DPI/QUIC/SIP/HTTP), 증폭 프로브(NTP, SNMP, SSDP, Memcached, DNS `ANY`)를 탐지합니다. TLS `ClientHello`(`SNI`, `JA3`, `JA4`)와 L7 프로브(SSH, Redis, Docker API, SMB, RDP)도 파싱합니다. 선택적 디코이 포트와 NetFlow v5/v9/IPFIX 수집기가 내장되어 있습니다.
- **방화벽(`nftables`)**: 타임아웃과 `counter drop` 카운터가 있는 `blocked_v4`/`blocked_v6` 세트를 배치 갱신하며, `nft`가 없으면 `iptables`/`ip6tables`로 폴백합니다. 이미 차단된 IP의 반복 패킷은 TTL을 연장하지 않으며 `dropped_by_nft`로 집계됩니다.
- **PPS 급증 추적**: 고정 128 KB Count-Min Sketch와 16슬롯 Space-Saving Top-K 추적기로 `--under-attack-pps`를 감시합니다. 임계치 도달 시 요약에 상위 `port/proto` 쌍, 상위 출발지, 탐지 이벤트, 적용된 차단이 기록됩니다. UI에 노드별 실시간 PPS 차트가 표시되고 Telegram으로 PNG 차트가 자동 전송됩니다. 선택적 `/24` 집계(`--auto-agg-24-threshold`)로 서로 다른 공격자가 반복될 때 서브넷을 차단할 수 있습니다.
- **HTTPS 및 로그 검사**: Nginx/Angie의 fail-open `:443` 요청 미러링(`POST /api/v1/inspect`, 항상 `204` 반환), 서비스 로그용 내장 `tail -F` 감시기(Nginx/Angie, SSH/SFTP, FreePBX/Asterisk, FreeSWITCH, 메일, 데이터베이스, 사용자 지정 정규식), 보정용 차단 없는 `Learning Mode`를 제공합니다.
- **화이트리스트**: 루프백 및 RFC1918 대역(`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), 신뢰 IP, 등록된 에이전트 IP는 항상 보호됩니다. 공인 운영자 서브넷(`203.0.113.0/24` 같은 문서 예시 포함)은 `ATTACK_ANALYZER_WHITELIST` 또는 `whitelist_cidrs`에 추가한 경우에만 보호됩니다.
- **Telegram 알림**: 직접 Bot API, 사용자 지정 `telegram_api_base`, 또는 해외 클러스터 에이전트를 통한 릴레이를 지원합니다. 심각도/카테고리별 라우팅(`immediate`, `digest`, `off`)을 설정할 수 있으며 반복되는 `dropped_by_nft`는 주기적 요약으로 묶입니다.
- **FastNetMon(100–400 Gbps)**: FastNetMon Community 및 Advanced용 웹훅 연동. `signal_only`(기본값) 또는 `sync_bans` 모드로 동작하며 속도 제한, 보호 프리픽스, 에이전트를 통한 선택적 릴레이를 지원합니다.

![Telegram PPS 차트 예시](docs/images/telegram-pps-chart.png)

## 제한 사항

- **대규모 볼류메트릭 DDoS를 단독으로 흡수하지 못합니다.** 회선 용량을 보호하려면 상위 완화 계층(BGP RTBH/FlowSpec 기반 FastNetMon 또는 통신사 스크러빙)이 필요합니다.
- 높은 PPS만으로는 차단이 발생하지 않으며, 시그니처나 L4 휴리스틱에 일치한 주소만 차단됩니다.
- `AF_PACKET`과 `nftables`는 Linux 전용입니다. Windows 빌드는 로우 패킷 캡처 없이 HTTP/API, 시그니처 매칭, 로그 보정, `agent` 모드를 지원합니다.

## 빠른 시작

[`.env.example`](.env.example)을 `.env`(또는 권한 `0600`의 `/etc/attack-analyzer.env`)로 복사한 뒤 토큰과 `ATTACK_ANALYZER_WHITELIST`를 설정합니다.

```bash
# 테스트 및 빌드
cargo test --offline --all-targets
cargo build --release --offline

# 평가용 로컬 실행
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# 중앙 서버
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Linux 엣지 에이전트 (root 또는 CAP_NET_RAW + CAP_NET_ADMIN)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## 문서

- [Wiki](wiki/Home.md) — 설치, 설정, API, 문제 해결 가이드.
- [docs/architecture.md](docs/architecture.md) — 프로세스 설계, 패킷 흐름, 불변식, 모듈 구성 *(러시아어)*.
- [docs/tech-stack.md](docs/tech-stack.md) — 의존성, `musl` 크로스 컴파일, OS 지원 *(러시아어)*.
- [docs/protocols.md](docs/protocols.md) — REST/SSE API, 클러스터 프로토콜, Nginx 미러, `nftables`, 파일 형식, 환경 변수 *(러시아어)*.
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — FastNetMon Community 및 Advanced 설정 *(러시아어)*.
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — HTTPS 미러링 노트 *(러시아어)*.
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — CentOS 6 및 FreeBSD 8+ 노트 *(러시아어)*.
- [AGENTS.md](AGENTS.md) — 저장소 규칙 및 명세 상태 *(러시아어)*.

## 명세 (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — 코어 엔진, HTTP/UDP 트랩, 방화벽
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — 시그니처 DB 및 번들 ([지식 베이스](specs/002-exploit-signature-db/knowledge-base.md), [성능](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — server/agent 클러스터 및 SSH 배포
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7 디코더, Count-Min Sketch, NetFlow/IPFIX, 디코이 포트
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`, 로그 보정, `Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — FastNetMon 연동
