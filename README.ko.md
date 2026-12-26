# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**언어 / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · **한국어**

**Pure Rust**(Python 제로)로 구축된 자율형 고성능 클러스터 네트워크 공격 분석기: `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + 배치 `nftables` sets + 내장 **Liquid Stealth SOC v2** UI.

## 개요 및 스크린샷

| 커버 | 클러스터 아키텍처 |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**`under_attack_pps` 초과 시 Telegram으로 자동 전송되는 PPS 차트 예시(Pure Rust PNG):**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## 주요 기능 (v2.0.0)

- **3가지 모드를 지원하는 단일 바이너리:** `--mode standalone | server | agent` (Local-First 에이전트 자율성, Anti-Poisoning, `ban_seq` 델타 동기화).
- **`sigdb` 시그니처 데이터베이스(`9,535`개 규칙, `Ed25519` 서명 + `zstd 346 KB`):** 내장 `70`개 + **8개 외부 피드**(**CISA KEV**, **Nuclei**, **ET Open**, **Abuse.ch Feodo Tracker**, **Spamhaus DROP**, **OWASP CRS 913–944**, **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + 선형 시간 `regex-automata` (`100k CVE`: `p50 = 0.33 µs`), FP Safety Gate, `overrides.json`, 롤백, 카나리 배포 및 매일 `04:15 UTC` `systemd` 타이머.
- **패시브 Linux `AF_PACKET` 센서(`--sniff`, `--sniff-autoban`):** 모든 네트워크 인터페이스(`SOCK_RAW`, `ETH_P_ALL`) 캡처, Ethernet II/VLAN/Raw-L3/HTTP 파싱, TCP XMAS/NULL/SYN-FIN/SYN 스캔 및 고신뢰도 UDP 스캐너(`dpi_active_probe`, `:443`의 RFC 9000 GREASE `quic_scanner_probe`, `sip_scanner`, `http_udp_scanner`) 탐지.
- **배치 `nftables` 방화벽(`--firewall`):** `inet attack_analyzer` 테이블(`priority -10`), O(1) 세트 `whitelist_v4/v6` 및 `blocked_v4/v6`(`flags interval, timeout`), `5s`마다 폴링하여 에이전트별 텔레메트리를 수집하는 **`counter drop`**, CIDR 중복 방지, 라인별 재시도 및 `iptables`/`ip6tables` 폴백. 차단된 IP의 반복 패킷은 TTL을 덮어쓰지 않고 `dropped_by_nft`로 표시.
- **스마트 Telegram 알림:** 직접 Bot API + 해외 클러스터 노드를 통한 자동 릴레이(`POST /api/v1/cluster/telegram/relay`), 러시아 전용 클러스터용 `telegram_api_base`(`ATTACK_ANALYZER_TG_API_BASE`) 설정, 로그 내 토큰 마스킹, 수준/카테고리별 라우팅 정책(`immediate` / `digest` / `off` / `inherit`), 시간당 `dropped_by_nft` 요약(수동 `POST /api/v1/telegram/digest/flush` 지원).
- **자가 학습 및 서비스 로그 분석(`005`):** 원클릭 피드백(**"✓ 공격 아님"** / **"⚠ 공격 확정"**), 사용자 정의 `allow_paths.json`(우회 방지 포함), FP Safety Gate의 `clean_corpus.json`, 내장 Pure Rust `tail -F` 로그 감시기(`nginx`/`angie`, 15m 신뢰 윈도우의 `sshd_sftp`, 선형 `regex-automata` 기반 `custom`), `--learn-log` 드라이런 보정 및 `Learning Mode`(24–72시간).
- **Nginx/Angie용 fail-open HTTPS(`:443`) 미러:** `POST /api/v1/inspect`(`204 No Content`, 타임아웃 `50ms/100ms`, 본문 최대 `64 KB`).
- **Smokescreen DDoS 보호:** 전용 보호 버퍼 `critical_incidents` 및 우선순위 Telegram 채널(`biased;`).
- **깨지지 않는 화이트리스트:** 기본적으로 `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`과 사용자 지정 `whitelist_cidrs`, `trusted_ips`, 모든 에이전트 IP가 보호됩니다. 문서용 서브넷 `203.0.113.0/24` 및 `198.51.100.0/24`는 테스트/운영자 주소 예시이며 `ATTACK_ANALYZER_WHITELIST` 또는 `whitelist_cidrs`에 추가한 경우에만 보호됩니다.
- **Liquid Stealth SOC v2 UI(`web/index.html`):** 실시간 5노드 토폴로지, 등장방형 세계 지도, `NFT DROP` / `BANNED` / `AUDIT` 배지가 있는 Live Terminal, KPI 및 에이전트 카드의 `NFT drops` 카운터, 피드/번들 관리, Telegram 알림 정책 카드, IP/CIDR 일괄 차단, SIMD Playground 및 실시간 SSE.

## 문서

- **[Wiki](wiki/Home.md)** — 설치, 설정, 클러스터, API 및 운영 가이드 안내 *(영어)*
- **[docs/architecture.md](docs/architecture.md)** — 아키텍처, Mermaid 다이어그램, 5노드 운영 토폴로지, 불변식, 모듈 및 성능 *(러시아어)*
- **[docs/tech-stack.md](docs/tech-stack.md)** — 기술 스택, `Cargo.toml` 의존성, `musl` 크로스 컴파일 및 OS 호환성 매트릭스 *(러시아어)*
- **[docs/protocols.md](docs/protocols.md)** — 전체 REST/SSE API 명세(22개 엔드포인트), 클러스터 프로토콜, Nginx 미러, `AF_PACKET`, `nftables`, 파일 형식 및 `ENV` *(러시아어)*
- **[AGENTS.md](AGENTS.md)** — AI 에이전트 및 개발자 가이드, 명세 상태 및 운영 규칙 *(러시아어)*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — HTTPS 보호 노트(Nginx / Angie / Apache) *(러시아어)*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — CentOS 6 및 FreeBSD 8+ 호환 계획 *(러시아어)*

## 명세 (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — 구현 완료
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — 구현 완료([지식 베이스](specs/002-exploit-signature-db/knowledge-base.md), [성능 아키텍처](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — 구현 완료
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — 구현 완료(`AF_PACKET`, `nftables counter drop`, TLS `JA3`/`JA4`, L7 디코더, Smokescreen CMS, NetFlow v5/v9/IPFIX, 디코이 포트)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — 구현 완료(`allow_paths.json`, `clean_corpus.json`, `log_watches.json`, `--learn-log`, `Learning Mode`, 클러스터 `all` 모드)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — 구현 완료(100–400 Gbps용 FastNetMon Community/Advanced 연동)

## 빠른 시작

```bash
# 검사, 테스트 및 릴리스 빌드
cargo test --offline --all-targets
cargo build --release --offline

# 로컬 실행 (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# 운영: 중앙 서버
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# 운영: 엣지 에이전트 (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

전체 API 및 환경 변수 레퍼런스: **[docs/protocols.md](docs/protocols.md)**.

### 명세 및 문서
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7 디코더, Smokescreen CMS, NetFlow v5/v9/IPFIX, 디코이 포트
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — 자가 학습, `allow_paths.json`, `log_watches.json`, 클러스터 `all` 모드
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — 통신사급 FastNetMon 연동(100–400 Gbps)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — FastNetMon Community & Advanced 설정 가이드
- [`.env.example`](.env.example) — 환경 변수 템플릿(시크릿과 실제 IP는 Git에 저장하지 않음)
