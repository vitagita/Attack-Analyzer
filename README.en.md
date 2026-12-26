# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**Languages:** [Русский](README.md) · **English** · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

An autonomous, high-performance clustered network attack analyzer built in **Pure Rust** (zero Python): `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + batched `nftables` sets + embedded **Liquid Stealth SOC v2** UI.

## Overview & Screenshots

| Cover | Cluster Architecture |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**Sample PPS chart (Pure Rust PNG) sent automatically to Telegram when `under_attack_pps` is exceeded:**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## Key Features (v2.0.0)

- **Single binary in 3 modes:** `--mode standalone | server | agent` (Local-First agent autonomy, Anti-Poisoning, `ban_seq` delta synchronization).
- **`sigdb` signature database (`9,535` rules, `Ed25519`-signed + `zstd 346 KB`):** `70` built-in rules + **8 external feeds** (**CISA KEV**, **Nuclei**, **ET Open**, **Abuse.ch Feodo Tracker**, **Spamhaus DROP**, **OWASP CRS 913–944**, **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + linear-time `regex-automata` (`100k CVE`: `p50 = 0.33 µs`), FP Safety Gate, `overrides.json`, rollback, canary rollout, and daily `systemd` timer at `04:15 UTC`.
- **Passive Linux `AF_PACKET` sensor (`--sniff`, `--sniff-autoban`):** captures all network interfaces (`SOCK_RAW`, `ETH_P_ALL`), parses Ethernet II/VLAN/Raw-L3/HTTP, detects TCP XMAS/NULL/SYN-FIN/SYN scans and high-confidence UDP scanners (`dpi_active_probe`, RFC 9000 GREASE `quic_scanner_probe` on `:443`, `sip_scanner`, `http_udp_scanner`).
- **Batched `nftables` firewall (`--firewall`):** table `inet attack_analyzer` (`priority -10`), O(1) sets `whitelist_v4/v6` and `blocked_v4/v6` (`flags interval, timeout`), **`counter drop`** polled every `5s` with per-agent telemetry, CIDR overlap protection, per-line retry, and fallback to `iptables`/`ip6tables`. Repeated packets from banned IPs are tagged as `dropped_by_nft` without overwriting TTL.
- **Smart Telegram notifications:** direct Bot API + automatic relay through overseas cluster nodes (`POST /api/v1/cluster/telegram/relay`), configurable `telegram_api_base` (`ATTACK_ANALYZER_TG_API_BASE`) for Russia-only clusters, token masking in logs, routing policy by severity/category (`immediate` / `digest` / `off` / `inherit`), and hourly `dropped_by_nft` digest (plus manual `POST /api/v1/telegram/digest/flush`).
- **Self-learning and service log analysis (`005`):** 1-click feedback (**"✓ Not an attack"** / **"⚠ Confirm attack"**), custom `allow_paths.json` (with anti-evasion protection), `clean_corpus.json` in the FP Safety Gate, built-in Pure Rust `tail -F` log watcher (`nginx`/`angie`, `sshd_sftp` with a 15m trust window, `custom` powered by linear `regex-automata`), `--learn-log` dry-run calibration, and `Learning Mode` (24–72 h).
- **Fail-open HTTPS (`:443`) mirror for Nginx/Angie:** `POST /api/v1/inspect` (`204 No Content`, `50ms/100ms` timeouts, body up to `64 KB`).
- **Smokescreen DDoS protection:** dedicated protected `critical_incidents` buffer and prioritized Telegram channel (`biased;`).
- **Unbreakable Whitelist:** `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16` are protected by default, along with user-configured `whitelist_cidrs`, `trusted_ips`, and all agent IPs. Documentation subnets `203.0.113.0/24` and `198.51.100.0/24` are examples of test/operator addresses and are protected only after being added to `ATTACK_ANALYZER_WHITELIST` or `whitelist_cidrs`.
- **Liquid Stealth SOC v2 UI (`web/index.html`):** live 5-node topology, equirectangular world map, Live Terminal with `NFT DROP` / `BANNED` / `AUDIT` badges, `NFT drops` counters on KPIs and agent cards, feed/bundle management, Telegram notification policy card, batch IP/CIDR banning, SIMD Playground, and real-time SSE.

## Documentation

- **[Wiki](wiki/Home.md)** — guide map covering installation, configuration, cluster, API, and operations
- **[docs/architecture.md](docs/architecture.md)** — architecture, Mermaid diagrams, production 5-node topology, invariants, modules, and performance *(in Russian)*
- **[docs/tech-stack.md](docs/tech-stack.md)** — tech stack, `Cargo.toml` dependencies, `musl` cross-compilation, and OS compatibility matrix *(in Russian)*
- **[docs/protocols.md](docs/protocols.md)** — full REST/SSE API contract (22 endpoints), cluster protocol, Nginx mirror, `AF_PACKET`, `nftables`, file formats, and `ENV` *(in Russian)*
- **[AGENTS.md](AGENTS.md)** — guide for AI agents and developers, specification status, and operational rules *(in Russian)*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — HTTPS protection notes (Nginx / Angie / Apache) *(in Russian)*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — CentOS 6 and FreeBSD 8+ compatibility plan *(in Russian)*

## Specifications (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — implemented
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — implemented ([knowledge base](specs/002-exploit-signature-db/knowledge-base.md), [performance](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — implemented
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — implemented (`AF_PACKET`, `nftables counter drop`, TLS `JA3`/`JA4`, L7 decoders, Smokescreen CMS, NetFlow v5/v9/IPFIX, decoy ports)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — implemented (`allow_paths.json`, `clean_corpus.json`, `log_watches.json`, `--learn-log`, `Learning Mode`, cluster-wide `all` mode)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — implemented (FastNetMon Community/Advanced integration for 100–400 Gbps)

## Quick Start

```bash
# Check, test, and release build
cargo test --offline --all-targets
cargo build --release --offline

# Local run (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Production: central server
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Production: edge agent (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

Full API and environment variable reference: **[docs/protocols.md](docs/protocols.md)**.

### Specifications and Documentation
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7 decoders, Smokescreen CMS, NetFlow v5/v9/IPFIX, decoy ports
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — self-learning, `allow_paths.json`, `log_watches.json`, cluster-wide `all` mode
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — carrier-grade FastNetMon integration (100–400 Gbps)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — FastNetMon Community & Advanced setup guide
- [`.env.example`](.env.example) — environment variable template (secrets and real IPs are never stored in Git)
