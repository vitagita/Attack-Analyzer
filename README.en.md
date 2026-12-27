# OBWG Attack Analyzer

**Languages:** [Русский](README.md) · **English** · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

A Rust service that detects network scanners, common web exploits, and brute-force attempts, then blocks offending addresses through `nftables` (with `iptables` fallback). It compiles into a single ~7–8 MB binary with no Python or external runtime dependencies.

| Overview | Cluster layout |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![Cluster overview](docs/images/architecture-overview.jpg) |

## How it works

The same binary runs in one of three modes (`--mode`):

- `standalone` — detection, firewall, API, and web UI in one process.
- `server` — central node that holds the shared ban list, receives agent reports, distributes signature bundles, sends Telegram alerts, and serves the web UI.
- `agent` — edge agent that inspects local traffic and updates `nftables` locally, even if the central server is temporarily unreachable.

## What it includes

- **Signature database (`sigdb`)**: 70 built-in rules plus external feeds (CISA KEV, Nuclei, ET Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base). Matching uses `aho-corasick` and linear-time `regex-automata` (no ReDoS). Bundles are signed with `Ed25519` and compressed with `zstd`, with local `overrides.json`, canary rollout, and rollback.
- **Packet sensor (`AF_PACKET`, Linux)**: passive capture across all interfaces or a specific `--iface`. Detects TCP scans (SYN, XMAS, NULL, SYN+FIN), UDP probes (DPI/QUIC/SIP/HTTP), and amplification probes (NTP, SNMP, SSDP, Memcached, DNS `ANY`). Also parses TLS `ClientHello` (`SNI`, `JA3`, `JA4`) and L7 probes (SSH, Redis, Docker API, SMB, RDP). Optional decoy ports and a NetFlow v5/v9/IPFIX collector are built in.
- **Firewall (`nftables`)**: batched updates to `blocked_v4`/`blocked_v6` sets with timeouts and `counter drop` counters, falling back to `iptables`/`ip6tables` if `nft` is missing. Repeated packets from already-banned IPs do not extend TTL and are counted as `dropped_by_nft`.
- **PPS spike tracking**: a fixed 128 KB Count-Min Sketch and a 16-slot Space-Saving Top-K tracker monitor `--under-attack-pps`. When triggered, the wave summary records top `port/proto` pairs, top sources, detected events, and bans applied. The UI renders live per-node PPS charts, and Telegram receives a PNG chart automatically. Optional `/24` aggregation (`--auto-agg-24-threshold`) can block subnets after repeated distinct attackers.
- **HTTPS and log inspection**: fail-open `:443` request mirroring from Nginx/Angie (`POST /api/v1/inspect`, always returns `204`), built-in `tail -F` watchers for service logs (Nginx/Angie, SSH/SFTP, FreePBX/Asterisk, FreeSWITCH, mail, databases, custom regex), and a ban-free `Learning Mode` for calibration.
- **Whitelist**: loopback and RFC1918 ranges (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), trusted IPs, and registered agent IPs are always protected. Public operator subnets (including documentation examples like `203.0.113.0/24`) are only protected when added via `ATTACK_ANALYZER_WHITELIST` or `whitelist_cidrs`.
- **Telegram alerts**: direct Bot API, custom `telegram_api_base`, or relay through a foreign cluster agent. Routing can be set per severity/category (`immediate`, `digest`, `off`), and repeated `dropped_by_nft` hits are grouped into periodic digests.
- **FastNetMon (100–400 Gbps)**: webhook integration for FastNetMon Community and Advanced in `signal_only` (default) or `sync_bans` mode, with rate limiting, protected prefixes, and optional relay through agents.

![Sample Telegram PPS chart](docs/images/telegram-pps-chart.png)

## Limitations

- It **does not absorb volumetric DDoS on its own**. Upstream mitigation (FastNetMon with BGP RTBH/FlowSpec or provider scrubbing) is required to protect link capacity.
- High PPS alone does not trigger bans; only addresses matching signatures or L4 heuristics are blocked.
- `AF_PACKET` and `nftables` are Linux-only. Windows builds support HTTP/API, signature matching, log calibration, and `agent` mode without raw packet capture.

## Quick start

Copy [`.env.example`](.env.example) to `.env` (or `/etc/attack-analyzer.env` with mode `0600`), then set tokens and `ATTACK_ANALYZER_WHITELIST`.

```bash
# Test and build
cargo test --offline --all-targets
cargo build --release --offline

# Local run for evaluation
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Central server
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Linux edge agent (root or CAP_NET_RAW + CAP_NET_ADMIN)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## Documentation

- [Wiki](wiki/Home.md) — setup, configuration, API, and troubleshooting guides.
- [docs/architecture.md](docs/architecture.md) — process design, packet flow, invariants, and module map *(in Russian)*.
- [docs/tech-stack.md](docs/tech-stack.md) — dependencies, `musl` cross-compilation, and OS support *(in Russian)*.
- [docs/protocols.md](docs/protocols.md) — REST/SSE API, cluster protocol, Nginx mirror, `nftables`, file formats, and env vars *(in Russian)*.
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — FastNetMon Community and Advanced setup *(in Russian)*.
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — HTTPS mirroring notes *(in Russian)*.
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — CentOS 6 and FreeBSD 8+ notes *(in Russian)*.
- [AGENTS.md](AGENTS.md) — repository conventions and spec status *(in Russian)*.

## Specifications (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — core engine, HTTP/UDP traps, firewall
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — signature DB and bundles ([knowledge base](specs/002-exploit-signature-db/knowledge-base.md), [performance](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — server/agent cluster and SSH deploy
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7 decoders, Count-Min Sketch, NetFlow/IPFIX, decoy ports
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`, log calibration, `Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — FastNetMon integration
