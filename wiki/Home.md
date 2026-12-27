# OBWG Attack Analyzer Wiki

**Languages:** **English** · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer is a Rust service for detecting network scanners, common web exploits, and brute-force attempts, then blocking offending addresses via `nftables` (with `iptables` fallback). It builds into a single binary with no Python dependency and runs standalone, as a central server, or as an edge agent.

| Cover | Architecture |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Documentation map

- [Installation](Installation) — binary setup and service modes
- [Configuration](Configuration) — CLI flags, environment variables, secrets, and `state.json`
- [Architecture](Architecture) — packet flow, modules, and invariants
- [Cluster](Cluster) — server/agent sync, wave telemetry, and PPS charts
- [REST and SSE API](REST-and-SSE-API) — endpoints and auth
- [Signature Database](Signature-Database) — feeds, signed bundles, overrides, and testing
- [Sensor and Firewall](Sensor-and-Firewall) — `AF_PACKET`, `nftables`, PPS spikes, and decoys
- [Learning and Logs](Learning-and-Logs) — false-positive feedback and log calibration
- [Telegram](Telegram) — Bot API, relay, digests, and PNG PPS chart alerts
- [FastNetMon](FastNetMon) — 100–400 Gbps webhook integration
- [Troubleshooting](Troubleshooting) — common checks and fixes
- [Development](Development) — build, test, and benchmark commands

## Scope and limits

- It does not stop volumetric link saturation on its own; pair it with FastNetMon (BGP RTBH/FlowSpec) or provider scrubbing.
- High PPS alone does not ban addresses — only traffic matching signatures or L4 heuristics is blocked.
- `AF_PACKET` and `nftables` are Linux-only.

## Security notes

Never commit `.env`, `/etc/attack-analyzer*.env`, `state.json`, Telegram tokens, or private bundle-signing keys. Keep admin and agent bearer tokens separate. Loopback and RFC1918 ranges are always whitelisted; add public operator networks explicitly via `ATTACK_ANALYZER_WHITELIST`.
