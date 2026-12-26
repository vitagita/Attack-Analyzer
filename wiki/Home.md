# OBWG Attack Analyzer Wiki

**Languages:** **English** · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer is an autonomous, high-performance network attack analyzer written in Pure Rust. It has no Python runtime dependency and can operate as a standalone node, a central server, or an edge agent.

| Cover | Architecture |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Documentation map

- [Installation](Installation) - binary installation and service setup
- [Configuration](Configuration) - CLI flags, environment variables, secrets, and state files
- [Architecture](Architecture) - processing flow and system invariants
- [Cluster](Cluster) - server/agent operation and ban synchronization
- [REST and SSE API](REST-and-SSE-API) - endpoints and authentication
- [Signature Database](Signature-Database) - feeds, bundles, canary rollout, and signature testing
- [Sensor and Firewall](Sensor-and-Firewall) - AF_PACKET, nftables, counters, and decoy services
- [Learning and Logs](Learning-and-Logs) - false-positive feedback and log calibration
- [Telegram](Telegram) - direct notifications, relay, policies, and digest delivery
- [FastNetMon](FastNetMon) - carrier-grade webhook integration
- [Troubleshooting](Troubleshooting) - diagnostics and recovery
- [Development](Development) - build, test, benchmark, and contribution workflow

## Source documentation

- [Architecture](../docs/architecture.md)
- [Tech stack](../docs/tech-stack.md)
- [Protocols and API](../docs/protocols.md)
- [Nginx/Angie/Apache HTTPS notes](../docs/agent-https-protection-notes.md)
- [Legacy OS compatibility](../docs/legacy-os-compatibility-plan.md)
- [FastNetMon guide](../docs/fastnetmon-integration.md)

## Security notes

Never commit `.env`, `/etc/attack-analyzer*.env`, `state.json`, Telegram credentials, or private bundle-signing keys. Keep the admin and cluster bearer tokens separate. The built-in loopback and RFC1918 ranges are always whitelisted; add operator and monitoring networks explicitly through `ATTACK_ANALYZER_WHITELIST`.
