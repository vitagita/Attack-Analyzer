# OBWG Attack Analyzer Wiki

**Sprachen / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · **Deutsch** · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer ist ein autonomer, hochperformanter Netzwerkangriffsanalysator, geschrieben in Pure Rust. Er benötigt keine Python-Laufzeitumgebung und kann als eigenständiger Knoten (`standalone`), zentraler Server (`server`) oder Edge-Agent (`agent`) betrieben werden.

| Cover | Architektur |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Dokumentationsübersicht

- [Installation](DE-Installation) — Binärinstallation und Dienst-Einrichtung
- [Konfiguration](DE-Configuration) — CLI-Flags, Umgebungsvariablen, Secrets und Zustandsdateien
- [Architektur](DE-Architecture) — Verarbeitungsablauf und Systeminvarianten
- [Cluster](DE-Cluster) — Server-/Agent-Betrieb und Sperrsynchronisation
- [REST- und SSE-API](DE-REST-and-SSE-API) — Endpunkte und Authentifizierung
- [Signaturdatenbank](DE-Signature-Database) — Feeds, Bundles, Canary-Rollout und Signaturtests
- [Sensor und Firewall](DE-Sensor-and-Firewall) — AF_PACKET, nftables, Zähler und Köderdienste (Decoys)
- [Lernen und Logs](DE-Learning-and-Logs) — Feedback zu Fehlalarmen und Log-Kalibrierung
- [Telegram](DE-Telegram) — direkte Benachrichtigungen, Relay, Richtlinien und Digest-Zustellung
- [FastNetMon](DE-FastNetMon) — Carrier-Grade-Webhook-Integration
- [Fehlerbehebung](DE-Troubleshooting) — Diagnose und Wiederherstellung
- [Entwicklung](DE-Development) — Build, Tests, Benchmarks und Beitrags-Workflow

## Quelldokumentation

- [Architektur](../docs/architecture.md)
- [Tech-Stack](../docs/tech-stack.md)
- [Protokolle und API](../docs/protocols.md)
- [Nginx/Angie/Apache HTTPS-Hinweise](../docs/agent-https-protection-notes.md)
- [Kompatibilität mit älteren Betriebssystemen](../docs/legacy-os-compatibility-plan.md)
- [FastNetMon-Leitfaden](../docs/fastnetmon-integration.md)

## Sicherheitshinweise

Committen Sie niemals `.env`, `/etc/attack-analyzer*.env`, `state.json`, Telegram-Zugangsdaten oder private Bundle-Signierschlüssel. Halten Sie den Admin- und den Cluster-Bearer-Token getrennt. Die integrierten Loopback- und RFC1918-Bereiche stehen immer auf der Whitelist; fügen Sie Operator- und Monitoring-Netze explizit über `ATTACK_ANALYZER_WHITELIST` hinzu.
