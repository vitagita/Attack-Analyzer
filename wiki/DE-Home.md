# OBWG Attack Analyzer Wiki

**Sprachen / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · **Deutsch** · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer ist ein Rust-Dienst zur Erkennung von Netzwerk-Scannern, gängigen Web-Exploits und Brute-Force-Versuchen mit anschließender Sperrung über `nftables` (mit `iptables`-Fallback). Er wird zu einem einzelnen Binary ohne Python-Abhängigkeit kompiliert und läuft eigenständig (`standalone`), als zentraler Server (`server`) oder als Edge-Agent (`agent`).

| Cover | Architektur |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Dokumentationsübersicht

- [Installation](DE-Installation) — Binärinstallation und Betriebsmodi
- [Konfiguration](DE-Configuration) — CLI-Flags, Umgebungsvariablen, Secrets und `state.json`
- [Architektur](DE-Architecture) — Paketfluss, Module und Invarianten
- [Cluster](DE-Cluster) — Server-/Agent-Synchronisation, Wave-Telemetrie und PPS-Diagramme
- [REST- und SSE-API](DE-REST-and-SSE-API) — Endpunkte und Authentifizierung
- [Signaturdatenbank](DE-Signature-Database) — Feeds, signierte Bundles, Overrides und Tests
- [Sensor und Firewall](DE-Sensor-and-Firewall) — `AF_PACKET`, `nftables`, PPS-Spitzen und Decoys
- [Lernen und Logs](DE-Learning-and-Logs) — Feedback zu Fehlalarmen und Log-Kalibrierung
- [Telegram](DE-Telegram) — Bot API, Relay, Digests und PNG-PPS-Diagrammwarnungen
- [FastNetMon](DE-FastNetMon) — 100–400-Gbit/s-Webhook-Integration
- [Fehlerbehebung](DE-Troubleshooting) — häufige Prüfungen und Korrekturen
- [Entwicklung](DE-Development) — Build-, Test- und Benchmark-Befehle

## Einsatzbereich und Grenzen

- Er stoppt volumetrische Leitungssättigung nicht allein; kombinieren Sie ihn mit FastNetMon (BGP RTBH/FlowSpec) oder Scrubbing beim Provider.
- Hohe PPS allein führen nicht zu Sperren — blockiert wird nur Datenverkehr, der Signaturen oder L4-Heuristiken trifft.
- `AF_PACKET` und `nftables` stehen nur unter Linux zur Verfügung.

## Sicherheitshinweise

Committen Sie niemals `.env`, `/etc/attack-analyzer*.env`, `state.json`, Telegram-Tokens oder private Bundle-Signierschlüssel. Halten Sie den Admin- und den Agent-Bearer-Token getrennt. Loopback- und RFC1918-Bereiche stehen immer auf der Whitelist; fügen Sie öffentliche Operator-Netze explizit über `ATTACK_ANALYZER_WHITELIST` hinzu.
