# OBWG Attack Analyzer

**Sprachen / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · **Deutsch** · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Ein Rust-Dienst, der Netzwerkscanner, gängige Web-Exploits und Brute-Force-Versuche erkennt und die betreffenden Adressen über `nftables` (mit `iptables`-Fallback) blockiert. Er kompiliert zu einem einzelnen Binary mit ~7–8 MB ohne Python oder externe Laufzeitabhängigkeiten.

| Übersicht | Cluster-Aufbau |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![Cluster-Übersicht](docs/images/architecture-overview.jpg) |

## Funktionsweise

Dasselbe Binary läuft in einem von drei Modi (`--mode`):

- `standalone` — Erkennung, Firewall, API und Weboberfläche in einem Prozess.
- `server` — zentraler Knoten, der die gemeinsame Sperrliste verwaltet, Agentenberichte empfängt, Signaturpakete verteilt, Telegram-Warnungen sendet und die Weboberfläche bereitstellt.
- `agent` — Edge-Agent, der den lokalen Datenverkehr untersucht und `nftables` lokal aktualisiert, selbst wenn der zentrale Server vorübergehend nicht erreichbar ist.

## Funktionsumfang

- **Signaturdatenbank (`sigdb`)**: 70 integrierte Regeln sowie externe Feeds (CISA KEV, Nuclei, ET Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base). Der Abgleich nutzt `aho-corasick` und `regex-automata` in linearer Laufzeit (kein ReDoS). Pakete werden mit `Ed25519` signiert und mit `zstd` komprimiert, inklusive lokalem `overrides.json`, Canary-Rollout und Rollback.
- **Paketsensor (`AF_PACKET`, Linux)**: passive Erfassung über alle Schnittstellen oder ein angegebenes `--iface`. Erkennt TCP-Scans (SYN, XMAS, NULL, SYN+FIN), UDP-Probes (DPI/QUIC/SIP/HTTP) und Amplification-Probes (NTP, SNMP, SSDP, Memcached, DNS `ANY`). Parst außerdem TLS `ClientHello` (`SNI`, `JA3`, `JA4`) und L7-Probes (SSH, Redis, Docker API, SMB, RDP). Optionale Decoy-Ports und ein NetFlow-v5/v9/IPFIX-Kollektor sind integriert.
- **Firewall (`nftables`)**: gebatchte Aktualisierungen der Sets `blocked_v4`/`blocked_v6` mit Timeouts und `counter drop`-Zählern; fehlt `nft`, erfolgt ein Fallback auf `iptables`/`ip6tables`. Wiederholte Pakete bereits gesperrter IPs verlängern die TTL nicht und werden als `dropped_by_nft` gezählt.
- **PPS-Spitzenerkennung**: ein fester 128 KB Count-Min Sketch und ein Space-Saving-Top-K-Tracker mit 16 Slots überwachen `--under-attack-pps`. Beim Auslösen erfasst die Wellenzusammenfassung die häufigsten `port/proto`-Paare, Top-Quellen, erkannten Ereignisse und verhängten Sperren. Die UI zeigt Live-PPS-Diagramme pro Knoten, und Telegram erhält automatisch ein PNG-Diagramm. Die optionale `/24`-Aggregation (`--auto-agg-24-threshold`) kann Subnetze nach wiederholten unterschiedlichen Angreifern sperren.
- **HTTPS- und Log-Prüfung**: Fail-open-Spiegelung von `:443`-Anfragen aus Nginx/Angie (`POST /api/v1/inspect`, liefert immer `204`), integrierte `tail -F`-Watcher für Dienstlogs (Nginx/Angie, SSH/SFTP, FreePBX/Asterisk, FreeSWITCH, Mail, Datenbanken, benutzerdefinierte Regex) und ein sperrfreier `Learning Mode` zur Kalibrierung.
- **Whitelist**: Loopback- und RFC1918-Bereiche (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), vertrauenswürdige IPs und registrierte Agenten-IPs sind immer geschützt. Öffentliche Betreibersubnetze (einschließlich Dokumentationsbeispielen wie `203.0.113.0/24`) werden nur geschützt, wenn sie über `ATTACK_ANALYZER_WHITELIST` oder `whitelist_cidrs` hinzugefügt werden.
- **Telegram-Warnungen**: direkte Bot API, benutzerdefiniertes `telegram_api_base` oder Relay über einen ausländischen Cluster-Agenten. Das Routing lässt sich je Schweregrad/Kategorie festlegen (`immediate`, `digest`, `off`), und wiederholte `dropped_by_nft`-Treffer werden in regelmäßigen Zusammenfassungen gebündelt.
- **FastNetMon (100–400 Gbps)**: Webhook-Integration für FastNetMon Community und Advanced im Modus `signal_only` (Standard) oder `sync_bans`, mit Ratenbegrenzung, geschützten Präfixen und optionalem Relay über Agenten.

![Beispiel eines Telegram-PPS-Diagramms](docs/images/telegram-pps-chart.png)

## Einschränkungen

- **Volumetrische DDoS-Angriffe werden nicht allein abgefangen**. Vorgelagerte Gegenmaßnahmen (FastNetMon mit BGP RTBH/FlowSpec oder Provider-Scrubbing) sind erforderlich, um die Leitungskapazität zu schützen.
- Hohe PPS allein lösen keine Sperren aus; blockiert werden nur Adressen, die auf Signaturen oder L4-Heuristiken treffen.
- `AF_PACKET` und `nftables` stehen nur unter Linux zur Verfügung. Windows-Builds unterstützen HTTP/API, Signaturabgleich, Log-Kalibrierung und den Modus `agent` ohne Raw-Paketerfassung.

## Schnellstart

Kopiere [`.env.example`](.env.example) nach `.env` (oder `/etc/attack-analyzer.env` mit Rechten `0600`) und setze die Tokens sowie `ATTACK_ANALYZER_WHITELIST`.

```bash
# Tests und Build
cargo test --offline --all-targets
cargo build --release --offline

# Lokaler Start zur Evaluierung
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Zentraler Server
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Linux-Edge-Agent (root oder CAP_NET_RAW + CAP_NET_ADMIN)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## Dokumentation

- [Wiki](wiki/Home.md) — Anleitungen zu Einrichtung, Konfiguration, API und Fehlerbehebung.
- [docs/architecture.md](docs/architecture.md) — Prozessaufbau, Paketfluss, Invarianten und Modulkarte *(auf Russisch)*.
- [docs/tech-stack.md](docs/tech-stack.md) — Abhängigkeiten, `musl`-Cross-Kompilierung und Betriebssystemunterstützung *(auf Russisch)*.
- [docs/protocols.md](docs/protocols.md) — REST/SSE-API, Cluster-Protokoll, Nginx-Mirror, `nftables`, Dateiformate und Umgebungsvariablen *(auf Russisch)*.
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — Einrichtung von FastNetMon Community und Advanced *(auf Russisch)*.
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — Hinweise zur HTTPS-Spiegelung *(auf Russisch)*.
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — Hinweise zu CentOS 6 und FreeBSD 8+ *(auf Russisch)*.
- [AGENTS.md](AGENTS.md) — Repository-Konventionen und Status der Spezifikationen *(auf Russisch)*.

## Spezifikationen (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — Kern-Engine, HTTP/UDP-Fallen, Firewall
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — Signaturdatenbank und Pakete ([Wissensdatenbank](specs/002-exploit-signature-db/knowledge-base.md), [Performance](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — Server/Agent-Cluster und SSH-Deployment
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7-Decoder, Count-Min Sketch, NetFlow/IPFIX, Decoy-Ports
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`, Log-Kalibrierung, `Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — FastNetMon-Integration
