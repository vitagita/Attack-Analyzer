# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**Sprachen / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · **Deutsch** · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Ein autonomer, hochperformanter Cluster-Analysator für Netzwerkangriffe in **Pure Rust** (null Python): `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + gebatchte `nftables`-Sets + integrierte **Liquid Stealth SOC v2** UI.

## Übersicht & Screenshots

| Cover | Cluster-Architektur |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**Beispiel eines PPS-Diagramms (Pure Rust PNG), das bei Überschreitung von `under_attack_pps` automatisch an Telegram gesendet wird:**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## Hauptfunktionen (v2.0.0)

- **Einzelnes Binary in 3 Modi:** `--mode standalone | server | agent` (Local-First-Autonomie der Agenten, Anti-Poisoning, `ban_seq`-Delta-Synchronisation).
- **Signaturdatenbank `sigdb` (`9.535` Regeln, `Ed25519`-signiert + `zstd 346 KB`):** `70` integrierte + **8 externe Feeds** (**CISA KEV**, **Nuclei**, **ET Open**, **Abuse.ch Feodo Tracker**, **Spamhaus DROP**, **OWASP CRS 913–944**, **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + lineares `regex-automata` (`100k CVE`: `p50 = 0.33 µs`), FP Safety Gate, `overrides.json`, Rollback, Canary-Rollout und täglicher `systemd`-Timer um `04:15 UTC`.
- **Passiver Linux-`AF_PACKET`-Sensor (`--sniff`, `--sniff-autoban`):** erfasst alle Netzwerkschnittstellen (`SOCK_RAW`, `ETH_P_ALL`), parst Ethernet II/VLAN/Raw-L3/HTTP, erkennt TCP-XMAS/NULL/SYN-FIN/SYN-Scans sowie hochzuverlässige UDP-Scanner (`dpi_active_probe`, RFC 9000 GREASE `quic_scanner_probe` auf `:443`, `sip_scanner`, `http_udp_scanner`).
- **Gebatchte `nftables`-Firewall (`--firewall`):** Tabelle `inet attack_analyzer` (`priority -10`), O(1)-Sets `whitelist_v4/v6` und `blocked_v4/v6` (`flags interval, timeout`), **`counter drop`** alle `5s` abgefragt mit Telemetrie pro Agent, CIDR-Überlappungsschutz, zeilenweisem Retry und Fallback auf `iptables`/`ip6tables`. Wiederholte Pakete gebannter IPs werden ohne TTL-Überschreibung als `dropped_by_nft` markiert.
- **Intelligente Telegram-Benachrichtigungen:** direkte Bot API + automatisches Relay über ausländische Cluster-Knoten (`POST /api/v1/cluster/telegram/relay`), konfigurierbare `telegram_api_base` (`ATTACK_ANALYZER_TG_API_BASE`) für reine Russland-Cluster, Token-Maskierung in Logs, Routing-Richtlinie nach Schweregrad/Kategorie (`immediate` / `digest` / `off` / `inherit`) sowie stündliche `dropped_by_nft`-Zusammenfassung (zzgl. manuellem `POST /api/v1/telegram/digest/flush`).
- **Selbstlernen und Dienstlog-Analyse (`005`):** 1-Klick-Feedback (**„✓ Kein Angriff“** / **„⚠ Angriff bestätigen“**), benutzerdefiniertes `allow_paths.json` (mit Anti-Evasion-Schutz), `clean_corpus.json` im FP Safety Gate, integrierter Pure-Rust-`tail -F`-Log-Watcher (`nginx`/`angie`, `sshd_sftp` mit 15m-Vertrauensfenster, `custom` auf linearem `regex-automata`), `--learn-log`-Dry-Run-Kalibrierung und `Learning Mode` (24–72 Std.).
- **Fail-open HTTPS-(`:443`)-Mirror für Nginx/Angie:** `POST /api/v1/inspect` (`204 No Content`, Timeouts `50ms/100ms`, Body bis `64 KB`).
- **Schutz vor Smokescreen-DDoS:** eigener geschützter `critical_incidents`-Puffer und priorisierter Telegram-Kanal (`biased;`).
- **Unverletzliche Whitelist:** standardmäßig geschützt sind `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12` und `192.168.0.0/16` sowie benutzerdefinierte `whitelist_cidrs`, `trusted_ips` und alle Agenten-IPs. Die Dokumentationssubnetze `203.0.113.0/24` und `198.51.100.0/24` sind Beispiele für Test-/Betreiberadressen und werden erst nach dem Hinzufügen zu `ATTACK_ANALYZER_WHITELIST` oder `whitelist_cidrs` geschützt.
- **Liquid Stealth SOC v2 UI (`web/index.html`):** Live-Topologie für 5 Knoten, äquirektanguläre Weltkarte, Live Terminal mit `NFT DROP`-/ `BANNED`-/ `AUDIT`-Badges, `NFT drops`-Zähler auf KPIs und Agentenkarten, Feed-/Bundle-Verwaltung, Telegram-Benachrichtigungsrichtlinie, Batch-IP/CIDR-Sperre, SIMD Playground und Echtzeit-SSE.

## Dokumentation

- **[Wiki](wiki/Home.md)** — Übersicht der Anleitungen für Installation, Konfiguration, Cluster, API und Betrieb *(auf Englisch)*
- **[docs/architecture.md](docs/architecture.md)** — Architektur, Mermaid-Diagramme, produktive 5-Knoten-Topologie, Invarianten, Module und Performance *(auf Russisch)*
- **[docs/tech-stack.md](docs/tech-stack.md)** — Tech-Stack, `Cargo.toml`-Abhängigkeiten, `musl`-Cross-Kompilierung und OS-Kompatibilitätsmatrix *(auf Russisch)*
- **[docs/protocols.md](docs/protocols.md)** — vollständiger REST/SSE-API-Vertrag (22 Endpunkte), Cluster-Protokoll, Nginx-Mirror, `AF_PACKET`, `nftables`, Dateiformate und `ENV` *(auf Russisch)*
- **[AGENTS.md](AGENTS.md)** — Leitfaden für KI-Agenten und Entwickler, Spezifikationsstatus und Betriebsregeln *(auf Russisch)*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — Hinweise zum HTTPS-Schutz (Nginx / Angie / Apache) *(auf Russisch)*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — Kompatibilitätsplan für CentOS 6 und FreeBSD 8+ *(auf Russisch)*

## Spezifikationen (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — implementiert
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — implementiert ([Wissensdatenbank](specs/002-exploit-signature-db/knowledge-base.md), [Performance](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — implementiert
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — implementiert (`AF_PACKET`, `nftables counter drop`, TLS `JA3`/`JA4`, L7-Decoder, Smokescreen CMS, NetFlow v5/v9/IPFIX, Decoy-Ports)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — implementiert (`allow_paths.json`, `clean_corpus.json`, `log_watches.json`, `--learn-log`, `Learning Mode`, Cluster-Modus `all`)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — implementiert (FastNetMon-Community/Advanced-Integration für 100–400 Gbit/s)

## Schnellstart

```bash
# Prüfung, Tests und Release-Build
cargo test --offline --all-targets
cargo build --release --offline

# Lokaler Start (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Produktion: zentraler Server
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Produktion: Edge-Agent (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

Vollständige API- und Umgebungsvariablen-Referenz: **[docs/protocols.md](docs/protocols.md)**.

### Spezifikationen und Dokumentation
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7-Decoder, Smokescreen CMS, NetFlow v5/v9/IPFIX, Decoy-Ports
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — Selbstlernen, `allow_paths.json`, `log_watches.json`, Cluster-Modus `all`
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — Carrier-Grade FastNetMon-Integration (100–400 Gbit/s)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — Einrichtungsanleitung für FastNetMon Community & Advanced
- [`.env.example`](.env.example) — Vorlage für Umgebungsvariablen (Geheimnisse und echte IPs werden niemals in Git gespeichert)
