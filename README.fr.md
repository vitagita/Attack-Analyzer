# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**Langues / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · **Français** · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Un analyseur autonome et haute performance d’attaques réseau en cluster, écrit en **Pure Rust** (zéro Python) : `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + ensembles `nftables` par lots + interface **Liquid Stealth SOC v2** intégrée.

## Aperçu et captures

| Couverture | Architecture du cluster |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**Exemple de graphique PPS (PNG Pure Rust) envoyé automatiquement sur Telegram lorsque `under_attack_pps` est dépassé :**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## Fonctionnalités principales (v2.0.0)

- **Binaire unique en 3 modes :** `--mode standalone | server | agent` (autonomie Local-First des agents, Anti-Poisoning, synchronisation delta `ban_seq`).
- **Base de signatures `sigdb` (`9 535` règles, signée `Ed25519` + `zstd 346 KB`) :** `70` intégrées + **8 flux externes** (**CISA KEV**, **Nuclei**, **ET Open**, **Abuse.ch Feodo Tracker**, **Spamhaus DROP**, **OWASP CRS 913–944**, **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + `regex-automata` linéaire (`100k CVE` : `p50 = 0.33 µs`), FP Safety Gate, `overrides.json`, rollback, déploiement canary et minuteur `systemd` quotidien à `04:15 UTC`.
- **Sonde passive Linux `AF_PACKET` (`--sniff`, `--sniff-autoban`) :** capture toutes les interfaces réseau (`SOCK_RAW`, `ETH_P_ALL`), analyse Ethernet II/VLAN/Raw-L3/HTTP, détecte les scans TCP XMAS/NULL/SYN-FIN/SYN et les scanners UDP haute fiabilité (`dpi_active_probe`, RFC 9000 GREASE `quic_scanner_probe` sur `:443`, `sip_scanner`, `http_udp_scanner`).
- **Pare-feu `nftables` par lots (`--firewall`) :** table `inet attack_analyzer` (`priority -10`), sets O(1) `whitelist_v4/v6` et `blocked_v4/v6` (`flags interval, timeout`), **`counter drop`** interrogé toutes les `5s` avec télémétrie par agent, protection contre les chevauchements CIDR, nouvelle tentative ligne par ligne et repli vers `iptables`/`ip6tables`. Les paquets répétés provenant d’IP bannies sont marqués `dropped_by_nft` sans écraser le TTL.
- **Notifications Telegram intelligentes :** Bot API direct + relais automatique via des nœuds étrangers du cluster (`POST /api/v1/cluster/telegram/relay`), `telegram_api_base` configurable (`ATTACK_ANALYZER_TG_API_BASE`) pour les clusters situés uniquement en Russie, masquage des jetons dans les logs, politique de routage par niveau/catégorie (`immediate` / `digest` / `off` / `inherit`) et synthèse horaire `dropped_by_nft` (ainsi que `POST /api/v1/telegram/digest/flush` manuel).
- **Auto-apprentissage et analyse des logs de services (`005`) :** retour en 1 clic (**« ✓ Pas une attaque »** / **« ⚠ Confirmer l’attaque »**), `allow_paths.json` personnalisé (avec protection anti-évasion), `clean_corpus.json` dans le FP Safety Gate, observateur de logs Pure Rust `tail -F` intégré (`nginx`/`angie`, `sshd_sftp` avec fenêtre de confiance de 15m, `custom` sur `regex-automata` linéaire), calibration à blanc `--learn-log` et `Learning Mode` (24–72 h).
- **Miroir HTTPS (`:443`) fail-open pour Nginx/Angie :** `POST /api/v1/inspect` (`204 No Content`, timeouts `50ms/100ms`, corps jusqu’à `64 KB`).
- **Protection contre le DDoS Smokescreen :** tampon protégé dédié `critical_incidents` et canal Telegram prioritaire (`biased;`).
- **Liste blanche inviolable :** sont protégés par défaut `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12` et `192.168.0.0/16`, ainsi que les `whitelist_cidrs`, `trusted_ips` et IP de tous les agents définis par l’utilisateur. Les sous-réseaux de documentation `203.0.113.0/24` et `198.51.100.0/24` sont des exemples d’adresses de test/opérateur et ne sont protégés qu’après ajout dans `ATTACK_ANALYZER_WHITELIST` ou `whitelist_cidrs`.
- **Interface Liquid Stealth SOC v2 (`web/index.html`) :** topologie temps réel à 5 nœuds, carte du monde équirectangulaire, Live Terminal avec badges `NFT DROP` / `BANNED` / `AUDIT`, compteurs `NFT drops` sur les KPI et les cartes d’agents, gestion des flux/paquets, carte de politique de notifications Telegram, bannissement par lots IP/CIDR, SIMD Playground et SSE temps réel.

## Documentation

- **[Wiki](wiki/Home.md)** — index des guides d’installation, configuration, cluster, API et exploitation *(en anglais)*
- **[docs/architecture.md](docs/architecture.md)** — architecture, diagrammes Mermaid, topologie de production à 5 nœuds, invariants, modules et performances *(en russe)*
- **[docs/tech-stack.md](docs/tech-stack.md)** — pile technique, dépendances `Cargo.toml`, compilation croisée `musl` et matrice de compatibilité OS *(en russe)*
- **[docs/protocols.md](docs/protocols.md)** — contrat complet de l’API REST/SSE (22 endpoints), protocole cluster, miroir Nginx, `AF_PACKET`, `nftables`, formats de fichiers et `ENV` *(en russe)*
- **[AGENTS.md](AGENTS.md)** — guide pour les agents IA et les développeurs, statut des spécifications et règles opérationnelles *(en russe)*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — notes sur la protection HTTPS (Nginx / Angie / Apache) *(en russe)*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — plan de compatibilité CentOS 6 et FreeBSD 8+ *(en russe)*

## Spécifications (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — implémenté
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — implémenté ([base de connaissances](specs/002-exploit-signature-db/knowledge-base.md), [performances](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — implémenté
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — implémenté (`AF_PACKET`, `nftables counter drop`, TLS `JA3`/`JA4`, décodeurs L7, Smokescreen CMS, NetFlow v5/v9/IPFIX, ports leurres)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — implémenté (`allow_paths.json`, `clean_corpus.json`, `log_watches.json`, `--learn-log`, `Learning Mode`, mode cluster `all`)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — implémenté (intégration FastNetMon Community/Advanced pour 100–400 Gbps)

## Démarrage rapide

```bash
# Vérification, tests et compilation release
cargo test --offline --all-targets
cargo build --release --offline

# Exécution locale (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Production : serveur central
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Production : agent edge (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

Référence complète de l’API et des variables d’environnement : **[docs/protocols.md](docs/protocols.md)**.

### Spécifications et documentation
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, décodeurs L7, Smokescreen CMS, NetFlow v5/v9/IPFIX, ports leurres
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — auto-apprentissage, `allow_paths.json`, `log_watches.json`, mode cluster `all`
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — intégration opérateur FastNetMon (100–400 Gbps)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — guide de configuration FastNetMon Community & Advanced
- [`.env.example`](.env.example) — modèle de variables d’environnement (les secrets et les vraies IP ne sont jamais stockés dans Git)
