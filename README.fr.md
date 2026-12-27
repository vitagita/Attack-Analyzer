# OBWG Attack Analyzer

**Langues / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · **Français** · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Un service en Rust qui détecte les scanners réseau, les exploits web courants et les tentatives de force brute, puis bloque les adresses fautives via `nftables` (avec repli sur `iptables`). Il se compile en un binaire unique d’environ ~7–8 MB sans Python ni dépendances externes à l’exécution.

| Vue d’ensemble | Topologie du cluster |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![Vue d’ensemble du cluster](docs/images/architecture-overview.jpg) |

## Fonctionnement

Le même binaire s’exécute dans l’un des trois modes (`--mode`) :

- `standalone` — détection, pare-feu, API et interface web dans un seul processus.
- `server` — nœud central qui détient la liste partagée des bannissements, reçoit les rapports des agents, distribue les paquets de signatures, envoie les alertes Telegram et sert l’interface web.
- `agent` — agent de périphérie qui inspecte le trafic local et met à jour `nftables` localement, même si le serveur central est temporairement inaccessible.

## Fonctionnalités

- **Base de signatures (`sigdb`)** : 70 règles intégrées plus des flux externes (CISA KEV, Nuclei, ET Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base). La correspondance utilise `aho-corasick` et `regex-automata` en temps linéaire (sans ReDoS). Les paquets sont signés avec `Ed25519` et compressés avec `zstd`, avec `overrides.json` local, déploiement canary et rollback.
- **Sonde de paquets (`AF_PACKET`, Linux)** : capture passive sur toutes les interfaces ou sur une interface `--iface` précise. Détecte les scans TCP (SYN, XMAS, NULL, SYN+FIN), les sondes UDP (DPI/QUIC/SIP/HTTP) et les sondes d’amplification (NTP, SNMP, SSDP, Memcached, DNS `ANY`). Analyse également TLS `ClientHello` (`SNI`, `JA3`, `JA4`) et les sondes L7 (SSH, Redis, Docker API, SMB, RDP). Des ports leurres optionnels et un collecteur NetFlow v5/v9/IPFIX sont intégrés.
- **Pare-feu (`nftables`)** : mises à jour par lots des ensembles `blocked_v4`/`blocked_v6` avec délais d’expiration et compteurs `counter drop`, avec repli sur `iptables`/`ip6tables` si `nft` est absent. Les paquets répétés provenant d’IP déjà bannies ne prolongent pas le TTL et sont comptés comme `dropped_by_nft`.
- **Suivi des pics PPS** : un Count-Min Sketch fixe de 128 KB et un compteur Space-Saving Top-K de 16 emplacements surveillent `--under-attack-pps`. Au déclenchement, le résumé de la vague enregistre les principales paires `port/proto`, les principales sources, les événements détectés et les bannissements appliqués. L’interface affiche des graphiques PPS en direct par nœud, et Telegram reçoit automatiquement un graphique PNG. L’agrégation `/24` optionnelle (`--auto-agg-24-threshold`) peut bloquer des sous-réseaux après plusieurs attaquants distincts répétés.
- **Inspection HTTPS et des logs** : réplication fail-open des requêtes `:443` depuis Nginx/Angie (`POST /api/v1/inspect`, renvoie toujours `204`), observateurs `tail -F` intégrés pour les logs de services (Nginx/Angie, SSH/SFTP, FreePBX/Asterisk, FreeSWITCH, messagerie, bases de données, regex personnalisées), et un `Learning Mode` sans bannissement pour la calibration.
- **Liste blanche** : les plages loopback et RFC1918 (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), les IP de confiance et les IP d’agents enregistrés sont toujours protégées. Les sous-réseaux publics d’opérateur (y compris les exemples de documentation comme `203.0.113.0/24`) ne sont protégés que s’ils sont ajoutés via `ATTACK_ANALYZER_WHITELIST` ou `whitelist_cidrs`.
- **Alertes Telegram** : Bot API directe, `telegram_api_base` personnalisé ou relais via un agent étranger du cluster. Le routage peut être défini par gravité/catégorie (`immediate`, `digest`, `off`), et les événements `dropped_by_nft` répétés sont regroupés dans des résumés périodiques.
- **FastNetMon (100–400 Gbps)** : intégration par webhook pour FastNetMon Community et Advanced en mode `signal_only` (par défaut) ou `sync_bans`, avec limitation de débit, préfixes protégés et relais optionnel via les agents.

![Exemple de graphique PPS Telegram](docs/images/telegram-pps-chart.png)

## Limites

- **Il n’absorbe pas les DDoS volumétriques à lui seul**. Une mitigation en amont (FastNetMon avec BGP RTBH/FlowSpec ou scrubbing opérateur) est nécessaire pour protéger la capacité du lien.
- Un PPS élevé à lui seul ne déclenche pas de bannissement ; seules les adresses correspondant aux signatures ou aux heuristiques L4 sont bloquées.
- `AF_PACKET` et `nftables` sont réservés à Linux. Les compilations Windows prennent en charge HTTP/API, la correspondance de signatures, la calibration de logs et le mode `agent` sans capture brute de paquets.

## Démarrage rapide

Copiez [`.env.example`](.env.example) vers `.env` (ou `/etc/attack-analyzer.env` avec les droits `0600`), puis définissez les jetons et `ATTACK_ANALYZER_WHITELIST`.

```bash
# Tests et compilation
cargo test --offline --all-targets
cargo build --release --offline

# Exécution locale pour évaluation
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Serveur central
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Agent de périphérie Linux (root ou CAP_NET_RAW + CAP_NET_ADMIN)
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

- [Wiki](wiki/Home.md) — guides d’installation, de configuration, d’API et de dépannage.
- [docs/architecture.md](docs/architecture.md) — conception des processus, flux de paquets, invariants et carte des modules *(en russe)*.
- [docs/tech-stack.md](docs/tech-stack.md) — dépendances, compilation croisée `musl` et support des OS *(en russe)*.
- [docs/protocols.md](docs/protocols.md) — API REST/SSE, protocole de cluster, miroir Nginx, `nftables`, formats de fichiers et variables d’environnement *(en russe)*.
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — configuration de FastNetMon Community et Advanced *(en russe)*.
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — notes sur la réplication HTTPS *(en russe)*.
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — notes pour CentOS 6 et FreeBSD 8+ *(en russe)*.
- [AGENTS.md](AGENTS.md) — conventions du dépôt et statut des spécifications *(en russe)*.

## Spécifications (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — moteur principal, pièges HTTP/UDP, pare-feu
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — base de signatures et paquets ([base de connaissances](specs/002-exploit-signature-db/knowledge-base.md), [performances](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — cluster serveur/agent et déploiement SSH
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, décodeurs L7, Count-Min Sketch, NetFlow/IPFIX, ports leurres
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`, calibration des logs, `Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — intégration FastNetMon
