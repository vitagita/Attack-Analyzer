# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**Idiomas / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · **Español** · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Un analizador autónomo de ataques de red en clúster y de alto rendimiento escrito en **Pure Rust** (cero Python): `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + conjuntos `nftables` por lotes + interfaz **Liquid Stealth SOC v2** integrada.

## Vista general y capturas

| Portada | Arquitectura del clúster |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**Ejemplo de gráfico PPS (PNG en Pure Rust) enviado automáticamente a Telegram al superar `under_attack_pps`:**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## Características principales (v2.0.0)

- **Binario único en 3 modos:** `--mode standalone | server | agent` (autonomía de agentes Local-First, Anti-Poisoning, sincronización delta `ban_seq`).
- **Base de firmas `sigdb` (`9.535` reglas, firmada con `Ed25519` + `zstd 346 KB`):** `70` integradas + **8 feeds externos** (**CISA KEV**, **Nuclei**, **ET Open**, **Abuse.ch Feodo Tracker**, **Spamhaus DROP**, **OWASP CRS 913–944**, **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + `regex-automata` lineal (`100k CVE`: `p50 = 0.33 µs`), FP Safety Gate, `overrides.json`, rollback, despliegue canary y temporizador `systemd` diario a las `04:15 UTC`.
- **Sensor pasivo Linux `AF_PACKET` (`--sniff`, `--sniff-autoban`):** captura todas las interfaces de red (`SOCK_RAW`, `ETH_P_ALL`), analiza Ethernet II/VLAN/Raw-L3/HTTP y detecta escaneos TCP XMAS/NULL/SYN-FIN/SYN y escáneres UDP de alta confianza (`dpi_active_probe`, RFC 9000 GREASE `quic_scanner_probe` en `:443`, `sip_scanner`, `http_udp_scanner`).
- **Firewall `nftables` por lotes (`--firewall`):** tabla `inet attack_analyzer` (`priority -10`), sets O(1) `whitelist_v4/v6` y `blocked_v4/v6` (`flags interval, timeout`), **`counter drop`** consultado cada `5s` con telemetría por agente, protección contra solapamiento CIDR, reintento línea por línea y fallback a `iptables`/`ip6tables`. Los paquetes repetidos desde IP bloqueadas se marcan como `dropped_by_nft` sin sobrescribir el TTL.
- **Notificaciones inteligentes de Telegram:** Bot API directo + retransmisión automática a través de nodos extranjeros del clúster (`POST /api/v1/cluster/telegram/relay`), `telegram_api_base` configurable (`ATTACK_ANALYZER_TG_API_BASE`) para clústeres exclusivamente en Rusia, enmascaramiento de tokens en logs, política de enrutamiento por nivel/categoría (`immediate` / `digest` / `off` / `inherit`) y resumen horario de `dropped_by_nft` (más `POST /api/v1/telegram/digest/flush` manual).
- **Autoaprendizaje y análisis de logs de servicios (`005`):** retroalimentación en 1 clic (**"✓ No es un ataque"** / **"⚠ Confirmar ataque"**), `allow_paths.json` personalizable (con protección anti-evasión), `clean_corpus.json` en FP Safety Gate, observador de logs Pure Rust `tail -F` integrado (`nginx`/`angie`, `sshd_sftp` con ventana de confianza de 15m, `custom` con `regex-automata` lineal), calibración dry-run `--learn-log` y `Learning Mode` (24–72 h).
- **Espejo HTTPS (`:443`) fail-open para Nginx/Angie:** `POST /api/v1/inspect` (`204 No Content`, timeouts `50ms/100ms`, cuerpo hasta `64 KB`).
- **Protección contra DDoS Smokescreen:** búfer protegido dedicado `critical_incidents` y canal prioritario de Telegram (`biased;`).
- **Whitelist inviolable:** están protegidos de fábrica `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12` y `192.168.0.0/16`, además de los `whitelist_cidrs`, `trusted_ips` y las IP de todos los agentes configurados por el usuario. Las subredes de documentación `203.0.113.0/24` y `198.51.100.0/24` son ejemplos de direcciones de prueba/operador y solo quedan protegidas tras añadirse a `ATTACK_ANALYZER_WHITELIST` o `whitelist_cidrs`.
- **Interfaz Liquid Stealth SOC v2 (`web/index.html`):** topología en vivo de 5 nodos, mapa mundial equirectangular, Live Terminal con etiquetas `NFT DROP` / `BANNED` / `AUDIT`, contadores `NFT drops` en KPIs y tarjetas de agente, gestión de feeds/paquetes, tarjeta de política de notificaciones de Telegram, bloqueo por lotes IP/CIDR, SIMD Playground y SSE en tiempo real.

## Documentación

- **[Wiki](wiki/Home.md)** — mapa de guías de instalación, configuración, clúster, API y operación *(en inglés)*
- **[docs/architecture.md](docs/architecture.md)** — arquitectura, diagramas Mermaid, topología de producción de 5 nodos, invariantes, módulos y rendimiento *(en ruso)*
- **[docs/tech-stack.md](docs/tech-stack.md)** — stack técnico, dependencias de `Cargo.toml`, compilación cruzada `musl` y matriz de compatibilidad de SO *(en ruso)*
- **[docs/protocols.md](docs/protocols.md)** — contrato completo REST/SSE API (22 endpoints), protocolo de clúster, espejo Nginx, `AF_PACKET`, `nftables`, formatos de archivo y `ENV` *(en ruso)*
- **[AGENTS.md](AGENTS.md)** — guía para agentes de IA y desarrolladores, estado de las especificaciones y reglas operativas *(en ruso)*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — notas sobre protección HTTPS (Nginx / Angie / Apache) *(en ruso)*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — plan de compatibilidad para CentOS 6 y FreeBSD 8+ *(en ruso)*

## Especificaciones (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — implementado
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — implementado ([base de conocimiento](specs/002-exploit-signature-db/knowledge-base.md), [rendimiento](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — implementado
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — implementado (`AF_PACKET`, `nftables counter drop`, TLS `JA3`/`JA4`, decodificadores L7, Smokescreen CMS, NetFlow v5/v9/IPFIX, puertos señuelo)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — implementado (`allow_paths.json`, `clean_corpus.json`, `log_watches.json`, `--learn-log`, `Learning Mode`, modo de clúster `all`)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — implementado (integración con FastNetMon Community/Advanced para 100–400 Gbps)

## Inicio rápido

```bash
# Verificación, pruebas y compilación release
cargo test --offline --all-targets
cargo build --release --offline

# Ejecución local (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Producción: servidor central
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Producción: agente edge (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

Referencia completa de API y variables de entorno: **[docs/protocols.md](docs/protocols.md)**.

### Especificaciones y documentación
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, decodificadores L7, Smokescreen CMS, NetFlow v5/v9/IPFIX, puertos señuelo
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — autoaprendizaje, `allow_paths.json`, `log_watches.json`, modo de clúster `all`
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — integración con FastNetMon de operador (100–400 Gbps)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — guía de configuración de FastNetMon Community & Advanced
- [`.env.example`](.env.example) — plantilla de variables de entorno (los secretos y las IP reales nunca se guardan en Git)
