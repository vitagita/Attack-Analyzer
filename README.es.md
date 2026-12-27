# OBWG Attack Analyzer

**Idiomas / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · **Español** · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Un servicio en Rust que detecta escáneres de red, exploits web comunes e intentos de fuerza bruta, y bloquea las direcciones infractoras mediante `nftables` (con respaldo a `iptables`). Se compila en un único binario de ~7–8 MB sin Python ni dependencias externas en tiempo de ejecución.

| Vista general | Topología del clúster |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![Vista general del clúster](docs/images/architecture-overview.jpg) |

## Cómo funciona

El mismo binario se ejecuta en uno de tres modos (`--mode`):

- `standalone` — detección, firewall, API e interfaz web en un solo proceso.
- `server` — nodo central que mantiene la lista compartida de bloqueos, recibe reportes de los agentes, distribuye paquetes de firmas, envía alertas por Telegram y sirve la interfaz web.
- `agent` — agente de borde que inspecciona el tráfico local y actualiza `nftables` localmente, incluso si el servidor central no está accesible temporalmente.

## Qué incluye

- **Base de firmas (`sigdb`)**: 70 reglas integradas más fuentes externas (CISA KEV, Nuclei, ET Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base). La coincidencia usa `aho-corasick` y `regex-automata` en tiempo lineal (sin ReDoS). Los paquetes se firman con `Ed25519` y se comprimen con `zstd`, con `overrides.json` local, despliegue canary y rollback.
- **Sensor de paquetes (`AF_PACKET`, Linux)**: captura pasiva en todas las interfaces o en una interfaz específica `--iface`. Detecta escaneos TCP (SYN, XMAS, NULL, SYN+FIN), sondas UDP (DPI/QUIC/SIP/HTTP) y sondas de amplificación (NTP, SNMP, SSDP, Memcached, DNS `ANY`). También analiza TLS `ClientHello` (`SNI`, `JA3`, `JA4`) y sondas L7 (SSH, Redis, Docker API, SMB, RDP). Incluye puertos señuelo opcionales y un colector NetFlow v5/v9/IPFIX.
- **Firewall (`nftables`)**: actualizaciones por lotes en los conjuntos `blocked_v4`/`blocked_v6` con tiempos de expiración y contadores `counter drop`, con respaldo a `iptables`/`ip6tables` si `nft` no está disponible. Los paquetes repetidos de IP ya bloqueadas no extienden el TTL y se contabilizan como `dropped_by_nft`.
- **Seguimiento de picos PPS**: un Count-Min Sketch fijo de 128 KB y un rastreador Space-Saving Top-K de 16 ranuras supervisan `--under-attack-pps`. Al activarse, el resumen de la oleada registra los principales pares `port/proto`, orígenes principales, eventos detectados y bloqueos aplicados. La interfaz web muestra gráficos PPS en vivo por nodo y Telegram recibe automáticamente un gráfico PNG. La agregación `/24` opcional (`--auto-agg-24-threshold`) puede bloquear subredes tras repetidos atacantes distintos.
- **Inspección de HTTPS y logs**: replicación fail-open de peticiones `:443` desde Nginx/Angie (`POST /api/v1/inspect`, siempre devuelve `204`), observadores `tail -F` integrados para logs de servicios (Nginx/Angie, SSH/SFTP, FreePBX/Asterisk, FreeSWITCH, correo, bases de datos, regex personalizado) y un `Learning Mode` sin bloqueos para calibración.
- **Lista blanca**: los rangos loopback y RFC1918 (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), las IP de confianza y las IP de agentes registrados siempre están protegidos. Las subredes públicas de operador (incluidos ejemplos de documentación como `203.0.113.0/24`) solo se protegen cuando se añaden mediante `ATTACK_ANALYZER_WHITELIST` o `whitelist_cidrs`.
- **Alertas de Telegram**: Bot API directa, `telegram_api_base` personalizado o retransmisión a través de un agente extranjero del clúster. El enrutamiento puede configurarse por severidad/categoría (`immediate`, `digest`, `off`), y los impactos repetidos de `dropped_by_nft` se agrupan en resúmenes periódicos.
- **FastNetMon (100–400 Gbps)**: integración mediante webhook para FastNetMon Community y Advanced en modo `signal_only` (predeterminado) o `sync_bans`, con limitación de tasa, prefijos protegidos y retransmisión opcional a través de agentes.

![Ejemplo de gráfico PPS en Telegram](docs/images/telegram-pps-chart.png)

## Limitaciones

- **No absorbe DDoS volumétrico por sí solo**. Se requiere mitigación aguas arriba (FastNetMon con BGP RTBH/FlowSpec o scrubbing del proveedor) para proteger la capacidad del enlace.
- Un PPS alto por sí solo no genera bloqueos; solo se bloquean las direcciones que coinciden con firmas o heurísticas L4.
- `AF_PACKET` y `nftables` son exclusivos de Linux. Las compilaciones para Windows admiten HTTP/API, coincidencia de firmas, calibración de logs y el modo `agent` sin captura de paquetes en bruto.

## Inicio rápido

Copia [`.env.example`](.env.example) a `.env` (o `/etc/attack-analyzer.env` con permisos `0600`), y luego configura los tokens y `ATTACK_ANALYZER_WHITELIST`.

```bash
# Pruebas y compilación
cargo test --offline --all-targets
cargo build --release --offline

# Ejecución local para evaluación
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Servidor central
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Agente de borde en Linux (root o CAP_NET_RAW + CAP_NET_ADMIN)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## Documentación

- [Wiki](wiki/Home.md) — guías de instalación, configuración, API y solución de problemas.
- [docs/architecture.md](docs/architecture.md) — diseño del proceso, flujo de paquetes, invariantes y mapa de módulos *(en ruso)*.
- [docs/tech-stack.md](docs/tech-stack.md) — dependencias, compilación cruzada con `musl` y soporte de SO *(en ruso)*.
- [docs/protocols.md](docs/protocols.md) — API REST/SSE, protocolo de clúster, espejo de Nginx, `nftables`, formatos de archivo y variables de entorno *(en ruso)*.
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — configuración de FastNetMon Community y Advanced *(en ruso)*.
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — notas sobre replicación HTTPS *(en ruso)*.
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — notas para CentOS 6 y FreeBSD 8+ *(en ruso)*.
- [AGENTS.md](AGENTS.md) — convenciones del repositorio y estado de las especificaciones *(en ruso)*.

## Especificaciones (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — motor principal, trampas HTTP/UDP, firewall
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — base de firmas y paquetes ([base de conocimiento](specs/002-exploit-signature-db/knowledge-base.md), [rendimiento](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — clúster servidor/agente y despliegue por SSH
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, decodificadores L7, Count-Min Sketch, NetFlow/IPFIX, puertos señuelo
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`, calibración de logs, `Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — integración con FastNetMon
