# Arquitectura

**Idiomas / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · **Español** · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

El analizador se ejecuta como un único binario en Rust puro con tres modos:

- **Standalone (independiente)**: detección local, cortafuegos, persistencia, UI y API en un solo proceso
- **Server (servidor)**: plano de control del clúster, registro de agentes, diario de deltas de bloqueo, control de firmas y UI
- **Agent (agente)**: detección y control de cortafuegos *local-first* con sincronización periódica con el servidor

```mermaid
flowchart TD
  Traffic["Tráfico de red"] --> Packet["AF_PACKET o espejo HTTPS"]
  Packet --> Detector["Detectores L4, UDP, HTTP y de firmas"]
  Detector --> Engine["Motor y comprobaciones de lista blanca"]
  Engine -->|Nuevo bloqueo| Firewall["Lote de nftables o iptables"]
  Engine --> Events["Carriles de eventos y SSE"]
  Engine --> Cluster["Informe de clúster o delta de bloqueo"]
  Cluster --> Agents["Otros agentes"]
  Events --> Telegram["Política y resumen de Telegram"]
```

## Flujo de detección

1. Analizar tramas Ethernet/VLAN o IP en bruto.
2. Detectar anomalías TCP, sondas UDP, HTTP en texto plano, metadatos TLS o solicitudes HTTPS en espejo.
3. Normalizar y evaluar la entrada mediante la base de datos de firmas.
4. Aplicar reglas de lista blanca, aprendizaje, auditoría y bloqueo permanente.
5. Registrar el evento y aplicar un bloqueo local en el cortafuegos cuando corresponda.
6. Enviar eventos a SSE, Telegram y sincronización del clúster.

## Módulos principales

| Área | Responsabilidad |
|---|---|
| `src/analyzer/engine.rs` | Puntuación, strikes, TTL, lista blanca, carriles de eventos |
| `src/analyzer/ipset.rs` | Coincidencia IP/CIDR y comprobación de solapamientos |
| `src/analyzer/firewall.rs` | Actualizaciones por lotes de nftables/iptables y contadores |
| `src/analyzer/sniffer.rs` | Captura pasiva `AF_PACKET` en Linux y enlace con `--iface` |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB), Space-Saving Top-K (16 ranuras), `top_proto_ports`, agregación `/24` |
| `src/analyzer/tls_fp.rs` | Análisis de TLS `ClientHello` (`SNI`, `ALPN`, `JA3`, `JA4`) |
| `src/analyzer/l7_proto.rs` | Sondas L7 (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| `src/analyzer/netflow.rs` | Colector NetFlow v5/v9 e IPFIX |
| `src/analyzer/decoy.rs` | Listeners señuelo TCP/UDP activos |
| `src/analyzer/udp.rs` | Clasificación e imitación de sondas UDP |
| `src/analyzer/log_watch.rs` | Vigilante `tail -F` con soporte para logrotate |
| `src/sigdb/` | Compilación de reglas, feeds, paquetes, aprendizaje |
| `src/cluster/` | Heartbeats, `wave`, `pps_history`, deltas y distribución de paquetes |
| `src/server/` | REST, SSE, UI, Telegram (`sendPhoto`), renderizador de gráfico PNG, FastNetMon, despliegue SSH |
| `src/store/` | Persistencia atómica de `state.json` |

## Invariantes de seguridad

- Los rangos de loopback y RFC1918 nunca son objetivos de bloqueo.
- Las comprobaciones de lista blanca cubren los CIDR configurados, las IPs de confianza y las direcciones de agentes registrados.
- Los bloqueos permanentes y los bloqueos con TTL más largo nunca se degradan.
- Los eventos de auditoría y aprendizaje no contabilizan strikes ni bloquean objetivos automáticamente.
- Los bloqueos automáticos del servidor deben publicarse mediante el diario de deltas de bloqueo del clúster.
- Los paquetes descartados de IPs ya bloqueadas se contabilizan como `dropped_by_nft`, no se vuelven a bloquear.
- Los tokens Bearer se comparan en tiempo constante.

## Búferes operativos

- `strikes`: acotado y de corta duración
- `events`: búfer circular acotado
- `critical_incidents`: carril protegido de alta prioridad
- `deltas`: diario acotado del clúster con respaldo de sincronización completa
- Inspección HTTPS: máximo 64 KiB
- Carga útil HTTP pasiva: máximo 2 KiB
