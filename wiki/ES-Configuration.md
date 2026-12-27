# Configuración

**Idiomas / Languages:** [English](Configuration) · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · **Español** · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · [한국어](KO-Configuration)

La configuración proviene de opciones de CLI y variables de entorno `ATTACK_ANALYZER_*`. Los valores de CLI y las variables de entorno son analizados por `clap`; el estado persistente se almacena por separado en `state.json`.

Usa `.env.example` como plantilla de configuración sin secretos:

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

No hagas commit del archivo completado.

## Ajustes principales

| Ajuste | Propósito |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`, `server` o `agent` |
| `ATTACK_ANALYZER_HTTP` | Dirección de escucha de REST, SSE, UI y trampa |
| `ATTACK_ANALYZER_STATE` | Ruta del archivo de estado atómico |
| `ATTACK_ANALYZER_TOKEN` | Token Bearer administrativo |
| `ATTACK_ANALYZER_AGENT_TOKEN` | Token Bearer del agente de clúster |
| `ATTACK_ANALYZER_SERVER_URL` | URL del servidor central para el modo agente |
| `ATTACK_ANALYZER_AGENT_ID` | Identidad única del nodo perimetral |
| `ATTACK_ANALYZER_REGION` | Etiqueta opcional de región del nodo |

## Sensor y cortafuegos

| Ajuste | Propósito |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | Habilitar la captura pasiva `AF_PACKET` |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | Bloquear detecciones confirmadas de escáneres durante 24 horas |
| `ATTACK_ANALYZER_IFACE` | Nombre de la interfaz; vacío o `all` escucha en todas las interfaces |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | Umbral de PPS que activa `UNDER_ATTACK` y las alertas con gráfico PNG (por defecto `5000`) |
| `ATTACK_ANALYZER_AUTO_AGG_24` | Atacantes IPv4 únicos en 60 s antes de bloquear el `/24` (`0` lo desactiva) |
| `ATTACK_ANALYZER_DECOY_TCP` | Puertos señuelo TCP activos separados por comas |
| `ATTACK_ANALYZER_DECOY_UDP` | Puertos señuelo UDP activos separados por comas |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | Dirección de escucha UDP para NetFlow v5/v9 (p. ej. `0.0.0.0:2055`) |
| `ATTACK_ANALYZER_IPFIX_ADDR` | Dirección de escucha UDP para IPFIX (p. ej. `0.0.0.0:4739`) |
| `ATTACK_ANALYZER_FIREWALL` | Sincronizar conjuntos de bloqueo con `nftables` o `iptables` |
| `ATTACK_ANALYZER_FW_TABLE` | Nombre de la tabla nftables |
| `ATTACK_ANALYZER_FW_CHAIN` | Nombre de la cadena alternativa de iptables |
| `ATTACK_ANALYZER_UDP` | Dirección opcional del sensor independiente de sondas UDP |

## Protecciones de red

`ATTACK_ANALYZER_WHITELIST` acepta direcciones IP y CIDR separados por comas. Loopback y los rangos privados están siempre protegidos. `ATTACK_ANALYZER_TRUSTED_IPS` marca la infraestructura que debe tratarse como de confianza para la ingesta de eventos y las reglas de IP reenviada.

Nunca añadas un CIDR que se solape con un rango protegido o con la dirección de un agente de clúster registrado. Los bloqueos CIDR que se solapen con la lista blanca se rechazan.

## Paquetes de firmas

| Ajuste | Propósito |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | Caché de feeds descargados y ETag |
| `ATTACK_ANALYZER_BUNDLE_DIR` | Almacenamiento del paquete activo y reversión |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | Clave privada Ed25519 usada solo en el servidor |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | Clave pública Ed25519 usada para verificar paquetes |
| `ATTACK_ANALYZER_CANARY_AGENTS` | IDs de agente separados por comas para promoción escalonada |

Genera las claves una sola vez, mantén la clave privada fuera de Git y distribuye únicamente la clave pública a los agentes.

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`, `ATTACK_ANALYZER_TG_CHAT` y `ATTACK_ANALYZER_TG_API_BASE` configuran la entrega directa mediante la Bot API. Un agente de clúster puede retransmitir notificaciones a través del servidor central u otro nodo alcanzable.

## Archivo de estado

`state.json` se escribe de forma atómica con permisos `0600`. Contiene configuración, registros de bloqueo, IPs de confianza, ajustes de Telegram y estado de firmas/aprendizaje. Nunca debe servirse ni copiarse al control de versiones.
