# Operación en clúster

**Idiomas / Languages:** [English](Cluster) · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · **Español** · [Français](FR-Cluster) · [Deutsch](DE-Cluster) · [Português](PT-BR-Cluster) · [العربية](AR-Cluster) · [हिन्दी](HI-Cluster) · [日本語](JA-Cluster) · [한국어](KO-Cluster)

Un clúster consta de un servidor central y uno o más agentes perimetrales *local-first*.

```mermaid
flowchart LR
  Agent1[edge-01] -->|heartbeat e informes| Server["servidor central"]
  Agent2[edge-02] -->|heartbeat e informes| Server
  Agent3[edge-03] -->|heartbeat e informes| Server
  Server -->|deltas de bloqueo| Agent1
  Server -->|deltas de bloqueo| Agent2
  Server -->|deltas de bloqueo| Agent3
  Server -->|manifiesto de paquete firmado| Agent1
```

## Servidor

El servidor registra agentes, comprueba los bloqueos informados frente a las reglas anti-envenenamiento, mantiene `ban_seq` y publica cada bloqueo automático del servidor en el diario de deltas.

## Agente

El agente aplica detecciones locales y bloqueos de inmediato, incluso si el servidor central no está disponible. Periódicamente informa eventos y bloqueos locales, y obtiene deltas incrementales de bloqueo.

## Autenticación

Usa `ATTACK_ANALYZER_AGENT_TOKEN` en todas las llamadas del clúster:

- `Authorization: Bearer <agent-token>`
- La UI administrativa usa `ATTACK_ANALYZER_TOKEN`
- Los agentes revocados reciben `403 Forbidden`

Nunca reutilices el token de administración como token de clúster.

## Sincronización

El endpoint de deltas de bloqueo acepta `since_seq=N`:

- `add`: añadir o reemplazar un bloqueo
- `remove`: eliminar un bloqueo
- `full_sync=true`: reemplazar la vista del agente tras superar la ventana de deltas

El servidor también ofrece endpoints de manifiesto de paquete firmado y descarga de paquetes. Los agentes verifican las firmas Ed25519 antes de cargar un paquete en caliente.

## Anti-envenenamiento

Antes de aceptar un bloqueo informado, el servidor:

- valida la IP o CIDR
- rechaza objetivos que se solapen con la lista blanca
- rechaza IPs de agentes registrados
- protege los bloqueos permanentes existentes frente a degradaciones de TTL

## Salud de los agentes y telemetría PPS

El servidor clasifica los agentes como `online` u `offline` según la actualidad del heartbeat y almacena un historial móvil `pps_history` de 60 muestras por nodo. Los heartbeats también incluyen el último resumen `wave` (`peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `smokescreen_events`, `wave_bans`, `top_proto_ports`, `top_sources`).

La UI muestra gráficos sparkline en línea en las tarjetas de los agentes, un gráfico PPS en vivo combinado y un botón manual para enviar el gráfico PNG de un nodo a Telegram (`POST /api/v1/cluster/agents/{id}/send-chart`).
