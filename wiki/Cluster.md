# Cluster operation

**Languages:** **English** · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · [Español](ES-Cluster) · [Français](FR-Cluster) · [Deutsch](DE-Cluster) · [Português](PT-BR-Cluster) · [العربية](AR-Cluster) · [हिन्दी](HI-Cluster) · [日本語](JA-Cluster) · [한국어](KO-Cluster)

A cluster has one central server and one or more local-first edge agents.

```mermaid
flowchart LR
  Agent1[edge-01] -->|heartbeat and reports| Server[central server]
  Agent2[edge-02] -->|heartbeat and reports| Server
  Agent3[edge-03] -->|heartbeat and reports| Server
  Server -->|ban deltas| Agent1
  Server -->|ban deltas| Agent2
  Server -->|ban deltas| Agent3
  Server -->|signed bundle manifest| Agent1
```

## Server

The server registers agents, checks reported bans against the anti-poisoning rules, maintains `ban_seq`, and publishes every server auto-ban to the delta journal.

## Agent

The agent applies local detections and blocks immediately, even if the central server is unavailable. It periodically reports events and local bans, and pulls incremental ban deltas.

## Authentication

Use `ATTACK_ANALYZER_AGENT_TOKEN` on all cluster calls:

- `Authorization: Bearer <agent-token>`
- The administrative UI uses `ATTACK_ANALYZER_TOKEN`
- Revoked agents receive `403 Forbidden`

Never reuse the admin token as the cluster token.

## Synchronization

The ban delta endpoint accepts `since_seq=N`:

- `add`: add or replace a ban
- `remove`: remove a ban
- `full_sync=true`: replace the agent view after the delta window was exceeded

The server also offers a signed bundle manifest and bundle download endpoints. Agents verify Ed25519 signatures before hot-loading a bundle.

## Anti-poisoning

Before a reported ban is accepted, the server:

- validates the IP or CIDR
- rejects targets overlapping the whitelist
- rejects registered agent IPs
- protects existing permanent bans from TTL downgrades

## Agent health and PPS telemetry

The server classifies agents as `online` or `offline` based on heartbeat freshness and stores a rolling 60-sample `pps_history` per node. Heartbeats also carry the latest `wave` summary (`peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `smokescreen_events`, `wave_bans`, `top_proto_ports`, `top_sources`).

The UI renders inline sparklines on agent cards, a combined live PPS chart, and a manual button to send a node's PNG chart to Telegram (`POST /api/v1/cluster/agents/{id}/send-chart`).
