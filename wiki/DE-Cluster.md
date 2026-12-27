# Cluster-Betrieb

**Sprachen / Languages:** [English](Cluster) · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · [Español](ES-Cluster) · [Français](FR-Cluster) · **Deutsch** · [Português](PT-BR-Cluster) · [العربية](AR-Cluster) · [हिन्दी](HI-Cluster) · [日本語](JA-Cluster) · [한국어](KO-Cluster)

Ein Cluster besteht aus einem zentralen Server und einem oder mehreren lokalen (local-first) Edge-Agenten.

```mermaid
flowchart LR
  Agent1[edge-01] -->|"Heartbeat und Berichte"| Server["zentraler Server"]
  Agent2[edge-02] -->|"Heartbeat und Berichte"| Server
  Agent3[edge-03] -->|"Heartbeat und Berichte"| Server
  Server -->|"Sperr-Deltas"| Agent1
  Server -->|"Sperr-Deltas"| Agent2
  Server -->|"Sperr-Deltas"| Agent3
  Server -->|"signiertes Bundle-Manifest"| Agent1
```

## Server

Der Server registriert Agenten, prüft gemeldete Sperren gegen Anti-Poisoning-Regeln, pflegt `ban_seq` und veröffentlicht jede automatische Server-Sperre im Delta-Journal.

## Agent

Der Agent wendet lokale Erkennungen und Sperren sofort an, auch wenn der zentrale Server nicht erreichbar ist. Er meldet regelmäßig Ereignisse und lokale Sperren und ruft inkrementelle Sperr-Deltas ab.

## Authentifizierung

Verwenden Sie `ATTACK_ANALYZER_AGENT_TOKEN` für alle Cluster-Aufrufe:

- `Authorization: Bearer <agent-token>`
- Die administrative UI verwendet `ATTACK_ANALYZER_TOKEN`
- Widerrufene Agenten erhalten `403 Forbidden`

Verwenden Sie niemals das Admin-Token als Cluster-Token.

## Synchronisation

Der Sperr-Delta-Endpunkt akzeptiert `since_seq=N`:

- `add`: Sperre hinzufügen oder ersetzen
- `remove`: Sperre entfernen
- `full_sync=true`: Ansicht des Agenten ersetzen, nachdem das Delta-Fenster überschritten wurde

Der Server stellt außerdem ein signiertes Bundle-Manifest und Download-Endpunkte bereit. Agenten prüfen Ed25519-Signaturen vor dem Hot-Loading eines Bundles.

## Anti-Poisoning

Bevor eine gemeldete Sperre akzeptiert wird, prüft der Server:

- Validierung von IP oder CIDR
- Ablehnung von Zielen, die die Whitelist überlappen
- Ablehnung registrierter Agenten-IPs
- Schutz bestehender dauerhafter Sperren vor TTL-Herabstufungen

## Zustand der Agenten und PPS-Telemetrie

Der Server stuft Agenten anhand der Aktualität des Heartbeats als `online` oder `offline` ein und speichert eine rollierende `pps_history` mit 60 Messpunkten pro Knoten. Heartbeats übertragen außerdem die aktuelle `wave`-Zusammenfassung (`peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `smokescreen_events`, `wave_bans`, `top_proto_ports`, `top_sources`).

Die UI zeigt Inline-Sparklines auf den Agent-Karten, ein kombiniertes Live-PPS-Diagramm sowie eine Schaltfläche zum manuellen Versand des PNG-Diagramms an Telegram (`POST /api/v1/cluster/agents/{id}/send-chart`).
