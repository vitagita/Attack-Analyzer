# Fonctionnement du cluster

**Langues / Languages:** [English](Cluster) · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · [Español](ES-Cluster) · **Français** · [Deutsch](DE-Cluster) · [Português](PT-BR-Cluster) · [العربية](AR-Cluster) · [हिन्दी](HI-Cluster) · [日本語](JA-Cluster) · [한국어](KO-Cluster)

Un cluster comprend un serveur central et un ou plusieurs agents en périphérie fonctionnant en mode local-first.

```mermaid
flowchart LR
  Agent1[edge-01] -->|heartbeat et rapports| Server[serveur central]
  Agent2[edge-02] -->|heartbeat et rapports| Server
  Agent3[edge-03] -->|heartbeat et rapports| Server
  Server -->|deltas de bannissement| Agent1
  Server -->|deltas de bannissement| Agent2
  Server -->|deltas de bannissement| Agent3
  Server -->|manifeste de paquet signé| Agent1
```

## Serveur

Le serveur enregistre les agents, vérifie les bannissements signalés par rapport aux règles anti-empoisonnement, maintient `ban_seq` et publie chaque bannissement automatique du serveur dans le journal des deltas.

## Agent

L'agent applique immédiatement les détections et blocages locaux, même si le serveur central est indisponible. Il transmet périodiquement les événements et les bannissements locaux, et récupère les deltas incrémentiels de bannissement.

## Authentification

Utilisez `ATTACK_ANALYZER_AGENT_TOKEN` sur tous les appels de cluster :

- `Authorization: Bearer <agent-token>`
- L'interface d'administration utilise `ATTACK_ANALYZER_TOKEN`
- Les agents révoqués reçoivent `403 Forbidden`

Ne réutilisez jamais le jeton d'administration comme jeton de cluster.

## Synchronisation

Le point de terminaison des deltas de bannissement accepte `since_seq=N` :

- `add` : ajouter ou remplacer un bannissement
- `remove` : supprimer un bannissement
- `full_sync=true` : remplacer la vue de l'agent lorsque la fenêtre des deltas a été dépassée

Le serveur fournit également un manifeste de paquet signé et des points de terminaison de téléchargement. Les agents vérifient les signatures Ed25519 avant de charger un paquet à chaud.

## Anti-empoisonnement

Avant qu'un bannissement signalé ne soit accepté, le serveur :

- valide l'IP ou le CIDR
- rejette les cibles chevauchant la liste blanche
- rejette les IP d'agents enregistrés
- protège les bannissements permanents existants contre les rétrogradations de TTL

## Santé des agents et télémétrie PPS

Le serveur classe les agents comme `online` ou `offline` selon la fraîcheur du heartbeat et conserve un historique glissant `pps_history` de 60 échantillons par nœud. Les heartbeats transportent également le dernier résumé `wave` (`peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `smokescreen_events`, `wave_bans`, `top_proto_ports`, `top_sources`).

L'interface affiche des courbes intégrées (sparklines) sur les cartes d'agents, un graphique PPS combiné en direct et un bouton manuel pour envoyer le graphique PNG d'un nœud vers Telegram (`POST /api/v1/cluster/agents/{id}/send-chart`).
