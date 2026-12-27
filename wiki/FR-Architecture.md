# Architecture

**Langues / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · **Français** · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

L'analyseur s'exécute comme un unique binaire Pure Rust avec trois modes :

- **Autonome (`standalone`)** : détection locale, pare-feu, persistance, UI et API dans un seul processus
- **Serveur (`server`)** : plan de contrôle du cluster, registre des agents, journal des deltas de bannissement, contrôle des signatures et UI
- **Agent (`agent`)** : détection et contrôle de pare-feu local-first avec synchronisation périodique vers le serveur

```mermaid
flowchart TD
  Traffic[Trafic réseau] --> Packet[AF_PACKET ou miroir HTTPS]
  Packet --> Detector[Détecteurs L4, UDP, HTTP et signatures]
  Detector --> Engine[Moteur et vérifications de liste blanche]
  Engine -->|Nouveau bannissement| Firewall[Lot nftables ou iptables]
  Engine --> Events[Files d'événements et SSE]
  Engine --> Cluster[Rapport de cluster ou delta de bannissement]
  Cluster --> Agents[Autres agents]
  Events --> Telegram[Politique et résumé Telegram]
```

## Flux de détection

1. Analyser les trames Ethernet/VLAN ou IP brutes.
2. Détecter les anomalies TCP, les sondes UDP, le HTTP en clair, les métadonnées TLS ou les requêtes HTTPS en miroir.
3. Normaliser et évaluer les entrées via la base de signatures.
4. Appliquer les règles de liste blanche, d'apprentissage, d'audit et de bannissement permanent.
5. Enregistrer l'événement et appliquer un bannissement pare-feu local si nécessaire.
6. Envoyer les événements vers SSE, Telegram et la synchronisation du cluster.

## Modules principaux

| Domaine | Responsabilité |
|---|---|
| `src/analyzer/engine.rs` | Scoring, avertissements (strikes), TTL, liste blanche, files d'événements |
| `src/analyzer/ipset.rs` | Correspondance IP/CIDR et vérifications de chevauchement |
| `src/analyzer/firewall.rs` | Mises à jour par lot nftables/iptables et compteurs |
| `src/analyzer/sniffer.rs` | Capture passive Linux `AF_PACKET` et liaison `--iface` |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB), Space-Saving Top-K (16 emplacements), `top_proto_ports`, agrégation `/24` |
| `src/analyzer/tls_fp.rs` | Analyse TLS `ClientHello` (`SNI`, `ALPN`, `JA3`, `JA4`) |
| `src/analyzer/l7_proto.rs` | Sondes L7 (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| `src/analyzer/netflow.rs` | Collecteur NetFlow v5/v9 et IPFIX |
| `src/analyzer/decoy.rs` | Écouteurs leurres TCP/UDP actifs |
| `src/analyzer/udp.rs` | Classification des sondes UDP et mimétisme |
| `src/analyzer/log_watch.rs` | Surveillance `tail -F` compatible logrotate |
| `src/sigdb/` | Compilation des règles, flux, paquets, apprentissage |
| `src/cluster/` | Heartbeats, `wave`, `pps_history`, deltas et distribution de paquets |
| `src/server/` | REST, SSE, UI, Telegram (`sendPhoto`), rendu de graphiques PNG, FastNetMon, déploiement SSH |
| `src/store/` | Persistance atomique de `state.json` |

## Invariants de sécurité

- Les plages loopback et RFC1918 ne sont jamais des cibles de bannissement.
- Les vérifications de liste blanche couvrent les CIDR configurés, les IP de confiance et les adresses d'agents enregistrés.
- Les bannissements permanents et les TTL plus longs ne sont jamais rétrogradés.
- Les événements d'audit et d'apprentissage ne comptabilisent pas de strikes ni de bannissements automatiques.
- Les bannissements automatiques du serveur doivent être publiés dans le journal des deltas de bannissement du cluster.
- Les paquets rejetés provenant d'IP déjà bannies sont comptés comme `dropped_by_nft`, et non re-bannis.
- Les jetons Bearer sont comparés en temps constant.

## Tampons opérationnels

- `strikes` : borné et à courte durée de vie
- `events` : tampon circulaire borné
- `critical_incidents` : file protégée de haute priorité
- `deltas` : journal de cluster borné avec repli en synchronisation complète
- Inspection HTTPS : maximum 64 KiB
- Charge utile HTTP passive : maximum 2 KiB
