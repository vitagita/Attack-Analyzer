# Capteur et pare-feu

**Langues / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · **Français** · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## Capteur AF_PACKET

Le capteur passif sous Linux utilise `SOCK_RAW` et `ETH_P_ALL`. Il peut analyser les trames Ethernet II, VLAN et L3 IPv4/IPv6 brutes.

Activez-le avec :

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

Nécessite root ou `CAP_NET_RAW`.

## Signaux détectés

- Scans TCP XMAS, NULL, SYN-FIN et sur un grand nombre de ports
- Sondes actives DPI
- Sondes GREASE QUIC sur UDP/443
- Scanners SIP
- Scanners HTTP sur UDP
- Signatures d'exploitation HTTP en clair
- Métadonnées TLS ClientHello et signaux d'empreinte

Les paquets répétés d'une IP déjà bloquée sont marqués `dropped_by_nft` et ne prolongent pas le TTL existant.

## nftables

Le pare-feu utilise des ensembles nommés pour les adresses IPv4/IPv6 bloquées et en liste blanche. Les mises à jour sont regroupées par lots toutes les 50 ms et les compteurs sont collectés toutes les cinq secondes.

L'ordre des règles est :

1. Connexions établies/associées
2. Liste blanche
3. Ensembles IP/CIDR bloqués avec `counter drop`

Nécessite root ou `CAP_NET_ADMIN`.

## Gestion du chevauchement CIDR

Les ensembles bloqués n'utilisent pas `auto-merge` afin d'éviter les erreurs de chevauchement d'intervalles. Avant d'ajouter un CIDR large, supprimez toute entrée IP unique qui se chevauche.

## Repli iptables

Si nftables est indisponible, l'analyseur peut maintenir les chaînes `ATTACK_ANALYZER` pour IPv4 et IPv6. Ce repli présente des limites de compatibilité sur les anciennes versions d'iptables.

## Suivi des pics PPS (Smokescreen CMS)

Un Count-Min Sketch fixe de 128 KB et un compteur Space-Saving Top-K à 16 emplacements surveillent le trafic par rapport à `ATTACK_ANALYZER_UNDER_ATTACK_PPS` (par défaut `5000`). En cas de dépassement, l'agent enregistre `peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `top_proto_ports` (p. ex. `443/udp`, `443/syn`), `top_sources`, `smokescreen_events` et `wave_bans`.

Un PPS élevé seul ne bannit aucune adresse : seul le trafic correspondant à des signatures ou à des heuristiques L4 est bloqué. Définissez `ATTACK_ANALYZER_AUTO_AGG_24` (p. ex. `5`) pour bannir automatiquement un `/24` IPv4 après ce nombre d'attaquants distincts en 60 secondes (les chevauchements avec la liste blanche sont rejetés).

`AF_PACKET` et `nftables` sont disponibles uniquement sous Linux.

## Capteurs UDP et leurres

L'écouteur UDP optionnel peut fournir un mimétisme QUIC, DNS ou SIP. La taille de la réponse ne peut jamais dépasser celle de la sonde, et chaque IP est limitée à au plus une réponse mimétique toutes les deux secondes.

Des ports leurres TCP/UDP actifs peuvent également être configurés via `ATTACK_ANALYZER_DECOY_TCP` et `ATTACK_ANALYZER_DECOY_UDP`.
