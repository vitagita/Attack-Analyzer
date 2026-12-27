# Wiki OBWG Attack Analyzer

**Langues / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · **Français** · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer est un service écrit en Rust qui détecte les scanners réseau, les exploits web courants et les tentatives de force brute, puis bloque les adresses fautives via `nftables` (avec repli sur `iptables`). Il se compile en un seul binaire sans dépendance Python et s'exécute en mode autonome, serveur central ou agent en périphérie.

| Couverture | Architecture |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Plan de la documentation

- [Installation](FR-Installation) — installation du binaire et modes de service
- [Configuration](FR-Configuration) — options CLI, variables d'environnement, secrets et `state.json`
- [Architecture](FR-Architecture) — flux de paquets, modules et invariants
- [Cluster](FR-Cluster) — synchronisation serveur/agent, télémétrie de vagues et graphiques PPS
- [API REST et SSE](FR-REST-and-SSE-API) — points de terminaison et authentification
- [Base de signatures](FR-Signature-Database) — flux, paquets signés, surcharges et tests
- [Capteur et pare-feu](FR-Sensor-and-Firewall) — `AF_PACKET`, `nftables`, pics PPS et leurres
- [Apprentissage et journaux](FR-Learning-and-Logs) — retour sur faux positifs et calibration des journaux
- [Telegram](FR-Telegram) — Bot API, relais, résumés et alertes graphiques PPS en PNG
- [FastNetMon](FR-FastNetMon) — intégration webhook 100–400 Gbps
- [Dépannage](FR-Troubleshooting) — vérifications et correctifs courants
- [Développement](FR-Development) — commandes de compilation, de test et de benchmark

## Portée et limites

- Il ne stoppe pas seul la saturation volumétrique du lien ; associez-le à FastNetMon (BGP RTBH/FlowSpec) ou à un nettoyage fournisseur.
- Un PPS élevé seul ne bannit aucune adresse : seul le trafic correspondant à des signatures ou à des heuristiques L4 est bloqué.
- `AF_PACKET` et `nftables` sont disponibles uniquement sous Linux.

## Notes de sécurité

Ne validez jamais `.env`, `/etc/attack-analyzer*.env`, `state.json`, les jetons Telegram ni les clés privées de signature de paquets. Gardez séparés les jetons Bearer d'administration et d'agent. Les plages loopback et RFC1918 sont toujours en liste blanche ; ajoutez explicitement les réseaux publics d'opérateur via `ATTACK_ANALYZER_WHITELIST`.
