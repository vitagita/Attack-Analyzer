# Wiki OBWG Attack Analyzer

**Langues / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · **Français** · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer est un analyseur d'attaques réseau autonome et haute performance écrit en Pure Rust. Il n'a aucune dépendance d'exécution Python et peut fonctionner comme nœud autonome, serveur central ou agent en périphérie.

| Couverture | Architecture |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Plan de la documentation

- [Installation](FR-Installation) - installation du binaire et configuration des services
- [Configuration](FR-Configuration) - options CLI, variables d'environnement, secrets et fichiers d'état
- [Architecture](FR-Architecture) - flux de traitement et invariants système
- [Cluster](FR-Cluster) - fonctionnement serveur/agent et synchronisation des bannissements
- [API REST et SSE](FR-REST-and-SSE-API) - points de terminaison et authentification
- [Base de signatures](FR-Signature-Database) - flux, paquets de signatures, déploiement canari et test de signatures
- [Capteur et pare-feu](FR-Sensor-and-Firewall) - AF_PACKET, nftables, compteurs et services leurres
- [Apprentissage et journaux](FR-Learning-and-Logs) - retour sur faux positifs et calibration des journaux
- [Telegram](FR-Telegram) - notifications directes, relais, politiques et envoi de résumés
- [FastNetMon](FR-FastNetMon) - intégration webhook de classe opérateur
- [Dépannage](FR-Troubleshooting) - diagnostics et récupération
- [Développement](FR-Development) - compilation, tests, benchmarks et flux de contribution

## Documentation source

- [Architecture](../docs/architecture.md)
- [Pile technique](../docs/tech-stack.md)
- [Protocoles et API](../docs/protocols.md)
- [Notes HTTPS Nginx/Angie/Apache](../docs/agent-https-protection-notes.md)
- [Compatibilité anciens systèmes](../docs/legacy-os-compatibility-plan.md)
- [Guide FastNetMon](../docs/fastnetmon-integration.md)

## Notes de sécurité

Ne validez jamais `.env`, `/etc/attack-analyzer*.env`, `state.json`, les identifiants Telegram ni les clés privées de signature de paquets dans Git. Gardez séparés les jetons Bearer d'administration et de cluster. Les plages loopback intégrées et RFC1918 sont toujours en liste blanche ; ajoutez explicitement les réseaux d'opérateur et de supervision via `ATTACK_ANALYZER_WHITELIST`.
