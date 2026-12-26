# Dépannage

**Langues / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · [Español](ES-Troubleshooting) · **Français** · [Deutsch](DE-Troubleshooting) · [Português](PT-BR-Troubleshooting) · [العربية](AR-Troubleshooting) · [हिन्दी](HI-Troubleshooting) · [日本語](JA-Troubleshooting) · [한국어](KO-Troubleshooting)

## Vérification de santé

```bash
curl http://127.0.0.1:9095/api/v1/health
```

Utilisez `/api/v1/status` avec le jeton Bearer d'administration pour les détails d'exécution.

## Échecs d'authentification

- Vérifiez `ATTACK_ANALYZER_TOKEN` pour les points de terminaison d'administration
- Vérifiez `ATTACK_ANALYZER_AGENT_TOKEN` pour les points de terminaison de cluster
- Pour les agents révoqués, inspectez `/api/v1/cluster/agents`
- Les requêtes EventSource du navigateur peuvent utiliser `?token=`

## Le pare-feu ne rejette pas le trafic

Vérifiez :

- Que le processus dispose de root ou `CAP_NET_ADMIN`
- Que `ATTACK_ANALYZER_FIREWALL=true`
- Que nftables ou iptables est présent
- Que la cible n'est pas en liste blanche
- Que le TTL de bannissement existant n'est pas permanent ou plus long que celui demandé
- Qu'il n'y a pas de chevauchement d'intervalles pour un CIDR large

## Le capteur de paquets ne voit pas le trafic

Vérifiez :

- Que le processus dispose de root ou `CAP_NET_RAW`
- Que `ATTACK_ANALYZER_SNIFF=true`
- Que le paramètre d'interface est correct
- Que le trafic en miroir atteint le nœud
- Que l'hôte n'est pas dans un conteneur sans accès aux sockets bruts

## L'agent est hors ligne

Vérifiez :

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- Une discordance de jeton de cluster
- La joignabilité du serveur
- Les journaux de heartbeat de l'agent

## Échec de vérification du paquet

Vérifiez :

- Que la clé publique correspond à la clé privée de signature
- Que les valeurs SHA-256 et Ed25519 du paquet sont intactes
- Que le répertoire du paquet est lisible
- Que le paquet précédent existe pour le retour arrière

## Telegram n'est pas livré

Vérifiez :

- Le jeton du bot et l'ID du chat
- La base API personnalisée
- La politique de catégorie
- L'intervalle de résumé et l'état des résumés en attente
- La joignabilité du relais de cluster

Ne collez jamais un jeton de bot actif ou une clé privée dans un ticket GitHub ou un extrait de journal.
