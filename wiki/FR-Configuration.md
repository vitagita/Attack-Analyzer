# Configuration

**Langues / Languages:** [English](Configuration) · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · **Français** · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · [한국어](KO-Configuration)

La configuration provient des options CLI et des variables d'environnement `ATTACK_ANALYZER_*`. Les valeurs CLI et les variables d'environnement sont analysées par `clap` ; l'état persistant est stocké séparément dans `state.json`.

Utilisez `.env.example` comme modèle de configuration sans secret :

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

Ne validez pas le fichier rempli dans Git.

## Paramètres principaux

| Paramètre | Rôle |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`, `server` ou `agent` |
| `ATTACK_ANALYZER_HTTP` | Adresse d'écoute REST, SSE, UI et pièges |
| `ATTACK_ANALYZER_STATE` | Chemin du fichier d'état atomique |
| `ATTACK_ANALYZER_TOKEN` | Jeton Bearer d'administration |
| `ATTACK_ANALYZER_AGENT_TOKEN` | Jeton Bearer d'agent de cluster |
| `ATTACK_ANALYZER_SERVER_URL` | URL du serveur central pour le mode agent |
| `ATTACK_ANALYZER_AGENT_ID` | Identité unique du nœud en périphérie |
| `ATTACK_ANALYZER_REGION` | Étiquette de région optionnelle du nœud |

## Capteur et pare-feu

| Paramètre | Rôle |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | Activer la capture passive `AF_PACKET` |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | Bannir les détections confirmées de scanners pendant 24 heures |
| `ATTACK_ANALYZER_IFACE` | Nom de l'interface ; vide ou `all` écoute sur toutes les interfaces |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | Seuil PPS déclenchant `UNDER_ATTACK` et les alertes graphiques PNG (par défaut `5000`) |
| `ATTACK_ANALYZER_AUTO_AGG_24` | Nombre d'attaquants IPv4 distincts en 60 s avant le bannissement du `/24` (`0` désactive) |
| `ATTACK_ANALYZER_DECOY_TCP` | Ports leurres TCP actifs séparés par des virgules |
| `ATTACK_ANALYZER_DECOY_UDP` | Ports leurres UDP actifs séparés par des virgules |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | Adresse d'écoute UDP NetFlow v5/v9 (p. ex. `0.0.0.0:2055`) |
| `ATTACK_ANALYZER_IPFIX_ADDR` | Adresse d'écoute UDP IPFIX (p. ex. `0.0.0.0:4739`) |
| `ATTACK_ANALYZER_FIREWALL` | Synchroniser les ensembles bloqués avec `nftables` ou `iptables` |
| `ATTACK_ANALYZER_FW_TABLE` | Nom de la table nftables |
| `ATTACK_ANALYZER_FW_CHAIN` | Nom de la chaîne de secours iptables |
| `ATTACK_ANALYZER_UDP` | Adresse optionnelle du capteur autonome de sondes UDP |

## Protections réseau

`ATTACK_ANALYZER_WHITELIST` accepte des adresses IP et CIDR séparées par des virgules. Les plages loopback et privées sont toujours protégées. `ATTACK_ANALYZER_TRUSTED_IPS` marque l'infrastructure à considérer comme de confiance pour l'ingestion d'événements et les règles d'IP transmises.

N'ajoutez jamais un CIDR qui chevauche une plage protégée ou une adresse d'agent de cluster enregistrée. Les bannissements CIDR chevauchant la liste blanche sont rejetés.

## Paquets de signatures

| Paramètre | Rôle |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | Cache des flux téléchargés et des ETags |
| `ATTACK_ANALYZER_BUNDLE_DIR` | Stockage du paquet actif et de retour arrière |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | Clé privée Ed25519 utilisée uniquement sur le serveur |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | Clé publique Ed25519 utilisée pour vérifier les paquets |
| `ATTACK_ANALYZER_CANARY_AGENTS` | IDs d'agents séparés par des virgules pour la promotion progressive |

Générez les clés une seule fois, conservez la clé privée hors de Git et ne distribuez que la clé publique aux agents.

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`, `ATTACK_ANALYZER_TG_CHAT` et `ATTACK_ANALYZER_TG_API_BASE` configurent l'envoi direct via Bot API. Un agent de cluster peut relayer les notifications via le serveur central ou un autre nœud joignable.

## Fichier d'état

`state.json` est écrit de manière atomique avec les permissions `0600`. Il contient la configuration, les enregistrements de blocage, les IP de confiance, les paramètres Telegram et l'état des signatures/de l'apprentissage. Il ne doit jamais être servi ni copié dans le contrôle de version.
