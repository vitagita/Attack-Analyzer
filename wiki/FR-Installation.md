# Installation

**Langues / Languages:** [English](Installation) · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · [Español](ES-Installation) · **Français** · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · [한국어](KO-Installation)

## Prérequis

- Linux ou un système d'exploitation de type Unix pris en charge
- Au moins 128 MiB de RAM pour un processus avec paquet de signatures activé
- `nftables` ou `iptables` pour l'intégration du pare-feu
- Root ou `CAP_NET_ADMIN` pour modifier le pare-feu
- Root ou `CAP_NET_RAW` pour `AF_PACKET`
- Un jeton d'agent de cluster distinct pour les déploiements multi-nœuds

## Distribution hors ligne

L'archive de publication du dépôt doit contenir le binaire `attack-analyzer`, le paquet de signatures, les unités systemd et les instructions d'installation. Copiez-la sur l'hôte cible et vérifiez `SHA256SUMS` avant l'installation.

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## Autonome

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth` est réservé au développement local.

## Serveur central

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

N'activez pas `nftables` sur le serveur central sauf s'il sert volontairement de pare-feu en périphérie. Les serveurs de production utilisent généralement `--firewall=false`.

## Agent en périphérie

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

## Miroir HTTPS

Configurez le miroir Nginx ou Angie pour copier le trafic suspect vers `POST /api/v1/inspect`. L'inspection doit rester fail-open et renvoyer `204 No Content` même si l'analyseur est indisponible. Voir la [documentation des protocoles](../docs/protocols.md#4-протокол-nginx--angie-https-443-mirror).

## systemd

Des exemples d'unités se trouvent dans [`deploy/systemd`](../deploy/systemd/). Le service et le minuteur de mise à jour doivent exécuter l'actualisation des flux et la publication du paquet selon le calendrier UTC configuré.
