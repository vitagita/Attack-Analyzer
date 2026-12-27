# Notifications Telegram

**Langues / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · **Français** · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

L'envoi Telegram prend en charge les appels directs Bot API, le relais par cluster, les politiques par catégorie et les résumés horaires.

## Configuration directe

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

Définissez :

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

La base API par défaut est `https://api.telegram.org`. Le jeton est masqué dans les journaux.

## Politiques d'envoi

Les politiques sont configurées par catégorie :

- `immediate` : envoyer immédiatement
- `digest` : accumuler jusqu'au prochain envoi groupé
- `off` : supprimer
- `inherit` : suivre le comportement par défaut de la catégorie

L'envoi par résumé est utile pour les scanners répétés et les événements `dropped_by_nft`.

## Relais de cluster

Un agent peut relayer une requête Telegram vers le serveur central ou un autre nœud joignable avec `POST /api/v1/cluster/telegram/relay`. Cela évite d'exiger que chaque nœud en périphérie ait un accès direct à Telegram ou à Internet sortant.

## Alertes graphiques PPS

Lorsqu'un nœud dépasse `ATTACK_ANALYZER_UNDER_ATTACK_PPS`, le serveur central génère en mémoire un graphique PNG indexé de 640×260 pixels (sans dépendance externe) et l'envoie via `sendPhoto` avec une légende récapitulative (PPS actuel/de crête, nombre de paquets, événements, bannissements, principaux `port/proto` et principales IP). Un délai de refroidissement de 300 secondes par nœud évite le spam d'alertes.

Si l'accès direct à Telegram échoue depuis le serveur, l'image PNG est encodée en base64 et relayée via `POST /api/v1/cluster/telegram/relay` (`photo_b64`, `caption`) par un agent distant en ligne.

## Opérations manuelles

- Tester l'envoi : `POST /api/v1/telegram/test`
- Envoyer le graphique PPS actuel d'un nœud : `POST /api/v1/cluster/agents/{id}/send-chart`
- Vider le résumé : `POST /api/v1/telegram/digest/flush`

L'interface expose la politique actuelle, les lots de résumé en attente et un bouton d'envoi de graphique sur chaque carte d'agent.
