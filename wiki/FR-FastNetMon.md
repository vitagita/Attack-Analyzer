# Intégration FastNetMon

**Langues / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · [Español](ES-FastNetMon) · **Français** · [Deutsch](DE-FastNetMon) · [Português](PT-BR-FastNetMon) · [العربية](AR-FastNetMon) · [हिन्दी](HI-FastNetMon) · [日本語](JA-FastNetMon) · [한국어](KO-FastNetMon)

L'intégration opérateur accepte les signaux FastNetMon Community et Advanced et applique des bannissements gérés par l'opérateur ou un traitement en signal seul.

Voir le [guide d'intégration détaillé](../docs/fastnetmon-integration.md).

## Modes

- `signal_only` : enregistrer un incident sans prendre de mesure de blocage local
- `sync_bans` : maintenir un état de liste noire synchronisé
- `blackhole` : publier une action blackhole en amont ou dans FastNetMon Advanced
- `unban` : supprimer un bannissement appartenant à FastNetMon

## Configuration

Définissez :

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- Les préfixes protégés et la politique par mode dans la configuration de l'analyseur

## Propriété

Seules les entrées marquées comme appartenant à FastNetMon doivent être supprimées par son intégration. Les bannissements appartenant à l'analyseur ne doivent pas être écrasés par une requête de débannissement FastNetMon.

## Limitation de débit et protection contre le rejeu

Appliquez le jeton webhook, les limites de requêtes et les vérifications de préfixes protégés. Ne relayez les signaux opérateur aux agents que par des points de terminaison de cluster authentifiés.
