# Telegram-Benachrichtigungen

**Sprachen / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · **Deutsch** · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

Die Telegram-Zustellung unterstützt direkte Bot-API-Aufrufe, Cluster-Relay, routenspezifische Richtlinien und stündliche Digests.

## Direkte Konfiguration

Setzen Sie:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

Die Standard-API-Basis ist `https://api.telegram.org`. Das Token wird in Logs unkenntlich gemacht.

## Zustellrichtlinien

Richtlinien werden pro Kategorie konfiguriert:

- `immediate`: sofort senden
- `digest`: bis zur nächsten Leerung sammeln
- `off`: unterdrücken
- `inherit`: Standardverhalten der Kategorie übernehmen

Die Digest-Zustellung eignet sich für wiederholte Scanner und `dropped_by_nft`-Ereignisse.

## Cluster-Relay

Ein Agent kann eine Telegram-Anfrage über `POST /api/v1/cluster/telegram/relay` an den zentralen Server oder einen anderen erreichbaren Knoten weiterleiten. Dadurch benötigt nicht jeder Edge-Knoten direkten Telegram- oder ausgehenden Netzwerkzugang.

## Manuelle Operationen

- Testzustellung: `POST /api/v1/telegram/test`
- Digest leeren: `POST /api/v1/telegram/digest/flush`

Die UI zeigt die aktuelle Richtlinie und ausstehende Digest-Buckets an.
