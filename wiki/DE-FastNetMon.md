# FastNetMon-Integration

**Sprachen / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · [Español](ES-FastNetMon) · [Français](FR-FastNetMon) · **Deutsch** · [Português](PT-BR-FastNetMon) · [العربية](AR-FastNetMon) · [हिन्दी](HI-FastNetMon) · [日本語](JA-FastNetMon) · [한국어](KO-FastNetMon)

Die Carrier-Integration nimmt Signale von FastNetMon Community und Advanced entgegen und wendet vom Betreiber verwaltete Sperren oder eine reine Signalisierung an.

Siehe [ausführlichen Integrationsleitfaden](../docs/fastnetmon-integration.md).

## Modi

- `signal_only`: Vorfall protokollieren, ohne lokal zu sperren
- `sync_bans`: synchronisierten Blacklist-Zustand pflegen
- `blackhole`: eine Upstream- oder FastNetMon-Advanced-Blackhole-Aktion veröffentlichen
- `unban`: eine von FastNetMon verwaltete Sperre entfernen

## Konfiguration

Setzen Sie:

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- Geschützte Präfixe und Richtlinien pro Modus in der Analyzer-Konfiguration

## Eigentümerschaft

Nur Einträge mit FastNetMon-Eigentümerschaft dürfen durch diese Integration entfernt werden. Vom Analyzer selbst gesetzte Sperren dürfen durch eine FastNetMon-Entsperranfrage nicht überschrieben werden.

## Ratenbegrenzung und Replay-Schutz

Aktivieren Sie Webhook-Token, Anfragelimits und Prüfungen geschützter Präfixe. Leiten Sie Carrier-Signale ausschließlich über authentifizierte Cluster-Endpunkte an Agenten weiter.
