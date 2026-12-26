# FastNetMon integration

**Languages:** **English** · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · [Español](ES-FastNetMon) · [Français](FR-FastNetMon) · [Deutsch](DE-FastNetMon) · [Português](PT-BR-FastNetMon) · [العربية](AR-FastNetMon) · [हिन्दी](HI-FastNetMon) · [日本語](JA-FastNetMon) · [한국어](KO-FastNetMon)

The carrier integration accepts FastNetMon Community and Advanced signals and applies operator-owned bans or signal-only handling.

See [the detailed integration guide](../docs/fastnetmon-integration.md).

## Modes

- `signal_only`: record an incident without taking local blocking action
- `sync_bans`: maintain synchronized blacklist state
- `blackhole`: publish an upstream or FastNetMon Advanced blackhole action
- `unban`: remove a FastNetMon-owned ban

## Configuration

Set:

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- Protected prefixes and per-mode policy in the analyzer configuration

## Ownership

Only entries marked with FastNetMon ownership should be removed by its integration. Analyzer-owned bans must not be overwritten by a FastNetMon unban request.

## Rate limiting and replay protection

Apply the webhook token, request limits, and protected-prefix checks. Relay carrier signals to agents only through authenticated cluster endpoints.
