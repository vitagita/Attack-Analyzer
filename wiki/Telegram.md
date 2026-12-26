# Telegram notifications

**Languages:** **English** · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

Telegram delivery supports direct Bot API calls, cluster relay, route-specific policies, and hourly digests.

## Direct configuration

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

Set:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

The default API base is `https://api.telegram.org`. The token is redacted in logs.

## Delivery policies

Policies are configured per category:

- `immediate`: send immediately
- `digest`: accumulate until the next flush
- `off`: suppress
- `inherit`: follow the default category behavior

Digest delivery is useful for repeated scanners and `dropped_by_nft` events.

## Cluster relay

An agent can relay a Telegram request to the central server or another reachable node with `POST /api/v1/cluster/telegram/relay`. This avoids requiring every edge node to have direct Telegram or outbound network access.

## Manual operations

- Test delivery: `POST /api/v1/telegram/test`
- Flush digest: `POST /api/v1/telegram/digest/flush`

The UI exposes the current policy and pending digest buckets.
