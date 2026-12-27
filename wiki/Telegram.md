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

## PPS chart alerts

When a node crosses `ATTACK_ANALYZER_UNDER_ATTACK_PPS`, the central server renders a 640×260 indexed PNG chart in memory (no external crates) and sends it via `sendPhoto` with a summary caption (current/peak PPS, packet count, events, bans, top `port/proto`, top IPs). A 300-second per-node cooldown prevents alert spam.

If direct access to Telegram fails on the server, the PNG is base64-encoded and relayed via `POST /api/v1/cluster/telegram/relay` (`photo_b64`, `caption`) through an online foreign agent.

## Manual operations

- Test delivery: `POST /api/v1/telegram/test`
- Send a node's current PPS chart: `POST /api/v1/cluster/agents/{id}/send-chart`
- Flush digest: `POST /api/v1/telegram/digest/flush`

The UI exposes the current policy, pending digest buckets, and a chart send button on each agent card.
