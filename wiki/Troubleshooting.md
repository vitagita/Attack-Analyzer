# Troubleshooting

**Languages:** **English** · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · [Español](ES-Troubleshooting) · [Français](FR-Troubleshooting) · [Deutsch](DE-Troubleshooting) · [Português](PT-BR-Troubleshooting) · [العربية](AR-Troubleshooting) · [हिन्दी](HI-Troubleshooting) · [日本語](JA-Troubleshooting) · [한국어](KO-Troubleshooting)

## Health check

```bash
curl http://127.0.0.1:9095/api/v1/health
```

Use `/api/v1/status` with the admin Bearer token for runtime details.

## Authentication failures

- Confirm `ATTACK_ANALYZER_TOKEN` for admin endpoints
- Confirm `ATTACK_ANALYZER_AGENT_TOKEN` for cluster endpoints
- For revoked agents, inspect `/api/v1/cluster/agents`
- Browser EventSource requests may use `?token=`

## Firewall is not dropping

Check:

- The process has root or `CAP_NET_ADMIN`
- `ATTACK_ANALYZER_FIREWALL=true`
- nftables or iptables is present
- The target is not whitelisted
- The existing ban TTL is not permanent or longer than the requested ban
- There is no interval overlap for a broad CIDR

## Packet sensor is not seeing traffic

Check:

- The process has root or `CAP_NET_RAW`
- `ATTACK_ANALYZER_SNIFF=true`
- The interface setting is correct
- Mirrored traffic reaches the node
- The host is not inside a container without raw socket access

## Agent is offline

Check:

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- cluster token mismatch
- server reachability
- agent heartbeat logs

## Bundle verification fails

Check:

- The public key matches the private signing key
- Bundle SHA-256 and Ed25519 values are intact
- The bundle directory is readable
- The previous bundle exists for rollback

## Telegram is not delivered

Check:

- Bot token and chat ID
- custom API base
- category policy
- digest interval and pending digest state
- cluster relay reachability

Never paste a live bot token or private key into a GitHub issue or log excerpt.
