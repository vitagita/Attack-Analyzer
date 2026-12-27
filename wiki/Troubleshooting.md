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

## False `DDoS` badge on normal traffic

- Set `ATTACK_ANALYZER_IFACE` to the external NIC (for example `eth0` or `ens160`) so internal VPN or loopback packets are not counted.
- Raise `ATTACK_ANALYZER_UNDER_ATTACK_PPS` above the node's normal peak traffic.
- Check the wave breakdown on the agent card: if it reports `0` threats and `0` bans, the spike was clean traffic.

## Telegram is not delivered

Check:

- Bot token and chat ID
- `ATTACK_ANALYZER_TG_API_BASE`
- category policy and digest interval
- cluster relay reachability (for PNG charts, make sure relay agents run a build that supports `photo_b64`)

Never paste a live bot token or private key into a GitHub issue or log excerpt.
