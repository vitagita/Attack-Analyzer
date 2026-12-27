# Configuration

**Languages:** **English** · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · [한국어](KO-Configuration)

Configuration comes from CLI options and `ATTACK_ANALYZER_*` environment variables. CLI values and environment variables are parsed by `clap`; persistent state is stored separately in `state.json`.

Use `.env.example` as the secret-free configuration template:

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

Do not commit the populated file.

## Core settings

| Setting | Purpose |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`, `server`, or `agent` |
| `ATTACK_ANALYZER_HTTP` | REST, SSE, UI, and trap listen address |
| `ATTACK_ANALYZER_STATE` | Atomic state file path |
| `ATTACK_ANALYZER_TOKEN` | Administrative Bearer token |
| `ATTACK_ANALYZER_AGENT_TOKEN` | Cluster agent Bearer token |
| `ATTACK_ANALYZER_SERVER_URL` | Central server URL for agent mode |
| `ATTACK_ANALYZER_AGENT_ID` | Unique edge-node identity |
| `ATTACK_ANALYZER_REGION` | Optional node region label |

## Sensor and firewall

| Setting | Purpose |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | Enable passive `AF_PACKET` capture |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | Ban confirmed scanner detections for 24 hours |
| `ATTACK_ANALYZER_IFACE` | Interface name; empty or `all` listens on all interfaces |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | PPS threshold that triggers `UNDER_ATTACK` and PNG chart alerts (default `5000`) |
| `ATTACK_ANALYZER_AUTO_AGG_24` | Unique IPv4 attackers in 60s before banning the `/24` (`0` disables) |
| `ATTACK_ANALYZER_DECOY_TCP` | Comma-separated active TCP decoy ports |
| `ATTACK_ANALYZER_DECOY_UDP` | Comma-separated active UDP decoy ports |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | NetFlow v5/v9 UDP listen address (e.g. `0.0.0.0:2055`) |
| `ATTACK_ANALYZER_IPFIX_ADDR` | IPFIX UDP listen address (e.g. `0.0.0.0:4739`) |
| `ATTACK_ANALYZER_FIREWALL` | Sync block sets with `nftables` or `iptables` |
| `ATTACK_ANALYZER_FW_TABLE` | nftables table name |
| `ATTACK_ANALYZER_FW_CHAIN` | iptables fallback chain name |
| `ATTACK_ANALYZER_UDP` | Optional standalone UDP probe sensor address |

## Network protections

`ATTACK_ANALYZER_WHITELIST` accepts comma-separated IPs and CIDRs. Loopback and private ranges are always protected. `ATTACK_ANALYZER_TRUSTED_IPS` marks infrastructure that must be treated as trusted for event ingestion and forwarded-IP rules.

Never add a CIDR that overlaps a protected range or a registered cluster agent address. CIDR bans overlapping the whitelist are rejected.

## Signature bundles

| Setting | Purpose |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | Downloaded feed and ETag cache |
| `ATTACK_ANALYZER_BUNDLE_DIR` | Active bundle and rollback storage |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | Ed25519 private key used only on the server |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | Ed25519 public key used to verify bundles |
| `ATTACK_ANALYZER_CANARY_AGENTS` | Comma-separated agent IDs for staged promotion |

Generate keys once, keep the private key outside Git, and distribute only the public key to agents.

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`, `ATTACK_ANALYZER_TG_CHAT`, and `ATTACK_ANALYZER_TG_API_BASE` configure direct Bot API delivery. A cluster agent can relay notifications through the central server or another reachable node.

## State file

`state.json` is written atomically with mode `0600`. It contains configuration, block records, trusted IPs, Telegram settings, and signature/learning state. It must never be served or copied into source control.
