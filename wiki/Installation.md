# Installation

**Languages:** **English** · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · [Español](ES-Installation) · [Français](FR-Installation) · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · [한국어](KO-Installation)

## Requirements

- Linux or a supported Unix-like operating system
- At least 128 MiB RAM for a bundle-enabled process
- `nftables` or `iptables` for firewall integration
- Root or `CAP_NET_ADMIN` for firewall changes
- Root or `CAP_NET_RAW` for `AF_PACKET`
- A separate cluster agent token for multi-node deployments

## Offline distribution

The repository release tarball should contain the `attack-analyzer` binary, signature bundle, systemd units, and install instructions. Copy it to the target host and verify `SHA256SUMS` before installation.

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## Standalone

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth` is only for local development.

## Central server

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

Do not enable `nftables` on the central server unless it is intentionally acting as an edge firewall. Production servers commonly use `--firewall=false`.

## Edge agent

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_IFACE=eth0 \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

Set `ATTACK_ANALYZER_IFACE` to your external NIC so internal VPN or loopback traffic does not inflate PPS readings.

## HTTPS mirror

Place the Nginx or Angie mirror configuration so `:443` requests are copied to `POST /api/v1/inspect`. Keep it fail-open so it always returns `204 No Content` even when the analyzer is down. See [protocol documentation](../docs/protocols.md).

## systemd

Example units are under [`deploy/systemd`](../deploy/systemd/). The update service and timer should run feed refresh and bundle publication at the configured UTC schedule.
