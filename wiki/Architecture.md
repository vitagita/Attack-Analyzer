# Architecture

**Languages:** **English** · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

The analyzer runs as one Pure Rust binary with three modes:

- **Standalone**: local detection, firewall, persistence, UI, and API in one process
- **Server**: cluster control plane, agent registry, ban delta journal, signature control, and UI
- **Agent**: local-first detection and firewall control with periodic server synchronization

```mermaid
flowchart TD
  Traffic[Network traffic] --> Packet[AF_PACKET or HTTPS mirror]
  Packet --> Detector[L4, UDP, HTTP, and signature detectors]
  Detector --> Engine[Engine and whitelist checks]
  Engine -->|New ban| Firewall[nftables or iptables batch]
  Engine --> Events[Event lanes and SSE]
  Engine --> Cluster[Cluster report or ban delta]
  Cluster --> Agents[Other agents]
  Events --> Telegram[Telegram policy and digest]
```

## Detection flow

1. Parse Ethernet/VLAN or raw IP frames.
2. Detect TCP anomalies, UDP probes, plaintext HTTP, TLS metadata, or mirrored HTTPS requests.
3. Normalize and evaluate input through the signature database.
4. Enforce whitelist, learning, audit, and permanent-ban rules.
5. Record the event and apply a local firewall ban when appropriate.
6. Send events to SSE, Telegram, and cluster synchronization.

## Core modules

| Area | Responsibility |
|---|---|
| `src/analyzer/engine.rs` | Scoring, strikes, TTL, whitelist, event lanes |
| `src/analyzer/ipset.rs` | IP/CIDR matching and overlap checks |
| `src/analyzer/firewall.rs` | Batch nftables/iptables updates and counters |
| `src/analyzer/sniffer.rs` | Passive Linux `AF_PACKET` capture and `--iface` binding |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB), Space-Saving Top-K (16 slots), `top_proto_ports`, `/24` agg |
| `src/analyzer/tls_fp.rs` | TLS `ClientHello` parsing (`SNI`, `ALPN`, `JA3`, `JA4`) |
| `src/analyzer/l7_proto.rs` | L7 probes (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| `src/analyzer/netflow.rs` | NetFlow v5/v9 and IPFIX collector |
| `src/analyzer/decoy.rs` | Active TCP/UDP decoy listeners |
| `src/analyzer/udp.rs` | UDP probe classification and mimicry |
| `src/analyzer/log_watch.rs` | `tail -F` watcher with logrotate support |
| `src/sigdb/` | Rule compilation, feeds, bundles, learning |
| `src/cluster/` | Heartbeats, `wave`, `pps_history`, deltas, bundle distribution |
| `src/server/` | REST, SSE, UI, Telegram (`sendPhoto`), chart PNG renderer, FastNetMon, SSH deploy |
| `src/store/` | Atomic `state.json` persistence |

## Security invariants

- Loopback and RFC1918 ranges are never ban targets.
- Whitelist checks cover configured CIDRs, trusted IPs, and registered agent addresses.
- Permanent bans and longer TTL bans are never downgraded.
- Audit and learning events do not count strikes or auto-ban targets.
- Server auto-bans must be published through the cluster ban delta journal.
- Packet drops from already banned IPs are counted as `dropped_by_nft`, not re-banned.
- Bearer tokens are compared in constant time.

## Operational buffers

- `strikes`: bounded and short-lived
- `events`: bounded ring buffer
- `critical_incidents`: protected high-priority lane
- `deltas`: bounded cluster journal with full-sync fallback
- HTTPS inspection: maximum 64 KiB
- Passive HTTP payload: maximum 2 KiB
