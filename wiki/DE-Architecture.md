# Architektur

**Sprachen / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · **Deutsch** · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

Der Analyzer läuft als einzelnes Pure-Rust-Binary in drei Modi:

- **Standalone**: lokale Erkennung, Firewall, Persistenz, UI und API in einem Prozess
- **Server**: Cluster-Steuerungsebene, Agenten-Registry, Sperr-Delta-Journal, Signaturverwaltung und UI
- **Agent**: lokale Erkennung und Firewall-Steuerung (local-first) mit periodischer Server-Synchronisation

```mermaid
flowchart TD
  Traffic["Netzwerkverkehr"] --> Packet["AF_PACKET oder HTTPS-Spiegel"]
  Packet --> Detector["L4-, UDP-, HTTP- und Signaturdetektoren"]
  Detector --> Engine["Engine und Whitelist-Prüfungen"]
  Engine -->|Neue Sperre| Firewall["nftables- oder iptables-Batch"]
  Engine --> Events["Event-Lanes und SSE"]
  Engine --> Cluster["Cluster-Bericht oder Sperr-Delta"]
  Cluster --> Agents["Andere Agenten"]
  Events --> Telegram["Telegram-Richtlinie und Digest"]
```

## Erkennungsablauf

1. Ethernet/VLAN-Frames oder rohe IP-Pakete parsen.
2. TCP-Anomalien, UDP-Probes, unverschlüsseltes HTTP, TLS-Metadaten oder gespiegelte HTTPS-Anfragen erkennen.
3. Eingaben normalisieren und gegen die Signaturdatenbank auswerten.
4. Whitelist-, Lern-, Audit- und dauerhafte Sperrregeln durchsetzen.
5. Ereignis protokollieren und bei Bedarf eine lokale Firewall-Sperre setzen.
6. Ereignisse an SSE, Telegram und die Cluster-Synchronisation senden.

## Kernmodule

| Bereich | Zuständigkeit |
|---|---|
| `src/analyzer/engine.rs` | Scoring, Strikes, TTL, Whitelist, Event-Lanes |
| `src/analyzer/ipset.rs` | IP/CIDR-Abgleich und Überlappungsprüfungen |
| `src/analyzer/firewall.rs` | Batch-Updates für nftables/iptables und Zähler |
| `src/analyzer/sniffer.rs` | Passive Linux-`AF_PACKET`-Erfassung und `--iface`-Bindung |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB), Space-Saving Top-K (16 Slots), `top_proto_ports`, `/24`-Aggregation |
| `src/analyzer/tls_fp.rs` | TLS-`ClientHello`-Parsing (`SNI`, `ALPN`, `JA3`, `JA4`) |
| `src/analyzer/l7_proto.rs` | L7-Probes (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| `src/analyzer/netflow.rs` | NetFlow-v5/v9- und IPFIX-Kollektor |
| `src/analyzer/decoy.rs` | Aktive TCP/UDP-Decoy-Listener |
| `src/analyzer/udp.rs` | Klassifizierung von UDP-Probes und Mimikry |
| `src/analyzer/log_watch.rs` | `tail -F`-Watcher mit logrotate-Unterstützung |
| `src/sigdb/` | Regelkompilierung, Feeds, Bundles, Lernen |
| `src/cluster/` | Heartbeats, `wave`, `pps_history`, Deltas, Bundle-Verteilung |
| `src/server/` | REST, SSE, UI, Telegram (`sendPhoto`), PNG-Diagramm-Renderer, FastNetMon, SSH-Deploy |
| `src/store/` | Atomare Persistenz von `state.json` |

## Sicherheitsinvarianten

- Loopback- und RFC1918-Bereiche werden niemals gesperrt.
- Whitelist-Prüfungen decken konfigurierte CIDRs, vertrauenswürdige IPs und registrierte Agentenadressen ab.
- Dauerhafte Sperren und Sperren mit längerer TTL werden niemals herabgestuft.
- Audit- und Lernereignisse erhöhen keine Strikes und führen nicht zu automatischen Sperren.
- Automatische Sperren des Servers müssen über das Cluster-Sperr-Delta-Journal veröffentlicht werden.
- Verworfene Pakete bereits gesperrter IPs werden als `dropped_by_nft` gezählt und nicht erneut gesperrt.
- Bearer-Tokens werden in konstanter Zeit verglichen.

## Betriebspuffer

- `strikes`: begrenzt und kurzlebig
- `events`: begrenzter Ringpuffer
- `critical_incidents`: geschützte Hochprioritäts-Lane
- `deltas`: begrenztes Cluster-Journal mit Full-Sync-Fallback
- HTTPS-Inspektion: maximal 64 KiB
- Passive HTTP-Nutzlast: maximal 2 KiB
