# Sensor and firewall

**Languages:** **English** · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## AF_PACKET sensor

The passive sensor on Linux uses `SOCK_RAW` and `ETH_P_ALL`. It can parse Ethernet II, VLAN, and raw L3 IPv4/IPv6 frames.

Enable it with:

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

Requires root or `CAP_NET_RAW`.

## Detected signals

- TCP XMAS, NULL, SYN-FIN, and high-port-count scans
- DPI active probes
- GREASE QUIC probes on UDP/443
- SIP scanners
- HTTP-over-UDP scanners
- Plaintext HTTP exploit signatures
- TLS ClientHello metadata and fingerprint signals

Repeat packets from an already blocked IP are marked `dropped_by_nft` and do not extend the existing TTL.

## nftables

The firewall uses named sets for blocked and whitelisted IPv4/IPv6 addresses. Updates are batched every 50 ms and counters are collected every five seconds.

The rule order is:

1. Established/related connections
2. Whitelist
3. Blocked IP/CIDR sets with `counter drop`

Requires root or `CAP_NET_ADMIN`.

## CIDR overlap handling

The blocked sets do not use `auto-merge` to avoid interval overlap errors. Before adding a broad CIDR, remove any overlapping single-IP entries.

## iptables fallback

If nftables is unavailable, the analyzer can maintain `ATTACK_ANALYZER` chains for IPv4 and IPv6. The fallback has compatibility limitations on older iptables versions.

## UDP sensors and decoys

The optional UDP listener can provide QUIC, DNS, or SIP mimicry. Reply size is never allowed to exceed the probe size, and each IP is throttled to at most one mimic response every two seconds.

Active TCP/UDP decoy ports can also be configured through `ATTACK_ANALYZER_DECOY_TCP` and `ATTACK_ANALYZER_DECOY_UDP`.
