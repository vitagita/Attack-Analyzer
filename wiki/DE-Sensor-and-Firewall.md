# Sensor und Firewall

**Sprachen / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · **Deutsch** · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## AF_PACKET-Sensor

Der passive Sensor unter Linux nutzt `SOCK_RAW` und `ETH_P_ALL`. Er kann Ethernet-II-, VLAN- und rohe L3-IPv4/IPv6-Frames parsen.

Aktivierung:

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

Erfordert Root-Rechte oder `CAP_NET_RAW`.

## Erkannte Signale

- TCP-XMAS-, NULL-, SYN-FIN- und Scans über viele Ports
- Aktive DPI-Probes
- GREASE-QUIC-Probes auf UDP/443
- SIP-Scanner
- HTTP-over-UDP-Scanner
- Exploit-Signaturen in unverschlüsseltem HTTP
- TLS-ClientHello-Metadaten und Fingerprint-Signale

Wiederholte Pakete von einer bereits gesperrten IP werden als `dropped_by_nft` markiert und verlängern die bestehende TTL nicht.

## nftables

Die Firewall verwendet benannte Sets für gesperrte und auf der Whitelist stehende IPv4/IPv6-Adressen. Aktualisierungen werden alle 50 ms gebündelt (batched) und Zähler alle fünf Sekunden erfasst.

Die Regelreihenfolge lautet:

1. Bestehende/zugehörige Verbindungen (`established`/`related`)
2. Whitelist
3. Gesperrte IP/CIDR-Sets mit `counter drop`

Erfordert Root-Rechte oder `CAP_NET_ADMIN`.

## Umgang mit CIDR-Überlappungen

Die gesperrten Sets verwenden kein `auto-merge`, um Fehler durch überlappende Intervalle zu vermeiden. Entfernen Sie vor dem Hinzufügen eines breiten CIDRs alle überlappenden Einzel-IP-Einträge.

## iptables-Fallback

Wenn nftables nicht verfügbar ist, kann der Analyzer `ATTACK_ANALYZER`-Chains für IPv4 und IPv6 pflegen. Der Fallback hat Kompatibilitätseinschränkungen bei älteren iptables-Versionen.

## Verfolgung von PPS-Spitzen (Smokescreen CMS)

Ein Count-Min Sketch mit fester Größe (128 KB) und ein Space-Saving-Top-K-Tracker mit 16 Slots überwachen den Datenverkehr gegen `ATTACK_ANALYZER_UNDER_ATTACK_PPS` (Standard `5000`). Bei Überschreitung erfasst der Agent `peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `top_proto_ports` (z. B. `443/udp`, `443/syn`), `top_sources`, `smokescreen_events` und `wave_bans`.

Hohe PPS allein führen nicht zu Sperren — blockiert wird nur Datenverkehr, der Signaturen oder L4-Heuristiken trifft. Setzen Sie `ATTACK_ANALYZER_AUTO_AGG_24` (z. B. `5`), um ein IPv4-`/24`-Netz automatisch zu sperren, sobald so viele verschiedene Angreifer innerhalb von 60 Sekunden auftreten (Whitelist-Überlappungen werden abgelehnt).

`AF_PACKET` und `nftables` stehen nur unter Linux zur Verfügung.

## UDP-Sensoren und Köderdienste (Decoys)

Der optionale UDP-Listener kann QUIC-, DNS- oder SIP-Mimikry bereitstellen. Die Antwortgröße darf die Größe des Probes niemals überschreiten, und jede IP ist auf höchstens eine Mimikry-Antwort alle zwei Sekunden gedrosselt.

Aktive TCP/UDP-Köderports können zusätzlich über `ATTACK_ANALYZER_DECOY_TCP` und `ATTACK_ANALYZER_DECOY_UDP` konfiguriert werden.
