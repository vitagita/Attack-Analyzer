# Installation

**Sprachen / Languages:** [English](Installation) · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · [Español](ES-Installation) · [Français](FR-Installation) · **Deutsch** · [Português](PT-BR-Installation) · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · [한국어](KO-Installation)

## Anforderungen

- Linux oder ein unterstütztes Unix-ähnliches Betriebssystem
- Mindestens 128 MiB RAM für einen Prozess mit aktiviertem Signatur-Bundle
- `nftables` oder `iptables` für die Firewall-Integration
- Root-Rechte oder `CAP_NET_ADMIN` für Firewall-Änderungen
- Root-Rechte oder `CAP_NET_RAW` für `AF_PACKET`
- Ein separates Cluster-Agent-Token für Multi-Node-Bereitstellungen

## Offline-Distribution

Das Release-Tarball des Repositories sollte das Binary `attack-analyzer`, das Signatur-Bundle, systemd-Units und Installationsanweisungen enthalten. Kopieren Sie es auf den Zielhost und prüfen Sie `SHA256SUMS` vor der Installation.

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## Eigenständig (Standalone)

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth` ist ausschließlich für die lokale Entwicklung gedacht.

## Zentraler Server

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

Aktivieren Sie `nftables` nicht auf dem zentralen Server, es sei denn, er soll absichtlich als Edge-Firewall fungieren. Produktionsserver verwenden üblicherweise `--firewall=false`.

## Edge-Agent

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

Setzen Sie `ATTACK_ANALYZER_IFACE` auf Ihre externe Netzwerkschnittstelle, damit interner VPN- oder Loopback-Verkehr die PPS-Werte nicht verfälscht.

## HTTPS-Spiegelung (Mirror)

Richten Sie die Nginx- oder Angie-Mirror-Konfiguration so ein, dass `:443`-Anfragen an `POST /api/v1/inspect` kopiert werden. Halten Sie die Konfiguration fail-open, sodass immer `204 No Content` zurückgegeben wird, auch wenn der Analyzer nicht erreichbar ist. Siehe [Protokolldokumentation](../docs/protocols.md).

## systemd

Beispiel-Units befinden sich unter [`deploy/systemd`](../deploy/systemd/). Update-Service und Timer sollten die Feed-Aktualisierung und Bundle-Veröffentlichung nach dem konfigurierten UTC-Zeitplan ausführen.
