# Konfiguration

**Sprachen / Languages:** [English](Configuration) · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · [Français](FR-Configuration) · **Deutsch** · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · [한국어](KO-Configuration)

Die Konfiguration erfolgt über CLI-Optionen und Umgebungsvariablen mit dem Präfix `ATTACK_ANALYZER_*`. CLI-Werte und Umgebungsvariablen werden mit `clap` geparst; der persistente Zustand wird separat in `state.json` gespeichert.

Verwenden Sie `.env.example` als Vorlage ohne Secrets:

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

Committen Sie die ausgefüllte Datei nicht.

## Kerneinstellungen

| Einstellung | Zweck |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`, `server` oder `agent` |
| `ATTACK_ANALYZER_HTTP` | Listen-Adresse für REST, SSE, UI und Trap |
| `ATTACK_ANALYZER_STATE` | Pfad zur atomaren Zustandsdatei |
| `ATTACK_ANALYZER_TOKEN` | Administratives Bearer-Token |
| `ATTACK_ANALYZER_AGENT_TOKEN` | Cluster-Agent-Bearer-Token |
| `ATTACK_ANALYZER_SERVER_URL` | URL des zentralen Servers für den Agent-Modus |
| `ATTACK_ANALYZER_AGENT_ID` | Eindeutige Kennung des Edge-Knotens |
| `ATTACK_ANALYZER_REGION` | Optionale Regionsbezeichnung des Knotens |

## Sensor und Firewall

| Einstellung | Zweck |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | Passive `AF_PACKET`-Erfassung aktivieren |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | Bestätigte Scanner-Erkennungen für 24 Stunden sperren |
| `ATTACK_ANALYZER_IFACE` | Schnittstellenname; leer oder `all` lauscht auf allen Schnittstellen |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | PPS-Schwellenwert für `UNDER_ATTACK` und PNG-Diagrammwarnungen (Standard `5000`) |
| `ATTACK_ANALYZER_AUTO_AGG_24` | Eindeutige IPv4-Angreifer in 60 s vor Sperrung des `/24`-Netzes (`0` deaktiviert) |
| `ATTACK_ANALYZER_DECOY_TCP` | Kommagetrennte aktive TCP-Decoy-Ports |
| `ATTACK_ANALYZER_DECOY_UDP` | Kommagetrennte aktive UDP-Decoy-Ports |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | UDP-Listen-Adresse für NetFlow v5/v9 (z. B. `0.0.0.0:2055`) |
| `ATTACK_ANALYZER_IPFIX_ADDR` | UDP-Listen-Adresse für IPFIX (z. B. `0.0.0.0:4739`) |
| `ATTACK_ANALYZER_FIREWALL` | Sperrlisten mit `nftables` oder `iptables` synchronisieren |
| `ATTACK_ANALYZER_FW_TABLE` | Name der nftables-Tabelle |
| `ATTACK_ANALYZER_FW_CHAIN` | Name der iptables-Fallback-Chain |
| `ATTACK_ANALYZER_UDP` | Optionale Adresse des eigenständigen UDP-Probe-Sensors |

## Netzwerkschutz

`ATTACK_ANALYZER_WHITELIST` akzeptiert kommagetrennte IPs und CIDRs. Loopback- und private Netzbereiche sind immer geschützt. `ATTACK_ANALYZER_TRUSTED_IPS` kennzeichnet Infrastruktur, die bei der Ereignisaufnahme und für Weiterleitungs-IP-Regeln als vertrauenswürdig gilt.

Fügen Sie niemals ein CIDR hinzu, das einen geschützten Bereich oder die Adresse eines registrierten Cluster-Agenten überlappt. CIDR-Sperren, die sich mit der Whitelist überschneiden, werden abgelehnt.

## Signatur-Bundles

| Einstellung | Zweck |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | Heruntergeladene Feeds und ETag-Cache |
| `ATTACK_ANALYZER_BUNDLE_DIR` | Aktives Bundle und Rollback-Speicher |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | Privater Ed25519-Schlüssel (nur auf dem Server) |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | Öffentlicher Ed25519-Schlüssel zur Bundle-Verifizierung |
| `ATTACK_ANALYZER_CANARY_AGENTS` | Kommagetrennte Agent-IDs für stufenweise Canary-Freigabe |

Erzeugen Sie die Schlüssel einmalig, bewahren Sie den privaten Schlüssel außerhalb von Git auf und verteilen Sie nur den öffentlichen Schlüssel an die Agenten.

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`, `ATTACK_ANALYZER_TG_CHAT` und `ATTACK_ANALYZER_TG_API_BASE` konfigurieren die direkte Zustellung über die Bot API. Ein Cluster-Agent kann Benachrichtigungen über den zentralen Server oder einen anderen erreichbaren Knoten weiterleiten.

## Zustandsdatei

`state.json` wird atomar mit Dateiberechtigung `0600` geschrieben. Sie enthält Konfiguration, Sperreinträge, vertrauenswürdige IPs, Telegram-Einstellungen sowie Signatur- und Lernzustand. Sie darf niemals ausgeliefert oder in die Versionskontrolle kopiert werden.
