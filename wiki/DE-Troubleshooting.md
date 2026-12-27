# Fehlerbehebung

**Sprachen / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · [Español](ES-Troubleshooting) · [Français](FR-Troubleshooting) · **Deutsch** · [Português](PT-BR-Troubleshooting) · [العربية](AR-Troubleshooting) · [हिन्दी](HI-Troubleshooting) · [日本語](JA-Troubleshooting) · [한국어](KO-Troubleshooting)

## Gesundheitsprüfung

```bash
curl http://127.0.0.1:9095/api/v1/health
```

Verwenden Sie `/api/v1/status` mit dem Admin-Bearer-Token für Laufzeitdetails.

## Authentifizierungsfehler

- `ATTACK_ANALYZER_TOKEN` für Admin-Endpunkte prüfen
- `ATTACK_ANALYZER_AGENT_TOKEN` für Cluster-Endpunkte prüfen
- Bei widerrufenen Agenten `/api/v1/cluster/agents` inspizieren
- EventSource-Anfragen im Browser können `?token=` verwenden

## Firewall verwirft keine Pakete

Prüfen Sie:

- Der Prozess besitzt Root-Rechte oder `CAP_NET_ADMIN`
- `ATTACK_ANALYZER_FIREWALL=true`
- `nftables` oder `iptables` ist vorhanden
- Das Ziel steht nicht auf der Whitelist
- Die bestehende Sperr-TTL ist nicht dauerhaft oder länger als die angeforderte Sperre
- Es besteht keine Intervallüberlappung bei einem breiten CIDR

## Paketsensor sieht keinen Datenverkehr

Prüfen Sie:

- Der Prozess besitzt Root-Rechte oder `CAP_NET_RAW`
- `ATTACK_ANALYZER_SNIFF=true`
- Die Schnittstelleneinstellung ist korrekt
- Gespiegelter Datenverkehr erreicht den Knoten tatsächlich
- Der Host läuft nicht in einem Container ohne Raw-Socket-Zugriff

## Agent ist offline

Prüfen Sie:

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- Abweichung beim Cluster-Token
- Erreichbarkeit des Servers
- Heartbeat-Logs des Agenten

## Bundle-Verifizierung schlägt fehl

Prüfen Sie:

- Der öffentliche Schlüssel passt zum privaten Signierschlüssel
- SHA-256- und Ed25519-Werte des Bundles sind intakt
- Das Bundle-Verzeichnis ist lesbar
- Das vorherige Bundle existiert für einen Rollback

## Falsches `DDoS`-Abzeichen bei normalem Datenverkehr

- Setzen Sie `ATTACK_ANALYZER_IFACE` auf die externe Netzwerkschnittstelle (z. B. `eth0` oder `ens160`), damit interne VPN- oder Loopback-Pakete nicht mitgezählt werden.
- Erhöhen Sie `ATTACK_ANALYZER_UNDER_ATTACK_PPS` über den normalen Spitzenverkehr des Knotens.
- Prüfen Sie die Wave-Aufschlüsselung auf der Agent-Karte: Zeigt sie `0` Bedrohungen und `0` Sperren, handelte es sich um regulären Verkehr.

## Telegram wird nicht zugestellt

Prüfen Sie:

- Bot-Token und Chat-ID
- `ATTACK_ANALYZER_TG_API_BASE`
- Kategorierichtlinie und Digest-Intervall
- Erreichbarkeit des Cluster-Relays (für PNG-Diagramme müssen Relay-Agenten ein Build mit `photo_b64`-Unterstützung ausführen)

Fügen Sie niemals ein echtes Bot-Token oder einen privaten Schlüssel in ein GitHub-Issue oder einen Log-Auszug ein.
