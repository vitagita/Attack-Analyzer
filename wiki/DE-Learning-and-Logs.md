# Lernen und Logs

**Sprachen / Languages:** [English](Learning-and-Logs) · [Русский](RU-Learning-and-Logs) · [中文](ZH-CN-Learning-and-Logs) · [Español](ES-Learning-and-Logs) · [Français](FR-Learning-and-Logs) · **Deutsch** · [Português](PT-BR-Learning-and-Logs) · [العربية](AR-Learning-and-Logs) · [हिन्दी](HI-Learning-and-Logs) · [日本語](JA-Learning-and-Logs) · [한국어](KO-Learning-and-Logs)

Das Lernsubsystem reduziert Fehlalarme und kalibriert das Detektorverhalten anhand von bekanntem Datenverkehr.

## Lernmodus

Der Lernmodus kann für 1 bis 720 Stunden aktiviert werden:

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

Im Lernmodus markierte Ereignisse sind ausschließlich Audit-Ereignisse; sie zählen keine Strikes und lösen keine automatischen Sperren aus.

## Ein-Klick-Feedback

- **Kein Angriff (Not an attack)**: entsperrt das Ziel, fügt es ggf. den erlaubten Pfaden / dem Korpus hinzu und deaktiviert oder auditiert die betroffene Regel.
- **Angriff bestätigen (Confirm attack)**: sperrt das Ziel, sendet ein Cluster-Delta und eskaliert die betroffene Regel.

## Erlaubte Pfade (Allow paths)

`allow_paths.json` enthält verifizierte Anfragepfade. Umgehungsversuche werden dennoch geprüft, bevor eine Ausnahme angewendet wird, darunter Pfad-Traversal, Kodierung, Shell-Metazeichen und Steuerzeichen.

## Sauberer Korpus (Clean corpus)

`clean_corpus.json` stellt dem FP Safety Gate bekannt gute Anfragen bereit. Er verhindert zudem, dass bei einem Bundle-Neuaufbau ein Fehlalarm erneut eingeführt wird.

## Log-Watcher

Der Pure-Rust-Tail-Watcher kann folgende Logs überwachen:

- Nginx und Angie
- SSH- und SFTP-Auth-Logs
- FreePBX-, FreeSWITCH- und VoIP-Logs
- Benutzerdefinierte lineare `regex-automata`-Muster

Er folgt `logrotate`-Ersetzungen und Inode-Änderungen ohne Python- oder Shell-`tail`-Wrapper.

## Kalibrierung

Verwenden Sie vor Änderungen am Produktivbetrieb die schreibgeschützte Log-Kalibrierung:

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

Die Kalibrierung meldet Treffer, ohne Sperren zu erstellen oder den Zustand zu verändern.
