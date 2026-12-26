# Signaturdatenbank

**Sprachen / Languages:** [English](Signature-Database) · [Русский](RU-Signature-Database) · [中文](ZH-CN-Signature-Database) · [Español](ES-Signature-Database) · [Français](FR-Signature-Database) · **Deutsch** · [Português](PT-BR-Signature-Database) · [العربية](AR-Signature-Database) · [हिन्दी](HI-Signature-Database) · [日本語](JA-Signature-Database) · [한국어](KO-Signature-Database)

Die kompilierte Signaturdatenbank kombiniert kuratierte Regeln, importierte Bedrohungs-Feeds und zusätzliche Threat Intelligence. Die Engine verwendet SIMD-Mehrmusterabgleich für eine schnelle erste Phase und lineare Regex-Prüfung für die finale Validierung.

## Feed-Quellen

Das Projekt unterstützt:

- CISA KEV
- ProjectDiscovery Nuclei-Templates
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- Integrierte kuratierte Regeln

Die aktive Anzahl und die Bundle-Version werden über `/api/v1/sigdb/stats` und `/api/v1/sigdb/bundle` gemeldet.

## Bundle-Lebenszyklus

1. Feeds abrufen und `bundle.json` neu erstellen.
2. Den Fehlalarm-Sicherheitstest (FP Safety Gate) ausführen.
3. Das Bundle mit Ed25519 signieren.
4. Es mit zstd komprimieren.
5. Ein Manifest veröffentlichen.
6. Optional eine Canary-Version an ausgewählte Agent-IDs ausliefern.
7. Das Bundle im gesamten Cluster freigeben oder auf das vorherige Bundle zurückrollen.

Veröffentlichen oder verteilen Sie niemals einen privaten Signierschlüssel an Agenten. Agenten benötigen lediglich `ATTACK_ANALYZER_BUNDLE_PUBKEY`.

## Lokale Überschreibungen

`overrides.json` kann das Regelverhalten ändern, ohne das Quell-Bundle zu bearbeiten. Nutzen Sie den Audit-Modus für Untersuchungen oder den Deaktivierungsmodus (`disable`) für gezielt bestätigte Fehlalarme.

## Regeln testen

Verwenden Sie `POST /api/v1/sigdb/test` mit einer Roh-Anfrage, um zu prüfen, welche Regel gegriffen hat und wie hoch die gemessene Latenz war.

Verwenden Sie `GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>`, um kompilierte Regeln zu durchsuchen.

## Safety Gate

Die Veröffentlichung wird blockiert, wenn der Rückgang aktiver Regeln den konfigurierten Schwellenwert überschreitet. Verwenden Sie `--force-bundle` nur, nachdem Sie bestätigt haben, dass das Entfernen der Regeln beabsichtigt war.

Entwurfsdetails und Benchmark-Daten finden Sie in der [Performance-Architektur](../specs/002-exploit-signature-db/performance-architecture.md).
