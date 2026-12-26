# Signature database

**Languages:** **English** · [Русский](RU-Signature-Database) · [中文](ZH-CN-Signature-Database) · [Español](ES-Signature-Database) · [Français](FR-Signature-Database) · [Deutsch](DE-Signature-Database) · [Português](PT-BR-Signature-Database) · [العربية](AR-Signature-Database) · [हिन्दी](HI-Signature-Database) · [日本語](JA-Signature-Database) · [한국어](KO-Signature-Database)

The compiled signature database combines curated rules, imported threat feeds, and extra threat intelligence. The engine uses SIMD multiple-pattern matching for a fast first stage and linear regex verification for final validation.

## Feed sources

The project supports:

- CISA KEV
- ProjectDiscovery Nuclei templates
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- Built-in curated rules

The active count and bundle version are reported through `/api/v1/sigdb/stats` and `/api/v1/sigdb/bundle`.

## Bundle lifecycle

1. Fetch feeds and rebuild `bundle.json`.
2. Run the false-positive safety gate.
3. Sign the bundle with Ed25519.
4. Compress it with zstd.
5. Publish a manifest.
6. Optionally stage a canary to selected agent IDs.
7. Promote it across the cluster or roll back to the previous bundle.

Never publish or distribute a private signing key to agents. Agents need only `ATTACK_ANALYZER_BUNDLE_PUBKEY`.

## Local overrides

`overrides.json` can change rule behavior without editing the source bundle. Use audit mode for investigation or disable mode for a specifically verified false positive.

## Testing rules

Use `POST /api/v1/sigdb/test` with a raw request to inspect which rule matched and the measured latency.

Use `GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>` to search compiled rules.

## Safety gate

Publishing is blocked if the drop in active rules exceeds the configured threshold. Use `--force-bundle` only after verifying that the removed rule set is intentional.

For design details and benchmark data, read [performance architecture](../specs/002-exploit-signature-db/performance-architecture.md).
