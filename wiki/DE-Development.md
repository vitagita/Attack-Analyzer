# Entwicklung

**Sprachen / Languages:** [English](Development) · [Русский](RU-Development) · [中文](ZH-CN-Development) · [Español](ES-Development) · [Français](FR-Development) · **Deutsch** · [Português](PT-BR-Development) · [العربية](AR-Development) · [हिन्दी](HI-Development) · [日本語](JA-Development) · [한국어](KO-Development)

## Anforderungen

- Rust-2021-Toolchain
- Offline zwischengespeicherte Cargo-Abhängigkeiten auf dem Build-Host
- Node.js nur zur Prüfung des eingebetteten JavaScript
- Linux-Berechtigungen für Paket-/Firewall-Integrationstests

## Build und Tests

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

Verwenden Sie das Flag `--offline` für reproduzierbare Repository-Builds.

## Prüfung der eingebetteten UI

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## Benchmarks

```bash
cargo run --release --example bench_sigdb
```

## Testorte

- `tests/` für Integrationstests
- `examples/bench_sigdb.rs` für Signatur-Performance
- Modulspezifische Unit-Tests für Parsing- und Zustandsverhalten

## Vor einer Produktionsänderung

1. Einen gezielten Test für das geänderte Verhalten hinzufügen.
2. Alle Targets prüfen (`--all-targets`).
3. Das Release-Binary bauen.
4. Eingebettetes JavaScript prüfen, falls UI-Code geändert wurde.
5. Whitelist- und Cluster-Invarianten verifizieren.
6. Das Signatur-Bundle bauen und prüfen, falls Feed-Code geändert wurde.
7. FP Safety Gate und Canary-Rollout für die Bundle-Freigabe nutzen.

## Grenzen für Beiträge

- Ausschließlich Pure Rust: keine Python-Laufzeitumgebung, Importer, Build-Skripte oder Installer
- Whitelist- und Anti-Poisoning-Invarianten bewahren
- Keine Secrets in die Versionskontrolle aufnehmen
- Keine fremden Worktrees oder Betreiber-Infrastruktur verändern
