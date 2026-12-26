# Development

**Languages:** **English** · [Русский](RU-Development) · [中文](ZH-CN-Development) · [Español](ES-Development) · [Français](FR-Development) · [Deutsch](DE-Development) · [Português](PT-BR-Development) · [العربية](AR-Development) · [हिन्दी](HI-Development) · [日本語](JA-Development) · [한국어](KO-Development)

## Requirements

- Rust 2021 toolchain
- Offline Cargo dependencies cached on the build host
- Node.js only for validating the embedded JavaScript
- Linux privileges for packet/firewall integration tests

## Build and test

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

Use the offline flag for repeatable repository builds.

## Embedded UI validation

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## Benchmarks

```bash
cargo run --release --example bench_sigdb
```

## Test locations

- `tests/` for integration coverage
- `examples/bench_sigdb.rs` for signature performance
- Module-level unit tests for parsing and state behavior

## Before a production change

1. Add a focused test for changed behavior.
2. Run all targets.
3. Build the release binary.
4. Validate the embedded JavaScript when UI code changes.
5. Verify whitelist and cluster invariants.
6. Build and verify the signature bundle when feed code changes.
7. Use the FP Safety Gate and canary rollout for bundle promotion.

## Contribution boundaries

- Pure Rust only: no Python runtime, importers, build scripts, or installers
- Preserve the whitelist and anti-poisoning invariants
- Keep secrets out of source control
- Do not modify unrelated worktrees or operator infrastructure
