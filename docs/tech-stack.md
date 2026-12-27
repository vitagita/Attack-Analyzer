# Технологический стек

Проект написан целиком на Rust (edition 2021), без Python и без CGO. Вспомогательные скрипты установки и интеграций используют POSIX `#!/bin/sh`.

## Сборка

Профиль `release` в `Cargo.toml`:

```toml
[profile.release]
opt-level = 3
lto = true
codegen-units = 1
strip = true
```

Поддерживаемые цели сборки:

| Таргет | Размер бинарника | Примечание |
|---|---:|---|
| `aarch64-unknown-linux-gnu` | ~7.2 МБ | Debian/Ubuntu ARM64 (glibc) |
| `x86_64-unknown-linux-gnu` | ~8.3 МБ | Debian/Ubuntu/CentOS x86_64 (glibc) |
| `x86_64-unknown-linux-musl` | ~8.4 МБ | Статическая сборка (`static-pie`), без зависимостей от glibc |
| `aarch64-apple-darwin` | ~6.7 МБ | macOS Apple Silicon (без `AF_PACKET`/`nftables`) |
| `x86_64-pc-windows-gnu` / `msvc` | ~7.7 МБ | Windows x86_64 (без `AF_PACKET`/`nftables`) |

Пример кросс-сборки `musl` с `aarch64` Linux:

```sh
CC_x86_64_unknown_linux_musl=x86_64-linux-musl-gcc \
AR_x86_64_unknown_linux_musl=x86_64-linux-gnu-ar \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" \
cargo build --release --target x86_64-unknown-linux-musl
```

## Основные зависимости (`Cargo.toml`)

| Крейт | Назначение |
|---|---|
| `tokio` (`1`) | Асинхронный рантайм, UDP-сенсор, батч-воркер файрвола, цикл агента |
| `axum` (`0.8`), `tokio-stream`, `futures-core` | HTTP/REST/SSE сервер и `/api/v1/inspect` |
| `aho-corasick` (`1`), `regex-automata` (`0.4`), `memchr` (`2`) | Поиск сигнатур и линейная проверка регулярок без ReDoS |
| `rustc-hash` (`2`), `smallvec` (`1`) | Быстрые хеш-таблицы и буферы без лишних аллокаций |
| `ipnet` (`2`) | IPv4/IPv6 CIDR и проверка пересечений подсетей |
| `libc` (`0.2`) | Работа с `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`) напрямую без `libpcap` |
| `reqwest` (`0.12`, `rustls-tls`) | HTTP-клиент для кластера, фидов и Telegram Bot API (без OpenSSL) |
| `ring` (`0.17`), `subtle` (`2`), `rand` (`0.8`), `hex` (`0.4`) | Подпись/проверка `Ed25519` и `SHA-256`, constant-time проверка токенов, генерация секретов |
| `clap` (`4`), `serde`, `serde_json`, `chrono` (`0.4`) | CLI/env, JSON-сериализация, UTC-метки времени |
| `tracing`, `tracing-subscriber` | Логирование (`RUST_LOG`) |

Генерация PNG-графиков для Telegram (`src/server/chart.rs`) и `base64` (`src/server/telegram.rs`) реализованы без дополнительных крейтов, поэтому офлайн-сборка (`cargo build --offline`) не требует загрузки новых зависимостей.

## Системные компоненты

- **Linux `AF_PACKET`** — требует `root` или `CAP_NET_RAW`.
- **Linux `nftables`** (таблица `inet attack_analyzer`, `hook input priority -10`) — требует `root` или `CAP_NET_ADMIN`; при отсутствии `nft` используется fallback на `iptables`/`ip6tables`.
- **Веб-интерфейс (`web/index.html`)** — обычный HTML/CSS/JS и inline SVG, вшивается в бинарник через `include_str!`, без CDN и сторонних JS-библиотек.
- **Nginx / Angie mirror** — конфиги лежат в [`deploy/nginx/`](../deploy/nginx/).
- **Службы запуска** — `systemd` (Debian 10–13, CentOS 7–9), примеры SysVinit и `rc.d` для старых систем (см. [`legacy-os-compatibility-plan.md`](legacy-os-compatibility-plan.md)).

## Источники сигнатур

Правила собираются из встроенного набора (70 правил) и внешних фидов: CISA KEV, ProjectDiscovery Nuclei, Emerging Threats Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS (913–944) и Neo23x0/signature-base (DRL 1.1). Актуальные ссылки и режимы хранятся в `feeds.json`.

## Совместимость ОС

| ОС | Статус | Примечание |
|---|---|---|
| Debian 10–13 (`x86_64`, `arm64`) | Полная | `systemd`, `nftables` (или `iptables`), `AF_PACKET` |
| CentOS 7–9 (`x86_64`) | Полная | `musl`, `systemd`, `nftables` / `iptables` |
| macOS (`arm64`) | Ограниченная | Без `AF_PACKET` и `nftables` (API, сигнатуры, логи, тесты) |
| Windows (`x86_64`) | Ограниченная | Без `AF_PACKET` и `nftables` (API, сигнатуры, логи, `agent`) |
| CentOS 6 / FreeBSD 8+ | План | См. [`legacy-os-compatibility-plan.md`](legacy-os-compatibility-plan.md) |
