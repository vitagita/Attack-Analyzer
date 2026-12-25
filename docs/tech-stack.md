# Технологический стек — OBWG Attack Analyzer v2.0.0

**Принцип проекта:** **Pure Rust only — ноль Python** в рантайме, импортерах, сборке и скриптах установки (`#!/bin/sh` POSIX).

---

## 1. Тулчейн и профили сборки

- **Язык:** Rust (edition `2021`)
- **Проверенные версии компилятора:**
  - Локально (macOS `darwin/arm64`, Apple Silicon): `rustc 1.100.0` / `cargo 1.100.0`
  - Сборочный хост (Debian 13 `aarch64`, `10.0.0.1`): `rustc 1.100.1` + `gcc-x86-64-linux-gnu` + `musl-dev:amd64` + `x86_64-linux-musl-gcc`
- **Профиль `release` (`Cargo.toml`):**
  ```toml
  [profile.release]
  opt-level = 3
  lto = true
  codegen-units = 1
  strip = true
  ```
- **Таргеты сборки:**
  - `aarch64-unknown-linux-gnu` — `5.4 MiB` (Debian 13 ARM64, glibc 2.41)
  - `x86_64-unknown-linux-gnu` — `6.2 MiB` (Debian 13 Trixie x86_64, glibc 2.41)
  - `x86_64-unknown-linux-musl` — `6.3 MiB` (**static-pie**, `not a dynamic executable`, без glibc-зависимостей)
    - Команда кросс-сборки с `aarch64` хоста:
      ```sh
      CC_x86_64_unknown_linux_musl=x86_64-linux-musl-gcc \
      AR_x86_64_unknown_linux_musl=x86_64-linux-gnu-ar \
      CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc \
      CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static" \
      cargo build --release --target x86_64-unknown-linux-musl
      ```

---

## 2. Зависимости (`Cargo.toml`)

| Крейт | Версия / фичи | Назначение |
|---|---|---|
| `tokio` | `1` (`rt-multi-thread`, `macros`, `net`, `signal`, `sync`, `time`, `process`, `fs`) | Асинхронный runtime, UDP-сенсор, батч-воркер файрвола, фоновый цикл агента |
| `axum` | `0.8` | HTTP/REST/SSE сервер, `trap_middleware`, `POST /api/v1/inspect` |
| `tokio-stream` | `0.1` (`sync`) | Потоковая передача SSE `/api/v1/stream` |
| `futures-core` | `0.3` | Типы асинхронных потоков |
| `aho-corasick` | `1` | SIMD-автоматы множественного поиска (`MatchKind::LeftmostLongest`) |
| `regex-automata` | `0.4` (`std`, `syntax`, `meta`, `nfa-pikevm`, `nfa-thompson`) | Линейная верификация регулярок без ReDoS |
| `memchr` | `2` | Сверхбыстрый поиск разделителей (`\r\n\r\n`, `:`, `?`) |
| `rustc-hash` | `2` | Быстрый некриптографический `FxHashMap` / `FxHashSet` |
| `smallvec` | `1` | Стековые буферы без лишних аллокаций на горячем пути |
| `ipnet` | `2` (`serde`) | Представление и проверка пересечений IPv4/IPv6 CIDR |
| `libc` | `0.2` | Linux `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`, `SO_RCVTIMEO`) без `libpcap`/CGO |
| `reqwest` | `0.12` (`json`, `rustls-tls`, `default-features = false`) | Кластерный HTTP-клиент агента и Telegram Bot API (без OpenSSL) |
| `subtle` | `2` | Constant-time сравнение Bearer-токенов (`ConstantTimeEq`) |
| `ring` | `0.17` | Криптографическая подпись и проверка `Ed25519` для бандлов сигнатур (`SHA-256` + `Ed25519`) |
| `rand` | `0.8` | Генерация криптостойких эфемерных токенов (`OsRng`) |
| `clap` | `4` (`derive`, `env`) | Парсинг CLI-флагов и переменных окружения `ATTACK_ANALYZER_*` |
| `serde` / `serde_json` | `1` (`derive`) | Сериализация API, `state.json`, `bundle.json` |
| `chrono` | `0.4` (`serde`) | Метки времени UTC, расчёт `expires_at` / TTL |
| `hex` | `0.4` | Кодирование токенов и hex-фрагментов payload |
| `tracing` / `tracing-subscriber` | `0.1` / `0.3` (`env-filter`) | Структурированное логирование (`RUST_LOG`) |

**Dev-зависимости (`tests/`):** `http-body-util 0.1`, `tempfile 3`, `tower 0.5` (`util`).

---

## 3. Системные интерфейсы и инфраструктура

- **Ядро Linux:**
  - `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`, `ifindex=0`) — требует `root` или `CAP_NET_RAW`.
  - `nftables` (`inet attack_analyzer`, `hook input priority -10`, named sets `flags interval, timeout`, `counter drop`) — требует `root` или `CAP_NET_ADMIN`; автоматический fallback на `iptables` / `ip6tables` при отсутствии `nft`.
- **Веб-серверы (L7 HTTPS `:443`):**
  - Nginx / Angie `mirror` (`mirror_request_body off`, fail-open `error_page 500 502 503 504 =204`, таймауты `50ms/100ms`).
  - Конфиги: [`deploy/nginx/`](../deploy/nginx/) и [`dist/attack-analyzer-v2.0.0/nginx/attack-analyzer-mirror.conf`](../dist/attack-analyzer-v2.0.0/nginx/attack-analyzer-mirror.conf).
- **Инициализация служб:**
  - `systemd` (Debian 10–13, CentOS 7–9, `TimeoutStopSec=5`, `LimitNOFILE=65536`).
  - `SysVinit` (`init/attack-analyzer-agent.initd`, CentOS 6 — best-effort).
  - `rc.d` (`init/attack-analyzer-agent.freebsd-rc`, FreeBSD 13+/14+ — без Linux `AF_PACKET`/`nftables`).
- **Встроенный фронтенд (`web/index.html`):**
  - Чистый HTML5 + CSS3 + Vanilla ES2020 JS (встраивается в бинарник через `include_str!`), SVG-топология и equirectangular карта мира, SSE `EventSource`, **ноль внешних CDN/шрифтов/библиотек**, вкладка **Learning & Logs** и обратная связь в 1 клик.
- **Анализ логов сервисов и самодообучение (`005`):**
  - Pure Rust `tail -F` (`inode`/logrotate), парсеры Nginx/Angie (Combined & JSON со `status_code`), OpenSSH/SFTP (`/var/log/auth.log` / `secure` с 15m окном доверия) и пользовательские линейные `regex-automata` шаблоны (без ReDoS).
- **Источники баз сигнатур (8 источников, автообновление через `--fetch-feeds` + `systemd` таймер `04:15 UTC`):**
  - **Built-in** (`70` кураторских правил)
  - **CISA KEV** (`1 867` CVE)
  - **ProjectDiscovery Nuclei Templates**
  - **Emerging Threats Open**
  - **Abuse.ch Feodo Tracker** (свежие живые C2 IP)
  - **Spamhaus DROP** (`1 767` угнанных подсетей/ботнетов CIDR)
  - **OWASP CRS (913–944)** (универсальные SQLi/RCE/SSTI/LFI/XXE/Bad Scanners, `audit`)
  - **Neo23x0/signature-base** *(лицензия DRL 1.1)* (`c2-iocs.txt` + `gen_webshells.yar`, `audit`)
  - Итого в бою: **`9 535` активных правил** (`v2026.12.24-224046`, **`zstd 346 KB`**, подпись `Ed25519`).

---

## 4. Совместимость ОС

| ОС / архитектура | Статус | Детали |
|---|---|---|
| Debian 13 (Trixie) `x86_64` | **Полная поддержка** | `musl` (static-pie) или `gnu` (glibc 2.41), `systemd`, `nftables`, `AF_PACKET` |
| Debian 10 / 11 / 12 `x86_64` | **Полная поддержка** | `musl` (static-pie), `nftables` или `iptables` fallback |
| CentOS 7 / 8 / 9 `x86_64` | **Полная поддержка** | `musl` (static-pie), `systemd`, `nftables` / `iptables` |
| Debian 13 `arm64` | **Полная поддержка** | `gnu` (glibc 2.41) |
| CentOS 6 `x86_64` | **Best-effort** | `musl` снимает конфликт `glibc 2.12`, но требуется smoke-test на ядре `2.6.32`; в `iptables 1.4.7` нет `-C`. См. [`legacy-os-compatibility-plan.md`](legacy-os-compatibility-plan.md) |
| FreeBSD 13 / 14+ `x86_64` | **Частичная (нативная сборка)** | HTTP/REST/кластер работают; `BPF` и `pfctl`/`ipfw` пока не реализованы |
| FreeBSD 8–11 `x86_64` | **Не поддерживается** | EOL, несовместимые ABI с современным `rustc` (варианты обхода описаны в [`legacy-os-compatibility-plan.md`](legacy-os-compatibility-plan.md)) |
