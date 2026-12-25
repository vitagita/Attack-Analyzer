# OBWG Attack Analyzer v2.0.2 (Pure Rust)

Лёгкий и производительный многоуровневый анализатор атак и распределённая система защиты на **Pure Rust** (без Python и CGO).

*A lightweight, high-performance multi-layer attack analyzer and distributed defense platform written in **Pure Rust** (zero Python, zero CGO).*

---

## Что нового / Highlights

- **Ядро и межсетевой экран (`001`):** HTTP/CVE ловушки, tarpit, honeytoken-логины, UDP-сенсор с анти-амплификационной мимикрией (`quic_h3`, `dns_refused`, `sip_404`, `silent`), пакетный `nftables` (`counter drop`, `timeout`, fallback `iptables`/`ip6tables`), Web UI **Liquid Stealth SOC v2** + SSE.
- **Высокоскоростная БД сигнатур (`002`):** ~9 500+ правил (CISA KEV, OWASP CRS 913–944, Nuclei, ET Open, Neo23x0, Feodo Tracker, Spamhaus DROP), подписанные `Ed25519` + `zstd` бандлы, FP Safety Gate, канареечное обновление и мгновенный откат.
- **Кластер `server ↔ agent` (`003`):** режимы `standalone` / `server` / `agent`, Anti-Poisoning, delta sync `ban_seq`, авто-раздача бандлов и `allow_paths.json`, Telegram Bot API (direct + proxy base + relay через доступные ноды + политика `immediate`/`digest`/`off`), настройки связи с агентами и **SSH-деплой агентов прямо из Web UI**.
- **Сетевой сенсор (`004`):** Linux `AF_PACKET` (`--iface`), TLS `ClientHello` фингерпринтинг (`SNI`/`ALPN`/`JA3`/`JA4`), L7-декодеры (SSH, Redis, Docker API, SMB, RDP, NTP `monlist`, SNMP, SSDP, Memcached, DNS `ANY`), **Smokescreen DDoS Defense** (Count-Min Sketch 128 КБ, `UNDER_ATTACK`, `[SMOKESCREEN_SUSPECT]`, `/24` авто-агрегация), встроенный **NetFlow v5 / v9 / IPFIX** коллектор, активные TCP/UDP decoy-порты, живая PPS/DDoS телеметрия в `heartbeat` и глобальный баннер **`UNDER_ATTACK`** в Web UI.
- **Самообучение и логи сервисов (`005`):** обратная связь в 1 клик («Не атака» / «Подтвердить атаку»), `allow_paths.json` с anti-evasion, `clean_corpus.json`, Pure Rust `tail -F` (`journald://ssh`, `nginx`/`angie`/`apache`, `sshd`/`sftp`, `freepbx`/`asterisk`, `freeswitch`, `postfix`/`dovecot`/`exim`, `postgres`/`mysql`/`redis`/`mongodb`, `custom`), рекурсивный поиск и dry-run калибровка, единый режим **`all (все ноды)`** и массовое подтверждение брутфорса.
- **Интеграция с FastNetMon (`006`, 100–400 Гбит/с):** строго control-plane вебхук (`signal_only` по умолчанию / `sync_bans` с rate-limit и TTL), фильтр `protected_prefixes`, владение банами `fastnetmon:`, **relay через агентов**, исходящий клиент **FastNetMon Advanced** (`blackhole`/`unban`), карточка мониторинга в Web UI и POSIX `sh` скрипт `notify_attack_analyzer.sh`.
- **Чистый публичный релиз:** все реальные IP/домены/токены вынесены в `.env` (см. `.env.example`), уточнена документация по встроенному whitelist (`#1`: по умолчанию только loopback/RFC1918, операторские подсети задаются через `ATTACK_ANALYZER_WHITELIST` / `whitelist_cidrs`), исправлена кросс-компиляция под **Windows**, обновлены GitHub Actions на **Node.js 24**, устранены предупреждения компиляции на macOS/Windows, в `release.yml` подключён `body_path: docs/RELEASE_NOTES.md`.

---

## Артефакты / Downloads

| Файл | Платформа |
|---|---|
| `attack-analyzer-linux-x86_64-musl` | Linux x86_64 (static musl, универсальный) |
| `attack-analyzer-linux-x86_64-gnu` | Linux x86_64 (glibc) |
| `attack-analyzer-linux-arm64-gnu` | Linux ARM64 (glibc) |
| `attack-analyzer-windows-x86_64.exe` | Windows x86_64 |
| `attack-analyzer-macos-arm64` | macOS Apple Silicon (ARM64) |
| `SHA256SUMS` | Контрольные суммы SHA-256 |

---

## Быстрый старт / Quick Start

```sh
# 1. Скопируйте .env.example -> .env (или /etc/attack-analyzer.env, chmod 0600)
#    и задайте токены + ATTACK_ANALYZER_WHITELIST (ваши операторские подсети)
cp .env.example .env

# 2. Запуск центрального сервера / standalone
./attack-analyzer-linux-x86_64-musl --mode server --http 0.0.0.0:777 --state ./data/state.json

# 3. Проверка контрольной суммы
sha256sum -c SHA256SUMS --ignore-missing
```

> **Windows:** поддерживает HTTP/Web UI, REST/SSE API, БД сигнатур, dry-run калибровку и режим `agent` (без Linux-специфичных `AF_PACKET` и `nftables`).

---

## Документация / Docs

- Архитектура: `docs/architecture.md`
- Протоколы и API: `docs/protocols.md`
- FastNetMon (100–400 Gbps): `docs/fastnetmon-integration.md`
- Спецификации: `specs/001..006/spec.md`
