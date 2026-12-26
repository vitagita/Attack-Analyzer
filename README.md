# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**Языки / Languages:** **Русский** · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Автономный высокопроизводительный кластерный анализатор сетевых атак на **Pure Rust** (ноль Python): `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + пакетные `nftables` sets + встроенный **Liquid Stealth SOC v2** UI.

## Обзор и скриншоты

| Обложка | Кластерная архитектура |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**Пример графика PPS (Pure Rust PNG), который автоматически уходит в Telegram при превышении `under_attack_pps`:**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## Основные возможности (v2.0.0)

- **Единый бинарник в 3 режимах:** `--mode standalone | server | agent` (Local-First автономность агентов, Anti-Poisoning, синхронизация дельт `ban_seq`).
- **База сигнатур `sigdb` (`9 535` правил, подписана `Ed25519` + `zstd 346 KB`):** `70` встроенных + **8 внешних фидов** (**CISA KEV**, **Nuclei**, **ET Open**, **Abuse.ch Feodo Tracker**, **Spamhaus DROP**, **OWASP CRS 913–944**, **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + линейный `regex-automata` (`100k CVE`: `p50 = 0.33 µs`), FP Safety Gate, `overrides.json`, rollback, canary-раскатка и ежедневный `systemd` таймер `04:15 UTC`.
- **Пассивный сенсор Linux `AF_PACKET` (`--sniff`, `--sniff-autoban`):** захватывает все сетевые интерфейсы (`SOCK_RAW`, `ETH_P_ALL`), парсит Ethernet II/VLAN/Raw-L3/HTTP, детектирует TCP XMAS/NULL/SYN-FIN/SYN-сканы и высокодостоверные UDP-сканеры (`dpi_active_probe`, RFC 9000 GREASE `quic_scanner_probe` на `:443`, `sip_scanner`, `http_udp_scanner`).
- **Пакетный файрвол `nftables` (`--firewall`):** таблица `inet attack_analyzer` (`priority -10`), O(1) sets `whitelist_v4/v6` и `blocked_v4/v6` (`flags interval, timeout`), **`counter drop`** с опросом раз в `5s` и телеметрией по каждому агенту, защита от пересечений CIDR, per-line retry и fallback на `iptables`/`ip6tables`. Повторные пакеты от забаненных IP помечаются как `dropped_by_nft` без перезаписи TTL.
- **Умные Telegram-уведомления:** прямой Bot API + автоматический релей через зарубежные ноды кластера (`POST /api/v1/cluster/telegram/relay`), настраиваемый `telegram_api_base` (`ATTACK_ANALYZER_TG_API_BASE`) для полностью РФ-кластеров, маскировка токенов в логах, политика маршрутизации по уровням/категориям (`immediate` / `digest` / `off` / `inherit`) и часовая сводка `dropped_by_nft` (плюс ручной `POST /api/v1/telegram/digest/flush`).
- **Самодообучение и анализ логов сервисов (`005`):** обратная связь в 1 клик (**«✓ Не атака»** / **«⚠ Подтвердить атаку»**), пользовательский `allow_paths.json` (с anti-evasion защитой), `clean_corpus.json` в FP Safety Gate, встроенный Pure Rust `tail -F` наблюдатель логов (`nginx`/`angie`, `sshd_sftp` с 15m окном доверия, `custom` на линейном `regex-automata`), dry-run калибровка `--learn-log` и режим `Learning Mode` (24–72 ч).
- **Fail-open HTTPS (`:443`) mirror для Nginx/Angie:** `POST /api/v1/inspect` (`204 No Content`, таймауты `50ms/100ms`, тело до `64 КБ`).
- **Защита от Smokescreen DDoS:** выделенный защищённый буфер `critical_incidents` и приоритетный Telegram-канал (`biased;`).
- **Ненарушаемый Whitelist:** встроенно защищены `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, а также пользовательские `whitelist_cidrs`, `trusted_ips` и IP всех агентов. Подсети документации `203.0.113.0/24` и `198.51.100.0/24` являются примерами тестовых/операторских адресов и защищены только после добавления в `ATTACK_ANALYZER_WHITELIST` или `whitelist_cidrs`.
- **Liquid Stealth SOC v2 UI (`web/index.html`):** живая топология 5 нод, equirectangular карта мира, Live Terminal с бейджами `NFT DROP` / `BANNED` / `AUDIT`, счётчики `NFT drops` на KPI и карточках агентов, управление фидами/бандлом, карточка политики Telegram-уведомлений, пакетный бан IP/CIDR, SIMD Playground и SSE real-time.

## Документация

- **[Wiki](wiki/Home.md)** — карта руководств по установке, конфигурации, кластеру, API и эксплуатации
- **[docs/architecture.md](docs/architecture.md)** — архитектура, Mermaid-диаграммы, боевая топология 5 узлов, инварианты, модули и производительность
- **[docs/tech-stack.md](docs/tech-stack.md)** — стек, зависимости `Cargo.toml`, кросс-сборка `musl` и матрица совместимости ОС
- **[docs/protocols.md](docs/protocols.md)** — полный контракт REST/SSE API (22 эндпоинта), кластерный протокол, Nginx mirror, `AF_PACKET`, `nftables`, форматы файлов и `ENV`
- **[AGENTS.md](AGENTS.md)** — руководство для AI-агентов и разработчиков, статус спецификаций и боевые правила
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — заметки по защите HTTPS (Nginx / Angie / Apache)
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — план поддержки CentOS 6 и FreeBSD 8+

## Спецификации (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — реализовано
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — реализовано ([база знаний](specs/002-exploit-signature-db/knowledge-base.md), [производительность](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — реализовано
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — реализовано (`AF_PACKET`, `nftables counter drop`, TLS `JA3`/`JA4`, L7-декодеры, Smokescreen CMS, NetFlow v5/v9/IPFIX, decoy-порты)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — реализовано (`allow_paths.json`, `clean_corpus.json`, `log_watches.json`, `--learn-log`, `Learning Mode`, кластерный режим `all`)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — реализовано (интеграция с FastNetMon Community/Advanced для 100–400 Гбит/с)

## Быстрый старт

```bash
# Проверка, тесты и release-сборка
cargo test --offline --all-targets
cargo build --release --offline

# Локальный запуск (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Продакшн: центральный сервер
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Продакшн: edge-агент (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

Полный перечень API и переменных окружения: **[docs/protocols.md](docs/protocols.md)**.

### Спецификации и документация
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7-декодеры, Smokescreen CMS, NetFlow v5/v9/IPFIX, decoy-порты
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — самообучение, `allow_paths.json`, `log_watches.json`, кластерный режим `all`
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — интеграция с операторским FastNetMon (100–400 Гбит/с)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — руководство по настройке FastNetMon Community & Advanced
- [`.env.example`](.env.example) — шаблон переменных окружения (секреты и реальные IP никогда не хранятся в Git)
