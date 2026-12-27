# OBWG Attack Analyzer

**Языки / Languages:** **Русский** · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Сервис на Rust для обнаружения сетевых сканеров, типовых веб-эксплойтов и брутфорса с автоматической блокировкой адресов через `nftables` (или `iptables`). Собирается в один бинарник (~7–8 МБ), без Python и без внешних зависимостей в рантайме.

| Обзор | Кластерная схема |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![Схема кластера](docs/images/architecture-overview.jpg) |

## Как это работает

Один и тот же бинарник запускается в одном из трёх режимов (`--mode`):

- `standalone` — анализ, файрвол, API и веб-интерфейс на одном сервере.
- `server` — центральный узел: хранит общий список блокировок, принимает события от агентов, раздаёт обновления сигнатур, отправляет уведомления в Telegram и отдаёт веб-интерфейс.
- `agent` — агент на боевом сервере: анализирует локальный трафик и сам добавляет баны в `nftables`, даже если центральный узел временно недоступен.

## Основные возможности

- **База сигнатур (`sigdb`)**: 70 встроенных правил и импорт из внешних фидов (CISA KEV, Nuclei, ET Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base). Поиск построен на `aho-corasick` и линейных автоматах `regex-automata` (без ReDoS). Бандлы подписываются `Ed25519` и сжимаются `zstd`; поддерживаются локальные переопределения (`overrides.json`), канареечное обновление и откат.
- **Сетевой сенсор (`AF_PACKET`, Linux)**: пассивный захват на всех интерфейсах или на выбранном `--iface`. Определяет TCP-сканы (SYN, XMAS, NULL, SYN+FIN), UDP-пробы (DPI/QUIC/SIP/HTTP) и амплификацию (NTP, SNMP, SSDP, Memcached, DNS `ANY`), разбирает TLS `ClientHello` (`SNI`, `JA3`, `JA4`) и L7-пробы (SSH, Redis, Docker API, SMB, RDP). Есть опциональные decoy-порты и коллектор NetFlow v5/v9/IPFIX.
- **Файрвол (`nftables`)**: пакетное обновление наборов `blocked_v4`/`blocked_v6` с таймаутами и счётчиками `counter drop`. При отсутствии `nft` переключается на `iptables`/`ip6tables`. Повторные пакеты от уже заблокированных IP не продлевают TTL и учитываются как `dropped_by_nft`.
- **Обработка всплесков PPS**: встроенный Count-Min Sketch (фиксированные 128 КБ RAM) и Space-Saving Top-K (16 слотов) отслеживают превышение порога `--under-attack-pps`. При срабатывании собираются топ `port/proto`, топ источников, число событий и банов за волну; в веб-интерфейсе рисуются графики PPS по узлам, а в Telegram автоматически отправляется PNG-график. Опционально можно включить блокировку подсети `/24` при массовой атаке с нескольких адресов (`--auto-agg-24-threshold`).
- **Анализ HTTPS и логов**: fail-open зеркалирование `:443` из Nginx/Angie (`POST /api/v1/inspect`, всегда `204`), встроенный `tail -F` по логам сервисов (Nginx/Angie, SSH/SFTP, FreePBX/Asterisk, FreeSWITCH, почта, БД, свои регулярки) и режим обучения (`Learning Mode`) без банов для калибровки правил.
- **Белый список**: всегда исключены loopback и RFC1918 (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), доверенные адреса и IP агентов. Публичные подсети оператора (включая тестовые примеры вроде `203.0.113.0/24`) нужно явно указать в `ATTACK_ANALYZER_WHITELIST` или `whitelist_cidrs`.
- **Telegram**: отправка через Bot API напрямую, через свой `telegram_api_base` или релеем через зарубежный агент. Политика задаётся по уровням и категориям (`immediate`, `digest`, `off`), повторные `dropped_by_nft` сворачиваются в периодический дайджест.
- **FastNetMon (100–400 Гбит/с)**: приём вебхуков от FastNetMon Community/Advanced в режиме `signal_only` (по умолчанию) или `sync_bans` с ограничением скорости, защищёнными префиксами и опциональной передачей через агентов.

![Пример PNG-графика PPS для Telegram](docs/images/telegram-pps-chart.png)

## Ограничения

- Программа **не защищает канал от объёмного DDoS** в одиночку: для фильтрации выше по сети нужна связка с FastNetMon (BGP RTBH / FlowSpec) или защита у провайдера.
- Высокий PPS сам по себе не вызывает блокировку — банятся только адреса, попавшие под сигнатуры или L4-эвристики.
- `AF_PACKET` и `nftables` работают только на Linux. Сборка под Windows поддерживает HTTP/API, базу сигнатур, калибровку логов и режим `agent` без захвата сырых пакетов.

## Быстрый старт

Скопируйте [`.env.example`](.env.example) в `.env` (или `/etc/attack-analyzer.env` с правами `0600`), задайте токены и `ATTACK_ANALYZER_WHITELIST`.

```bash
# Тесты и сборка
cargo test --offline --all-targets
cargo build --release --offline

# Локальный запуск для проверки
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Центральный сервер
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Агент на Linux (от root или с CAP_NET_RAW + CAP_NET_ADMIN)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## Документация

- [Wiki](wiki/Home.md) — пошаговые разделы по установке, настройке, API и эксплуатации (на английском; переводы есть в `wiki/RU-Home.md` и других языковых страницах).
- [docs/architecture.md](docs/architecture.md) — устройство процесса, поток обработки пакета, инварианты и модули.
- [docs/tech-stack.md](docs/tech-stack.md) — зависимости, кросс-компиляция `musl` и поддержка ОС.
- [docs/protocols.md](docs/protocols.md) — REST/SSE API, кластерный протокол, Nginx mirror, `nftables`, форматы файлов и переменные окружения.
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — подключение FastNetMon Community и Advanced.
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — заметки по зеркалированию HTTPS.
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — совместимость со старыми ОС (CentOS 6, FreeBSD 8+).
- [AGENTS.md](AGENTS.md) — правила работы с репозиторием и статус спецификаций.

## Спецификации (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — ядро, HTTP/UDP-ловушки, файрвол
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — база сигнатур и бандлы ([база знаний](specs/002-exploit-signature-db/knowledge-base.md), [производительность](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — кластер сервер/агент и SSH-установка
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, L7-декодеры, Count-Min Sketch, NetFlow/IPFIX, decoy-порты
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`, калибровка логов, `Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — интеграция с FastNetMon
