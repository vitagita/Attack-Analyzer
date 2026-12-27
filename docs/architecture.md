# Архитектура

`attack-analyzer` — один Rust-бинарник (~7–8 МБ, release + LTO + strip), работающий в трёх режимах (`--mode` / `ATTACK_ANALYZER_MODE`):

- `standalone` — весь функционал в одном процессе.
- `server` — центральный узел кластера: реестр агентов, журнал дельт `ban_seq`, общий бан-лист, раздача бандлов сигнатур, веб-интерфейс и уведомления в Telegram.
- `agent` — агент на сервере с трафиком: анализирует пакеты локально, сам обновляет `nftables` даже без связи с центром, периодически отправляет события и забирает дельты.

Связанные документы: [`tech-stack.md`](tech-stack.md), [`protocols.md`](protocols.md), [`fastnetmon-integration.md`](fastnetmon-integration.md), [`../AGENTS.md`](../AGENTS.md).

## Работа по уровням модели OSI

Программа не расшифровывает TLS (MITM нет) и не управляет физическим уровнем. Блокировка выполняется на L3 (IP/CIDR) в ядре Linux; анализ охватывает L2–L7:

| Уровень OSI | Что делает программа | Модуль |
|---|---|---|
| L1 (Физический) | Не используется | — |
| L2 (Канальный) | Только чтение Ethernet II / 802.1Q VLAN (или raw L3 на TUN) через `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`) до хука `nftables`. ARP и коммутация не меняются | `sniffer.rs` |
| L3 (Сетевой) | Разбор IPv4/IPv6 и CIDR, белый список, блокировка IP/CIDR в `nftables`/`iptables`, подсчёт всплесков (CMS 128 КБ, Top-K `src_ip`, опциональный бан `/24`), приём NetFlow v5/v9 и IPFIX, сигналы FastNetMon (BGP RTBH/FlowSpec на маршрутизаторе) | `ipset.rs`, `firewall.rs`, `smokescreen.rs`, `netflow.rs`, `fastnetmon.rs` |
| L4 (Транспортный) | TCP-сканы (`SYN`, `XMAS`, `NULL`, `SYN+FIN`), UDP-пробы и анти-амплификационная мимикрия, разбивка `port/proto` (`443/udp`, `443/syn`, `443/tcp`), активные TCP/UDP порты-приманки | `sniffer.rs`, `udp.rs`, `smokescreen.rs`, `decoy.rs` |
| L5–L6 (Сеансовый / Представления) | Разбор `TLS ClientHello` без расшифровки (`SNI`, `ALPN`, `JA3`, `JA4`) и версий QUIC (RFC 9000 GREASE на UDP `:443`). Для чтения HTTPS нужен `mirror` с Nginx/Angie после терминации TLS | `tls_fp.rs`, `sniffer.rs` |
| L7 (Прикладной) | Сигнатуры HTTP/HTTPS (`aho-corasick` + `regex-automata`), ловушки и honeytoken-логины, декодеры SSH/Redis/Docker API/SMB/RDP/NTP/SNMP/SSDP/Memcached/DNS `ANY`, чтение логов сервисов (`tail -F`), а также собственный REST/SSE API, кластерный обмен и Telegram Bot API | `sigdb/`, `traps/`, `l7_proto.rs`, `log_watch.rs`, `server/` |

## Топология кластера

```mermaid
flowchart LR
  ATT["Внешний трафик"] --> E1["edge-01 (AF_PACKET + nftables + :443 mirror)"]
  ATT --> E2["edge-02 (AF_PACKET + nftables)"]
  ATT --> E3["edge-03 (AF_PACKET + nftables)"]

  E1 <-->|"HTTP JSON + Bearer (LAN / VPN)"| SRV["server (10.0.0.1:777)"]
  E2 <-->|"HTTP JSON + Bearer (LAN / VPN)"| SRV
  E3 <-->|"HTTP JSON + Bearer (LAN / VPN)"| SRV

  SRV --- DB["state.json + bundle (Ed25519 + zstd)"]
  SRV --- UI["Web UI + SSE"]
```

## Поток обработки пакета

```mermaid
flowchart TD
  NIC["Сетевой интерфейс (--iface или все)"] --> AFP["AF_PACKET SOCK_RAW (ETH_P_ALL)"]
  NIC --> NFT["nftables inet attack_analyzer (input, priority -10)"]

  NFT --> N1["ct state established,related accept"]
  N1 --> N2["@whitelist_v4/v6 accept"]
  N2 --> N3["@blocked_v4/v6 counter drop"]

  AFP --> PARSE["Ethernet II / 802.1Q / Raw IPv4/IPv6"]
  PARSE --> L4["TCP/UDP детекторы, TLS JA3/JA4, L7-пробы, Smokescreen CMS"]
  PARSE --> HTTP["Разбор plaintext HTTP (заголовки / тело)"]

  NGINX["Nginx / Angie :443"] -->|"mirror (fail-open, 204)"| INSP["POST /api/v1/inspect"]

  HTTP --> SIGDB["CompiledSignatureDb (aho-corasick + regex-automata)"]
  INSP --> SIGDB

  L4 --> GATE{"Уже в бан-листе?"}
  SIGDB --> GATE

  GATE -->|"Да"| DROP["action=dropped_by_nft (TTL не меняется)"]
  GATE -->|"Whitelist"| SKIP["Пропуск"]
  GATE -->|"Новый бан"| ENG["Engine -> IpSet -> батч 50 мс в nft -f -"]

  ENG --> REP["POST /api/v1/cluster/reports"]
  REP --> CENTER["Проверка Whitelist -> ban_seq"]
  CENTER -->|"GET /api/v1/cluster/bans/delta"| AGENTS["Все агенты -> nftables"]

  ENG --> TG["Telegram (политика, дайджест, PNG-графики PPS)"]
  ENG --> SSE["SSE /api/v1/stream -> Web UI"]
```

## Основные инварианты

1. **Повторные пакеты после бана.** `AF_PACKET` снимает копию кадра до `nftables input hook`, поэтому сенсор продолжает видеть пакеты от заблокированного IP. Перед действием проверяется `is_blocked_str`: такие события помечаются как `dropped_by_nft`, TTL не продлевается, лишних вызовов `nft` нет. Фактическое число отброшенных пакетов читается из `counter drop`.
2. **Белый список.** Встроены только loopback и RFC1918 (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). Пользовательские `whitelist_cidrs`, `trusted_ips` и IP зарегистрированных агентов также защищены. CIDR-бан (включая `/24` от авто-агрегации) отклоняется при любом пересечении с белым списком. Подсети из примеров (`203.0.113.0/24`) нужно задавать явно через `ATTACK_ANALYZER_WHITELIST`.
3. **Защита от перегрузки очереди событий.** Критичные события (`severity == "critical"`) складываются в отдельный буфер `critical_incidents`, чтобы фоновый флуд не вытеснил их из истории.
4. **TTL и синхронизация банов.** Дефолтный срок бана — 24 часа (`86400` с); `0` означает постоянный бан. Временный бан никогда не понижает постоянный и не сокращает более длинный `expires_at`.
5. **Ограничения памяти.**
   - `Count-Min Sketch`: 128 КБ (`4 × 8192 × u32`).
   - `Space-Saving Top-K` источников волны: 16 фиксированных слотов.
   - `pps_history` на узле: кольцевой буфер на 60 точек (~6 минут при heartbeat раз в 6 с).
   - `strikes`: до `16 384` записей (TTL 5 мин).
   - `events`: 250 записей; `deltas`: `10 000` (при сильном отставании агент делает `full_sync`).
   - Тело `inspect`: до 64 КБ; HTTP-пейлоад в сниффере: до 2 КБ.

## Модули

| Файл | Назначение |
|---|---|
| [`src/main.rs`](../src/main.rs) | CLI и env-параметры (`clap`), запуск режимов и подсистем |
| [`src/analyzer/engine.rs`](../src/analyzer/engine.rs) | Ядро `Engine`, `Config`, политика Telegram, проверка пересечений CIDR, очереди событий |
| [`src/analyzer/ipset.rs`](../src/analyzer/ipset.rs) | `IpSet` (IPv4/IPv6 + `ipnet`), канонизация IPv4-mapped IPv6 |
| [`src/analyzer/firewall.rs`](../src/analyzer/firewall.rs) | Батч-воркер `nftables` (`50 мс`, `counter drop`, опрос раз в 5 с), fallback на `iptables` |
| [`src/analyzer/sniffer.rs`](../src/analyzer/sniffer.rs) | Linux `AF_PACKET`, привязка `--iface`, L2/L3/L4/HTTP парсер, интеграция со `SmokescreenDetector` |
| [`src/analyzer/smokescreen.rs`](../src/analyzer/smokescreen.rs) | Count-Min Sketch, `UNDER_ATTACK`, Space-Saving Top-K (`top_sources`), `top_proto_ports`, `/24` агрегация |
| [`src/analyzer/tls_fp.rs`](../src/analyzer/tls_fp.rs) | Разбор TLS `ClientHello`: `SNI`, `ALPN`, `JA3`, `JA4` |
| [`src/analyzer/l7_proto.rs`](../src/analyzer/l7_proto.rs) | Детекторы L7-проб (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| [`src/analyzer/netflow.rs`](../src/analyzer/netflow.rs) | Коллектор NetFlow v5/v9 и IPFIX (RFC 7011) |
| [`src/analyzer/decoy.rs`](../src/analyzer/decoy.rs) | Активные TCP/UDP порты-приманки |
| [`src/analyzer/udp.rs`](../src/analyzer/udp.rs) | Автономный UDP-сенсор и анти-амплификационная мимикрия |
| [`src/analyzer/log_watch.rs`](../src/analyzer/log_watch.rs) | `tail -F` по логам сервисов с поддержкой logrotate |
| [`src/sigdb/`](../src/sigdb/) | Движок сигнатур (`aho-corasick` + `regex-automata`), встроенные правила, внешние фиды, бандлы `Ed25519`/`zstd`, обучение |
| [`src/traps/mod.rs`](../src/traps/mod.rs) | Статические HTTP-ловушки и динамические CVE-проверки |
| [`src/cluster/mod.rs`](../src/cluster/mod.rs) | Реестр агентов, `heartbeat`, `wave`, `pps_history`, `ban_seq`, cooldown графиков DDoS |
| [`src/server/mod.rs`](../src/server/mod.rs) | HTTP/REST/SSE роутер (`axum`), `/api/v1/inspect`, кластерные и сервисные эндпоинты |
| [`src/server/chart.rs`](../src/server/chart.rs) | Генератор 640×260 indexed PNG-графиков PPS без внешних зависимостей |
| [`src/server/telegram.rs`](../src/server/telegram.rs) | Прямая отправка, `sendPhoto`, релей через агентов, `base64`, дайджест `dropped_by_nft` |
| [`src/server/fastnetmon.rs`](../src/server/fastnetmon.rs) | Вебхук FastNetMon, `signal_only`/`sync_bans`, релей с агентов, исходящий Advanced API |
| [`src/server/deploy.rs`](../src/server/deploy.rs) | Настройки кластера и развёртывание агентов по SSH (`ssh`/`scp`) |
| [`src/store/mod.rs`](../src/store/mod.rs) | Атомарное сохранение `state.json` (`0600`) |
| [`web/index.html`](../web/index.html) | Веб-интерфейс (встраивается через `include_str!`), inline SVG графики PPS и SSE |

## Производительность

- Бенчмарк `examples/bench_sigdb.rs` на 100 018 правилах (`--release`, Apple Silicon, профиль `Generic`):
  - компиляция индекса: `108 ms`;
  - проверка чистого HTTP-запроса: `p50 = 0.33 µs`, `p99 = 0.42 µs` (~2.75 млн req/s).
- В работе с загруженным бандлом (~9.5 тыс. правил) процесс занимает ~110–120 MiB RSS.
- В `systemd` рекомендуется `TimeoutStopSec=5`, чтобы остановка не ждала закрытия SSE-соединений 90 секунд.
