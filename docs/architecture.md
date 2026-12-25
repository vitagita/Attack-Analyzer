# Архитектура системы — OBWG Attack Analyzer v2.0.0

**Проект:** `obwg-attack-analyzer` (Pure Rust, ноль Python)  
**Дата актуализации:** 2026-12-25  
**Связанные документы:** [`docs/tech-stack.md`](tech-stack.md), [`docs/protocols.md`](protocols.md), [`AGENTS.md`](../AGENTS.md), [`specs/`](../specs/)

---

## 1. Обзор и режимы работы

**OBWG Attack Analyzer** — единый автономный Rust-бинарник `attack-analyzer` (`~5.4–6.3 MiB`, stripped, LTO), который работает в одном из трёх режимов (`--mode` / `ATTACK_ANALYZER_MODE`):

1. **`standalone`** — одиночный узел (весь анализ, база сигнатур, `nftables`, REST/SSE API и Web UI в одном процессе).
2. **`server`** — центральный сервер управления (мастер-реестр агентов, журнал дельт `ban_seq`, глобальный бан-лист, Anti-Poisoning, единый Liquid Stealth SOC v2 UI, Telegram-оповещения). На продакшене: `10.0.0.1:777` (`firewall=false`).
3. **`agent`** — лёгкий edge-агент по принципу **Local-First Autonomy**: анализирует весь локальный трафик, мгновенно применяет баны в `nftables` даже при недоступности Центра, а в фоне отправляет события/баны и тянет кластерные дельты.

---

## 2. Топология боевого кластера (5 узлов)

```mermaid
flowchart LR
  subgraph Internet["Внешний трафик / Атакующие"]
    ATT["Сканеры / Эксплойты / Боты"]
  end

  subgraph Edge["Edge-агенты (AF_PACKET + auto_ban 24h + nftables)"]
    E1["edge-01 (REGION_A) — 192.0.2.10 / 10.0.0.10 + Nginx :443 mirror"]
    E2["edge-02 (REGION_B) — 192.0.2.20 / 10.0.0.11"]
    E3["edge-03 (REGION_C) — 192.0.2.30 / 10.0.0.12"]
  end

  subgraph Center["Central Server (10.0.0.1:777)"]
    SRV["attack-analyzer --mode server"]
    DB["state.json + signed bundle (Ed25519+zstd)"]
    UI["Liquid Stealth SOC v2 UI + SSE"]
  end

  ATT --> E1
  ATT --> E2
  ATT --> E3

  E1 <-->|"Private VPN / LAN (HTTP JSON + Bearer)"| SRV
  E2 <-->|"Private VPN / LAN"| SRV
  E3 <-->|"Private VPN / LAN"| SRV

  SRV --- DB
  SRV --- UI
```

---

## 3. Внутренняя архитектура процесса и поток обработки пакета

```mermaid
flowchart TD
  NIC["Сетевой интерфейс (все iface, ifindex=0)"] --> AFP["AF_PACKET SOCK_RAW (ETH_P_ALL)"]
  NIC --> NFT["Linux nftables inet attack_analyzer (hook input, priority -10)"]

  NFT --> N1["1. ct state established,related accept"]
  N1 --> N2["2. ip/ip6 saddr @whitelist_v4/v6 accept"]
  N2 --> N3["3. ip/ip6 saddr @blocked_v4/v6 counter drop"]

  AFP --> PARSE["L2/L3 Parser: Ethernet II (+802.1Q) / Raw IPv4/IPv6 (TUN)"]
  PARSE --> L4["L4 Detector: TCP XMAS/NULL/SYN-FIN/SYN scan (12 ports / 10s)"]
  PARSE --> UDP["UDP Classifier: dpi_active_probe, sip_scanner, http_udp_scanner, quic_scanner_probe"]
  PARSE --> HTTP["Plaintext HTTP Splitter (заголовки vs тело после CRLFCRLF)"]

  NGINX["Nginx / Angie :443 HTTPS"] -->|"Fail-open mirror (204 No Content)"| INSP["POST /api/v1/inspect (body <= 64 KB)"]

  HTTP --> SIGDB["CompiledSignatureDb (Stage 0-5 SIMD aho-corasick + regex-automata)"]
  INSP --> SIGDB

  SIGDB --> GATE{"is_blocked_str?"}
  L4 --> GATE
  UDP --> GATE

  GATE -->|"Да"| DROP["Пометка action=dropped_by_nft (TTL не перезаписывается)"]
  GATE -->|"Нет + Whitelist?"| WL["Пропуск (whitelist_skipped)"]
  GATE -->|"Нет + автобан"| ENG["Engine::block_target_with_duration -> IpSet + batch 50ms nft -f -"]

  ENG --> REP["Cluster Agent Loop -> POST /api/v1/cluster/reports"]
  REP --> CENTER["Central Server: Anti-Poisoning -> record_ban_delta (ban_seq)"]
  CENTER -->|"GET /api/v1/cluster/bans/delta?since_seq=N"| ALL["Все 5 агентов -> nftables @blocked_v4/v6"]

  ENG --> LANES["Двухполосные очереди: events (250) + critical_incidents (защищённый буфер)"]
  LANES --> SSE["SSE /api/v1/stream -> Web UI"]
  LANES --> TG["Telegram Worker: Policy (immediate/digest/off/dropped_by_nft) + Relay + Custom API Base"]
```

### Ключевые архитектурные инварианты

1. **Почему `AF_PACKET` видит пакеты после бана:** `AF_PACKET (ETH_P_ALL)` снимает копию кадра **на уровне драйвера сетевой карты ДО `nftables input hook (priority -10)`**. Поэтому `sniffer.rs` проверяет `engine.is_blocked_str(&ev.source_ip)` и помечает повторные пакеты от уже забаненных IP как `dropped_by_nft`, не перезаписывая `expires_at` и не спамя повторными `nft`-операциями. Реальное число отброшенных пакетов видно в `counter packets X bytes Y drop`.
2. **Ненарушаемый Whitelist (Anti-Poisoning):** встроенно защищены `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`; дополнительно учитываются пользовательские `whitelist_cidrs`, `trusted_ips` и IP всех зарегистрированных агентов. Подсети из документации вида `203.0.113.0/24` не являются встроенными исключениями — для реальной операционной сети они должны быть явно переданы через `ATTACK_ANALYZER_WHITELIST` или `whitelist_cidrs`. Любой CIDR-бан, пересекающийся с Whitelist, отклоняется.
3. **Защита от Smokescreen DDoS:** критические события (`severity == "critical"`) дублируются в выделенный буфер `critical_incidents` и приоритетный Telegram-канал (`biased;` select), поэтому L4-флуд не может их вытеснить.
4. **Синхронизация банов без «мёртвых» записей:**
   - Дефолтный TTL на сервере и агентах выровнен до **24ч (`86 400s` / `1 440` мин)**; значение `0` означает постоянный бан (`permanent: true`).
   - Постоянный бан и более длинный `expires_at` никогда не даунгрейдятся временными автобанами.
   - Любой серверный автобан по страйкам (`record_event` → `auto_blocked_ip`) в `handle_reports` немедленно публикуется в `cluster.record_ban_delta(...)` и расходится по всем 5 агентам.
5. **Ограничения на память (Anti-OOM):**
   - `strikes`: макс. `16 384` записей, TTL `5m`.
   - `events`: кольцевой буфер `250` записей; `critical_incidents`: защищённый буфер.
   - `deltas`: кольцевой журнал `MAX_DELTA_LOG = 10 000` записей (при отставании агента включается `full_sync`).
   - `inspect` тело: строго `<= 64 KB`; `sniffer` HTTP-пейлоад: `<= 2 048 B`.

---

## 4. Модули кодовой базы (`12 893` строк с встроенным UI)

| Модуль | Строк | Ответственность |
|---|---:|---|
| [`src/main.rs`](../src/main.rs) | 389 | CLI (`clap` + env), `--import-feeds`, `--fetch-feeds`, `--gen-bundle-key`, `--tg-api-base`, запуск всех подсистем |
| [`src/lib.rs`](../src/lib.rs) | 8 | Экспорт модулей для тестов и бенчмарков |
| [`src/analyzer/engine.rs`](../src/analyzer/engine.rs) | 1 383 | Ядро `Engine`, `Config`, `TelegramNotifyPolicy`, `classify_event_group`, overlap-safe CIDR, защита `permanent`, dual-lane буферы |
| [`src/analyzer/ipset.rs`](../src/analyzer/ipset.rs) | 224 | `IpSet` (O(1) `HashSet<IpAddr>` + `ipnet::IpNet`), канонизация IPv4-mapped IPv6, проверка пересечений с Whitelist |
| [`src/analyzer/firewall.rs`](../src/analyzer/firewall.rs) | 456 | Батч-воркер (`50 мс`, `nft -f -`, per-line retry): `counter drop`, опрос счётчиков раз в `5s`, fallback `iptables`/`ip6tables` |
| [`src/analyzer/sniffer.rs`](../src/analyzer/sniffer.rs) | 665 | Linux `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`), Ethernet/VLAN/Raw-L3, L4/UDP (вкл. GREASE QUIC `:443`), HTTP splitter, `dropped_by_nft` |
| [`src/analyzer/udp.rs`](../src/analyzer/udp.rs) | 338 | Классификатор DPI/QUIC/OpenVPN/SIP/DNS, анти-амплификационная мимикрия, async `UdpSensor` |
| [`src/sigdb/mod.rs`](../src/sigdb/mod.rs) | 1 104 | Stage 0–5 SIMD-движок (`aho-corasick` + `regex-automata` + `NormalizeScratch` + `SignatureDbHandle`) |
| [`src/sigdb/builtin.rs`](../src/sigdb/builtin.rs) | 160 | **70** кураторских правил (CVE / CISA KEV / OWASP CRS / VPN / IoT / Secrets) |
| [`src/sigdb/bundle.rs`](../src/sigdb/bundle.rs) | 991 | Подписанный бандл (`SHA-256` + `Ed25519` через `ring`, `zstd`), FP Safety Gate, `overrides.json`, `feeds.json`, rollback, canary, `ETag` fetcher |
| [`src/sigdb/extra_feeds.rs`](../src/sigdb/extra_feeds.rs) | 418 | Pure Rust парсеры Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base (DRL 1.1) |
| [`src/sigdb/learning.rs`](../src/sigdb/learning.rs) | — | Самодообучение: `allow_paths.json` (anti-evasion), `clean_corpus.json` в FP Safety Gate, парсеры Nginx/SSH-SFTP и `--learn-log` dry-run калибровка |
| [`src/analyzer/log_watch.rs`](../src/analyzer/log_watch.rs) | — | Pure Rust `tail -F` (`inode`/logrotate) для `nginx`/`angie`, `sshd_sftp` (15m grace) и `custom` линейных `regex-automata` шаблонов |
| [`src/sigdb/importer.rs`](../src/sigdb/importer.rs) | 599 | Pure Rust импортер CISA KEV / Nuclei / ET Open в `bundle.json` |
| [`src/sigdb/feed.rs`](../src/sigdb/feed.rs) | 288 | Pure Rust парсер текстовых лог-фидов (`bot-net.ipset.txt`) |
| [`src/traps/mod.rs`](../src/traps/mod.rs) | 852 | 58 статических HTTP-ловушек + 5 динамических CVE-детекторов с исключением Git-путей |
| [`src/cluster/mod.rs`](../src/cluster/mod.rs) | 881 | Координатор `ClusterState`, `heartbeat` со счётчиками `nft_drop_*`, `reports`, `bans/delta`, авто-обновление подписанных бандлов |
| [`src/server/mod.rs`](../src/server/mod.rs) | 1 987 | `axum` роутер, `trap_middleware`, `POST /api/v1/inspect`, `/api/v1/sigdb/*`, `/api/v1/telegram/*`, `/api/v1/cluster/*`, SSE |
| [`src/server/telegram.rs`](../src/server/telegram.rs) | 699 | Direct Bot API + cluster relay, `telegram_api_base`, token redaction, `DigestAccumulator` (`dropped_by_nft` + сканеры), manual flush |
| [`src/store/mod.rs`](../src/store/mod.rs) | 143 | Атомарное хранилище `state.json` (`0600`): `config`, `blocked_ips`, `trusted_ips`, `telegram_api_base`, `telegram_policy` |
| [`web/index.html`](../web/index.html) | 1 292 | Встроенный **Liquid Stealth SOC v2** UI (`include_str!`), без внешних CDN/JS-зависимостей |

---

## 5. Производительность (эталонный замер)

- **100 018 CVE** (`examples/bench_sigdb.rs`, Apple Silicon `--release`, профиль `Generic`):
  - Компиляция индекса: **`108 ms`**
  - Чистый REST API запрос: **`p50 = 0.33 µs`**, **`p99 = 0.42 µs`**, **`2 756 277 req/s`**
- Профиль `NodejsNextjs`: отсеивается `60 002` правил, компиляция **`37 ms`**.
- **Потребление памяти в продакшене** (с загруженным бандлом `9 404` правил): **`~112–119 MiB RSS`** на процесс.
- **Остановка службы (`systemd`):** `TimeoutStopSec=5` (исправляет 90-секундное ожидание при открытой SSE-вкладке).
