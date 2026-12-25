# AGENTS.md — OBWG Attack Analyzer v2.0.0 (Pure Rust)

Инструкция для AI-агентов и разработчиков по архитектуре, стеку, протоколам, инвариантам безопасности, Spec-Kit workflow и процессам сборки/тестирования в репозитории **`obwg-attack-analyzer`** (`/Users/anton/Documents/obwg/obwg-attack-analyzer`).

**Актуально на:** 2026-12-25  
**Главное правило:** **Pure Rust only — ноль Python** (в рантайме, импортерах, сборке и скриптах установки).

---

## 1. Назначение и границы проекта

**OBWG Attack Analyzer** — автономный кластерный многоуровневый анализатор сетевых атак на Pure Rust (`tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + `AF_PACKET` + пакетные `nftables` sets).

- **Изоляция от OBWG:** изменения в этом репозитории **не должны** затрагивать `/Users/anton/Documents/obwg/obwg` и `/Users/anton/Documents/obwg/web-ui_obwg`.
- **Документация и спецификации:**
  - Архитектура и диаграммы: [`docs/architecture.md`](docs/architecture.md)
  - Стек, зависимости, таргеты и ОС: [`docs/tech-stack.md`](docs/tech-stack.md)
  - Протоколы, REST/SSE API и форматы: [`docs/protocols.md`](docs/protocols.md)
  - Защита HTTPS (Nginx/Angie/Apache): [`docs/agent-https-protection-notes.md`](docs/agent-https-protection-notes.md)
  - План совместимости CentOS 6 / FreeBSD 8+: [`docs/legacy-os-compatibility-plan.md`](docs/legacy-os-compatibility-plan.md)
  - Конституция Spec-Kit: [`.specify/memory/constitution.md`](.specify/memory/constitution.md)

---

## 2. Статус спецификаций (`specs/`)

| Спецификация | Статус | Что работает в продакшене |
|---|---|---|
| [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) | **Implemented** | `Engine`, `IpSet` (IP+CIDR), overlap-safe `nftables` batch `50ms`, dual-lane `critical_incidents`, 58+5 HTTP/CVE ловушек, UDP/DPI мимикрия, REST/SSE, **Telegram Bot API + Cluster Relay + `telegram_api_base` + `TelegramNotifyPolicy` (`immediate`/`digest`/`off`/`inherit`, дайджест `dropped_by_nft`)**, Liquid Stealth SOC v2 UI |
| [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) | **Implemented** | `src/sigdb/`: Stage 0–5 SIMD, `70` встроенных + **8 фидов** (`CISA KEV`, `Nuclei`, `ET Open`, `Abuse.ch Feodo Tracker`, `Spamhaus DROP`, `OWASP CRS 913–944`, `Neo23x0/signature-base`) = **`9 535`** активных правил, подписанный `Ed25519` + `zstd` (`346 KB`) бандл (`v2026.12.24-224046`), FP Safety Gate, `overrides.json`, `feeds.json`, rollback, canary, `systemd` timer `04:15 UTC`, `POST /api/v1/inspect`, бенчмарк `100k CVE` (`p50 = 0.33 µs`). Подробно: [`knowledge-base.md`](specs/002-exploit-signature-db/knowledge-base.md), [`performance-architecture.md`](specs/002-exploit-signature-db/performance-architecture.md) |
| [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) | **Implemented** | `src/cluster/mod.rs`: `--mode standalone\|server\|agent`, многоузловой кластер (`edge-01`, `edge-02`, ...), Anti-Poisoning, delta sync `ban_seq`, авто-публикация серверных автобанов, пер-агентные счётчики `nft_drop_packets`/`bytes`, авто-раздача и hot-reload подписанных бандлов, Telegram relay (`POST /api/v1/cluster/telegram/relay`), защита `permanent` и длинных TTL |
| [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) | **Implemented** | `AF_PACKET` (`--iface`), Ethernet/VLAN/Raw-L3, TCP/UDP/HTTP детекторы, `dropped_by_nft`, `nftables counter drop` (`5s`), TLS `ClientHello` (`SNI`/`ALPN`/`JA3`/`JA4`, `tls_fp.rs`), L7 TCP/UDP декодеры (`l7_proto.rs`), Smokescreen Count-Min Sketch + `UNDER_ATTACK` + `[SMOKESCREEN_SUSPECT]` + `/24` агрегация (`smokescreen.rs`), NetFlow v5/v9/IPFIX коллектор (`netflow.rs`), активные TCP/UDP decoy-порты (`decoy.rs`), `GET /api/v1/sensor/status`. Опционально: `TPACKET_V3`, eBPF/XDP (`aya`), `GeoLite2-Country.mmdb`, FreeBSD `BPF`/`pfctl` |
| [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) | **Implemented** | `src/server/fastnetmon.rs`, `deploy/fastnetmon/`: control-plane вебхук для 100–400 Гбит/с (`signal_only` / `sync_bans`), `protected_prefixes`, rate-limit, владение `fastnetmon:`, исходящий FastNetMon Advanced `blackhole`/`unban` |
| [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) | **Implemented** | `src/sigdb/learning.rs`, `src/analyzer/log_watch.rs`: обратная связь «Не атака» / «Подтвердить атаку», `allow_paths.json` (с anti-evasion проверкой), `clean_corpus.json` в FP Safety Gate, Pure Rust `tail -F` наблюдатели логов (`nginx`/`angie`, `sshd_sftp` с 15m окном доверия, `custom` на линейном `regex-automata`), `--learn-log` dry-run калибровка, `Learning Mode` (24–72 ч), вкладка UI **Learning & Logs** |

---

## 3. Структура проекта (`12 893` строк с встроенным UI)

| Компонент | Путь | Строк | Назначение |
|---|---|---:|---|
| CLI Entrypoint | [`src/main.rs`](src/main.rs) | 389 | Флаги/ENV (`clap`), `--import-feeds`, `--fetch-feeds`, `--gen-bundle-key`, `--tg-api-base` |
| Library Root | [`src/lib.rs`](src/lib.rs) | 8 | Экспорт модулей |
| Threat Engine | [`src/analyzer/engine.rs`](src/analyzer/engine.rs) | 1 383 | `Engine`, `Config`, `TelegramNotifyPolicy`, `classify_event_group`, overlap-safe CIDR, `dropped_by_nft`, защита `permanent`, dual-lane буферы |
| IP / CIDR Sets | [`src/analyzer/ipset.rs`](src/analyzer/ipset.rs) | 224 | O(1) `HashSet<IpAddr>` + `ipnet::IpNet`, проверка пересечений с Whitelist |
| Kernel Firewall | [`src/analyzer/firewall.rs`](src/analyzer/firewall.rs) | 456 | Батч `50 мс` `nft -f -` (`counter drop`, per-line retry), опрос счётчиков раз в `5s`, fallback `iptables`/`ip6tables` |
| AF_PACKET Sniffer | [`src/analyzer/sniffer.rs`](src/analyzer/sniffer.rs) | 665 | Пассивный захват всех интерфейсов, TCP/UDP/HTTP, GREASE QUIC `:443`, `is_high_confidence_audit_exploit`, `dropped_by_nft` |
| UDP / DPI Sensor | [`src/analyzer/udp.rs`](src/analyzer/udp.rs) | 338 | Классификатор DPI/QUIC/SIP/DNS + анти-амплификационная мимикрия |
| Signature DB | [`src/sigdb/mod.rs`](src/sigdb/mod.rs) | 1 104 | Stage 0–5 SIMD `aho-corasick` (`LeftmostLongest`) + `regex-automata` + `Arc`/hot-handle |
| Built-in Rules | [`src/sigdb/builtin.rs`](src/sigdb/builtin.rs) | 160 | 70 кураторских правил (CVE / CISA KEV / OWASP CRS / IoT / VPN) |
| Signed Bundle Pipeline | [`src/sigdb/bundle.rs`](src/sigdb/bundle.rs) | 991 | `SHA-256` + `Ed25519` (`ring`), `zstd`, FP Safety Gate, `overrides.json`, `feeds.json`, rollback, canary, `ETag` fetcher |
| Extra Threat Feeds | [`src/sigdb/extra_feeds.rs`](src/sigdb/extra_feeds.rs) | 418 | Pure Rust парсеры Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base (DRL 1.1) |
| Self-Learning & Calibration | [`src/sigdb/learning.rs`](src/sigdb/learning.rs) | — | `allow_paths.json`, `clean_corpus.json`, парсеры Nginx/SSH-SFTP, `--learn-log` dry-run калибровка |
| Service Log Watcher | [`src/analyzer/log_watch.rs`](src/analyzer/log_watch.rs) | — | Pure Rust `tail -F` (`inode`/logrotate) для Nginx/Angie, SSH/SFTP (15m grace) и `custom` `regex-automata` |
| Feed Importer | [`src/sigdb/importer.rs`](src/sigdb/importer.rs) | 599 | Pure Rust импортер CISA KEV / Nuclei / ET Open → `bundle.json` |
| Log Feed Parser | [`src/sigdb/feed.rs`](src/sigdb/feed.rs) | 288 | Pure Rust парсер `bot-net.ipset.txt` |
| Legacy Traps | [`src/traps/mod.rs`](src/traps/mod.rs) | 852 | 58 статических + 5 динамических CVE-ловушек |
| Cluster | [`src/cluster/mod.rs`](src/cluster/mod.rs) | 881 | Координатор кластера, Anti-Poisoning, `ban_seq` дельты, счётчики агентов, авто-обновление бандлов |
| HTTP / SSE Server | [`src/server/mod.rs`](src/server/mod.rs) | 1 987 | `axum`, `trap_middleware`, `POST /api/v1/inspect`, `/api/v1/sigdb/*`, `/api/v1/telegram/*`, REST/SSE API |
| Telegram | [`src/server/telegram.rs`](src/server/telegram.rs) | 699 | Direct Bot API + cluster relay, `telegram_api_base`, token redaction, `DigestAccumulator` (в т.ч. `dropped_by_nft`), ручной flush |
| State Store | [`src/store/mod.rs`](src/store/mod.rs) | 143 | Атомарное `state.json` (`0600`, `tmp` + `rename`): config, bans, trusted_ips, `telegram_api_base`, `telegram_policy` |
| Web UI | [`web/index.html`](web/index.html) | 1 292 | Встроенный **Liquid Stealth SOC v2** (без CDN), `.term-head`, `actionBadge`, VIP Critical, Telegram policy & digest flush, `NFT drops` KPI |
| Tests / Bench | [`tests/`](tests/), [`examples/bench_sigdb.rs`](examples/bench_sigdb.rs) | — | **`22/22`** тестов (`bundle`, `cluster`, `integration`, `sigdb`, `sniffer`, `telegram_policy`, `learning`) + бенчмарк `100k CVE` |

---

## 4. Пример топологии кластера

- **Центральный сервер:** `http://<SERVER_IP>:777` (`mode=server`, `firewall=false`, подписанный бандл сигнатур `Ed25519` + `zstd`, ежедневное обновление через `attack-analyzer-update.timer` в `04:15 UTC`, `TimeoutStopSec=5`).
- **Telegram:** direct Bot API с автоматическим релеем через доступные ноды (`POST /api/v1/cluster/telegram/relay`), настраиваемый `telegram_api_base` (`ATTACK_ANALYZER_TG_API_BASE`), политика доставки (`immediate`/`digest`/`off`/`inherit`) и часовой дайджест `dropped_by_nft`.
- **Edge-агенты (пример схемы, `AF_PACKET` + `auto_ban 24h` + `nftables counter drop`):**
  - `edge-01` (`REGION_A`, `192.0.2.10` / `10.0.0.10`, опционально Nginx `:443` mirror)
  - `edge-02` (`REGION_B`, `192.0.2.20` / `10.0.0.11`)
  - `edge-03` (`REGION_C`, `192.0.2.30` / `10.0.0.12`)
- **Эксплуатационные правила:**
  - **Никогда не хранить и не выводить секреты** из `.env` / `/etc/attack-analyzer*.env`, `state.json` (`telegram_bot_token`) и приватного ключа подписи бандлов.
  - Реальные адреса, домены и операторские подсети (`ATTACK_ANALYZER_WHITELIST`) задаются **только** в `.env` (см. `.env.example`).

---

## 5. Инварианты безопасности

1. **Ненарушаемый Whitelist:** `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `ATTACK_ANALYZER_WHITELIST` (из `.env`), `whitelist_cidrs`, `trusted_ips` и IP зарегистрированных агентов.
2. **`nftables` порядок правил:** `ct state established,related accept` → `@whitelist_v4/v6 accept` → `@blocked_v4/v6 counter drop`.
3. **Защита от пересечений интервалов `nft`:** `blocked_v4` не использует `auto-merge` — перед добавлением широкого CIDR удалить перекрывающиеся одиночные IP.
4. **Не даунгрейдить баны и не банить в `audit` / `learning`:** постоянные (`permanent: true`) и более длинные временные баны не перезаписываются короткими автобанами; `AF_PACKET` помечает уже забаненные IP как `dropped_by_nft`; события `audit_only`, `whitelist_skipped` и `learning_audit` **никогда** не начисляют страйки и не вызывают `auto_blocked_ip`.
5. **Anti-evasion для `allow_paths.json`:** исключение пути никогда не отключает проверку на `..`, `%2e`, `%2f`, `\`, `<`, `>`, `;`, `|`, `${`, `\0`, `%00`, кавычки и бэктики.
5. **Обязательная публикация серверных автобанов:** любой `auto_blocked_ip` на сервере обязан вызывать `cluster.record_ban_delta(...)`.
6. **Anti-Spoofing & Anti-Amplification:** `X-Real-IP` / `X-Forwarded-For` только от loopback/LAN; UDP мимикрия `reply.len() <= probe.len()` (не чаще `1 / 2s` на IP).
7. **Git-исключения:** `.php`/скрипт-правила исключают `/src/`, `/raw/`, `/blob/`, `/blame/`.
8. **Авторизация:** постоянное по времени сравнение Bearer-токенов (`subtle::ConstantTimeEq`).

---

## 6. Команды проверки и сборки

```bash
# Проверка, тесты и релиз
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline

# Валидация JS внутри web/index.html
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js && node --check /tmp/aa.js && rm -f /tmp/aa.js

# Бенчмарк 100k CVE
cargo run --release --example bench_sigdb

# Локальный запуск (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json
```

Перед завершением любой доработки обязательно прогонять `cargo test --all-targets` и `cargo build --release`. При обновлении прод-бинарников заливать атомарно (`.new` → `mv -f` → `systemctl restart`).

---

## 7. Офлайн-дистрибутив

- Актуальный бинарный комплект: `dist/attack-analyzer-v2.0.0.tar.gz` (пересобирается с `musl` static-pie, `x86_64-gnu`, `arm64-gnu`, актуальным `bundle.json`, `systemd/attack-analyzer-update.{service,timer}`, `SHA256SUMS` и инструкцией).
- Инструкция: [`dist/attack-analyzer-v2.0.0/README-INSTALL.md`](dist/attack-analyzer-v2.0.0/README-INSTALL.md).
- План по CentOS 6 / FreeBSD 8+: [`docs/legacy-os-compatibility-plan.md`](docs/legacy-os-compatibility-plan.md).
