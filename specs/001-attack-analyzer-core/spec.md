# Feature Specification: Standalone Multi-Layer Attack Analyzer (Core Baseline)

**Feature Branch**: `001-attack-analyzer-core`

**Created**: 2026-12-22

**Status**: Implemented (Baseline v2.0.0 — Pure Rust + Set-Based Architecture)

**Input**: Выделение анализатора атак из OBWG в отдельный автономный проект `obwg-attack-analyzer` на **Pure Rust** с ядром детекции на списках/множествах (IP/CIDR sets, пакетные `nftables` sets, SIMD `aho-corasick` HTTP/CVE-ловушки), UDP/DPI-мимикрией, защищённым приоритетным буфером критических инцидентов, REST/SSE API и Liquid Stealth UI — как фундамент для `002-exploit-signature-db` и `003-tcp-udp-packet-sensor`.

---

## User Scenarios & Testing *(mandatory)*

### User Story 1 - HTTP & Dynamic CVE Deception Traps with Auto-Ban (Priority: P1)

Внешний сканер уязвимостей или бот-эксплойтер обращается к защищаемому веб-серверу (напрямую или через Nginx reverse-proxy) с запросом к чувствительному пути (`/.env`, `/.git`, `/panel/api/inbounds`, `/vendor/phpunit`, `/_next`, `/cgi-bin` и др.) либо с динамической сигнатурой эксплойта (`Log4Shell CVE-2021-44228`, `React2Shell CVE-2025-55182/66478`, `PHP-CGI CVE-2024-4577`, `Path Traversal CVE-2021-41773`, `PHP2Shell CVE-2026-109618/109619`). Анализатор задерживает сканер (Tarpit), выдаёт правдоподобный Canary-ответ, фиксирует событие, немедленно банит IP-источник и блокирует его последующие запросы (`403 Forbidden`).

**Why this priority**: Перехват массовых HTTP/CVE-сканеров и автоматическая блокировка атакующих — основная ценность анализатора на периметре.

**Independent Test**: Отправить HTTP-запросы с внешним `X-Real-IP` к `/.env`, `POST /` с заголовком `Next-Action`, `GET /` с `User-Agent: ${jndi:...}`, `GET /index.php?-d+allow_url_include=1`, `GET /assets/..%2f..%2fetc/passwd`, `GET /shell.php`, проверить выдачу decoy-ответа, регистрацию события с корректной категорией и возврат `403` при повторном запросе.

**Acceptance Scenarios**:

1. **Given** анализатор запущен с включёнными Web-ловушками и AutoBlock, **When** внешний IP запрашивает `GET /.env` или отправляет `POST /` с заголовком `Next-Action`, **Then** возвращается decoy-ответ, событие сохраняется в ленту с `severity="critical"`, а IP попадает в список активных банов.
2. **Given** IP находится в списке активных банов, **When** этот IP делает любой следующий HTTP-запрос (не являющийся авторизованным `/api/v1/*`), **Then** middleware немедленно возвращает `403 Forbidden` (или `429 Too Many Requests` на `/api/v1/auth*`) и инкрементирует счётчик `blocked_drops`.
3. **Given** запрос идёт к просмотру файла в Git-репозитории (`/org/repo/src/main/index.php`), **When** срабатывает проверка расширений `.php`, **Then** запрос не считается атакой PHP2Shell и не банит клиента.

---

### User Story 2 - UDP / DPI Probe Classification & Anti-Amplification Mimicry (Priority: P1)

Сетевой сканер или система активного зондирования DPI (ТСПУ / Censys / Shodan / QUIC-сканер / OpenVPN-сканер) отправляет UDP-датаграмму на автономный UDP-сенсор (`UDPSensor`) или передаётся через API/движок. Анализатор классифицирует тип зонда, применяет безопасную анти-амплификационную мимикрию (`quic_h3` RFC 9000 Version Negotiation, `dns_refused`, `sip_404`, `silent`), учитывает страйки и банит источник.

**Why this priority**: Обнаружение и нейтрализация активного DPI/UDP-зондирования — ключевая особенность, унаследованная из OBWG.

**Independent Test**: Передать в `Engine.InspectAndDeceiveUDP` пакеты DPI Type-1 (148B), OpenVPN (`0x38`), QUIC scanner (`0xdeadbeef`), QUIC v1, SIP, HTTP-over-UDP и DNS; убедиться в точной классификации, соблюдении `len(reply) <= len(probe)` во всех режимах и авто-бане.

**Acceptance Scenarios**:

1. **Given** `UDPMimicMode = "quic_h3"`, **When** поступает 148-байтовый пакет Type-1 DPI или QUIC-сканер, **Then** классификатор определяет `dpi_active_probe` / `quic_scanner_probe`, формирует RFC 9000 Version Negotiation короче входного пакета и мгновенно банит внешний IP.
2. **Given** один и тот же IP отправляет серию неизвестных UDP-пакетов (`udp_port_scan`), **When** число страйков достигает `BlockThreshold`, **Then** IP автоматически блокируется, а ответы мимикрии троттлятся не чаще 1 раза в 2 секунды на IP.

---

### User Story 3 - Unbreakable Whitelist & Isolated Kernel Firewall Sync (Priority: P1)

Администратор эксплуатирует анализатор на сервере с локальной сетью, VPN-подсетями и явно настроенным операторским пулом `203.0.113.0/24`, а также доверенными IP инфраструктуры. При включённом `-firewall=true` на Linux баны синхронизируются с `iptables`/`ip6tables`/`nftables`, при этом исключённые адреса гарантированно не могут быть заблокированы.

**Why this priority**: Ошибочная блокировка loopback, LAN, операторского диапазона или узлов кластера приводит к самоблокировке сервера.

**Independent Test**: Попытаться заблокировать (автоматически и вручную) IP из встроенного списка `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, а также IP из явно настроенного пользовательского CIDR и динамического `TrustedIPs`; убедиться, что блокировка отклоняется, а добавление ранее забаненного IP в `TrustedIPs` немедленно снимает бан.

**Acceptance Scenarios**:

1. **Given** IP принадлежит встроенной RFC1918/loopback-подсети или пользовательскому CIDR из `WhitelistCIDRs`, **When** он обращается к `/.env` или вызывается `POST /api/v1/honeypot/block`, **Then** IP не попадает в бан, а ручная блокировка возвращает `400 Bad Request`.
2. **Given** внешний IP уже забанен, **When** администратор добавляет его в `TrustedIPs` или `WhitelistCIDRs`, **Then** бан автоматически снимается в памяти и в системном файрволе.

---

### User Story 4 - Management REST API, External Ingestion, Honeytokens & Persistence (Priority: P2)

Внешние сервисы (Nginx, OBWG, SSH/auth-шлюзы, SIEM-агенты) и администратор взаимодействуют с анализатором по защищённому Bearer-токеном REST API: передают внешние события атак (`/api/v1/ingest/event`), проверяют логины на Canary Honeytoken и брутфорс паролей (`/api/v1/auth/check`), управляют конфигом и банами, а состояние переживает перезапуск процесса.

**Why this priority**: Превращает анализатор из встроенного модуля в полноценный самостоятельный микросервис безопасности.

**Independent Test**: Выполнить запросы без токена (`401`), с валидным токеном проверить `auth/check` (Honeytoken -> мгновенный бан; `failed_password` x5 -> бан), `ingest/event`, `PUT /api/v1/honeypot/config`, `POST /api/v1/honeypot/block`, перезапустить `Server` на том же `state.json` и убедиться в полном восстановлении конфига, банов и доверенных IP.

**Acceptance Scenarios**:

1. **Given** сервер запущен с `AdminToken`, **When** приходит запрос к `/api/v1/honeypot` без валидного `Authorization: Bearer ...`, **Then** возвращается `401 Unauthorized` (при этом `/api/v1/health` остаётся доступным).
2. **Given** внешняя система вызывает `POST /api/v1/auth/check` с `login="root"` (входит в `HoneytokenLogins`), **When** анализатор обрабатывает запрос, **Then** возвращается `{"honeytoken": true, "blocked": true}`, фиксируется критическое событие `honeytoken_canary_login` и IP банится.
3. **Given** изменена конфигурация и добавлен ручной бан, **When** процесс перезапускается с тем же `-state state.json`, **Then** конфигурация, активные (не истёкшие) баны, `TrustedIPs` и Telegram-настройки полностью восстанавливаются.

---

### User Story 5 - Real-Time SSE Streaming, Liquid Stealth UI & Attack Simulator (Priority: P2)

Оператор открывает встроенный веб-интерфейс на `/` (`Liquid Stealth`) и в реальном времени (через SSE `/api/v1/stream`) видит KPI-метрики, поток атак с фильтрацией, список банов, каталог активных ловушек, настройки и может проверить работу движка через 8 встроенных сценариев симуляции.

**Why this priority**: Обеспечивает мгновенную наблюдаемость, ручное реагирование и демонстрацию/самопроверку без внешних зависимостей.

**Independent Test**: Подключиться к `GET /api/v1/stream?token=...`, получить начальный фрейм `event: snapshot`, вызвать `POST /api/v1/honeypot/simulate` для каждого из 8 сценариев и убедиться в получении фрейма `event: update` в реальном времени.

**Acceptance Scenarios**:

1. **Given** открыт SSE-поток `/api/v1/stream`, **When** движок фиксирует новую атаку или изменение банов/конфигурации, **Then** клиент получает `event: update` с актуальным снимком состояния менее чем за 100 мс.
2. **Given** оператор запускает любой из 8 сценариев симуляции (`dpi_probe`, `quic_probe`, `web_env_trap`, `web_3xui_trap`, `react2shell_rsc`, `log4shell_jndi`, `php2shell_probe`, `honeytoken_login`), **When** запрос завершается, **Then** событие появляется в ленте и отрабатывает политика авто-бана.

---

### Edge Cases

- **Подмена прокси-заголовков (`X-Real-IP` / `X-Forwarded-For`):** Если прямой TCP-клиент приходит не с loopback и не из частной сети, заголовки `X-Real-IP` / `X-Forwarded-For` игнорируются и используется `RemoteAddr`, предотвращая спуфинг чужого IP.
- **Флуд с множества уникальных IP (DDoS / ботнет):** Таблица `strikes` ограничена `16384` записями с TTL `5m` и вытеснением самых старых записей, журнал `events` — `250` записями, очередь Telegram-алертов — `64` слотами (неблокирующий сброс при переполнении).
- **Разрыв соединения во время Tarpit:** Ожидание `TarpitDelayMs` (ограничено `2s` на HTTP-запрос) прерывается немедленно по `r.Context().Done()`, без утечки таймеров и горутин.
- **Истечение срока временного бана:** Фоновый сборщик (каждые 5s) и ленивая проверка в `IsBlocked` удаляют истёкшие баны из памяти, снимают правила файрвола и обновляют `state.json`.
- **Повреждение диска при записи `state.json`:** Запись идёт во временный файл `state.json.tmp` (`0600`) с последующим атомарным `os.Rename`.
- **Совместная работа на одном хосте с OBWG:** Используются отдельные порт (`127.0.0.1:9095`), цепочка/таблица файрвола (`ATTACK_ANALYZER` / `attack_analyzer`) и Nginx-переменные (`$aa_trap_*`).

---

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Система MUST предоставлять автономный многоуровневый движок анализа атак (`udp`, `http`, `auth`, `admin`, `external`) с O(1) проверкой блокировки IP (`IsBlocked`, `IsBlockedString`) и автоматическим баном по порогу страйков или флагу `instantBan`.
- **FR-002**: Система MUST всегда исключать из перехвата, логирования UDP-зондов и блокировки адреса из встроенных `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, а также адреса из пользовательских `WhitelistCIDRs` и динамических `TrustedIPs`.
- **FR-003**: Система MUST распознавать 58 статических HTTP-ловушек (`internal/traps`) и 5 динамических CVE-детекторов (`Log4Shell`, `React2Shell`, `PHP-CGI/ThinkPHP`, `Path Traversal/LFI`, `PHP2Shell`) с исключением Git-путей `/src/`, `/raw/`, `/blob/`, `/blame/`.
- **FR-004**: Система MUST выдавать правдоподобные Canary-приманки и поддерживать настраиваемую Tarpit-задержку (`0..10000` мс в конфиге, до `2000` мс в HTTP middleware).
- **FR-005**: Система MUST классифицировать UDP-зонды (`dpi_active_probe`, `openvpn_active_probe`, `quic_scanner_probe`, `quic_active_probe`, `sip_scanner`, `http_udp_scanner`, `dns_scanner`, `bad_mac1_handshake`, `unauthorized_peer_key`, `udp_port_scan`) и формировать анти-амплификационные ответы (`quic_h3`, `dns_refused`, `sip_404`, `silent`) с гарантией `len(reply) <= len(probe)`.
- **FR-006**: Система MUST поддерживать опциональный автономный UDP-сенсор (`-udp <addr>`).
- **FR-007**: Система MUST поддерживать опциональную пакетную синхронизацию IP/CIDR-банов с Linux `nftables` named sets (`flags interval, timeout`, batch `nft -f -` раз в 50 мс) с fallback на `iptables`/`ip6tables` (`--firewall`) и приоритетными `accept`/`RETURN`-правилами для Whitelist.
- **FR-008**: Система MUST защищать все `/api/v1/*` (кроме `/api/v1/health`) Bearer-токеном через `subtle::ConstantTimeEq` (с поддержкой `?token=` для `EventSource` SSE) и генерировать случайный токен при запуске без `--token` и `--no-auth`.
- **FR-009**: Система MUST предоставлять REST API управления: `/api/v1/health`, `/api/v1/status`, `/api/v1/honeypot`, `PUT /api/v1/honeypot/config`, `POST /api/v1/honeypot/block` (поддержка IP и CIDR), `POST /api/v1/honeypot/block-batch` (пакетная блокировка списком), `DELETE /api/v1/honeypot/unblock/{ip}`, `POST /api/v1/honeypot/clear`, `POST /api/v1/honeypot/simulate`.
- **FR-010**: Система MUST предоставлять интеграционные эндпоинты: `POST /api/v1/ingest/event` (приём событий от внешних систем) и `POST /api/v1/auth/check` (проверка Canary Honeytokens и учёт брутфорса паролей с порогом >= 5).
- **FR-011**: Система MUST транслировать обновления состояния в реальном времени через SSE (`GET /api/v1/stream`, события `snapshot` и `update`, keepalive `: ping` каждые 25s).
- **FR-012**: Система MUST атомарно сохранять и восстанавливать при рестарте конфигурацию, активные баны, доверенные IP, `telegram_api_base` и `telegram_policy` в JSON-файле (`state.json`, `0600`).
- **FR-013**: Система MUST неблокирующе отправлять Telegram-алерты напрямую через Bot API с автоматическим релеем через не-RU ноды кластера, поддержкой настраиваемого `telegram_api_base` (`ATTACK_ANALYZER_TG_API_BASE` для полностью РФ-кластеров), маскировкой токена в логах и настраиваемой политикой `TelegramNotifyPolicy` (`immediate` / `digest` / `off` / `inherit` по уровням `critical`/`high`/`medium`/`low` и группам `scanners`/`exploits`/`bruteforce`/`dropped_by_nft`, интервал дайджеста `1..=1440` мин, ручной `POST /api/v1/telegram/digest/flush`).
- **FR-014**: Система MUST раздавать встроенный веб-интерфейс `Liquid Stealth` на `/` без внешних CDN/JS-зависимостей.
- **FR-015**: Система MUST поставляться с готовыми конфигами развёртывания для Nginx (`deploy/nginx/`) и systemd (`deploy/systemd/`).

### Key Entities

- **Event (`analyzer.Event`)**: Зафиксированная атака/зонд (`id`, `timestamp`, `layer`, `category`, `severity`, `source_ip`, `source_port`, `target`, `action`, `details`, `payload_hex`, `user_agent`).
- **BlockedIP (`analyzer.BlockedIP`)**: Активная запись блокировки IP (`ip`, `reason`, `hits`, `blocked_at`, `expires_at`, `permanent`).
- **Config (`analyzer.Config`)**: Живая конфигурация анализатора (`enabled`, `udp_mimic_mode`, `web_traps_enabled`, `tarpit_delay_ms`, `auto_block`, `block_threshold`, `block_duration_seconds`, `telegram_alerts`, `honeytoken_logins`, `whitelist_cidrs`).
- **TrapRule (`traps.Rule`)**: Правило HTTP/CVE-ловушки (`PathPrefix`, `Category`, `Severity`, `Description`, `ContentType`, `StatusCode`, `DecoyBody`). *Примечание: в следующей спецификации `002-exploit-signature-db` будет расширено до полноценной структурированной базы данных сигнатур эксплойтов.*
- **PersistentState (`store.PersistentState`)**: Сериализованное состояние на диске (`config`, `blocked_ips`, `trusted_ips`, `telegram_bot_token`, `telegram_chat_id`).

---

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% юнит- и интеграционных тестов проходят (`cargo test --all-targets`) без гонок и утечек.
- **SC-002**: Бинарник собирается на Pure Rust (`cargo build --release`, LTO + strip, zero C runtime deps) с размером < 15 MB.
- **SC-003**: Все 5 динамических CVE-детекторов, статические ловушки, 8 сценариев симуляции, Honeytoken, внешняя ингестия и исключения Whitelist (`203.0.113.0/24`) и Git (`/src/`) подтверждены автоматическими тестами.
- **SC-004**: SSE-поток доставляет `event: snapshot` мгновенно при подключении и `event: update` после каждого нового события (< 100 мс).
- **SC-005**: Конфигурация, активные баны и доверенные IP на 100% восстанавливаются после перезапуска процесса из `state.json`.

---

## Assumptions & Planned Next Features

- Проект развивается независимо от монорепозитория `obwg` и может работать как на том же сервере рядом с OBWG, так и на любом отдельном веб/API-сервере.
- В базовой версии v2.0.0 правила HTTP/CVE-ловушек скомпилированы через SIMD `aho-corasick` в `src/traps/mod.rs`.
- **Следующие этапы (актуальный статус на 2026-12-25):**
  1. **`002-exploit-signature-db`** — *реализовано в v2.0.0* (`9 535` правил из 8 фидов + `Ed25519`/`zstd` бандл, `POST /api/v1/inspect`, `systemd` таймер `04:15 UTC`).
  2. **`003-agent-server-cluster`** — *реализовано в v2.0.0* (многоузловой кластер `edge-01`/`edge-02`/`edge-03`, Anti-Poisoning, delta sync, пер-агентные `nft_drop_*`, авто-обновление бандлов, Telegram relay).
  3. **`004-tcp-udp-packet-sensor`** — *реализовано в v2.0.0* (`AF_PACKET` с `--iface`, TCP/UDP/HTTP, `dropped_by_nft` + часовой дайджест, `nftables counter drop`, TLS `JA3`/`JA4`, L7-декодеры, Smokescreen Count-Min Sketch, NetFlow v5/v9/IPFIX, активные decoy-порты, `GET /api/v1/sensor/status`; опционально: `TPACKET_V3`, eBPF/XDP, `GeoLite2-Country.mmdb`).
  4. **`006-fastnetmon-carrier-integration`** — *реализовано в v2.0.0* (control-plane вебхук FastNetMon Community/Advanced для 100–400 Гбит/с, `signal_only` / `sync_bans`, `protected_prefixes`, `fastnetmon:` владение банами, исходящий `blackhole`/`unban`).
- Сводная документация: [`docs/architecture.md`](../../docs/architecture.md), [`docs/tech-stack.md`](../../docs/tech-stack.md), [`docs/protocols.md`](../../docs/protocols.md).
