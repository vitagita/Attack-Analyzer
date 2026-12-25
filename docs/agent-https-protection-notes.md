# Заметки: Архитектура агента и защита HTTPS-сайтов (Nginx / Angie / Apache)

**Проект:** `obwg-attack-analyzer`  
**Дата:** 2026-12-23  
**Связанные спецификации:** [`002-exploit-signature-db`](../specs/002-exploit-signature-db/spec.md), [`003-agent-server-cluster`](../specs/003-agent-server-cluster/spec.md), [`004-tcp-udp-packet-sensor`](../specs/004-tcp-udp-packet-sensor/spec.md)

---

## 1. Как работает агент (`--mode agent`)

Агент — это автономный **Local-First Edge-демон на Pure Rust**, который разворачивается на защищаемой Linux-ноде или шлюзе. Его ключевой принцип — **разделение быстрого контура обработки (`< 1 мс`) и фонового контура синхронизации с Центральным сервером (`1–2 сек`)**:

- **Local-First (Zero-SPOF):** при падении или недоступности Центрального сервера агент продолжает анализировать трафик и блокировать атаки в локальном `nftables` / `eBPF XDP` на 100% скорости по локальному кэшу `state.json` и подписанного бандла сигнатур.
- **Источники данных (могут работать одновременно):**
  1. **Пассивный `AF_PACKET` (`TPACKET_V3`)** — zero-copy перехват L3/L4/L7 с **0 мс задержки** для рабочего трафика (kernel BPF-фильтр исключает высокоскоростной доверенный трафик, например рабочий порт OBWG); парсит **TLS `ClientHello`** (`SNI`, `ALPN`, `JA3`/`JA4`), SSH, Redis, DNS, SIP, DPI/QUIC.
  2. **HTTP Pre-Check / Mirror коннектор** — синхронная или асинхронная проверка расшифрованных HTTP/HTTPS-запросов от Nginx / Angie / Apache по локальному Unix Domain Socket (`/run/attack-analyzer/inspect.sock`).
  3. **Активные порты-приманки (`--decoy-tcp`, `--decoy-udp`)** — Telnet, Docker API, Redis, SIP и др. с 0% ложных срабатываний.
  4. **NetFlow v5 / v9 / IPFIX коллектор (`:2055`, `:4739`)** — приём потоков от аппаратных маршрутизаторов (MikroTik/Cisco/Juniper) и OBWG-экспортёра.
- **Защита от Smokescreen DDoS:**
  - Фиксированный по памяти **Count-Min Sketch** (~256 КБ RAM, 0 аллокаций) против IP-спуфинга.
  - Сворачивание L4-шума в одну карточку волны (`flood_summary`) + максимум 1 батч/сек в Центр.
  - Редкие L7/CVE/Honeytoken срабатывания на фоне `UNDER_ATTACK` помечаются `smokescreen_suspect = true` и уходят в отдельную защищённую очередь `critical_incidents`.
- **Коллективный иммунитет кластера:**
  - Локальный бан сливается пакетами раз в `50 мс` через `nft -f -` в O(1) kernel named sets (`blocked_v4`/`blocked_v6`) и опционально в `eBPF/XDP`.
  - Центр проверяет Anti-Poisoning (нельзя забанить `203.0.113.0/24`, LAN и IP любых нод кластера), присваивает `ban_seq` и через SSE пушит дельту всем агентам за `< 2 сек`.
  - Центр суммирует страйки от разных агентов (кросс-нодовая корреляция low-and-slow атак) и централизованно раздаёт подписанные бандлы сигнатур (`sha256` / `Ed25519`) с hot-reload в памяти агентов.

---

## 2. Перехват пакета ДО веб-сервера vs после расшифровки HTTPS

Важно разделять два уровня блокировки:

1. **ДО процесса Nginx / Angie / Apache (уровень ядра Linux):**
   - **`nftables` sets / `eBPF XDP`** — мгновенно сбрасывают все уже забаненные IP/CIDR (локальные, кластерные от других агентов, Threat Intel списки) и L4 DDoS. Веб-сервер даже не тратит CPU на TLS-рукопожатие.
   - **Опциональный inline `NFQUEUE` (с `queue flags bypass` для fail-open) / `eBPF TC`** — может остановить **даже 1-й пакет** порт-скана, открытого HTTP (`:80`), бинарного эксплойта или подозрительного **TLS `ClientHello` (`JA3/JA4`, `SNI`)** до попадания в веб-сервер.
   - **Ограничение TLS 1.3:** пока Nginx / Angie / Apache не расшифрует HTTPS, содержимое HTTP-пути, заголовков и `POST`-тела внутри TLS физически недоступно уровню L3/L4.
2. **В момент расшифровки HTTPS (ДО попадания в PHP / Node.js / Python / бэкенд):**
   - Чтобы остановить **самый первый 1-shot HTTPS-эксплойт** (`React2Shell`, `Log4Shell`, `php2shell`, SQLi, `/.env`, `wp-login` и т.д.), агент должен получить расшифрованный запрос синхронно до проксирования в приложение.

---

## 3. Три режима защиты HTTPS-сайтов на Nginx, Angie и Apache

### Сводное сравнение

| Режим | Останавливает 1-й HTTPS-эксплойт до приложения? | Проверка `POST`-тела | Перенос TLS-сертификатов | Поведение при падении агента |
|---|---|---|---|---|
| **1. Коннектор + Unix Socket Pre-Check** *(рекомендуемый)* | **Да** (`~0.15–0.3 мс`) | `auth_request` / `mod_lua`: URI+headers; `njs` / `.so`: **+ `POST` body** | **Не требуется** (Certbot/ACME остаются на веб-сервере) | **Fail-open** (сайты не падают) |
| **2. Inline WAF Reverse Proxy** (`--waf-proxy :443 -> 127.0.0.1:8443`) | **Да** (ещё **до** веб-сервера) | **Да, 100%** + TLS `JA3/JA4` | **Требуется** (TLS терминирует агент) | Критический путь (требует `systemd` watchdog) |
| **3. Zero-Touch (логи `inotify` + `AF_PACKET`)** | **Нет** (банит со 2-го запроса) | Нет | **Не требуется** | Полная независимость |

---

### Режим 1 (Основной): Трёхслойная защита с коннектором по Unix Socket

Агент открывает локальный сокет `/run/attack-analyzer/inspect.sock` (без TCP-оверхеда) и принимает быстрый pre-check запрос:

```text
HTTPS-клиент
  ▼
[Слой 1: nftables / eBPF XDP] — дроп известных IP/CIDR, кластерных банов, DDoS ДО веб-сервера
  ▼
[Слой 2: Nginx / Angie / Apache] — расшифровка TLS 1.3
  ├── Pre-Check -> /run/attack-analyzer/inspect.sock (~0.15–0.3 мс, SIMD Aho-Corasick)
  │     ├── 200 OK  ──► запрос уходит в PHP-FPM / Node.js / Backend
  │     ├── 403/444 ──► 1-й эксплойт остановлен ДО приложения + бан IP в nftables и кластер
  │     └── 502/timeout ──► Fail-Open (пропуск запроса, сайт продолжает работать)
  ▼
[Слой 3: AF_PACKET + TLS JA3/JA4 + NetFlow] — фоновый анализ L4/L7 с 0 мс задержки
```

#### Подключение по веб-серверам:
- **Nginx и Angie** *(полная совместимость конфигов и модулей)*:
  - *Уровень 1 (из коробки, без сборки модулей):* встроенный `ngx_http_auth_request_module` (`include /etc/attack-analyzer/nginx-protect.conf;`) + `error_page 500 502 503 504 = @aa_failopen;` — проверяет метод, URI, query и заголовки (`User-Agent`, `Next-Action`, `Cookie`, `X-Forwarded-*`) до `proxy_pass` / `fastcgi_pass`.
  - *Уровень 2 (полный WAF с `POST`-телом):* лёгкий коннектор на **Angie/Nginx `njs`** или компактный динамический модуль `ngx_http_aa_module.so`, передающий в Unix-сокет заголовки + первые 32–64 КБ тела `POST` (JSON/form/multipart).
- **Apache (`httpd 2.4+`)**:
  - *Уровень 1 (без компиляции):* встроенный `mod_lua` (`Include /etc/attack-analyzer/apache-protect.conf`, хук `LuaHookAccessChecker`) — срабатывает после `mod_ssl`, но **до** `mod_php` / `mod_proxy` / `.htaccess`.
  - *Уровень 2 (с проверкой `POST`-тела):* тонкий динамический модуль `mod_attack_analyzer.so` (~200 строк клиента к Unix-сокету, вся логика и база сигнатур остаются в одном Rust-процессе агента).

### Режим 2 (Опциональный): Универсальный Stealth WAF Proxy (`--waf-proxy`)
- Для серверов со смешанным стеком (старые Apache, Nginx, Docker-сервисы), где проще не трогать веб-серверы: агент сам принимает `:80/:443`, проверяет `TLS JA3/JA4 + URI + headers + POST body` и проксирует чистый трафик в локальный Nginx/Angie/Apache (`127.0.0.1:8080`).

---

## 4. Преимущества перед классическими ModSecurity / Fail2ban

1. **Против Fail2ban / CrowdSec (по логам):** останавливает **самый первый** 1-shot RCE до выполнения в приложении.
2. **Против ModSecurity:** единая база сигнатур (`CISA KEV`, `Nuclei`, `OWASP CRS`, `ET Open`) и SIMD-движок живут в **одном Rust-процессе** (не дублируются в каждом воркере Apache/Nginx); обновления сигнатур с Центра применяются через hot-reload без перезапуска веб-серверов.
3. **Связка с ядром:** после первого срабатывания IP мгновенно уходит в `nftables` / `eBPF XDP`, снимая с Nginx/Angie/Apache нагрузку от повторных HTTPS-рукопожатий.

---

## 5. Чеклист на будущее (когда перейдём к реализации)

- [ ] Добавить поддержку **Unix Domain Socket** (`--inspect-sock /run/attack-analyzer/inspect.sock`) в Axum-сервер агента для эндпоинта `POST/GET /api/v1/inspect`.
- [ ] Добавить режим ответа `200` / `403` / `444` с жёстким таймаутом и шаблонами **fail-open** в `deploy/`:
  - `deploy/nginx/aa-protect.conf` (подходит для Nginx и Angie, `auth_request` + `njs` опция);
  - `deploy/apache/aa-protect.conf` + Lua-хук (`mod_lua`);
- [ ] Предусмотреть в `004` опциональный inline `NFQUEUE` (с `queue flags bypass`) для блокировки 1-го пакета L4/TLS `JA3` до веб-сервера.
- [ ] Предусмотреть в `003`/`002` опциональный режим `--waf-proxy` для серверов без плагинов веб-сервера.
