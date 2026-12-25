# Feature Specification: Full-Stack TCP + UDP Packet Sensor & Smokescreen DDoS Defense

**Feature Branch**: `004-tcp-udp-packet-sensor`

**Created**: 2026-12-22

**Status**: Implemented (v2.0.0 — Pure Rust `AF_PACKET`, TLS `JA3`/`JA4`, L7 Decoders, Smokescreen CMS, NetFlow v5/v9/IPFIX, Active Decoy Ports; `eBPF/XDP` & MMDB optional)

**Input**: Полноценный стековый сенсор TCP + UDP (L3/L4/L7) на Pure Rust со встроенным **NetFlow v5 / NetFlow v9 / IPFIX (RFC 7011) коллектором** (`UDP :2055 / :4739`, поддержка `src_country` / `src_as` / `tcp_flags` / `bytes` / `packets` + локальный MMDB fallback), пассивным захватом `AF_PACKET` (`TPACKET_V3`) и опциональным `eBPF/XDP` (`aya`), активными TCP/UDP портами-приманками, детектором L4 port-scan/flood и Smokescreen DDoS (Count-Min Sketch + `UNDER_ATTACK` режим), разбором TLS Handshake (`JA3`/`JA4` + `SNI`) и инфраструктурных TCP/UDP-протоколов, подключённый к единой БД сигнатур `002-exploit-signature-db` и батч-файрволу `nftables`.

---

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Passive Zero-Copy TCP+UDP Capture (`AF_PACKET` `TPACKET_V3`) with Kernel BPF Filter (Priority: P1)

Анализатор (в режиме `standalone` или `agent`) открывает пассивный zero-copy ring buffer `AF_PACKET` (`TPACKET_V3`, чистый Rust без `libpcap`/CGO) на выбранном сетевом интерфейсе (`--iface ens160`), с опциональным kernel BPF-фильтром для исключения высокоскоростного доверенного data-plane (например, рабочего шифрованного VPN-порта). Сенсор разбирает Ethernet → IPv4/IPv6 → TCP/UDP с **0 мс задержки** для рабочего трафика и подаёт пакеты в L4-детектор и L7-декодеры.

**Why this priority**: Даёт полный обзор всего TCP+UDP стека (а не только HTTP за Nginx) при нулевом риске обрыва сети при перезапуске или нагрузке.

**Independent Test**: Прогнать синтетические PCAP/raw Ethernet-фреймы (TCP SYN/FIN/XMAS, UDP DNS/SIP/QUIC/DPI, TLS ClientHello, SSH, Redis) через пакетный декодер и убедиться в корректном разборе, 0 паник на битых/усечённых пакетах и 0 задержек в рабочем трафике.

**Acceptance Scenarios**:

1. **Given** сенсор слушает интерфейс с BPF-фильтром, **When** внешний IP выполняет `nmap -sS` / `FIN` / `NULL` / `XMAS` сканирование по 10+ портам за 10 секунд, **Then** L4-детектор классифицирует тип скана, записывает событие и добавляет IP в `nftables` set.
2. **Given** сенсор останавливается или перезапускается, **When** идёт рабочий TCP/UDP трафик, **Then** рабочий трафик не прерывается ни на миллисекунду (пассивный out-of-band захват).

---

### User Story 2 - L7 Protocol Decoders Over TCP & UDP (TLS JA3/JA4, SSH, Redis, SMB, DNS, SIP, QUIC) (Priority: P1)

Для первых пакетов новых TCP-соединений (`first-packet / mini-reassembly`, до 4–8 КБ) и всех инспектируемых UDP-датаграмм сенсор извлекает прикладные метаданные и прогоняет их через `CompiledSignatureDb` (`002-exploit-signature-db`):
- **TLS Handshake (работает даже для HTTPS/DoT!):** парсинг `ClientHello` → извлечение **SNI**, **ALPN** и вычисление отпечатков **JA3 / JA4** (обнаружение Masscan, ZGrab, Nuclei, Metasploit, ботнетов и обращений по голому IP).
- **TCP-протоколы:** SSH (баннеры/сканеры/CVE), Redis (`CONFIG SET`/`SLAVEOF`/`EVAL`), Docker API, SMB, RDP, MySQL/PostgreSQL, открытый HTTP (порт 80).
- **UDP-протоколы:** DPI/WireGuard Type-1/2/3, OpenVPN, QUIC Long Header/GREASE/`quicscan`, DNS amplification/tunneling, SIP `OPTIONS`/`INVITE`/`REGISTER`, SNMP `public`/`private`, NTP `monlist`, SSDP, Memcached.

**Why this priority**: Выявляет реальные эксплойты на любых TCP/UDP-сервисах и отпечатки сканеров ещё на этапе TLS Handshake.

**Independent Test**: Подать сырой `TLS ClientHello` с известным `JA3` из базы сигнатур и сырой TCP-пакет с Redis `SLAVEOF` / SSH-зондом; проверить совпадение по `CompiledSignatureDb` с точным `signature_id` и авто-бан.

---

### User Story 3 - Active TCP & UDP Decoy Port Listeners (Zero False-Positive Honeypot Ports) (Priority: P2)

Оператор задаёт список неиспользуемых портов-приманок (`--decoy-tcp 23,2375,6379,3306,3389 --decoy-udp 161,5060,11211`). Анализатор открывает лёгкие async-листенеры (с лимитом одновременных соединений), выдаёт реалистичный баннер сервиса (Telnet/Redis/MySQL/Docker/SIP), записывает полный payload злоумышленника и мгновенно банит IP.

**Why this priority**: Любое подключение внешнего IP к порту-приманке имеет 0% ложных срабатываний и даёт чистый payload эксплойта.

---

### User Story 4 - Smokescreen DDoS Defense (Count-Min Sketch + `UNDER_ATTACK` Mode + CIDR Auto-Aggregation) (Priority: P1)

При резком всплеске PPS / уникальных атакующих IP сенсор автоматически переходит в режим **`UNDER_ATTACK`**:
1. **Count-Min Sketch (~256 КБ RAM, 0 аллокаций):** считает частоты пакетов при IP-спуфинге (100 000+ случайных IP) без переполнения и вытеснения точной таблицы страйков.
2. **Агрегация шума (`flood_summary`):** тысячи однотипных L4-пакетов сворачиваются в единую обновляемую карточку волны DDoS (и максимум 1 сводный Telegram-отчёт/мин).
3. **Детектор дымовой завесы (`smokescreen_suspect`):** любое срабатывание L7/CVE/Honeytoken/JA3 сигнатуры или редкий `POST`/auth на фоне активного DDoS автоматически помечается `smokescreen_suspect = true`, попадает в защищённый буфер `critical_incidents` и уходит в приоритетный Telegram-канал.
4. **Авто-агрегация подсетей (`/24`):** если ≥ N разных IP из одной `/24` атакуют одновременно и подсеть не пересекается с Whitelist, движок автоматически банит всю `/24` одной записью в `nftables` set (`flags interval, timeout`).

**Why this priority**: Гарантирует, что злоумышленник не сможет «спрятать» реальный эксплойт за DDoS-флудом или перегрузить сервер флудом со спуфингом IP.

---

### User Story 5 - Optional eBPF / XDP Fast-Drop Acceleration (`aya-rs`) (Priority: P3)

На совместимых Linux-ядрах (`>= 5.15`) оператор может включить `--xdp` (pure-Rust eBPF через `aya`): списки `blocked_v4`/`blocked_v6` и `whitelist_v4`/`whitelist_v6` зеркалируются в eBPF `LPM_TRIE` / `HASH` maps, отбрасывая трафик заблокированных IP/CIDR на уровне драйвера сетевой карты (миллионы PPS при минимальном CPU).

---

### Edge Cases

- **Фрагментированные и битые пакеты:** усечённые заголовки IPv4/IPv6/TCP/UDP/TLS, некорректный `IHL`/`DataOffset`, рекурсивные IPv6 extension headers — парсер строго без `unsafe` bounds-паник (zero-panic guarantee, fuzz-tested).
- **Высокоскоростной легитимный VPN/HTTPS трафик:** BPF-фильтр в ядре исключает настроенные порты (например, рабочий порт OBWG) и Whitelist-подсети ещё до копирования в userspace.
- **Ложное срабатывание `/24` агрегации на корпоративный NAT/CGNAT:** порог авто-агрегации `/24` настраиваемый (по умолчанию выключен или высокий порог `>= 12` уникальных IP за 60s), никогда не применяется к IPv6 шире `/64` и всегда проверяет отсутствие пересечения с Whitelist / `trusted_ips`.
- **Права доступа:** для `AF_PACKET` достаточно Linux capability `CAP_NET_RAW` (и `CAP_NET_ADMIN` для `nftables`/XDP), без необходимости полного root там, где это не требуется.

---

## Статус реализации в v2.0.0 (Факт)

**Реализовано и работает в продакшене (`src/analyzer/sniffer.rs`, `src/analyzer/firewall.rs`, `src/analyzer/udp.rs`):**
- Пассивный захват **Linux `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`, `ifindex=0`)** на всех сетевых интерфейсах (`--sniff`, `--sniff-autoban` TTL `24h`).
- Безопасный парсер Ethernet II (+ 802.1Q VLAN) и raw L3 IPv4/IPv6 (TUN-интерфейсы), строгое разделение HTTP-заголовков и тела после `\r\n\r\n`.
- Детектирование TCP-сканирований: `tcp_xmas_scan`, `tcp_null_scan`, `tcp_syn_fin_scan`, `tcp_port_scan` (`12` уникальных портов за `10s`).
- Детектирование высокодостоверных UDP-сканеров: `dpi_active_probe`, `sip_scanner`, `http_udp_scanner`, `quic_scanner_probe` (включая RFC 9000 повторяющиеся GREASE-версии `0x0a0a0a0a`…`0xbabababa`…`0xfafafafa`, `0x1a2a3a4a`, маркеры `quicscan` и известные сканерские версии на `:443`).
- Прогон открытого HTTP-трафика через скомпилированный `CompiledSignatureDb` (`9 535` правил) + авто-бан высокодостоверных сигнатур (`is_high_confidence_audit_exploit`).
- Пометка пакетов от уже заблокированных IP как **`dropped_by_nft`** (т.к. `AF_PACKET` видит кадр до `nftables input hook priority -10`) без повторной перезаписи TTL и с агрегацией в часовой Telegram-дайджест.
- Пакетный `nftables` (`inet attack_analyzer`, `priority -10`) с **`counter drop`** на `@blocked_v4` и `@blocked_v6`, опросом счётчиков раз в `5s` (`parse_nft_drop_counters()`), автоматической очисткой перекрывающихся одиночных IP перед вставкой CIDR, per-line retry и fallback на `iptables`/`ip6tables`.
- Автономный UDP-сенсор (`--udp 0.0.0.0:51821`) с анти-амплификационной мимикрией (`quic_h3`, `dns_refused`, `sip_404`, `silent`).

**Дополнительно реализовано (Pure Rust, без новых зависимостей):**
- **TLS `ClientHello` фингерпринтинг (`src/analyzer/tls_fp.rs`):** извлечение `SNI`, `ALPN`, `tls_version`, `JA3` (RFC 1321 MD5 с фильтрацией GREASE) и `JA4` (`SHA-256` через `ring`), встроенная база сканерских JA3 и определение bare-IP TLS зондов.
- **L7-декодеры (`src/analyzer/l7_proto.rs`):** TCP (`SSH` баннеры сканеров, `Redis` `SLAVEOF`/`REPLICAOF`/`CONFIG SET`/`MODULE LOAD`/`FLUSHALL`/`EVAL`, `Docker API`, `SMBv1`, `RDP`), UDP (`NTP monlist`, `SNMP public/private`, `SSDP M-SEARCH`, `Memcached`, `DNS ANY`).
- **Smokescreen DDoS Defense (`src/analyzer/smokescreen.rs`):** фиксированный **Count-Min Sketch** (`4 × 8192 × u32` = **128 КБ**, 0 аллокаций), авто-режим `UNDER_ATTACK` (`--under-attack-pps`), `FloodWaveSummary`, тегирование L7-инцидентов флагом `[SMOKESCREEN_SUSPECT]`, опциональная безопасная `/24` авто-агрегация (`--auto-agg-24-threshold`) и **живая телеметрия `under_attack` / `current_pps` / `peak_pps` в `SnifferStats` и `heartbeat` агентов** (с глобальным баннером `UNDER_ATTACK` и бейджем `DDoS` в Web UI).
- **NetFlow v5 / NetFlow v9 / IPFIX (RFC 7011) коллектор (`src/analyzer/netflow.rs`):** `--netflow-addr` / `--ipfix-addr`, кеширование шаблонов `(exporter, domain_id, template_id)`, извлечение `src_as` и Enterprise IE `src_country`, подсчёт стран / top talkers и детектор port-scan по потокам.
- **Активные TCP/UDP порты-приманки (`src/analyzer/decoy.rs`):** `--decoy-tcp` / `--decoy-udp` с лимитом соединений (`Semaphore`), таймаутом 3s, баннерами сервисов, записью `payload_hex` и мгновенным баном (с учётом Whitelist и `Learning Mode`).
- **API и CLI:** привязка к конкретному интерфейсу (`--iface`), эндпоинт `GET /api/v1/sensor/status`, тесты в [`tests/sensor_004_tests.rs`](../../tests/sensor_004_tests.rs) (включая zero-panic фаззинг 100 000 случайных бинарных пакетов).

**Остаётся опциональным / вне офлайн-сборки:**
- `TPACKET_V3` ring buffer и kernel BPF `--bpf-exclude-ports`;
- eBPF/XDP ускорение (`aya-rs`, feature `--features xdp`);
- локальный `GeoLite2-Country.mmdb` (`maxminddb`);
- FreeBSD `/dev/bpf` + `pfctl`/`ipfw` и CentOS 6 `ipset` (см. [`docs/legacy-os-compatibility-plan.md`](../../docs/legacy-os-compatibility-plan.md)).

---

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Сенсор MUST реализовывать пассивный захват пакетов на Linux через `AF_PACKET` (`TPACKET_V3` ring buffer) без зависимости от `libpcap`/CGO, с поддержкой настройки интерфейса (`--iface`), `snaplen` и kernel BPF-фильтра (`--bpf-exclude-ports`).
- **FR-002**: Пакетный парсер MUST безопасно (без паник на произвольном бинарном вводе) разбирать Ethernet, VLAN (802.1Q), IPv4, IPv6, TCP и UDP.
- **FR-003**: L4-детектор MUST обнаруживать `SYN`, `FIN`, `NULL`, `XMAS`, `ACK` сканирования, вертикальный/горизонтальный перебор TCP и UDP портов (N уникальных портов за окно T) и аномалии SYN/UDP flood.
- **FR-004**: L7-декодеры MUST извлекать `TLS ClientHello` (`SNI`, `ALPN`, `JA3`, `JA4`), баннеры/команды SSH, Redis, Docker API, SMB, RDP, HTTP (plaintext), DNS, SIP, SNMP, NTP, QUIC и передавать структурированный контекст в `CompiledSignatureDb` (`002-exploit-signature-db`).
- **FR-005**: Сенсор MUST поддерживать опциональные активные TCP и UDP порты-приманки (`--decoy-tcp`, `--decoy-udp`) с жёстким лимитом активных соединений и таймаутами чтения.
- **FR-006**: Движок защиты от Smokescreen DDoS MUST использовать фиксированный по памяти **Count-Min Sketch** для L4-флуда, автоматически включать режим `UNDER_ATTACK`, сворачивать шум в `flood_summary` и помечать нетипичные/CVE-события флагом `smokescreen_suspect = true`.
- **FR-007**: Движок MUST поддерживать опциональную авто-агрегацию атакующих `/24` подсетей с обязательной проверкой отсутствия пересечения с Whitelist и `trusted_ips`.
- **FR-008**: Опциональный модуль `aya` eBPF/XDP (`--xdp`) MUST собираться за Cargo feature flag (`--features xdp`) и синхронизировать те же `IpSet` списки, что и `nftables`.
- **FR-009**: Сенсор MUST включать встроенный **NetFlow v5 / NetFlow v9 / IPFIX (RFC 7011) коллектор** (`--netflow-addr 0.0.0.0:2055`, `--ipfix-addr 0.0.0.0:4739`) для приёма потоков от маршрутизаторов (MikroTik/Cisco/Juniper), `obwg` NetFlow-экспортёра и внешних NetFlow-агентов с извлечением `src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`, `tcp_flags`, `packets`, `bytes`, `src_as`, `src_country` (из IPFIX Enterprise IE при наличии, либо через локальный mmap MaxMind MMDB `GeoLite2-Country.mmdb` за ~0.08 µs) и подачей в L4-детектор сканирования/флуда и мировую карту угроз.

### Key Entities

- **`PacketMeta`**: Разобранный заголовок пакета (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`, `tcp_flags`, `payload_len`, `payload_slice`).
- **`TlsClientHelloMeta`**: Извлечённые метаданные TLS (`sni`, `alpn[]`, `ja3_hash`, `ja4_fingerprint`, `tls_version`).
- **`FloodWaveSummary`**: Агрегированная карточка DDoS-волны (`started_at`, `last_seen`, `approx_pps`, `unique_ips_est`, `top_ports[]`, `mitigated_count`).
- **`CountMinSketch`**: Вероятностная структура фиксированного размера (~256 КБ) для подсчёта частот IP под спуфинг-флудом без аллокаций.

---

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Пассивный `AF_PACKET` сенсор выдерживает **≥ 200 000 pps** на 1–2 ядрах CPU без роста потребления RAM и с **0 мс задержки** для легитимного трафика.
- **SC-002**: 0 паник при фаззинге парсера на 1 000 000 случайных/искажённых бинарных пакетов.
- **SC-003**: В нагрузочном тесте Smokescreen DDoS (50 000 флуд-пакетов/сек + 1 точечный эксплойт/TLS JA3) эксплойт обнаруживается в **100% прогонов**, получает флаг `smokescreen_suspect = true` и не теряется в логах/алертах.
- **SC-004**: Подключение внешнего IP к любому TCP/UDP decoy-порту приводит к бану за **< 10 мс** при 0% ложных срабатываний.

---

## Assumptions

- Полный `AF_PACKET` и `XDP` режимы работают на Linux; на macOS/Windows сенсор компилируется через платформенные заглушки, позволяя полностью тестировать парсеры, L4/L7 декодеры, Count-Min Sketch и Smokescreen-корреляцию локально на macOS.
- При работе в режиме `agent` (`003-agent-server-cluster`) сенсор отправляет агрегированные DDoS-волны и критические инциденты на Центральный сервер и получает глобальные IP/CIDR дельты.
