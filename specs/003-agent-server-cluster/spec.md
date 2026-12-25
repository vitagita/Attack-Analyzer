# Feature Specification: Agent + Central Server Cluster Architecture

**Feature Branch**: `003-agent-server-cluster`

**Created**: 2026-12-22

**Status**: Implemented (v2.0.0 — Pure Rust, Deployed in Production on 5-node OBWG Cluster)

**Input**: Поддержка распределённой архитектуры «Агент + Центральный сервер» в одном Rust-бинарнике (`--mode standalone | server | agent`) с принципом Local-First Autonomy (агенты работают полностью автономно при отказе Центра), коллективным обменом списками IP/CIDR-банов, раздачей подписанных бандлов сигнатур из `002-exploit-signature-db`, глобальной корреляцией low-and-slow атак и защитой от отравления (anti-poisoning).

---

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Single Binary in 3 Modes (`standalone`, `server`, `agent`) with Local-First Autonomy (Priority: P1)

Администратор разворачивает один и тот же компактный Rust-бинарник `attack-analyzer`:
- На управляющем узле с `--mode server` (Центральный сервер: мастер-БД сигнатур, импорт фидов, реестр агентов, глобальный бан-лист, Liquid Stealth UI, единый Telegram).
- На каждой боевой ноде (web, exit, ingress, app) с `--mode agent --server-url https://... --agent-id exit-nl-1 --agent-token ...` (лёгкий локальный анализатор с локальным `nftables` set и кэшем бандла сигнатур на диске).
- При потере связи с Центральным сервером агент продолжает анализировать трафик и блокировать атаки в локальном `nftables` на 100% скорости без задержек.

**Why this priority**: Гарантирует нулевой единый узел отказа (no SPOF) и позволяет масштабировать защиту с 1 сервера на весь кластер.

**Independent Test**: Запустить 1 `server` и 2 `agent` инстанса, остановить `server`, отправить атаку на `agent-1` — убедиться, что `agent-1` мгновенно заблокировал IP локально; снова запустить `server` — убедиться, что накопленные инциденты доставлены и синхронизированы.

**Acceptance Scenarios**:

1. **Given** `agent-1` подключён к `server`, **When** `server` становится недоступен, **Then** `agent-1` не замедляет обработку запросов, продолжает банить атакующих по локальному кэшу сигнатур и держит критические инциденты в ограниченном буфере до восстановления связи.
2. **Given** связь с `server` восстановлена, **When** агент переподключается, **Then** он отправляет буферизованные критические события и подтягивает актуальную дельту бан-листа (`since_seq`) и версию бандла сигнатур.

---

### User Story 2 - Collective Cluster Immunity (Delta IP/CIDR Ban Synchronization) (Priority: P1)

Когда `agent-1` фиксирует атаку и банит IP/CIDR локально, он асинхронно отправляет батч-отчёт на Центральный сервер. Центр валидирует цель против глобального Whitelist (включая `203.0.113.0/24` и IP всех зарегистрированных агентов), присваивает монотонный `ban_seq` и рассылает компактную дельту (через SSE push + периодический pull-fallback) всем остальным агентам — через 1–2 секунды IP/CIDR оказывается в `nftables` sets всего кластера.

**Why this priority**: Останавливает сканеров и ботнеты на всём периметре после первого же удара в любую ноду.

**Independent Test**: Зафиксировать `/.env` ловушку на `agent-1` с `198.51.100.55`; проверить, что в течение 2 секунд `agent-2` получил этот IP в свой `IpSet` и возвращает `403 Forbidden` без предварительного контакта с `agent-2`.

**Acceptance Scenarios**:

1. **Given** `agent-1` и `agent-2` подключены к `server`, **When** `agent-1` банит `198.51.100.55`, **Then** `server` распространяет запись с `ban_seq` на `agent-2`, и `agent-2` применяет бан в свой локальный `IpSet` и `nftables` set.
2. **Given** `agent-1` ошибочно или при компрометации пытается забанить IP, принадлежащий `agent-2` или `203.0.113.0/24`, **When** отчёт приходит на `server`, **Then** Центр отвергает запись (Anti-Poisoning) и логирует инцидент безопасности.

---

### User Story 3 - Centralized Signed Signature Bundle Distribution (Priority: P1)

Только Центральный сервер загружает внешние базы (**CISA KEV**, **Nuclei**, **OWASP CRS**, **ET Open**, **Threat IP Lists**), собирает и подписывает версионированный бандл (`manifest.json` + `sha256` + опционально `Ed25519`). Агенты периодически (или по SSE-сигналу `bundle_updated`) скачивают новый бандл с Центра, проверяют подпись/контрольную сумму, сохраняют атомарно на диск и выполняют hot-reload в RAM.

**Why this priority**: Боевым серверам не нужен прямой доступ к внешним репозиториям/фидам; обновления раскатываются централизованно и безопасно.

**Independent Test**: Опубликовать новую версию бандла (`v2026.12.22-02`) на `server` с новым кастомным правилом; убедиться, что `agent-1` автоматически скачал бандл, проверил `sha256`, обновил `bundle_version` в heartbeat и начал ловить новое правило без перезапуска.

---

### User Story 4 - Cluster-Wide Low-and-Slow Correlation & Unified Fleet Dashboard (Priority: P2)

Центральный сервер суммирует страйки от разных агентов: если один IP сделал по 1 скану на 4 разных сервера (ниже локального порога `3` на каждом), Центр фиксирует `4 >= 3` и выпускает глобальный бан на весь кластер. В Liquid Stealth UI появляется вкладка **«Агенты / Ноды»** (статус online/offline, версия бандла, локальные баны, PPS/события, политика распространения, кнопка отзыва токена агента).

---

### Edge Cases

- **Компрометация одного агента:** у каждого агента свой токен (`agent_id` + secret); администратор может мгновенно отозвать токен или перевести агента в политику `local_only` (его события видны, но баны не распространяются на кластер).
- **Перезапуск агента / долгое отсутствие в сети:** если `since_seq` агента устарел за пределы окна дельта-журнала Центра, Центр возвращает полный компактный снимок активных IP/CIDR (`full_sync: true`) с атомарной заменой на агенте.
- **Шторм телеметрии при DDoS на одной ноде:** агент агрегирует шумные L4-события локально перед отправкой батча (макс. 1 батч/сек + отдельный приоритетный канал для `critical` инцидентов), чтобы DDoS на одной ноде не положил Центральный сервер.
- **Авто-Whitelist нод кластера:** при регистрации и каждом heartbeat внешний/туннельный IP агента автоматически добавляется в глобальный `trusted_ips` Центра и рассылается всем агентам.

---

## Статус реализации в v2.0.0 (Факт)

**Реализовано и работает на боевом 5-узловом кластере (`src/cluster/mod.rs`):**
- Единый бинарник с `--mode standalone | server | agent` (`ATTACK_ANALYZER_MODE`).
- Центральный сервер: `10.0.0.1:777` (`firewall=false`, `state.json`, `bundle.json` `9 404` правил).
- Подключённые агенты (все `online`, `AF_PACKET` + `auto_ban 24h` + `nftables` `inet attack_analyzer`):
  - `edge-01` (`REGION_A`, `192.0.2.10` / `10.0.0.10`)
  - `edge-02` (`REGION_B`, `192.0.2.20` / `10.0.0.11`)
  - `edge-03` (`REGION_C`, `192.0.2.30` / `10.0.0.12`)
- Индивидуальная авторизация кластера по `ATTACK_ANALYZER_AGENT_TOKEN` (`subtle::ConstantTimeEq`), мгновенный отзыв агента (`DELETE /api/v1/cluster/agents/{id}`).
- Anti-Poisoning при приёме банов от агентов: отклонение встроенного Whitelist (loopback/RFC1918), настроенных `whitelist_cidrs`, `trusted_ips` и IP любых зарегистрированных агентов.
- Кольцевой журнал дельт (`MAX_DELTA_LOG = 10 000`), pull-синхронизация `GET /api/v1/cluster/bans/delta?since_seq=N` с поддержкой `full_sync`.
- Защита постоянных банов (`permanent: true`) и более длинных `expires_at` от перезаписи временными банами; автоматическая публикация `record_ban_delta` при серверном автобане по страйкам.
- **Фактические эндпоинты:** `POST /api/v1/cluster/heartbeat` (с пер-агентными `nft_drop_packets`, `nft_drop_bytes`, `local_blocked_drops`), `POST /api/v1/cluster/reports`, `GET /api/v1/cluster/bans/delta`, `GET /api/v1/cluster/bundle/manifest`, `GET /api/v1/cluster/bundle/download`, `POST /api/v1/cluster/telegram/relay`, `GET /api/v1/cluster/agents`, `DELETE /api/v1/cluster/agents/{id}`.
- Автоматическая раздача и hot-reload подписанных `Ed25519` + `zstd` бандлов на всех 5/5 агентах без перезапуска.
- Релей Telegram-алертов через онлайн не-RU ноды при сетевых блокировках в РФ.
- Офлайн-установщик для новых серверов (Debian 13 Trixie `x86_64`, Debian 10+, CentOS 7–9): [`dist/attack-analyzer-v2.0.0/README-INSTALL.md`](../../dist/attack-analyzer-v2.0.0/README-INSTALL.md); план по CentOS 6 / FreeBSD 8+: [`docs/legacy-os-compatibility-plan.md`](../../docs/legacy-os-compatibility-plan.md).

**Остаётся в плане (не реализовано):**
- SSE push-канал `/api/v1/cluster/stream` для агентов (сейчас pull delta);
- mTLS и раздельные per-agent секреты (сейчас общий `ATTACK_ANALYZER_AGENT_TOKEN` внутри OBWG-туннеля);
- кластерная дедупликация Telegram-алертов (локальная группировка и часовой дайджест уже реализованы).

---

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Бинарник MUST поддерживать флаг `--mode standalone | server | agent` (по умолчанию `standalone` для 100% обратной совместимости).
- **FR-002**: Протокол Агент ↔ Центр MUST работать поверх HTTPS/TLS с индивидуальной аутентификацией (`X-Agent-ID` + `Authorization: Bearer <agent_secret>`, с заделом под mTLS) и поддержкой мгновенного отзыва токена на сервере.
- **FR-003**: Центральный сервер MUST предоставлять кластерные эндпоинты:
  - `POST /api/v1/cluster/heartbeat` — статус агента, `bundle_version`, локальные счётчики, версия ПО;
  - `POST /api/v1/cluster/reports` — приём сжатых батчей событий, страйков и локальных банов от агента;
  - `GET /api/v1/cluster/bans/delta?since_seq=N` — инкрементальные дельты глобальных IP/CIDR банов и разбанов (или `full_sync`);
  - `GET /api/v1/cluster/stream` — SSE-поток push-уведомлений агентам (`ban_delta`, `unban_delta`, `whitelist_updated`, `bundle_updated`);
  - `GET /api/v1/cluster/bundle/manifest` и `GET /api/v1/cluster/bundle/download` — раздача подписанного бандла сигнатур;
  - `GET/POST/DELETE /api/v1/cluster/agents` — управление реестром агентов (админский Bearer).
- **FR-004**: Агент MUST сохранять локальный кэш глобальных банов и бандла сигнатур на диске и продолжать 100% автономную работу при недоступности Центра.
- **FR-005**: Центр MUST проверять все входящие от агентов баны против глобального Whitelist (встроенный loopback/RFC1918, настроенные `whitelist_cidrs`, `trusted_ips` и IP всех активных агентов) и поддерживать политики распространения per-agent: `propagate_all`, `propagate_critical`, `local_only`.
- **FR-006**: Центр MUST выполнять кросс-нодовую корреляцию страйков (суммирование по `source_ip` с разных агентов в скользящем окне `5m`) и выпускать глобальный бан при превышении кластерного порога.
- **FR-007**: Центр MUST дедуплицировать Telegram-алерты по кластеру (одна и та же атака/IP на 5 нодах не вызывает 5 одинаковых сообщений).

### Key Entities

- **`AgentRecord`**: Зарегистрированный агент (`agent_id`, `name`, `token_hash`, `policy`, `last_seen`, `remote_ip`, `bundle_version`, `status`, `stats`).
- **`ClusterBanDelta`**: Инкрементальная запись журнала банов (`seq`, `op: add|remove`, `target_ip_or_cidr`, `expires_at`, `permanent`, `reason`, `origin_agent_id`).
- **`AgentReportBatch`**: Пакет телеметрии от агента (`agent_id`, `sent_at`, `critical_events[]`, `aggregated_events[]`, `local_bans[]`, `strike_deltas[]`).

---

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Распространение критического бана от `agent-1` до `nftables` на `agent-2` занимает **< 2 секунд** (p95).
- **SC-002**: При полном отключении Центрального сервера агент обрабатывает трафик с **0% деградации задержки** и 100% сохранением локального бана.
- **SC-003**: Попытка скомпрометированного агента забанить IP другой ноды или `203.0.113.0/24` в 100% случаев блокируется Anti-Poisoning проверкой Центра.
- **SC-004**: 1 Центральный сервер стабильно обслуживает **50+ агентов** при потреблении < 100 МБ RAM.

---

## Assumptions

- Канал связи Агент ↔ Центр защищён TLS (Nginx/reverse-proxy с HTTPS или внутренняя зашифрованная VPN/OBWG-сеть).
- Формат бандлов сигнатур берётся напрямую из спецификации `002-exploit-signature-db`.
