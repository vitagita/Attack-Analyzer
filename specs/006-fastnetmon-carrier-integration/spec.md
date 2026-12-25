# Feature Specification: FastNetMon Carrier Integration (100–400 Gbps)

**Feature Branch**: `006-fastnetmon-carrier-integration`

**Created**: 2026-12-25

**Status**: Implemented (v2.0.0 — Pure Rust, Zero Python)

**Input**: Безопасная интеграция с операторским **FastNetMon (Community & Advanced)** на магистральном трафике **100–400 Гбит/с**: строго control-plane вебхук (никакого зеркалирования 400 Гбит/с в userspace), режимы `signal_only` (по умолчанию) и `sync_bans` (с rate-limit и TTL), фильтр защищаемых префиксов `protected_prefixes`, строгая изоляция владения банами (`fastnetmon:`), учёт `Learning Mode` и опциональная обратная связь в **FastNetMon Advanced REST API** (`blackhole` / `unban` с жёстким лимитом активных записей).

---

## Архитектурный принцип (100–400 Гбит/с)

- **FastNetMon** (sFlow / IPFIX семплинг `1:1000`–`1:4096`) остаётся единственным владельцем data-plane L3/L4 защиты на магистрали и гасит объёмный флуд через **BGP RTBH / FlowSpec**.
- **OBWG Attack Analyzer** принимает **только события переходов** (`ban`, `unban`, `attack_details` — единицы HTTP-запросов/сек) и защищает конкретные edge-серверы на L4/L7 (`http_mirror :443`, TLS `JA3`/`JA4`, `log_watch`, `sigdb`).

---

## Режимы работы

1. **`signal_only` (по умолчанию для 100–400 Гбит/с):**
   - Принимает `attack_details` / `ban`, переводит `under_attack = true` на `under_attack_ttl_secs` (по умолчанию `120s`, диапазон `15..=900`), сохраняет `pps` / `gbps` / `attack_type` в `status_json()`.
   - **Не записывает** тысячи DDoS IP в `nftables` на небольших VPS.
2. **`sync_bans` (ограниченная синхронизация банов):**
   - Проверяет `protected_prefixes`, **Whitelist / RFC1918 / `trusted_ips` / адреса агентов**, `Learning Mode` и скользящий лимит **`max_bans_per_min`** (`1..=1000`, по умолчанию `60`).
   - Ставит бан с причиной `fastnetmon:<attack_type>` и TTL `ban_ttl_secs` (`60..=86400`, по умолчанию `3600s`), рассылает дельту `ban_seq` всем агентам кластера.
   - Команда `unban` снимает **только** баны с префиксом `fastnetmon:` (ручные/CVE/L7 баны не затрагиваются).
3. **Обратная связь в FastNetMon Advanced (опционально):**
   - `PUT /blackhole/{ip}` и `DELETE /blackhole/{ip}` с Basic Auth (`adv_api_url`, `adv_api_user`, `ATTACK_ANALYZER_FNM_API_PASS`), жёстким лимитом `adv_max_active_blackholes` (`1..=256`, по умолчанию `16`), защитой Whitelist / агентов и подавлением в `Learning Mode`.

---

## REST API

| Метод | Путь | Авторизация | Назначение |
|---|---|---|---|
| `POST` | `/api/v1/integrations/fastnetmon/webhook` | `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN` (или admin) | Приём `ban` / `unban` / `attack_details` (на агенте также включает локальный `under_attack` и неблокирующе пересылает в центр) |
| `POST` | `/api/v1/cluster/fastnetmon/relay` | `agent_token` | Приём пересланных от агентов событий FastNetMon на центральном сервере (с проверкой `revoked` и `origin_agent_id`) |
| `GET` / `PUT` | `/api/v1/integrations/fastnetmon/settings` | Admin Bearer | Настройки (`mode`, `protected_prefixes`, лимиты, Advanced API) |
| `GET` | `/api/v1/integrations/fastnetmon/status` | Admin Bearer | Статус волны `under_attack`, счётчики, активные `blackholes` |
| `POST` | `/api/v1/integrations/fastnetmon/blackhole` | Admin Bearer | Ручной/тестовый `PUT /blackhole/{ip}` в FastNetMon Advanced |
| `DELETE` | `/api/v1/integrations/fastnetmon/blackhole/{ip}` | Admin Bearer | Снятие `blackhole` в FastNetMon Advanced |

**Файлы:** [`src/server/fastnetmon.rs`](../../src/server/fastnetmon.rs), [`deploy/fastnetmon/notify_attack_analyzer.sh`](../../deploy/fastnetmon/notify_attack_analyzer.sh), [`deploy/fastnetmon/fastnetmon.conf.example`](../../deploy/fastnetmon/fastnetmon.conf.example), [`tests/fastnetmon_tests.rs`](../../tests/fastnetmon_tests.rs), [`web/index.html`](../../web/index.html) (глобальный баннер `UNDER_ATTACK` + карточка **DDoS / FastNetMon** и быстрая настройка во вкладке **Cluster & Agents**).
