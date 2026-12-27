# Протоколы, API и форматы данных

---

## 1. Аутентификация

- **Административный доступ (`/api/v1/*`, кроме `/api/v1/health` и `/api/v1/cluster/*`):**
  - Заголовок `Authorization: Bearer <ATTACK_ANALYZER_TOKEN>` (для `EventSource` SSE также поддерживается `?token=<token>`).
  - Сравнение через `subtle::ConstantTimeEq`.
  - Если ни `--token`, ни `--no-auth` не заданы, генерируется эфемерный 24-байтовый hex-токен.
- **Межкластерный доступ (`/api/v1/cluster/heartbeat`, `/reports`, `/bans/delta`):**
  - Заголовок `Authorization: Bearer <ATTACK_ANALYZER_AGENT_TOKEN>`.
  - При отзыве агента (`revoked = true`) `/api/v1/cluster/reports` возвращает `403 Forbidden`.
- **Nginx mirror (`ANY /api/v1/inspect`):**
  - Доступен локально с loopback/LAN (или с Bearer-токеном для удалённого прокси).
- **Anti-spoofing клиентского IP:** `X-Real-IP` и `X-Forwarded-For` доверяются **только** если прямой TCP-пир находится в loopback/частной сети.

---

## 2. Полная таблица HTTP / REST / SSE эндпоинтов

| Метод | Путь | Авторизация | Назначение |
|---|---|---|---|
| `GET` | `/` , `/index.html` | Публичный | Встроенный веб-интерфейс |
| `GET` | `/api/v1/health` | Публичный | Liveness-проверка и `uptime` |
| `GET` | `/api/v1/status` | Admin Bearer | Сводка режима, адресов сенсоров, `firewall_enabled`, статистика |
| `GET` | `/api/v1/honeypot` | Admin Bearer | Полный снимок: `config`, `blocked_ips`, `events`, `critical_incidents`, `cluster`, `sigdb_stats`, `whitelist_cidrs`, `trusted_ips`, `web_traps`, `telegram_api_base`, `telegram_bot_configured`, `telegram_policy`, `telegram_digest_pending`, `telegram_digest_buckets`, `telegram_digest_last_flush` |
| `PUT` | `/api/v1/honeypot/config` | Admin Bearer | Обновление конфига (`block_duration_seconds`: `0` = навсегда, иначе `>= 60`), `whitelist_cidrs`, `trusted_ips`, `telegram_bot_token`, `admin_chat_id`, `telegram_api_base`, `telegram_policy` (необязательно — при отсутствии текущая политика сохраняется) |
| `POST` | `/api/v1/honeypot/block` | Admin Bearer | Бан одного IP или CIDR: `{"ip","reason","duration_seconds"}` (`0` = навсегда) |
| `POST` | `/api/v1/honeypot/block-batch` | Admin Bearer | Пакетный бан: `{"targets":[...],"reason","duration_seconds"}` |
| `DELETE` | `/api/v1/honeypot/unblock/{ip}` | Admin Bearer | Разблокировка IP или URL-encoded CIDR (`%2F`) + дельта `remove` агентам |
| `POST` | `/api/v1/honeypot/clear` | Admin Bearer | Очистка `events`, `critical_incidents` и `strikes` |
| `POST` | `/api/v1/honeypot/simulate` | Admin Bearer | 8 сценариев: `dpi_probe`, `quic_probe`, `web_env_trap`, `web_3xui_trap`, `react2shell_rsc`, `log4shell_jndi`, `php2shell_probe`, `honeytoken_login` |
| `POST` | `/api/v1/ingest/event` | Admin Bearer | Ингестия внешних событий (SIEM / сервисы / скрипты) |
| `POST` | `/api/v1/auth/check` | Admin Bearer | Проверка логина на Canary Honeytoken и учёт брутфорса (порог `>= 5`) |
| `POST` | `/api/v1/telegram/test` | Admin Bearer | Тестовое уведомление через `send_telegram_with_relay` (`api_base`, `bot_token`, `chat_id` → `{ok, sent, via, api_base, chat_id}`) |
| `POST` | `/api/v1/telegram/digest/flush` | Admin Bearer | Принудительная отправка накопленного дайджеста (`{ok, sent, events, buckets, via, error}`) |
| `GET` | `/api/v1/stream` | Admin Bearer / `?token=` | SSE real-time (`event: snapshot`, `event: update`, keepalive `: ping` раз в 25s) |
| `GET` | `/api/v1/sigdb/stats` | Admin Bearer | Профиль и статистика скомпилированного `sigdb` |
| `GET` | `/api/v1/sigdb/rules` | Admin Bearer | Поиск правил: `?q=&source=&limit=1..1000` (по умолчанию `250`) |
| `POST` | `/api/v1/sigdb/test` | Admin Bearer | Живой SIMD-тест сырого HTTP-запроса: `{"raw":"GET /..."}` → `matched`, `sig_id`, `stage`, `latency_us` |
| `GET` | `/api/v1/sigdb/bundle` | Admin Bearer | Метаданные активного бандла (версия, `encoding`, `sha256`, `ed25519_sig`, `quarantined_count`, canary, rollback) |
| `GET`/`PUT` | `/api/v1/sigdb/feeds` | Admin Bearer | Список и настройка 8 источников фидов (`feeds.json`) |
| `GET`/`PUT` | `/api/v1/sigdb/overrides` | Admin Bearer | Локальные переопределения правил (`overrides.json`, например `SIG-NUC-CVE-2025-8110` → `audit`) |
| `POST` | `/api/v1/sigdb/reload` | Admin Bearer | Проверка `SHA-256`/`Ed25519` и горячая перезагрузка бандла в RAM |
| `POST` | `/api/v1/sigdb/rollback` | Admin Bearer | Мгновенный откат на `bundle.prev.json` |
| `POST` | `/api/v1/sigdb/promote` | Admin Bearer | Продвижение canary-бандла на весь кластер |
| `POST` | `/api/v1/sigdb/update` | Admin Bearer | Запуск ручного обновления фидов и пересборки бандла |
| `GET` | `/api/v1/learning/status` | Admin Bearer | Статус `Learning Mode`, счётчики `allow_paths`/`clean_corpus`/`log_watches` и статистика попаданий |
| `POST` | `/api/v1/learning/mode` | Admin Bearer | Включить (`duration_hours: 1..=720`) или выключить `Learning Mode` |
| `GET`/`PUT` | `/api/v1/learning/allow-paths` | Admin Bearer | Просмотр и сохранение `allow_paths.json` с горячей перезагрузкой |
| `GET` | `/api/v1/learning/clean-corpus` | Admin Bearer | Просмотр пользовательских чистых запросов `clean_corpus.json` |
| `POST` | `/api/v1/learning/not-an-attack` | Admin Bearer | Разбан + `allow_paths.json` + `clean_corpus.json` + `overrides.json` (`disabled`/`audit`) |
| `POST` | `/api/v1/learning/confirm-attack` | Admin Bearer | Бан + кластерная дельта + эскалация правила в `instant_ban` |
| `POST` | `/api/v1/learning/calibrate` | Admin Bearer | Dry-run сканирование лога (`nginx`, `sshd_sftp`, `custom`) без банов |
| `GET`/`PUT` | `/api/v1/learning/log-watches` | Admin Bearer | Просмотр и сохранение `log_watches.json` |
| `ANY` | `/api/v1/inspect` | Loopback/LAN или Bearer | Fail-open Nginx `:443` mirror инспекция (учитывает `allow_paths.json`) → всегда **`204 No Content`** |
| `GET` | `/api/v1/feeds/log-summary` | Admin Bearer | Сводка локального `bot-net.ipset.txt` (если файл загружен) |
| `POST` | `/api/v1/feeds/import-top` | Admin Bearer | Пакетный бан топ `/24` и критических IP из загруженного лог-фида (TTL `72h`) |
| `POST` | `/api/v1/feeds/apply-threat-intel` | Admin Bearer | Применение IP/CIDR threat intel (Feodo Tracker / Spamhaus DROP) в активный бан-лист |
| `POST` | `/api/v1/cluster/heartbeat` | Agent Bearer | Регистрация/heartbeat агента, счётчики `nft_drop_packets`/`bytes`/`local_blocked_drops`, `bundle_version`, авто-обновление `remote_ip` |
| `POST` | `/api/v1/cluster/reports` | Agent Bearer | Приём событий и локальных банов от агента + Anti-Poisoning + публикация `ban_seq` |
| `GET` | `/api/v1/cluster/bans/delta` | Agent Bearer | Инкрементальный пул дельт `?since_seq=N` (или `full_sync: true`) |
| `GET` | `/api/v1/cluster/bundle/manifest` | Agent Bearer | Подписанный манифест активного бандла (с учётом canary) |
| `GET` | `/api/v1/cluster/bundle/download` | Agent Bearer | Скачивание бандла (`zstd`/`gzip`/`raw`) |
| `POST` | `/api/v1/cluster/telegram/relay` | Agent Bearer | Релей Telegram Bot API через зарубежную ноду (`{api_base, bot_token, chat_id, text, caption, photo_b64}`) |
| `GET` | `/api/v1/cluster/agents` | Admin Bearer | Реестр агентов (`online` TTL `30s`, `offline`, `revoked`, `wave`, `pps_history`) |
| `POST` | `/api/v1/cluster/agents/{id}/send-chart` | Admin Bearer | Генерация и отправка PNG-графика PPS узла в Telegram (`{ok, agent_id, via, bytes}`) |
| `DELETE` | `/api/v1/cluster/agents/{id}` | Admin Bearer | Отзыв токена агента |

---

## 3. Протокол кластера (Agent ↔ Central Server)

### 3.1. `POST /api/v1/cluster/heartbeat`
Запрос агента:
```json
{
  "agent_id": "edge-01",
  "region": "FI",
  "version": "2.0.0",
  "bundle_version": "v2026.12.23-bundle(9404+)",
  "local_bans": 912,
  "active_sigs": 9404,
  "under_attack": false,
  "current_pps": 145,
  "peak_pps": 0,
  "wave": {
    "under_attack": false,
    "peak_at": null,
    "current_pps": 145,
    "peak_pps": 0,
    "total_wave_packets": 0,
    "heavy_hitters_seen": 0,
    "smokescreen_events": 0,
    "wave_bans": 0,
    "top_ports": [],
    "top_proto_ports": [],
    "top_sources": []
  }
}
```
Ответ сервера:
```json
{
  "ok": true,
  "agent_id": "edge-01",
  "remote_ip": "10.0.0.14",
  "latest_ban_seq": 918,
  "bundle_version": "v2026.12.23-bundle(9404+)"
}
```

### 3.2. `POST /api/v1/cluster/reports`
- Агент шлёт батч новых `events[]` и `bans[]` (`{target, reason, duration_seconds}`).
- Сервер для каждого бана проверяет **Anti-Poisoning**:
  - `parse_target(target)` валиден;
  - `!is_whitelisted_str(target)` и `!is_registered_agent_ip(target)`.
- Если существующий бан на сервере `permanent: true`, временная дельта (`dur > 0`) игнорируется и не даунгрейдит постоянный бан.
- Для каждого `ev` сервер вызывает `engine.record_event(ev, false)`. Если `recorded.action` содержит `"auto_blocked_ip"`, сервер **немедленно публикует `record_ban_delta("add", ...)`**, чтобы бан дошёл до `nftables` на всех агентах.

### 3.3. `GET /api/v1/cluster/bans/delta?since_seq=N`
```json
{
  "latest_seq": 918,
  "full_sync": false,
  "deltas": [
    {
      "seq": 918,
      "op": "add",
      "target": "198.51.100.200",
      "reason": "...",
      "duration_seconds": 0,
      "origin_agent_id": "server",
      "created_at": "2026-12-23T22:31:02Z"
    }
  ]
}
```
- `op`: `"add"` или `"remove"`.
- Окно журнала `MAX_DELTA_LOG = 10 000`; при отставании `since_seq + 1 < oldest` выставляется `full_sync: true`.

---

## 4. Протокол Nginx / Angie HTTPS (`:443`) mirror

Внутри `server { listen 443 ssl; ... }`:
```nginx
mirror /__aa_inspect;
mirror_request_body off;
location = /__aa_inspect {
    internal;
    proxy_pass http://127.0.0.1:9095/api/v1/inspect;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header Host $host;
    proxy_set_header User-Agent $http_user_agent;
    proxy_set_header Referer $http_referer;
    proxy_set_header Next-Action $http_next_action;
    proxy_set_header X-Middleware-Subrequest $http_x_middleware_subrequest;
    proxy_connect_timeout 50ms;
    proxy_read_timeout 100ms;
    error_page 500 502 503 504 =204 /__aa_ok;
}
location = /__aa_ok { internal; return 204; }
```
- Сервер читает максимум `64 KB` тела (если передано), нормализует URI/query/headers, прогоняет `CompiledSignatureDb` и всегда отвечает **`204 No Content`** (zero-latency fail-open).

---

## 5. L2 / L3 / L4 / UDP протоколы детекции

### 5.1. `AF_PACKET` (`src/analyzer/sniffer.rs`)
- Сокет: `socket(AF_PACKET, SOCK_RAW, ETH_P_ALL.to_be())`, `SO_RCVTIMEO = 250ms`, буфер `2048 B`.
- Разбор кадров: Ethernet II (`0x0800` IPv4, `0x86DD` IPv6, `0x8100`/`0x88A8` 802.1Q VLAN) и raw L3 TUN-кадры.
- **TCP-аномалии:**
  - `tcp_xmas_scan`: `FIN|PSH|URG`
  - `tcp_null_scan`: `flags == 0`
  - `tcp_syn_fin_scan`: `SYN|FIN`
  - `tcp_port_scan`: `>= 12` уникальных портов назначения за `10s` от одного IP (одни `SYN` без `ACK/RST/FIN`).
- **UDP-сканеры (высокодостоверные):**
  - Игнорируются легитимные ответные порты: `53`, `123`, `443`, `853`, `5353` (на `:443` проверяются только явно поддельные QUIC-версии `0xdeadbeef`, `0x0004fa00`, `0xfeedface`, `0xcafebabe`, `0xbadc0ded`).
  - Автобанятся категории: `dpi_active_probe`, `quic_scanner_probe`, `sip_scanner`, `http_udp_scanner`.
- **Plaintext HTTP:** строго разделяет заголовки и тело на `\r\n\r\n`, проверяется через `sigdb`.
- **Статусы событий:** `dropped_by_nft` (IP уже забанен), `auto_banned_24h` (новый локальный автобан), `audit_only` (внешнее правило без автобана), `passive_detect`.

### 5.2. Автономный UDP-сенсор и мимикрия (`src/analyzer/udp.rs`)
- Режимы `udp_mimic_mode`: `quic_h3` (RFC 9000 Version Negotiation), `dns_refused` (RFC 1035), `sip_404`, `silent`.
- **Анти-амплификация:** `reply.len() <= probe.len()`, троттлинг не чаще 1 ответа мимикрии раз в `2s` на один IP.

---

## 6. Протокол ядра `nftables` (`src/analyzer/firewall.rs`)

- Батч-очередь: канал `mpsc(4096)`, флаш каждые `50 мс` (до `512` операций за один вызов `nft -f -`).
- Структура таблицы:
  ```nft
  table inet attack_analyzer {
      set whitelist_v4 { type ipv4_addr; flags interval; auto-merge; }
      set whitelist_v6 { type ipv6_addr; flags interval; auto-merge; }
      set blocked_v4   { type ipv4_addr; flags interval, timeout; }
      set blocked_v6   { type ipv6_addr; flags interval, timeout; }
      chain input {
          type filter hook input priority -10; policy accept;
          ct state established,related accept
          ip saddr @whitelist_v4 accept
          ip6 saddr @whitelist_v6 accept
          ip saddr @blocked_v4 counter drop
          ip6 saddr @blocked_v6 counter drop
      }
  }
  ```
- **Операция бана:** `add element inet attack_analyzer blocked_v4 { <target> timeout <secs>s }` (при `secs == 0` — без `timeout`, постоянный бан).
- **Важное замечание по пересечению интервалов:** так как `blocked_v4` создан без `auto-merge` (для совместимости со старыми ядрами), при добавлении CIDR (`/23`, `/24`), пересекающегося с уже существующим одиночным IP внутри этого же набора, `nft` вернёт `interval overlaps with an existing one` — перед вставкой широкого CIDR нужно удалить перекрывающиеся одиночные IP.
- **Fallback при отсутствии `nft`:** цепочка `ATTACK_ANALYZER` в `iptables` / `ip6tables` (`RETURN` для Whitelist, `DROP` для банов).

---

## 7. Форматы файлов состояния и бандла

- **`state.json`** (`0600`, атомарная запись через `state.json.tmp` + `rename`):
  - `config` (`enabled`, `udp_mimic_mode`, `web_traps_enabled`, `tarpit_delay_ms`, `auto_block`, `block_threshold`, `block_duration_seconds`, `block_duration_minutes`, `telegram_alerts`, `honeytoken_logins`, `whitelist_cidrs`)
  - `blocked_ips[]` (`ip`, `reason`, `hits`, `blocked_at`, `expires_at`, `permanent`)
  - `trusted_ips[]`, `telegram_bot_token`, `telegram_chat_id`, `telegram_api_base`
  - `telegram_policy`: `{critical, high, medium, low, scanners, exploits, bruteforce, dropped_by_nft, digest_interval_minutes, ignore_already_blocked}` (`immediate` | `digest` | `off` | `inherit`, по умолчанию `digest_interval_minutes: 60`, `dropped_by_nft: "digest"`, `exploits: "immediate"`, `scanners: "digest"`)
- **`bundle.json` / `bundle.manifest.json` / `bundle.zst`** (`0600`, `9 535` правил с built-in, `zstd 346 KB`, `SHA-256` + `Ed25519` подпись): JSON-массив `SignatureRule` (`id`, `name`, `category`, `source`, `cve_ids`, `in_cisa_kev`, `severity`, `confidence`, `weight`, `mode`, `stack_profiles`, `uri_anchors`, `query_anchors`, `header_anchors`, `body_anchors`, `regex_verify`, `path_exclusions`, `status_code`, `content_type`, `decoy_body`).
- **`feeds.json` / `overrides.json`**: конфигурация 8 источников фидов и локальные переопределения режимов правил (вкл. `SIG-NUC-CVE-2025-8110` → `audit` и 14 отключённых общих односегментных правил `/version`, `/download/` и др.).
- **`allow_paths.json` / `clean_corpus.json` / `log_watches.json`** (`0600`): пользовательские исключения HTTP-путей (с anti-evasion защитой), локальный корпус для FP Safety Gate и список наблюдателей логов сервисов (`nginx`, `sshd_sftp`, `custom`).

---

## 8. Переменные окружения (`ATTACK_ANALYZER_*`)

`MODE`, `SERVER_URL`, `AGENT_ID`, `REGION`, `AGENT_TOKEN`, `HTTP`, `UDP`, `STATE`, `TOKEN`, `SNIFF`, `SNIFF_AUTOBAN`, `IFACE`, `UNDER_ATTACK_PPS`, `AUTO_AGG_24`, `DECOY_TCP`, `DECOY_UDP`, `NETFLOW_ADDR`, `IPFIX_ADDR`, `FIREWALL`, `FW_CHAIN`, `FW_TABLE`, `WHITELIST`, `TRUSTED_IPS`, `TG_TOKEN`, `TG_CHAT`, `TG_API_BASE`, `BUNDLE_SIGNING_KEY`, `BUNDLE_PUBKEY`, `FNM_WEBHOOK_TOKEN`, `FNM_API_PASS`.
(Полный шаблон см. в [`.env.example`](../.env.example), флаги — в `attack-analyzer --help`.)

---

## 9. Дополнительные эндпоинты (`003` / `004` / `006`)

| Метод | Путь | Авторизация | Назначение |
|---|---|---|---|
| `GET` | `/api/v1/sensor/status` | Admin Bearer | Статус `AF_PACKET`, NetFlow v5/v9/IPFIX, decoy-портов и FastNetMon |
| `POST` | `/api/v1/integrations/fastnetmon/webhook` | `FNM_WEBHOOK_TOKEN` (или Admin) | Приём `ban` / `unban` / `attack_details` (на агенте — с relay в центр) |
| `POST` | `/api/v1/cluster/fastnetmon/relay` | `agent_token` | Приём ретранслированных от агентов событий FastNetMon на центре |
| `GET` / `PUT` | `/api/v1/integrations/fastnetmon/settings` | Admin Bearer | Режим (`signal_only` / `sync_bans`), `protected_prefixes`, лимиты, Advanced API |
| `GET` | `/api/v1/integrations/fastnetmon/status` | Admin Bearer | Статус волны `under_attack`, счётчики, активные `blackholes` |
| `POST` | `/api/v1/integrations/fastnetmon/blackhole` | Admin Bearer | Исходящий `PUT /blackhole/{ip}` в FastNetMon Advanced |
| `DELETE` | `/api/v1/integrations/fastnetmon/blackhole/{ip}` | Admin Bearer | Исходящий `DELETE /blackhole/{ip}` в FastNetMon Advanced |
| `GET` / `PUT` | `/api/v1/cluster/settings` | Admin Bearer | Настройки связи с агентами (порт, таймаут, `agent_token`) |
| `POST` | `/api/v1/cluster/settings/generate-token` | Admin Bearer | Генерация 32-байтного hex-токена кластера |
| `POST` | `/api/v1/cluster/deploy-ssh` | Admin Bearer | Безопасный SSH-деплой агента на удалённую ноду (`ssh`/`scp`, без Python) |
