# Интеграция с FastNetMon (100–400 Гбит/с)

OBWG Attack Analyzer работает с **FastNetMon Community** и **FastNetMon Advanced** строго через **control plane** (без зеркалирования 100–400 Гбит/с в userspace).

## Схема

```text
[100–400 Gbps Transit / Peering]
        │  sFlow / IPFIX (семплинг 1:1000 – 1:4096)
        ▼
  ┌───────────┐   BGP RTBH / FlowSpec   ┌──────────────────────┐
  │ FastNetMon│ ──────────────────────► │ Carrier Routers      │
  └─────┬─────┘                         └──────────────────────┘
        │  HTTP POST webhook (ban / unban / attack_details, --max-time 2)
        ▼
  ┌──────────────────────────┐
  │ Attack Analyzer (Center) │  signal_only (по умолчанию) или sync_bans
  └────────────┬─────────────┘
               ▼
     [Edge-агенты: Nginx :443 mirror, SSH/SFTP, VoIP, Mail, DB]
```

## 1. Установка скрипта на сервер FastNetMon (POSIX `sh`, без Python)

```sh
install -m 0755 deploy/fastnetmon/notify_attack_analyzer.sh /usr/local/bin/notify_attack_analyzer.sh
cat > /etc/attack-analyzer-fnm.env <<'EOF'
ATTACK_ANALYZER_FNM_URL=http://10.0.0.1:777/api/v1/integrations/fastnetmon/webhook
ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN=<CHANGE_ME_FNM_WEBHOOK_TOKEN>
EOF
chmod 0600 /etc/attack-analyzer-fnm.env
```

В `/etc/fastnetmon.conf`:

```ini
notify_script_path = /usr/local/bin/notify_attack_analyzer.sh
notify_script_pass_details = no
```

Скрипт использует `--connect-timeout 1 --max-time 2` и `|| true`, поэтому **никогда** не тормозит FastNetMon при недоступности анализатора.

## 2. Настройка в Attack Analyzer (`.env` / API)

Переменные окружения (см. [`.env.example`](../.env.example)):

```env
ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN=<CHANGE_ME_FNM_WEBHOOK_TOKEN>
ATTACK_ANALYZER_FNM_API_PASS=
```

Настройка режима и защищаемых префиксов через API (`PUT /api/v1/integrations/fastnetmon/settings`):

```json
{
  "enabled": true,
  "mode": "signal_only",
  "protected_prefixes": ["192.0.2.0/24", "198.51.100.10/32"],
  "under_attack_ttl_secs": 120,
  "ban_ttl_secs": 3600,
  "max_bans_per_min": 60,
  "adv_api_url": "https://fnm.example.com:10007",
  "adv_api_user": "admin",
  "adv_auto_blackhole": false,
  "adv_max_active_blackholes": 16
}
```

- **`signal_only`** (рекомендуется на 100–400 Гбит/с): включает флаг `under_attack`, сохраняет `pps`/`gbps`/`attack_type`, не переполняет `nftables` на небольших VPS.
- **`sync_bans`**: добавляет баны с префиксом `fastnetmon:` (TTL `ban_ttl_secs`, лимит `max_bans_per_min`), рассылает дельту всем агентам кластера. `unban` снимает **только** баны `fastnetmon:`.
- **FastNetMon Advanced outbound**: `POST /api/v1/integrations/fastnetmon/blackhole` (`{"ip":"198.51.100.55"}`) и `DELETE /api/v1/integrations/fastnetmon/blackhole/198.51.100.55` — с проверкой Whitelist, адресов агентов, `Learning Mode` и лимита `adv_max_active_blackholes`.

## 3. Предохранители

- Все IP из `ATTACK_ANALYZER_WHITELIST`, RFC1918, `trusted_ips` и адреса зарегистрированных агентов защищены от бана и blackhole.
- При активном `Learning Mode` события FastNetMon фиксируются как `learning_audit` без реальных блокировок и без отправки blackhole во внешний API.
- Не направляйте сырой 100–400 Гбит/с транзит на `AF_PACKET` или встроенный NetFlow-коллектор (`:2055/:4739`) — используйте их только на защищаемых edge-серверах или отфильтрованном потоке.

## 4. Доставка через агентов (Relay, если FastNetMon не видит центр напрямую)

Скрипт `notify_attack_analyzer.sh` можно направить на **локального агента** (`http://127.0.0.1:9095/api/v1/integrations/fastnetmon/webhook`):
- Агент сразу включает локальный `under_attack` (local-first).
- Агент неблокирующе (таймаут `2s`) пересылает событие с `origin_agent_id` на центральный сервер (`POST /api/v1/cluster/fastnetmon/relay`, под `agent_token`).
- Центральный сервер применяет `protected_prefixes`, `under_attack`, `sync_bans`, rate-limit и рассылает дельты `ban_seq` на весь кластер.

## 5. Мониторинг в Web UI

- При активной волне `FastNetMon` или локальном DDoS на любом агенте (`under_attack` / `current_pps` / `peak_pps` из `heartbeat`) вверху интерфейса автоматически появляется баннер **`⚠ UNDER_ATTACK`**.
- На карточке каждого агента во вкладке **Cluster & Agents** выводятся `current_pps`, `peak_pps` и бейдж `DDoS`.
- В той же вкладке расположена карточка **⚡ DDoS / FastNetMon (100–400 Gbps)** со счётчиками (`Events`, `Bans`, `Unbans`, `Skip prefix`, `Skip WL`, `Rate limit`), данными последней волны и быстрым переключением `signal_only` / `sync_bans`, `protected_prefixes` и `max_bans_per_min`.
