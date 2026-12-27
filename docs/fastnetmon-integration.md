# Интеграция с FastNetMon (100–400 Гбит/с)

OBWG Attack Analyzer подключается к **FastNetMon Community** и **FastNetMon Advanced** через control plane: сам 100–400 Гбит/с трафик в userspace анализатора не направляется.

## Схема работы

```text
[100–400 Gbps Transit / Peering]
        │  sFlow / IPFIX (семплинг 1:1000 – 1:4096)
        ▼
  ┌───────────┐   BGP RTBH / FlowSpec   ┌──────────────────┐
  │ FastNetMon│ ──────────────────────► │ Маршрутизаторы   │
  └─────┬─────┘                         └──────────────────┘
        │  HTTP POST webhook (ban / unban / attack_details, таймаут 2 с)
        ▼
  ┌─────────────────────────┐
  │ Attack Analyzer (центр) │  signal_only (по умолчанию) или sync_bans
  └────────────┬────────────┘
               ▼
     Edge-агенты (Nginx :443 mirror, SSH/SFTP, VoIP, почта, БД)
```

## 1. Скрипт на сервере FastNetMon

Скрипт написан на POSIX `sh` без Python:

```sh
install -m 0755 deploy/fastnetmon/notify_attack_analyzer.sh /usr/local/bin/notify_attack_analyzer.sh
cat > /etc/attack-analyzer-fnm.env <<'EOF'
ATTACK_ANALYZER_FNM_URL=http://10.0.0.1:777/api/v1/integrations/fastnetmon/webhook
ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN=<FNM_WEBHOOK_TOKEN>
EOF
chmod 0600 /etc/attack-analyzer-fnm.env
```

В `/etc/fastnetmon.conf`:

```ini
notify_script_path = /usr/local/bin/notify_attack_analyzer.sh
notify_script_pass_details = no
```

Таймауты скрипта (`--connect-timeout 1 --max-time 2`) и `|| true` не дают ему задерживать работу FastNetMon при недоступности анализатора.

## 2. Настройка в Attack Analyzer

Переменные окружения (шаблон в [`.env.example`](../.env.example)):

```env
ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN=<FNM_WEBHOOK_TOKEN>
ATTACK_ANALYZER_FNM_API_PASS=
```

Режим и префиксы задаются через `PUT /api/v1/integrations/fastnetmon/settings` или во вкладке **Cluster & Agents**:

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

- `signal_only` (по умолчанию) — включает флаг `under_attack`, сохраняет `pps`/`gbps`/`attack_type` и не забивает `nftables` на небольших серверах.
- `sync_bans` — добавляет баны с префиксом `fastnetmon:` (TTL `ban_ttl_secs`, лимит `max_bans_per_min`) и рассылает их агентам. `unban` снимает только записи с префиксом `fastnetmon:`.
- Для FastNetMon Advanced есть ручные вызовы `POST /api/v1/integrations/fastnetmon/blackhole` (`{"ip":"198.51.100.55"}`) и `DELETE /api/v1/integrations/fastnetmon/blackhole/198.51.100.55` с ограничением `adv_max_active_blackholes`.

## 3. Ограничения и защита от ошибок

- Адреса из `ATTACK_ANALYZER_WHITELIST`, RFC1918, `trusted_ips` и IP агентов не банятся и не отправляются в blackhole.
- При включённом `Learning Mode` события пишутся как `learning_audit` без блокировок.
- Не отправляйте сырой 100–400 Гбит/с транзит на `AF_PACKET` или встроенный NetFlow-коллектор (`:2055/:4739`).

## 4. Доставка через агентов

Если сервер FastNetMon не имеет прямого доступа к центру, направьте `ATTACK_ANALYZER_FNM_URL` на локального агента (`http://127.0.0.1:9095/api/v1/integrations/fastnetmon/webhook`). Агент сразу выставит локальный `under_attack` и за 2 секунды перешлёт событие в центр (`POST /api/v1/cluster/fastnetmon/relay`, под `agent_token`).

## 5. Отображение в веб-интерфейсе

- При сигнале от FastNetMon или локальном превышении `under_attack_pps` наверху появляется баннер `UNDER_ATTACK`.
- На карточке агента показываются `current_pps`, `peak_pps`, график PPS, бейдж `DDoS` и расшифровка волны (порты, топ источников, события и баны).
- В карточке **DDoS / FastNetMon (100–400 Gbps)** отображаются счётчики (`Events`, `Bans`, `Unbans`, `Skip prefix`, `Skip WL`, `Rate limit`) и быстрое переключение режима.
