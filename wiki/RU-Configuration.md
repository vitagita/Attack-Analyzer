# Конфигурация

**Языки / Languages:** [English](Configuration) · **Русский** · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · [한국어](KO-Configuration)

Конфигурация задаётся параметрами CLI и переменными окружения `ATTACK_ANALYZER_*`. Значения CLI и переменные окружения разбираются с помощью `clap`; постоянное состояние хранится отдельно в `state.json`.

Используйте `.env.example` как шаблон конфигурации без секретов:

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

Не коммитьте заполненный файл в репозиторий.

## Основные параметры

| Параметр | Назначение |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`, `server` или `agent` |
| `ATTACK_ANALYZER_HTTP` | Адрес прослушивания REST, SSE, UI и ловушки |
| `ATTACK_ANALYZER_STATE` | Путь к атомарному файлу состояния |
| `ATTACK_ANALYZER_TOKEN` | Административный Bearer-токен |
| `ATTACK_ANALYZER_AGENT_TOKEN` | Bearer-токен кластерного агента |
| `ATTACK_ANALYZER_SERVER_URL` | URL центрального сервера для режима агента |
| `ATTACK_ANALYZER_AGENT_ID` | Уникальный идентификатор периферийного узла |
| `ATTACK_ANALYZER_REGION` | Необязательная метка региона узла |

## Сенсор и межсетевой экран

| Параметр | Назначение |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | Включить пассивный захват трафика `AF_PACKET` |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | Блокировать подтверждённых сканеров на 24 часа |
| `ATTACK_ANALYZER_IFACE` | Имя интерфейса; пустое значение или `all` включает прослушивание всех интерфейсов |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | Порог PPS, включающий `UNDER_ATTACK` и отправку PNG-графиков (по умолчанию `5000`) |
| `ATTACK_ANALYZER_AUTO_AGG_24` | Число уникальных IPv4-источников атаки за 60 с для блокировки `/24` (`0` отключает) |
| `ATTACK_ANALYZER_DECOY_TCP` | Активные TCP-порты-приманки через запятую |
| `ATTACK_ANALYZER_DECOY_UDP` | Активные UDP-порты-приманки через запятую |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | UDP-адрес приёма NetFlow v5/v9 (например, `0.0.0.0:2055`) |
| `ATTACK_ANALYZER_IPFIX_ADDR` | UDP-адрес приёма IPFIX (например, `0.0.0.0:4739`) |
| `ATTACK_ANALYZER_FIREWALL` | Синхронизировать наборы блокировок с `nftables` или `iptables` |
| `ATTACK_ANALYZER_FW_TABLE` | Имя таблицы nftables |
| `ATTACK_ANALYZER_FW_CHAIN` | Имя резервной цепочки iptables |
| `ATTACK_ANALYZER_UDP` | Необязательный адрес автономного сенсора UDP-зондов |

## Сетевая защита

`ATTACK_ANALYZER_WHITELIST` принимает список IP и CIDR через запятую. Диапазоны loopback и частных сетей защищены всегда. `ATTACK_ANALYZER_TRUSTED_IPS` помечает инфраструктуру, которая считается доверенной при приёме событий и применении правил пересылаемых IP-адресов.

Никогда не добавляйте CIDR, пересекающийся с защищённым диапазоном или адресом зарегистрированного кластерного агента. CIDR-блокировки, пересекающиеся с белым списком, отклоняются.

## Пакеты сигнатур

| Параметр | Назначение |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | Каталог загруженных фидов и кэша ETag |
| `ATTACK_ANALYZER_BUNDLE_DIR` | Хранилище активного пакета и резервной копии для отката |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | Приватный ключ Ed25519, используемый только на сервере |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | Публичный ключ Ed25519 для проверки пакетов |
| `ATTACK_ANALYZER_CANARY_AGENTS` | Список ID агентов через запятую для поэтапного канареечного продвижения |

Сгенерируйте ключи один раз, храните приватный ключ вне Git и распространяйте среди агентов только публичный ключ.

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`, `ATTACK_ANALYZER_TG_CHAT` и `ATTACK_ANALYZER_TG_API_BASE` настраивают прямую доставку через Bot API. Кластерный агент может ретранслировать уведомления через центральный сервер или другой доступный узел.

## Файл состояния

`state.json` записывается атомарно с правами доступа `0600`. Он содержит конфигурацию, записи блокировок, доверенные IP, настройки Telegram и состояние сигнатур/обучения. Его нельзя отдавать по сети или копировать в систему контроля версий.
