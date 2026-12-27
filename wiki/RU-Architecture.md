# Архитектура

**Языки / Languages:** [English](Architecture) · **Русский** · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

Анализатор работает как единый бинарный файл на Pure Rust в трёх режимах:

- **Standalone**: локальное обнаружение, межсетевой экран, постоянное хранение состояния, UI и API в одном процессе
- **Server**: плоскость управления кластером, реестр агентов, журнал дельт блокировок, управление сигнатурами и UI
- **Agent**: локальное обнаружение и управление межсетевым экраном с периодической синхронизацией с сервером

```mermaid
flowchart TD
  Traffic["Сетевой трафик"] --> Packet["AF_PACKET или зеркало HTTPS"]
  Packet --> Detector["Детекторы L4, UDP, HTTP и сигнатур"]
  Detector --> Engine["Движок и проверки белого списка"]
  Engine -->|Новая блокировка| Firewall["Пакетное обновление nftables или iptables"]
  Engine --> Events["Очереди событий и SSE"]
  Engine --> Cluster["Отчёт кластеру или дельта блокировок"]
  Cluster --> Agents["Другие агенты"]
  Events --> Telegram["Политика и дайджест Telegram"]
```

## Поток обнаружения

1. Разбор кадров Ethernet/VLAN или «сырых» IP-пакетов.
2. Обнаружение аномалий TCP, UDP-зондов, открытого HTTP, метаданных TLS или зеркалированных HTTPS-запросов.
3. Нормализация и проверка входных данных через базу сигнатур.
4. Применение правил белого списка, обучения, аудита и постоянных блокировок.
5. Запись события и применение локальной блокировки в межсетевом экране при необходимости.
6. Отправка событий в SSE, Telegram и систему синхронизации кластера.

## Основные модули

| Область | Ответственность |
|---|---|
| `src/analyzer/engine.rs` | Скоринг, счётчики нарушений (`strikes`), TTL, белый список, очереди событий |
| `src/analyzer/ipset.rs` | Сопоставление IP/CIDR и проверка пересечений |
| `src/analyzer/firewall.rs` | Пакетное обновление nftables/iptables и сбор счётчиков |
| `src/analyzer/sniffer.rs` | Пассивный захват `AF_PACKET` в Linux и привязка `--iface` |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB), Space-Saving Top-K (16 слотов), `top_proto_ports`, агрегация `/24` |
| `src/analyzer/tls_fp.rs` | Разбор TLS `ClientHello` (`SNI`, `ALPN`, `JA3`, `JA4`) |
| `src/analyzer/l7_proto.rs` | L7-зонды (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| `src/analyzer/netflow.rs` | Коллектор NetFlow v5/v9 и IPFIX |
| `src/analyzer/decoy.rs` | Активные TCP/UDP-слушатели приманок |
| `src/analyzer/udp.rs` | Классификация UDP-зондов и мимикрия |
| `src/analyzer/log_watch.rs` | Наблюдатель `tail -F` с поддержкой logrotate |
| `src/sigdb/` | Компиляция правил, фиды, пакеты, обучение |
| `src/cluster/` | Heartbeat-запросы, `wave`, `pps_history`, дельты, распространение пакетов |
| `src/server/` | REST, SSE, UI, Telegram (`sendPhoto`), генератор PNG-графиков, FastNetMon, SSH-деплой |
| `src/store/` | Атомарное сохранение `state.json` |

## Инварианты безопасности

- Диапазоны loopback и RFC1918 никогда не попадают под блокировку.
- Проверки белого списка охватывают настроенные CIDR, доверенные IP и адреса зарегистрированных агентов.
- Постоянные блокировки и блокировки с более длительным TTL никогда не понижаются.
- События аудита и обучения не увеличивают счётчики нарушений (`strikes`) и не вызывают автоблокировку.
- Автоблокировки сервера должны публиковаться через журнал дельт блокировок кластера.
- Отброшенные пакеты от уже заблокированных IP учитываются как `dropped_by_nft`, а не блокируются повторно.
- Bearer-токены сравниваются за константное время.

## Операционные буферы

- `strikes`: ограниченный по размеру и времени жизни
- `events`: ограниченный кольцевой буфер
- `critical_incidents`: защищённая высокоприоритетная очередь
- `deltas`: ограниченный журнал кластера с переходом на полную синхронизацию (`full_sync`)
- Инспекция HTTPS: максимум 64 KiB
- Полезная нагрузка пассивного HTTP: максимум 2 KiB
