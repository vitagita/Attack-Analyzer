# Вики OBWG Attack Analyzer

**Языки / Languages:** [English](Home) · **Русский** · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer — сервис на Rust для обнаружения сетевых сканеров, распространённых веб-эксплойтов и попыток перебора паролей с последующей блокировкой адресов через `nftables` (с резервным режимом `iptables`). Он собирается в единый бинарный файл без зависимости от Python и работает как автономный узел (`standalone`), центральный сервер (`server`) или периферийный агент (`agent`).

| Обложка | Архитектура |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Карта документации

- [Установка](RU-Installation) — установка бинарного файла и режимы работы сервиса
- [Конфигурация](RU-Configuration) — флаги CLI, переменные окружения, секреты и `state.json`
- [Архитектура](RU-Architecture) — поток обработки пакетов, модули и инварианты
- [Кластер](RU-Cluster) — синхронизация сервера и агентов, телеметрия волн и графики PPS
- [REST и SSE API](RU-REST-and-SSE-API) — эндпоинты и аутентификация
- [База сигнатур](RU-Signature-Database) — фиды, подписанные пакеты, переопределения и тестирование
- [Сенсор и межсетевой экран](RU-Sensor-and-Firewall) — `AF_PACKET`, `nftables`, всплески PPS и приманки
- [Обучение и журналы](RU-Learning-and-Logs) — обратная связь по ложным срабатываниям и калибровка по журналам
- [Telegram](RU-Telegram) — Bot API, ретрансляция, дайджесты и PNG-графики PPS
- [FastNetMon](RU-FastNetMon) — интеграция webhook для 100–400 Gbps
- [Устранение неполадок](RU-Troubleshooting) — типовые проверки и исправления
- [Разработка](RU-Development) — сборка, тесты и бенчмарки

## Область применения и ограничения

- Анализатор сам по себе не останавливает объёмное насыщение канала; используйте его вместе с FastNetMon (BGP RTBH/FlowSpec) или очисткой трафика у провайдера.
- Высокий PPS сам по себе не блокирует адреса — блокируется только трафик, совпавший с сигнатурами или эвристиками L4.
- `AF_PACKET` и `nftables` работают только в Linux.

## Замечания по безопасности

Никогда не коммитьте `.env`, `/etc/attack-analyzer*.env`, `state.json`, токены Telegram или приватные ключи подписи пакетов. Храните административный и агентский Bearer-токены раздельно. Диапазоны loopback и RFC1918 всегда находятся в белом списке; публичные сети операторов добавляйте явно через `ATTACK_ANALYZER_WHITELIST`.
