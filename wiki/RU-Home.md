# Вики OBWG Attack Analyzer

**Языки / Languages:** [English](Home) · **Русский** · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer — автономный высокопроизводительный анализатор сетевых атак, написанный на Pure Rust. Он не требует среды выполнения Python и может работать как автономный узел (`standalone`), центральный сервер (`server`) или периферийный агент (`agent`).

| Обложка | Архитектура |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Карта документации

- [Установка](RU-Installation) — установка бинарного файла и настройка сервиса
- [Конфигурация](RU-Configuration) — флаги CLI, переменные окружения, секреты и файлы состояния
- [Архитектура](RU-Architecture) — поток обработки и инварианты системы
- [Кластер](RU-Cluster) — работа сервера и агентов, синхронизация блокировок
- [REST и SSE API](RU-REST-and-SSE-API) — эндпоинты и аутентификация
- [База сигнатур](RU-Signature-Database) — фиды, пакеты, канареечное развёртывание и тестирование сигнатур
- [Сенсор и межсетевой экран](RU-Sensor-and-Firewall) — AF_PACKET, nftables, счётчики и сервисы-приманки
- [Обучение и журналы](RU-Learning-and-Logs) — обратная связь по ложным срабатываниям и калибровка по журналам
- [Telegram](RU-Telegram) — прямые уведомления, ретрансляция, политики и доставка дайджестов
- [FastNetMon](RU-FastNetMon) — интеграция через webhook операторского уровня
- [Устранение неполадок](RU-Troubleshooting) — диагностика и восстановление
- [Разработка](RU-Development) — сборка, тестирование, бенчмарки и порядок внесения изменений

## Исходная документация

- [Архитектура](../docs/architecture.md)
- [Технологический стек](../docs/tech-stack.md)
- [Протоколы и API](../docs/protocols.md)
- [Заметки по HTTPS для Nginx/Angie/Apache](../docs/agent-https-protection-notes.md)
- [Совместимость со старыми ОС](../docs/legacy-os-compatibility-plan.md)
- [Руководство по FastNetMon](../docs/fastnetmon-integration.md)

## Замечания по безопасности

Никогда не коммитьте `.env`, `/etc/attack-analyzer*.env`, `state.json`, учётные данные Telegram или приватные ключи подписи пакетов. Храните административный и кластерный Bearer-токены раздельно. Встроенные диапазоны loopback и RFC1918 всегда находятся в белом списке; сети операторов и мониторинга добавляйте явно через `ATTACK_ANALYZER_WHITELIST`.
