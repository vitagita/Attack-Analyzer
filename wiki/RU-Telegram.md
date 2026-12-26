# Уведомления в Telegram

**Языки / Languages:** [English](Telegram) · **Русский** · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

Доставка в Telegram поддерживает прямые вызовы Bot API, кластерную ретрансляцию, политики маршрутизации по категориям и ежечасные дайджесты.

## Прямая настройка

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

Задайте:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

Базовый адрес API по умолчанию — `https://api.telegram.org`. Токен скрывается в журналах.

## Политики доставки

Политики настраиваются для каждой категории:

- `immediate`: отправлять немедленно
- `digest`: накапливать до следующей отправки дайджеста
- `off`: подавлять
- `inherit`: следовать поведению категории по умолчанию

Доставка в формате дайджеста удобна для повторяющихся сканеров и событий `dropped_by_nft`.

## Кластерная ретрансляция

Агент может ретранслировать запрос в Telegram через центральный сервер или другой доступный узел с помощью `POST /api/v1/cluster/telegram/relay`. Это избавляет от необходимости давать каждому периферийному узлу прямой доступ к Telegram или внешней сети.

## Ручные операции

- Тестовая доставка: `POST /api/v1/telegram/test`
- Принудительная отправка дайджеста: `POST /api/v1/telegram/digest/flush`

Веб-интерфейс отображает текущую политику и ожидающие отправки корзины дайджестов.
