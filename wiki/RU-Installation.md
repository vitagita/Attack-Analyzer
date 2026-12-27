# Установка

**Языки / Languages:** [English](Installation) · **Русский** · [中文](ZH-CN-Installation) · [Español](ES-Installation) · [Français](FR-Installation) · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · [한국어](KO-Installation)

## Требования

- Linux или поддерживаемая Unix-подобная операционная система
- Не менее 128 MiB оперативной памяти для процесса с включённым пакетом сигнатур
- `nftables` или `iptables` для интеграции с межсетевым экраном
- Права root или `CAP_NET_ADMIN` для изменения правил межсетевого экрана
- Права root или `CAP_NET_RAW` для `AF_PACKET`
- Отдельный токен кластерного агента для многоузловых развёртываний

## Офлайн-дистрибутив

Архив релиза репозитория должен содержать бинарный файл `attack-analyzer`, пакет сигнатур, unit-файлы systemd и инструкции по установке. Скопируйте его на целевой хост и проверьте `SHA256SUMS` перед установкой.

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## Автономный режим (standalone)

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

Флаг `--no-auth` предназначен только для локальной разработки.

## Центральный сервер (server)

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

Не включайте `nftables` на центральном сервере, если он намеренно не выполняет роль периферийного межсетевого экрана. В продуктивной среде на серверах обычно используют `--firewall=false`.

## Периферийный агент (agent)

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_IFACE=eth0 \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

Укажите в `ATTACK_ANALYZER_IFACE` внешний сетевой интерфейс, чтобы внутренний VPN- или loopback-трафик не завышал показания PPS.

## Зеркалирование HTTPS

Настройте зеркалирование в Nginx или Angie так, чтобы запросы на `:443` копировались в `POST /api/v1/inspect`. Оставляйте обработчик fail-open, чтобы он всегда возвращал `204 No Content`, даже если анализатор недоступен. См. [документацию по протоколам](../docs/protocols.md).

## systemd

Примеры unit-файлов находятся в [`deploy/systemd`](../deploy/systemd/). Сервис и таймер обновления должны запускать обновление фидов и публикацию пакетов по заданному расписанию в UTC.
