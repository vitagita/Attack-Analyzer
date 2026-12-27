# Сенсор и межсетевой экран

**Языки / Languages:** [English](Sensor-and-Firewall) · **Русский** · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## Сенсор AF_PACKET

Пассивный сенсор в Linux использует `SOCK_RAW` и `ETH_P_ALL`. Он умеет разбирать кадры Ethernet II, VLAN и необработанные L3-пакеты IPv4/IPv6.

Включение:

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

Требуются права root или `CAP_NET_RAW`.

## Обнаруживаемые сигналы

- TCP-сканирования XMAS, NULL, SYN-FIN и сканирования большого числа портов
- Активные DPI-зонды
- GREASE QUIC-зонды на UDP/443
- SIP-сканеры
- Сканеры HTTP-over-UDP
- Сигнатуры эксплойтов в открытом HTTP
- Метаданные и сигнатуры отпечатков TLS ClientHello

Повторные пакеты от уже заблокированного IP помечаются как `dropped_by_nft` и не продлевают существующий TTL.

## nftables

Межсетевой экран использует именованные наборы (sets) для заблокированных и добавленных в белый список адресов IPv4/IPv6. Обновления выполняются пакетами каждые 50 мс, а счётчики собираются каждые пять секунд.

Порядок правил:

1. Установленные/связанные соединения (`established`/`related`)
2. Белый список
3. Наборы заблокированных IP/CIDR с `counter drop`

Требуются права root или `CAP_NET_ADMIN`.

## Обработка пересечений CIDR

Наборы блокировок не используют `auto-merge`, чтобы избежать ошибок пересечения интервалов. Перед добавлением широкого CIDR удалите все пересекающиеся записи отдельных IP.

## Резервный режим iptables

Если nftables недоступен, анализатор может обслуживать цепочки `ATTACK_ANALYZER` для IPv4 и IPv6. Этот резервный режим имеет ограничения совместимости в старых версиях iptables.

## Отслеживание всплесков PPS (Smokescreen CMS)

Фиксированный Count-Min Sketch размером 128 KB и счётчик Space-Saving Top-K на 16 слотов сравнивают текущий трафик с `ATTACK_ANALYZER_UNDER_ATTACK_PPS` (по умолчанию `5000`). При превышении порога агент фиксирует `peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `top_proto_ports` (например, `443/udp`, `443/syn`), `top_sources`, `smokescreen_events` и `wave_bans`.

Высокий PPS сам по себе не блокирует адреса — блокируется только трафик, совпавший с сигнатурами или эвристиками L4. Задайте `ATTACK_ANALYZER_AUTO_AGG_24` (например, `5`), чтобы автоматически блокировать IPv4 `/24`, если за 60 секунд атакуют столько уникальных адресов (пересечения с белым списком отклоняются).

`AF_PACKET` и `nftables` работают только в Linux.

## UDP-сенсоры и приманки

Необязательный UDP-слушатель может имитировать QUIC, DNS или SIP. Размер ответа никогда не превышает размер зонда, а для каждого IP действует ограничение: не более одного ответа-имитации раз в две секунды.

Активные TCP/UDP-порты-приманки также можно настроить через `ATTACK_ANALYZER_DECOY_TCP` и `ATTACK_ANALYZER_DECOY_UDP`.
