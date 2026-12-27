# Sensor y cortafuegos

**Idiomas / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · **Español** · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## Sensor AF_PACKET

El sensor pasivo en Linux utiliza `SOCK_RAW` y `ETH_P_ALL`. Puede analizar tramas Ethernet II, VLAN e IPv4/IPv6 de capa 3 en bruto.

Habilítalo con:

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

Requiere root o `CAP_NET_RAW`.

## Señales detectadas

- Escaneos TCP XMAS, NULL, SYN-FIN y de alto número de puertos
- Sondas activas de DPI
- Sondas GREASE QUIC en UDP/443
- Escáneres SIP
- Escáneres HTTP sobre UDP
- Firmas de exploits HTTP en texto plano
- Metadatos TLS ClientHello y señales de huella digital

Los paquetes repetidos de una IP ya bloqueada se marcan como `dropped_by_nft` y no extienden el TTL existente.

## nftables

El cortafuegos utiliza conjuntos con nombre para direcciones IPv4/IPv6 bloqueadas y en lista blanca. Las actualizaciones se agrupan cada 50 ms y los contadores se recopilan cada cinco segundos.

El orden de las reglas es:

1. Conexiones establecidas/relacionadas
2. Lista blanca
3. Conjuntos de IP/CIDR bloqueados con `counter drop`

Requiere root o `CAP_NET_ADMIN`.

## Manejo de solapamiento CIDR

Los conjuntos bloqueados no usan `auto-merge` para evitar errores de solapamiento de intervalos. Antes de añadir un CIDR amplio, elimina cualquier entrada de IP individual que se solape.

## Respaldo con iptables

Si nftables no está disponible, el analizador puede mantener cadenas `ATTACK_ANALYZER` para IPv4 e IPv6. El respaldo tiene limitaciones de compatibilidad en versiones antiguas de iptables.

## Seguimiento de picos de PPS (Smokescreen CMS)

Un Count-Min Sketch fijo de 128 KB y un rastreador Space-Saving Top-K de 16 ranuras supervisan el tráfico respecto a `ATTACK_ANALYZER_UNDER_ATTACK_PPS` (por defecto `5000`). Cuando se supera el umbral, el agente registra `peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `top_proto_ports` (p. ej. `443/udp`, `443/syn`), `top_sources`, `smokescreen_events` y `wave_bans`.

Un PPS alto por sí solo no bloquea direcciones: solo se bloquea el tráfico que coincide con firmas o heurísticas L4. Configura `ATTACK_ANALYZER_AUTO_AGG_24` (p. ej. `5`) para bloquear automáticamente un `/24` IPv4 cuando esa cantidad de atacantes distintos golpee en 60 segundos (los solapamientos con la lista blanca se rechazan).

`AF_PACKET` y `nftables` solo están disponibles en Linux.

## Sensores UDP y señuelos

El listener UDP opcional puede ofrecer imitación de QUIC, DNS o SIP. Nunca se permite que el tamaño de la respuesta exceda el tamaño de la sonda, y cada IP está limitada a como máximo una respuesta simulada cada dos segundos.

También se pueden configurar puertos señuelo TCP/UDP activos mediante `ATTACK_ANALYZER_DECOY_TCP` y `ATTACK_ANALYZER_DECOY_UDP`.
