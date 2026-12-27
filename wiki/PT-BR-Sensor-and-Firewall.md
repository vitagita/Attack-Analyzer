# Sensor e firewall

**Idiomas / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · **Português** · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## Sensor AF_PACKET

O sensor passivo no Linux usa `SOCK_RAW` e `ETH_P_ALL`. Ele pode analisar quadros Ethernet II, VLAN e IPv4/IPv6 de camada 3 brutos.

Habilite-o com:

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

Requer root ou `CAP_NET_RAW`.

## Sinais detectados

- Varreduras TCP XMAS, NULL, SYN-FIN e de alto número de portas
- Sondas ativas de DPI
- Sondas GREASE QUIC em UDP/443
- Scanners SIP
- Scanners HTTP sobre UDP
- Assinaturas de exploits HTTP em texto puro
- Metadados TLS ClientHello e sinais de fingerprint

Pacotes repetidos de um IP já bloqueado são marcados como `dropped_by_nft` e não estendem o TTL existente.

## nftables

O firewall usa conjuntos nomeados para endereços IPv4/IPv6 bloqueados e na lista de permissões. As atualizações são agrupadas em lotes a cada 50 ms e os contadores são coletados a cada cinco segundos.

A ordem das regras é:

1. Conexões estabelecidas/relacionadas
2. Lista de permissões
3. Conjuntos IP/CIDR bloqueados com `counter drop`

Requer root ou `CAP_NET_ADMIN`.

## Tratamento de sobreposição CIDR

Os conjuntos bloqueados não usam `auto-merge` para evitar erros de sobreposição de intervalos. Antes de adicionar um CIDR amplo, remova quaisquer entradas de IP único sobrepostas.

## Fallback com iptables

Se o nftables não estiver disponível, o analisador pode manter cadeias `ATTACK_ANALYZER` para IPv4 e IPv6. O fallback possui limitações de compatibilidade em versões mais antigas do iptables.

## Rastreamento de picos de PPS (Smokescreen CMS)

Um Count-Min Sketch fixo de 128 KB e um rastreador Space-Saving Top-K de 16 slots monitoram o tráfego em relação a `ATTACK_ANALYZER_UNDER_ATTACK_PPS` (padrão `5000`). Quando o limite é excedido, o agente registra `peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `top_proto_ports` (ex.: `443/udp`, `443/syn`), `top_sources`, `smokescreen_events` e `wave_bans`.

PPS alto por si só não bane endereços: apenas o tráfego que corresponde a assinaturas ou heurísticas L4 é bloqueado. Defina `ATTACK_ANALYZER_AUTO_AGG_24` (ex.: `5`) para banir automaticamente um `/24` IPv4 depois que esse número de atacantes distintos atingir o nó em 60 segundos (sobreposições com a lista de permissões são rejeitadas).

`AF_PACKET` e `nftables` estão disponíveis apenas no Linux.

## Sensores UDP e chamarizes

O listener UDP opcional pode fornecer imitação de QUIC, DNS ou SIP. O tamanho da resposta nunca pode exceder o tamanho da sonda, e cada IP é limitado a no máximo uma resposta simulada a cada dois segundos.

Portas chamariz TCP/UDP ativas também podem ser configuradas por meio de `ATTACK_ANALYZER_DECOY_TCP` e `ATTACK_ANALYZER_DECOY_UDP`.
