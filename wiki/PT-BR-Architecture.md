# Arquitetura

**Idiomas / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · **Português** · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

O analisador é executado como um único binário em Rust puro com três modos:

- **Standalone (independente)**: detecção local, firewall, persistência, UI e API em um único processo
- **Server (servidor)**: plano de controle do cluster, registro de agentes, diário de deltas de bloqueio, controle de assinaturas e UI
- **Agent (agente)**: detecção e controle de firewall *local-first* com sincronização periódica com o servidor

```mermaid
flowchart TD
  Traffic["Tráfego de rede"] --> Packet["AF_PACKET ou espelho HTTPS"]
  Packet --> Detector["Detectores L4, UDP, HTTP e de assinaturas"]
  Detector --> Engine["Motor e verificações de lista de permissões"]
  Engine -->|Novo bloqueio| Firewall["Lote do nftables ou iptables"]
  Engine --> Events["Vias de eventos e SSE"]
  Engine --> Cluster["Relatório de cluster ou delta de bloqueio"]
  Cluster --> Agents["Outros agentes"]
  Events --> Telegram["Política e resumo do Telegram"]
```

## Fluxo de detecção

1. Analisar quadros Ethernet/VLAN ou IP bruto.
2. Detectar anomalias TCP, sondas UDP, HTTP em texto puro, metadados TLS ou requisições HTTPS espelhadas.
3. Normalizar e avaliar a entrada usando o banco de dados de assinaturas.
4. Aplicar regras de lista de permissões, aprendizado, auditoria e bloqueio permanente.
5. Registrar o evento e aplicar um bloqueio local no firewall quando apropriado.
6. Enviar eventos para SSE, Telegram e sincronização do cluster.

## Módulos principais

| Área | Responsabilidade |
|---|---|
| `src/analyzer/engine.rs` | Pontuação, strikes, TTL, lista de permissões, vias de eventos |
| `src/analyzer/ipset.rs` | Correspondência IP/CIDR e verificações de sobreposição |
| `src/analyzer/firewall.rs` | Atualizações em lote de nftables/iptables e contadores |
| `src/analyzer/sniffer.rs` | Captura passiva `AF_PACKET` no Linux e vinculação a `--iface` |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB), Space-Saving Top-K (16 slots), `top_proto_ports`, agregação `/24` |
| `src/analyzer/tls_fp.rs` | Análise de TLS `ClientHello` (`SNI`, `ALPN`, `JA3`, `JA4`) |
| `src/analyzer/l7_proto.rs` | Sondas L7 (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| `src/analyzer/netflow.rs` | Coletor NetFlow v5/v9 e IPFIX |
| `src/analyzer/decoy.rs` | Listeners chamariz TCP/UDP ativos |
| `src/analyzer/udp.rs` | Classificação e imitação de sondas UDP |
| `src/analyzer/log_watch.rs` | Observador `tail -F` com suporte a logrotate |
| `src/sigdb/` | Compilação de regras, feeds, pacotes, aprendizado |
| `src/cluster/` | Heartbeats, `wave`, `pps_history`, deltas e distribuição de pacotes |
| `src/server/` | REST, SSE, UI, Telegram (`sendPhoto`), renderizador de gráfico PNG, FastNetMon, implantação SSH |
| `src/store/` | Persistência atômica de `state.json` |

## Invariantes de segurança

- Faixas de loopback e RFC1918 nunca são alvos de bloqueio.
- As verificações de lista de permissões cobrem CIDRs configurados, IPs confiáveis e endereços de agentes registrados.
- Bloqueios permanentes e bloqueios com TTL mais longo nunca são rebaixados.
- Eventos de auditoria e aprendizado não contabilizam strikes nem bloqueiam alvos automaticamente.
- Bloqueios automáticos do servidor devem ser publicados por meio do diário de deltas de bloqueio do cluster.
- Pacotes descartados de IPs já bloqueados são contados como `dropped_by_nft`, não bloqueados novamente.
- Tokens Bearer são comparados em tempo constante.

## Buffers operacionais

- `strikes`: limitado e de curta duração
- `events`: buffer circular limitado
- `critical_incidents`: via protegida de alta prioridade
- `deltas`: diário limitado do cluster com fallback de sincronização completa
- Inspeção HTTPS: máximo de 64 KiB
- Payload HTTP passivo: máximo de 2 KiB
