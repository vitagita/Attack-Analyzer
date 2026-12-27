# Operação em cluster

**Idiomas / Languages:** [English](Cluster) · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · [Español](ES-Cluster) · [Français](FR-Cluster) · [Deutsch](DE-Cluster) · **Português** · [العربية](AR-Cluster) · [हिन्दी](HI-Cluster) · [日本語](JA-Cluster) · [한국어](KO-Cluster)

Um cluster possui um servidor central e um ou mais agentes de borda *local-first*.

```mermaid
flowchart LR
  Agent1[edge-01] -->|heartbeat e relatórios| Server["servidor central"]
  Agent2[edge-02] -->|heartbeat e relatórios| Server
  Agent3[edge-03] -->|heartbeat e relatórios| Server
  Server -->|deltas de bloqueio| Agent1
  Server -->|deltas de bloqueio| Agent2
  Server -->|deltas de bloqueio| Agent3
  Server -->|manifesto de pacote assinado| Agent1
```

## Servidor

O servidor registra agentes, verifica bloqueios relatados contra as regras antienvenenamento, mantém `ban_seq` e publica cada bloqueio automático do servidor no diário de deltas.

## Agente

O agente aplica detecções e bloqueios locais imediatamente, mesmo se o servidor central estiver indisponível. Periodicamente ele relata eventos e bloqueios locais e busca deltas incrementais de bloqueio.

## Autenticação

Use `ATTACK_ANALYZER_AGENT_TOKEN` em todas as chamadas de cluster:

- `Authorization: Bearer <agent-token>`
- A UI administrativa usa `ATTACK_ANALYZER_TOKEN`
- Agentes revogados recebem `403 Forbidden`

Nunca reutilize o token de administração como token de cluster.

## Sincronização

O endpoint de deltas de bloqueio aceita `since_seq=N`:

- `add`: adicionar ou substituir um bloqueio
- `remove`: remover um bloqueio
- `full_sync=true`: substituir a visão do agente após a janela de deltas ter sido excedida

O servidor também oferece endpoints de manifesto de pacote assinado e download de pacotes. Os agentes verificam as assinaturas Ed25519 antes de carregar um pacote a quente (hot-load).

## Antienvenenamento

Antes de um bloqueio relatado ser aceito, o servidor:

- valida o IP ou CIDR
- rejeita alvos que se sobrepõem à lista de permissões
- rejeita IPs de agentes registrados
- protege bloqueios permanentes existentes contra rebaixamentos de TTL

## Saúde dos agentes e telemetria de PPS

O servidor classifica os agentes como `online` ou `offline` com base na atualidade do heartbeat e armazena um histórico móvel `pps_history` de 60 amostras por nó. Os heartbeats também carregam o resumo `wave` mais recente (`peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `smokescreen_events`, `wave_bans`, `top_proto_ports`, `top_sources`).

A UI renderiza gráficos sparkline em linha nos cartões de agentes, um gráfico de PPS combinado em tempo real e um botão manual para enviar o gráfico PNG de um nó para o Telegram (`POST /api/v1/cluster/agents/{id}/send-chart`).
