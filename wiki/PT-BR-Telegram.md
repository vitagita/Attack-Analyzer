# Notificações do Telegram

**Idiomas / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · **Português** · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

A entrega no Telegram oferece suporte a chamadas diretas à Bot API, retransmissão em cluster, políticas específicas por rota e resumos horários.

## Configuração direta

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

Defina:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

A base padrão da API é `https://api.telegram.org`. O token é ocultado nos logs.

## Políticas de entrega

As políticas são configuradas por categoria:

- `immediate`: enviar imediatamente
- `digest`: acumular até o próximo envio (flush)
- `off`: suprimir
- `inherit`: seguir o comportamento padrão da categoria

A entrega em resumo é útil para scanners repetidos e eventos `dropped_by_nft`.

## Retransmissão em cluster

Um agente pode retransmitir uma solicitação do Telegram para o servidor central ou outro nó acessível usando `POST /api/v1/cluster/telegram/relay`. Isso evita exigir que todo nó de borda tenha acesso direto ao Telegram ou à rede de saída.

## Alertas com gráfico de PPS

Quando um nó ultrapassa `ATTACK_ANALYZER_UNDER_ATTACK_PPS`, o servidor central renderiza em memória um gráfico PNG indexado de 640×260 (sem crates externos) e o envia via `sendPhoto` com uma legenda resumida (PPS atual/pico, contagem de pacotes, eventos, bloqueios, principais `port/proto` e principais IPs). Um intervalo de espera de 300 segundos por nó evita spam de alertas.

Se o acesso direto ao Telegram falhar no servidor, o PNG é codificado em base64 e retransmitido via `POST /api/v1/cluster/telegram/relay` (`photo_b64`, `caption`) por meio de um agente externo online.

## Operações manuais

- Testar entrega: `POST /api/v1/telegram/test`
- Enviar o gráfico de PPS atual de um nó: `POST /api/v1/cluster/agents/{id}/send-chart`
- Liberar resumo: `POST /api/v1/telegram/digest/flush`

A UI expõe a política atual, os buckets de resumo pendentes e um botão de envio de gráfico em cada cartão de agente.
