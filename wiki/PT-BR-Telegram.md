# Notificações do Telegram

**Idiomas / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · **Português** · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

A entrega no Telegram oferece suporte a chamadas diretas à Bot API, retransmissão em cluster, políticas específicas por rota e resumos horários.

## Configuração direta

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

## Operações manuais

- Testar entrega: `POST /api/v1/telegram/test`
- Liberar resumo: `POST /api/v1/telegram/digest/flush`

A UI expõe a política atual e os buckets de resumo pendentes.
