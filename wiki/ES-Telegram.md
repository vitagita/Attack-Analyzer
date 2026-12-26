# Notificaciones de Telegram

**Idiomas / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · **Español** · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

La entrega en Telegram admite llamadas directas a la Bot API, retransmisión en clúster, políticas por ruta y resúmenes horarios.

## Configuración directa

Establece:

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

La URL base predeterminada de la API es `https://api.telegram.org`. El token se oculta en los registros.

## Políticas de entrega

Las políticas se configuran por categoría:

- `immediate`: enviar de inmediato
- `digest`: acumular hasta el próximo vaciado
- `off`: suprimir
- `inherit`: seguir el comportamiento predeterminado de la categoría

La entrega en resumen es útil para escáneres repetidos y eventos `dropped_by_nft`.

## Retransmisión en clúster

Un agente puede retransmitir una solicitud de Telegram al servidor central o a otro nodo alcanzable mediante `POST /api/v1/cluster/telegram/relay`. Esto evita requerir que cada nodo perimetral tenga acceso directo a Telegram o a la red saliente.

## Operaciones manuales

- Probar entrega: `POST /api/v1/telegram/test`
- Vaciar resumen: `POST /api/v1/telegram/digest/flush`

La UI muestra la política actual y los grupos de resúmenes pendientes.
