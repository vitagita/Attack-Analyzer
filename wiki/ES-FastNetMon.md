# Integración con FastNetMon

**Idiomas / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · **Español** · [Français](FR-FastNetMon) · [Deutsch](DE-FastNetMon) · [Português](PT-BR-FastNetMon) · [العربية](AR-FastNetMon) · [हिन्दी](HI-FastNetMon) · [日本語](JA-FastNetMon) · [한국어](KO-FastNetMon)

La integración para operadores acepta señales de FastNetMon Community y Advanced y aplica bloqueos propiedad del operador o gestión únicamente de señales.

Consulta [la guía detallada de integración](../docs/fastnetmon-integration.md).

## Modos

- `signal_only`: registrar un incidente sin tomar ninguna acción de bloqueo local
- `sync_bans`: mantener sincronizado el estado de la lista negra
- `blackhole`: publicar una acción de blackhole ascendente o de FastNetMon Advanced
- `unban`: eliminar un bloqueo propiedad de FastNetMon

## Configuración

Establece:

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- Prefijos protegidos y política por modo en la configuración del analizador

## Propiedad

Solo las entradas marcadas como propiedad de FastNetMon deben ser eliminadas por su integración. Los bloqueos propiedad del analizador no deben sobrescribirse mediante una solicitud de desbloqueo de FastNetMon.

## Limitación de tasa y protección contra repetición

Aplica el token del webhook, los límites de solicitudes y las comprobaciones de prefijos protegidos. Retransmite las señales del operador a los agentes únicamente a través de endpoints de clúster autenticados.
