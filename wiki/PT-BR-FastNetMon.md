# Integração com FastNetMon

**Idiomas / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · [Español](ES-FastNetMon) · [Français](FR-FastNetMon) · [Deutsch](DE-FastNetMon) · **Português** · [العربية](AR-FastNetMon) · [हिन्दी](HI-FastNetMon) · [日本語](JA-FastNetMon) · [한국어](KO-FastNetMon)

A integração de operadora aceita sinais do FastNetMon Community e Advanced e aplica bloqueios de propriedade da operadora ou tratamento somente de sinal.

Consulte o [guia detalhado de integração](../docs/fastnetmon-integration.md).

## Modos

- `signal_only`: registrar um incidente sem executar ação de bloqueio local
- `sync_bans`: manter o estado da lista de bloqueio sincronizado
- `blackhole`: publicar uma ação de blackhole upstream ou do FastNetMon Advanced
- `unban`: remover um bloqueio de propriedade do FastNetMon

## Configuração

Defina:

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- Prefixos protegidos e política por modo na configuração do analisador

## Propriedade

Apenas entradas marcadas com propriedade do FastNetMon devem ser removidas por sua integração. Bloqueios pertencentes ao analisador não devem ser sobrescritos por uma requisição de desbloqueio do FastNetMon.

## Limitação de taxa e proteção contra replay

Aplique o token de webhook, os limites de requisições e as verificações de prefixos protegidos. Retransmita sinais da operadora para os agentes apenas por meio de endpoints de cluster autenticados.
