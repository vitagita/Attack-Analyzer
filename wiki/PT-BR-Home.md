# Wiki do OBWG Attack Analyzer

**Idiomas / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · **Português** · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

O OBWG Attack Analyzer é um serviço em Rust para detectar scanners de rede, exploits web comuns e tentativas de força bruta, bloqueando os endereços infratores via `nftables` (com fallback para `iptables`). Ele é compilado em um único binário sem dependência de Python e funciona de forma independente (standalone), como servidor central ou como agente de borda.

| Capa | Arquitetura |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Mapa da documentação

- [Instalação](PT-BR-Installation) — configuração do binário e modos de serviço
- [Configuração](PT-BR-Configuration) — flags de CLI, variáveis de ambiente, segredos e `state.json`
- [Arquitetura](PT-BR-Architecture) — fluxo de pacotes, módulos e invariantes
- [Cluster](PT-BR-Cluster) — sincronização servidor/agente, telemetria de ondas e gráficos de PPS
- [API REST e SSE](PT-BR-REST-and-SSE-API) — endpoints e autenticação
- [Banco de dados de assinaturas](PT-BR-Signature-Database) — feeds, pacotes assinados, sobrescritas e testes
- [Sensor e firewall](PT-BR-Sensor-and-Firewall) — `AF_PACKET`, `nftables`, picos de PPS e chamarizes
- [Aprendizado e logs](PT-BR-Learning-and-Logs) — feedback de falsos positivos e calibração de logs
- [Telegram](PT-BR-Telegram) — Bot API, retransmissão, resumos e alertas com gráfico PNG de PPS
- [FastNetMon](PT-BR-FastNetMon) — integração de webhook de 100–400 Gbps
- [Solução de problemas](PT-BR-Troubleshooting) — verificações e correções comuns
- [Desenvolvimento](PT-BR-Development) — comandos de compilação, testes e benchmarks

## Escopo e limitações

- Não interrompe sozinho a saturação volumétrica do link; combine-o com o FastNetMon (BGP RTBH/FlowSpec) ou mitigação do provedor.
- PPS alto por si só não bane endereços: apenas o tráfego que corresponde a assinaturas ou heurísticas L4 é bloqueado.
- `AF_PACKET` e `nftables` estão disponíveis apenas no Linux.

## Notas de segurança

Nunca faça commit de `.env`, `/etc/attack-analyzer*.env`, `state.json`, tokens do Telegram ou chaves privadas de assinatura de pacotes. Mantenha os tokens Bearer de administração e de agente separados. As faixas de loopback e RFC1918 estão sempre na lista de permissões (whitelist); adicione explicitamente as redes públicas de operadores por meio de `ATTACK_ANALYZER_WHITELIST`.
