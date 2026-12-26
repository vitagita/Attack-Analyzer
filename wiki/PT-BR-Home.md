# Wiki do OBWG Attack Analyzer

**Idiomas / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · **Português** · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

O OBWG Attack Analyzer é um analisador autônomo de ataques de rede de alto desempenho escrito em Rust puro. Ele não tem dependência de tempo de execução do Python e pode operar como um nó independente (standalone), um servidor central ou um agente de borda.

| Capa | Arquitetura |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Mapa da documentação

- [Instalação](PT-BR-Installation) - instalação do binário e configuração do serviço
- [Configuração](PT-BR-Configuration) - flags de CLI, variáveis de ambiente, segredos e arquivos de estado
- [Arquitetura](PT-BR-Architecture) - fluxo de processamento e invariantes do sistema
- [Cluster](PT-BR-Cluster) - operação servidor/agente e sincronização de bloqueios
- [API REST e SSE](PT-BR-REST-and-SSE-API) - endpoints e autenticação
- [Banco de dados de assinaturas](PT-BR-Signature-Database) - feeds, pacotes, implantação canário e teste de assinaturas
- [Sensor e firewall](PT-BR-Sensor-and-Firewall) - AF_PACKET, nftables, contadores e serviços chamariz
- [Aprendizado e logs](PT-BR-Learning-and-Logs) - feedback de falsos positivos e calibração de logs
- [Telegram](PT-BR-Telegram) - notificações diretas, retransmissão, políticas e entrega de resumos
- [FastNetMon](PT-BR-FastNetMon) - integração de webhook em nível de operadora
- [Solução de problemas](PT-BR-Troubleshooting) - diagnóstico e recuperação
- [Desenvolvimento](PT-BR-Development) - compilação, testes, benchmarks e fluxo de contribuição

## Documentação fonte

- [Arquitetura](../docs/architecture.md)
- [Stack tecnológica](../docs/tech-stack.md)
- [Protocolos e API](../docs/protocols.md)
- [Notas de HTTPS para Nginx/Angie/Apache](../docs/agent-https-protection-notes.md)
- [Compatibilidade com sistemas operacionais legados](../docs/legacy-os-compatibility-plan.md)
- [Guia do FastNetMon](../docs/fastnetmon-integration.md)

## Notas de segurança

Nunca faça commit de `.env`, `/etc/attack-analyzer*.env`, `state.json`, credenciais do Telegram ou chaves privadas de assinatura de pacotes. Mantenha os tokens Bearer de administração e de cluster separados. As faixas internas de loopback e RFC1918 estão sempre na lista de permissões (whitelist); adicione explicitamente as redes de operadores e monitoramento por meio de `ATTACK_ANALYZER_WHITELIST`.
