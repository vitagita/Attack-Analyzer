# Solução de problemas

**Idiomas / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · [Español](ES-Troubleshooting) · [Français](FR-Troubleshooting) · [Deutsch](DE-Troubleshooting) · **Português** · [العربية](AR-Troubleshooting) · [हिन्दी](HI-Troubleshooting) · [日本語](JA-Troubleshooting) · [한국어](KO-Troubleshooting)

## Verificação de saúde

```bash
curl http://127.0.0.1:9095/api/v1/health
```

Use `/api/v1/status` com o token Bearer administrativo para detalhes em tempo de execução.

## Falhas de autenticação

- Confirme `ATTACK_ANALYZER_TOKEN` para endpoints administrativos
- Confirme `ATTACK_ANALYZER_AGENT_TOKEN` para endpoints de cluster
- Para agentes revogados, inspecione `/api/v1/cluster/agents`
- Requisições EventSource do navegador podem usar `?token=`

## O firewall não está descartando pacotes

Verifique:

- O processo tem root ou `CAP_NET_ADMIN`
- `ATTACK_ANALYZER_FIREWALL=true`
- nftables ou iptables está presente
- O alvo não está na lista de permissões
- O TTL do bloqueio existente não é permanente nem maior que o bloqueio solicitado
- Não há sobreposição de intervalos para um CIDR amplo

## O sensor de pacotes não está vendo tráfego

Verifique:

- O processo tem root ou `CAP_NET_RAW`
- `ATTACK_ANALYZER_SNIFF=true`
- A configuração de interface está correta
- O tráfego espelhado chega ao nó
- O host não está dentro de um contêiner sem acesso a sockets brutos

## O agente está offline

Verifique:

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- incompatibilidade no token de cluster
- acessibilidade do servidor
- logs de heartbeat do agente

## A verificação do pacote falha

Verifique:

- A chave pública corresponde à chave privada de assinatura
- Os valores SHA-256 e Ed25519 do pacote estão intactos
- O diretório do pacote pode ser lido
- O pacote anterior existe para rollback

## O Telegram não está sendo entregue

Verifique:

- Token do bot e ID do chat
- base de API personalizada
- política da categoria
- intervalo de resumo e estado dos resumos pendentes
- acessibilidade da retransmissão do cluster

Nunca cole um token de bot ativo ou uma chave privada em uma issue do GitHub ou trecho de log.
