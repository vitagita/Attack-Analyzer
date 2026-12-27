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

## Selo `DDoS` falso em tráfego normal

- Defina `ATTACK_ANALYZER_IFACE` com a interface de rede externa (por exemplo, `eth0` ou `ens160`) para que pacotes internos de VPN ou loopback não sejam contados.
- Aumente `ATTACK_ANALYZER_UNDER_ATTACK_PPS` acima do pico normal de tráfego do nó.
- Verifique o detalhamento da onda no cartão do agente: se indicar `0` ameaças e `0` bloqueios, o pico foi tráfego legítimo.

## O Telegram não está sendo entregue

Verifique:

- Token do bot e ID do chat
- `ATTACK_ANALYZER_TG_API_BASE`
- política da categoria e intervalo de resumo
- acessibilidade da retransmissão do cluster (para gráficos PNG, certifique-se de que os agentes de retransmissão executem uma compilação com suporte a `photo_b64`)

Nunca cole um token de bot ativo ou uma chave privada em uma issue do GitHub ou trecho de log.
