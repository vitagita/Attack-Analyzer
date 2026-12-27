# Configuração

**Idiomas / Languages:** [English](Configuration) · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · **Português** · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · [한국어](KO-Configuration)

A configuração vem de opções de CLI e variáveis de ambiente `ATTACK_ANALYZER_*`. Os valores de CLI e variáveis de ambiente são analisados pelo `clap`; o estado persistente é armazenado separadamente em `state.json`.

Use `.env.example` como modelo de configuração sem segredos:

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

Não faça commit do arquivo preenchido.

## Configurações principais

| Configuração | Finalidade |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`, `server` ou `agent` |
| `ATTACK_ANALYZER_HTTP` | Endereço de escuta para REST, SSE, UI e armadilha |
| `ATTACK_ANALYZER_STATE` | Caminho do arquivo de estado atômico |
| `ATTACK_ANALYZER_TOKEN` | Token Bearer administrativo |
| `ATTACK_ANALYZER_AGENT_TOKEN` | Token Bearer do agente de cluster |
| `ATTACK_ANALYZER_SERVER_URL` | URL do servidor central para o modo agente |
| `ATTACK_ANALYZER_AGENT_ID` | Identidade única do nó de borda |
| `ATTACK_ANALYZER_REGION` | Rótulo opcional de região do nó |

## Sensor e firewall

| Configuração | Finalidade |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | Habilitar captura passiva `AF_PACKET` |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | Bloquear detecções confirmadas de scanners por 24 horas |
| `ATTACK_ANALYZER_IFACE` | Nome da interface; vazio ou `all` escuta em todas as interfaces |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | Limite de PPS que dispara `UNDER_ATTACK` e alertas com gráfico PNG (padrão `5000`) |
| `ATTACK_ANALYZER_AUTO_AGG_24` | Atacantes IPv4 únicos em 60 s antes de banir o `/24` (`0` desabilita) |
| `ATTACK_ANALYZER_DECOY_TCP` | Portas chamariz TCP ativas separadas por vírgula |
| `ATTACK_ANALYZER_DECOY_UDP` | Portas chamariz UDP ativas separadas por vírgula |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | Endereço de escuta UDP do NetFlow v5/v9 (ex.: `0.0.0.0:2055`) |
| `ATTACK_ANALYZER_IPFIX_ADDR` | Endereço de escuta UDP do IPFIX (ex.: `0.0.0.0:4739`) |
| `ATTACK_ANALYZER_FIREWALL` | Sincronizar conjuntos de bloqueio com `nftables` ou `iptables` |
| `ATTACK_ANALYZER_FW_TABLE` | Nome da tabela nftables |
| `ATTACK_ANALYZER_FW_CHAIN` | Nome da cadeia alternativa do iptables |
| `ATTACK_ANALYZER_UDP` | Endereço opcional do sensor independente de sondas UDP |

## Proteções de rede

`ATTACK_ANALYZER_WHITELIST` aceita IPs e CIDRs separados por vírgula. Loopback e faixas privadas estão sempre protegidos. `ATTACK_ANALYZER_TRUSTED_IPS` marca a infraestrutura que deve ser tratada como confiável para ingestão de eventos e regras de IP encaminhado.

Nunca adicione um CIDR que se sobreponha a uma faixa protegida ou ao endereço de um agente de cluster registrado. Bloqueios CIDR que se sobrepõem à lista de permissões são rejeitados.

## Pacotes de assinaturas

| Configuração | Finalidade |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | Cache de feeds baixados e ETag |
| `ATTACK_ANALYZER_BUNDLE_DIR` | Armazenamento do pacote ativo e rollback |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | Chave privada Ed25519 usada apenas no servidor |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | Chave pública Ed25519 usada para verificar pacotes |
| `ATTACK_ANALYZER_CANARY_AGENTS` | IDs de agente separados por vírgula para promoção em etapas |

Gere as chaves uma vez, mantenha a chave privada fora do Git e distribua apenas a chave pública para os agentes.

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`, `ATTACK_ANALYZER_TG_CHAT` e `ATTACK_ANALYZER_TG_API_BASE` configuram a entrega direta pela Bot API. Um agente de cluster pode retransmitir notificações pelo servidor central ou por outro nó acessível.

## Arquivo de estado

`state.json` é gravado atomicamente com permissão `0600`. Ele contém configuração, registros de bloqueio, IPs confiáveis, configurações do Telegram e estado de assinaturas/aprendizado. Ele nunca deve ser servido nem copiado para o controle de versão.
