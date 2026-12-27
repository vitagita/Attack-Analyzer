# OBWG Attack Analyzer

**Idiomas / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · **Português** · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Um serviço em Rust que detecta scanners de rede, exploits web comuns e tentativas de força bruta, bloqueando os endereços infratores por meio de `nftables` (com fallback para `iptables`). Ele compila em um único binário de ~7–8 MB, sem Python nem dependências externas em tempo de execução.

| Visão geral | Topologia do cluster |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![Cluster overview](docs/images/architecture-overview.jpg) |

## Como funciona

O mesmo binário roda em um de três modos (`--mode`):

- `standalone` — detecção, firewall, API e interface web em um único processo.
- `server` — nó central que mantém a lista compartilhada de bloqueios, recebe relatórios dos agentes, distribui pacotes de assinaturas, envia alertas no Telegram e serve a interface web.
- `agent` — agente de borda que inspeciona o tráfego local e atualiza o `nftables` localmente, mesmo se o servidor central estiver temporariamente inacessível.

## O que inclui

- **Base de assinaturas (`sigdb`)**: 70 regras integradas mais feeds externos (CISA KEV, Nuclei, ET Open, Abuse.ch Feodo Tracker, Spamhaus DROP, OWASP CRS 913–944, Neo23x0/signature-base). A correspondência usa `aho-corasick` e `regex-automata` em tempo linear (sem ReDoS). Os pacotes são assinados com `Ed25519` e compactados com `zstd`, com `overrides.json` local, rollout canary e rollback.
- **Sensor de pacotes (`AF_PACKET`, Linux)**: captura passiva em todas as interfaces ou em uma `--iface` específica. Detecta varreduras TCP (SYN, XMAS, NULL, SYN+FIN), sondagens UDP (DPI/QUIC/SIP/HTTP) e sondagens de amplificação (NTP, SNMP, SSDP, Memcached, DNS `ANY`). Também analisa TLS `ClientHello` (`SNI`, `JA3`, `JA4`) e sondagens L7 (SSH, Redis, Docker API, SMB, RDP). Portas isca opcionais e um coletor NetFlow v5/v9/IPFIX estão integrados.
- **Firewall (`nftables`)**: atualizações em lote para os sets `blocked_v4`/`blocked_v6` com timeouts e contadores `counter drop`, com fallback para `iptables`/`ip6tables` se `nft` não estiver disponível. Pacotes repetidos de IPs já banidos não estendem o TTL e são contabilizados como `dropped_by_nft`.
- **Rastreamento de picos de PPS**: um Count-Min Sketch fixo de 128 KB e um rastreador Space-Saving Top-K de 16 posições monitoram `--under-attack-pps`. Quando acionado, o resumo da onda registra os principais pares `port/proto`, principais origens, eventos detectados e bloqueios aplicados. A interface exibe gráficos PPS por nó ao vivo e o Telegram recebe um gráfico PNG automaticamente. A agregação `/24` opcional (`--auto-agg-24-threshold`) pode bloquear sub-redes após múltiplos atacantes distintos.
- **Inspeção HTTPS e de logs**: espelhamento fail-open de requisições `:443` a partir do Nginx/Angie (`POST /api/v1/inspect`, sempre retorna `204`), observadores `tail -F` integrados para logs de serviços (Nginx/Angie, SSH/SFTP, FreePBX/Asterisk, FreeSWITCH, e-mail, bancos de dados, regex personalizada) e um `Learning Mode` sem bloqueios para calibração.
- **Whitelist**: loopback e faixas RFC1918 (`127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPs confiáveis e IPs de agentes registrados são sempre protegidos. Sub-redes públicas de operadores (incluindo exemplos de documentação como `203.0.113.0/24`) só são protegidas quando adicionadas via `ATTACK_ANALYZER_WHITELIST` ou `whitelist_cidrs`.
- **Alertas no Telegram**: Bot API direta, `telegram_api_base` personalizado ou relay através de um agente estrangeiro do cluster. O roteamento pode ser definido por severidade/categoria (`immediate`, `digest`, `off`), e ocorrências repetidas de `dropped_by_nft` são agrupadas em resumos periódicos.
- **FastNetMon (100–400 Gbps)**: integração por webhook para FastNetMon Community e Advanced em modo `signal_only` (padrão) ou `sync_bans`, com limitação de taxa, prefixos protegidos e relay opcional através de agentes.

![Exemplo de gráfico PPS no Telegram](docs/images/telegram-pps-chart.png)

## Limitações

- Ele **não absorve DDoS volumétrico por conta própria**. Mitigação upstream (FastNetMon com BGP RTBH/FlowSpec ou scrubbing do provedor) é necessária para proteger a capacidade do link.
- PPS alto sozinho não aciona bloqueios; apenas endereços que correspondem a assinaturas ou heurísticas L4 são bloqueados.
- `AF_PACKET` e `nftables` funcionam apenas no Linux. Builds para Windows suportam HTTP/API, correspondência de assinaturas, calibração de logs e modo `agent` sem captura bruta de pacotes.

## Início rápido

Copie [`.env.example`](.env.example) para `.env` (ou `/etc/attack-analyzer.env` com permissão `0600`) e defina os tokens e `ATTACK_ANALYZER_WHITELIST`.

```bash
# Testes e build
cargo test --offline --all-targets
cargo build --release --offline

# Execução local para avaliação
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Servidor central
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Agente de borda Linux (root ou CAP_NET_RAW + CAP_NET_ADMIN)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## Documentação

- [Wiki](wiki/Home.md) — guias de instalação, configuração, API e solução de problemas.
- [docs/architecture.md](docs/architecture.md) — arquitetura do processo, fluxo de pacotes, invariantes e mapa de módulos *(em russo)*.
- [docs/tech-stack.md](docs/tech-stack.md) — dependências, compilação cruzada `musl` e suporte a sistemas operacionais *(em russo)*.
- [docs/protocols.md](docs/protocols.md) — API REST/SSE, protocolo de cluster, espelho Nginx, `nftables`, formatos de arquivo e variáveis de ambiente *(em russo)*.
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — configuração do FastNetMon Community e Advanced *(em russo)*.
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — notas de espelhamento HTTPS *(em russo)*.
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — notas para CentOS 6 e FreeBSD 8+ *(em russo)*.
- [AGENTS.md](AGENTS.md) — convenções do repositório e status das especificações *(em russo)*.

## Especificações (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — motor principal, armadilhas HTTP/UDP, firewall
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — base de assinaturas e pacotes ([base de conhecimento](specs/002-exploit-signature-db/knowledge-base.md), [desempenho](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — cluster servidor/agente e deploy via SSH
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, decodificadores L7, Count-Min Sketch, NetFlow/IPFIX, portas isca
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`, calibração de logs, `Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — integração com FastNetMon
