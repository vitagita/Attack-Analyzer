# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**Idiomas / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · **Português** · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

Um analisador autônomo de ataques de rede em cluster e de alto desempenho escrito em **Pure Rust** (zero Python): `tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + conjuntos `nftables` em lote + interface **Liquid Stealth SOC v2** integrada.

## Visão geral e capturas

| Capa | Arquitetura do cluster |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**Exemplo de gráfico PPS (PNG em Pure Rust) enviado automaticamente ao Telegram quando `under_attack_pps` é excedido:**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## Principais recursos (v2.0.0)

- **Binário único em 3 modos:** `--mode standalone | server | agent` (autonomia Local-First dos agentes, Anti-Poisoning, sincronização delta `ban_seq`).
- **Base de assinaturas `sigdb` (`9.535` regras, assinada com `Ed25519` + `zstd 346 KB`):** `70` integradas + **8 feeds externos** (**CISA KEV**, **Nuclei**, **ET Open**, **Abuse.ch Feodo Tracker**, **Spamhaus DROP**, **OWASP CRS 913–944**, **Neo23x0/signature-base**) — Stage 0–5 SIMD `aho-corasick` + `regex-automata` linear (`100k CVE`: `p50 = 0.33 µs`), FP Safety Gate, `overrides.json`, rollback, implantação canary e timer diário do `systemd` às `04:15 UTC`.
- **Sensor passivo Linux `AF_PACKET` (`--sniff`, `--sniff-autoban`):** captura todas as interfaces de rede (`SOCK_RAW`, `ETH_P_ALL`), analisa Ethernet II/VLAN/Raw-L3/HTTP e detecta varreduras TCP XMAS/NULL/SYN-FIN/SYN e scanners UDP de alta confiança (`dpi_active_probe`, RFC 9000 GREASE `quic_scanner_probe` em `:443`, `sip_scanner`, `http_udp_scanner`).
- **Firewall `nftables` em lote (`--firewall`):** tabela `inet attack_analyzer` (`priority -10`), sets O(1) `whitelist_v4/v6` e `blocked_v4/v6` (`flags interval, timeout`), **`counter drop`** consultado a cada `5s` com telemetria por agente, proteção contra sobreposição CIDR, nova tentativa linha a linha e fallback para `iptables`/`ip6tables`. Pacotes repetidos de IPs banidos são marcados como `dropped_by_nft` sem sobrescrever o TTL.
- **Notificações inteligentes no Telegram:** Bot API direta + relay automático via nós estrangeiros do cluster (`POST /api/v1/cluster/telegram/relay`), `telegram_api_base` configurável (`ATTACK_ANALYZER_TG_API_BASE`) para clusters exclusivamente na Rússia, mascaramento de tokens nos logs, política de roteamento por nível/categoria (`immediate` / `digest` / `off` / `inherit`) e resumo horário de `dropped_by_nft` (além de `POST /api/v1/telegram/digest/flush` manual).
- **Autoaprendizado e análise de logs de serviços (`005`):** feedback em 1 clique (**"✓ Não é um ataque"** / **"⚠ Confirmar ataque"**), `allow_paths.json` personalizável (com proteção anti-evasão), `clean_corpus.json` no FP Safety Gate, observador de logs Pure Rust `tail -F` integrado (`nginx`/`angie`, `sshd_sftp` com janela de confiança de 15m, `custom` com `regex-automata` linear), calibração dry-run `--learn-log` e `Learning Mode` (24–72 h).
- **Espelho HTTPS (`:443`) fail-open para Nginx/Angie:** `POST /api/v1/inspect` (`204 No Content`, timeouts `50ms/100ms`, corpo de até `64 KB`).
- **Proteção contra DDoS Smokescreen:** buffer protegido dedicado `critical_incidents` e canal prioritário no Telegram (`biased;`).
- **Whitelist inviolável:** `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12` e `192.168.0.0/16` são protegidos por padrão, além de `whitelist_cidrs`, `trusted_ips` e os IPs de todos os agentes configurados pelo usuário. As sub-redes de documentação `203.0.113.0/24` e `198.51.100.0/24` são exemplos de endereços de teste/operador e só são protegidas após serem adicionadas a `ATTACK_ANALYZER_WHITELIST` ou `whitelist_cidrs`.
- **Interface Liquid Stealth SOC v2 (`web/index.html`):** topologia ao vivo de 5 nós, mapa mundial equiretangular, Live Terminal com selos `NFT DROP` / `BANNED` / `AUDIT`, contadores `NFT drops` nos KPIs e cartões de agentes, gestão de feeds/pacotes, cartão de política de notificações do Telegram, banimento em lote IP/CIDR, SIMD Playground e SSE em tempo real.

## Documentação

- **[Wiki](wiki/Home.md)** — mapa de guias de instalação, configuração, cluster, API e operação *(em inglês)*
- **[docs/architecture.md](docs/architecture.md)** — arquitetura, diagramas Mermaid, topologia de produção de 5 nós, invariantes, módulos e desempenho *(em russo)*
- **[docs/tech-stack.md](docs/tech-stack.md)** — stack técnico, dependências do `Cargo.toml`, compilação cruzada `musl` e matriz de compatibilidade de SO *(em russo)*
- **[docs/protocols.md](docs/protocols.md)** — contrato completo da API REST/SSE (22 endpoints), protocolo de cluster, espelho Nginx, `AF_PACKET`, `nftables`, formatos de arquivo e `ENV` *(em russo)*
- **[AGENTS.md](AGENTS.md)** — guia para agentes de IA e desenvolvedores, status das especificações e regras operacionais *(em russo)*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — notas de proteção HTTPS (Nginx / Angie / Apache) *(em russo)*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — plano de compatibilidade com CentOS 6 e FreeBSD 8+ *(em russo)*

## Especificações (`specs/`)

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — implementado
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — implementado ([base de conhecimento](specs/002-exploit-signature-db/knowledge-base.md), [desempenho](specs/002-exploit-signature-db/performance-architecture.md))
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — implementado
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — implementado (`AF_PACKET`, `nftables counter drop`, TLS `JA3`/`JA4`, decodificadores L7, Smokescreen CMS, NetFlow v5/v9/IPFIX, portas isca)
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — implementado (`allow_paths.json`, `clean_corpus.json`, `log_watches.json`, `--learn-log`, `Learning Mode`, modo de cluster `all`)
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — implementado (integração com FastNetMon Community/Advanced para 100–400 Gbps)

## Início rápido

```bash
# Verificação, testes e build release
cargo test --offline --all-targets
cargo build --release --offline

# Execução local (dev)
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# Produção: servidor central
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Produção: agente edge (Linux root)
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

Referência completa de API e variáveis de ambiente: **[docs/protocols.md](docs/protocols.md)**.

### Especificações e documentação
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`, TLS `JA3`/`JA4`, decodificadores L7, Smokescreen CMS, NetFlow v5/v9/IPFIX, portas isca
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — autoaprendizado, `allow_paths.json`, `log_watches.json`, modo de cluster `all`
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — integração FastNetMon de operadora (100–400 Gbps)
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — guia de configuração do FastNetMon Community & Advanced
- [`.env.example`](.env.example) — modelo de variáveis de ambiente (segredos e IPs reais nunca são armazenados no Git)
