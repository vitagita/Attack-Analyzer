# Instalação

**Idiomas / Languages:** [English](Installation) · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · [Español](ES-Installation) · [Français](FR-Installation) · [Deutsch](DE-Installation) · **Português** · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · [한국어](KO-Installation)

## Requisitos

- Linux ou sistema operacional compatível do tipo Unix
- Pelo menos 128 MiB de RAM para um processo com pacote de assinaturas habilitado
- `nftables` ou `iptables` para integração com firewall
- Root ou `CAP_NET_ADMIN` para alterações no firewall
- Root ou `CAP_NET_RAW` para `AF_PACKET`
- Um token de agente de cluster separado para implantações em múltiplos nós

## Distribuição offline

O tarball de lançamento do repositório deve conter o binário `attack-analyzer`, o pacote de assinaturas, as unidades systemd e as instruções de instalação. Copie-o para o host de destino e verifique `SHA256SUMS` antes da instalação.

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## Standalone (independente)

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth` é apenas para desenvolvimento local.

## Servidor central

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

Não habilite `nftables` no servidor central, a menos que ele esteja atuando intencionalmente como firewall de borda. Servidores de produção normalmente usam `--firewall=false`.

## Agente de borda

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_IFACE=eth0 \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

Defina `ATTACK_ANALYZER_IFACE` com sua interface de rede externa para que o tráfego interno de VPN ou loopback não infle as leituras de PPS.

## Espelho HTTPS

Posicione a configuração de espelho do Nginx ou Angie para que as requisições em `:443` sejam copiadas para `POST /api/v1/inspect`. Mantenha-a em modo *fail-open* para que sempre retorne `204 No Content`, mesmo quando o analisador estiver fora do ar. Consulte a [documentação de protocolos](../docs/protocols.md).

## systemd

Unidades de exemplo estão em [`deploy/systemd`](../deploy/systemd/). O serviço e o timer de atualização devem executar a atualização de feeds e a publicação de pacotes no agendamento UTC configurado.
