# Instalación

**Idiomas / Languages:** [English](Installation) · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · **Español** · [Français](FR-Installation) · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · [한국어](KO-Installation)

## Requisitos

- Linux o un sistema operativo tipo Unix compatible
- Al menos 128 MiB de RAM para un proceso con paquete de firmas habilitado
- `nftables` o `iptables` para la integración con el cortafuegos
- Root o `CAP_NET_ADMIN` para cambios en el cortafuegos
- Root o `CAP_NET_RAW` para `AF_PACKET`
- Un token de agente de clúster separado para despliegues multinodo

## Distribución sin conexión

El archivo tarball de lanzamiento del repositorio debe contener el binario `attack-analyzer`, el paquete de firmas, las unidades systemd y las instrucciones de instalación. Cópialo al host de destino y verifica `SHA256SUMS` antes de instalar.

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## Independiente (standalone)

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth` es solo para desarrollo local.

## Servidor central

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

No habilites `nftables` en el servidor central a menos que actúe intencionadamente como cortafuegos perimetral. Los servidores de producción suelen usar `--firewall=false`.

## Agente perimetral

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

Configura `ATTACK_ANALYZER_IFACE` con tu interfaz externa para que el tráfico interno de VPN o loopback no infle las lecturas de PPS.

## Espejo HTTPS

Coloca la configuración de espejo de Nginx o Angie para que las solicitudes a `:443` se copien a `POST /api/v1/inspect`. Mantenlo en modo *fail-open* para que siempre devuelva `204 No Content`, incluso si el analizador está caído. Consulta la [documentación de protocolos](../docs/protocols.md).

## systemd

Las unidades de ejemplo se encuentran en [`deploy/systemd`](../deploy/systemd/). El servicio y el temporizador de actualización deben ejecutar la renovación de feeds y la publicación de paquetes según el horario UTC configurado.
