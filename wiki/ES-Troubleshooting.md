# Solución de problemas

**Idiomas / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · **Español** · [Français](FR-Troubleshooting) · [Deutsch](DE-Troubleshooting) · [Português](PT-BR-Troubleshooting) · [العربية](AR-Troubleshooting) · [हिन्दी](HI-Troubleshooting) · [日本語](JA-Troubleshooting) · [한국어](KO-Troubleshooting)

## Comprobación de estado

```bash
curl http://127.0.0.1:9095/api/v1/health
```

Usa `/api/v1/status` con el token Bearer de administración para obtener detalles en tiempo de ejecución.

## Fallos de autenticación

- Confirma `ATTACK_ANALYZER_TOKEN` para los endpoints de administración
- Confirma `ATTACK_ANALYZER_AGENT_TOKEN` para los endpoints de clúster
- Para agentes revocados, inspecciona `/api/v1/cluster/agents`
- Las solicitudes EventSource del navegador pueden usar `?token=`

## El cortafuegos no descarta paquetes

Comprueba:

- El proceso tiene root o `CAP_NET_ADMIN`
- `ATTACK_ANALYZER_FIREWALL=true`
- nftables o iptables está presente
- El objetivo no está en la lista blanca
- El TTL del bloqueo existente no es permanente ni más largo que el bloqueo solicitado
- No existe solapamiento de intervalos para un CIDR amplio

## El sensor de paquetes no ve tráfico

Comprueba:

- El proceso tiene root o `CAP_NET_RAW`
- `ATTACK_ANALYZER_SNIFF=true`
- La configuración de interfaz es correcta
- El tráfico en espejo llega al nodo
- El host no está dentro de un contenedor sin acceso a sockets en bruto

## El agente está fuera de línea

Comprueba:

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- discrepancia en el token del clúster
- accesibilidad del servidor
- registros de heartbeat del agente

## Falla la verificación del paquete

Comprueba:

- La clave pública coincide con la clave privada de firma
- Los valores SHA-256 y Ed25519 del paquete están intactos
- El directorio del paquete es legible
- Existe el paquete anterior para revertir

## Etiqueta `DDoS` falsa en tráfico normal

- Configura `ATTACK_ANALYZER_IFACE` con la interfaz externa (por ejemplo `eth0` o `ens160`) para no contar paquetes internos de VPN o loopback.
- Eleva `ATTACK_ANALYZER_UNDER_ATTACK_PPS` por encima del tráfico pico normal del nodo.
- Revisa el desglose de la oleada en la tarjeta del agente: si indica `0` amenazas y `0` bloqueos, el pico fue tráfico limpio.

## Telegram no se entrega

Comprueba:

- Token del bot e ID del chat
- `ATTACK_ANALYZER_TG_API_BASE`
- política por categoría e intervalo de resumen
- accesibilidad de la retransmisión del clúster (para gráficos PNG, asegúrate de que los agentes de retransmisión ejecuten una compilación que admita `photo_b64`)

Nunca pegues un token de bot activo ni una clave privada en un issue de GitHub o un fragmento de registro.
