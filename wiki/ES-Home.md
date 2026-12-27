# Wiki de OBWG Attack Analyzer

**Idiomas / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · **Español** · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer es un servicio en Rust para detectar escáneres de red, exploits web comunes e intentos de fuerza bruta, y bloquear las direcciones infractoras mediante `nftables` (con respaldo en `iptables`). Se compila en un único binario sin dependencia de Python y funciona de forma independiente, como servidor central o como agente perimetral.

| Portada | Arquitectura |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Mapa de documentación

- [Instalación](ES-Installation) — instalación del binario y modos de servicio
- [Configuración](ES-Configuration) — opciones de CLI, variables de entorno, secretos y `state.json`
- [Arquitectura](ES-Architecture) — flujo de paquetes, módulos e invariantes
- [Clúster](ES-Cluster) — sincronización servidor/agente, telemetría de oleadas y gráficos PPS
- [API REST y SSE](ES-REST-and-SSE-API) — endpoints y autenticación
- [Base de datos de firmas](ES-Signature-Database) — feeds, paquetes firmados, anulaciones y pruebas
- [Sensor y cortafuegos](ES-Sensor-and-Firewall) — `AF_PACKET`, `nftables`, picos de PPS y señuelos
- [Aprendizaje y registros](ES-Learning-and-Logs) — retroalimentación de falsos positivos y calibración de registros
- [Telegram](ES-Telegram) — Bot API, retransmisión, resúmenes y alertas con gráfico PNG de PPS
- [FastNetMon](ES-FastNetMon) — integración de webhook de 100–400 Gbps
- [Solución de problemas](ES-Troubleshooting) — comprobaciones y correcciones comunes
- [Desarrollo](ES-Development) — comandos de compilación, pruebas y benchmarks

## Alcance y límites

- No detiene por sí solo la saturación volumétrica del enlace; combínalo con FastNetMon (BGP RTBH/FlowSpec) o mitigación del proveedor.
- Un PPS alto por sí solo no bloquea direcciones: solo se bloquea el tráfico que coincide con firmas o heurísticas L4.
- `AF_PACKET` y `nftables` solo están disponibles en Linux.

## Notas de seguridad

Nunca hagas commit de `.env`, `/etc/attack-analyzer*.env`, `state.json`, tokens de Telegram ni claves privadas de firma de paquetes. Mantén separados los tokens Bearer de administración y de agente. Los rangos de loopback y RFC1918 siempre están en la lista blanca; añade explícitamente las redes públicas de operadores mediante `ATTACK_ANALYZER_WHITELIST`.
