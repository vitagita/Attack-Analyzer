# Wiki de OBWG Attack Analyzer

**Idiomas / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · **Español** · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer es un analizador autónomo de ataques de red de alto rendimiento escrito en Rust puro. No tiene dependencia de tiempo de ejecución de Python y puede funcionar como un nodo independiente, un servidor central o un agente perimetral.

| Portada | Arquitectura |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## Mapa de documentación

- [Instalación](ES-Installation) - instalación del binario y configuración del servicio
- [Configuración](ES-Configuration) - opciones de CLI, variables de entorno, secretos y archivos de estado
- [Arquitectura](ES-Architecture) - flujo de procesamiento e invariantes del sistema
- [Clúster](ES-Cluster) - operación servidor/agente y sincronización de bloqueos
- [API REST y SSE](ES-REST-and-SSE-API) - endpoints y autenticación
- [Base de datos de firmas](ES-Signature-Database) - feeds, paquetes, despliegue canario y prueba de firmas
- [Sensor y cortafuegos](ES-Sensor-and-Firewall) - AF_PACKET, nftables, contadores y servicios señuelo
- [Aprendizaje y registros](ES-Learning-and-Logs) - retroalimentación de falsos positivos y calibración de registros
- [Telegram](ES-Telegram) - notificaciones directas, retransmisión, políticas y entrega de resúmenes
- [FastNetMon](ES-FastNetMon) - integración de webhook de nivel operador
- [Solución de problemas](ES-Troubleshooting) - diagnóstico y recuperación
- [Desarrollo](ES-Development) - compilación, pruebas, benchmarks y flujo de contribución

## Documentación fuente

- [Arquitectura](../docs/architecture.md)
- [Stack tecnológico](../docs/tech-stack.md)
- [Protocolos y API](../docs/protocols.md)
- [Notas de HTTPS para Nginx/Angie/Apache](../docs/agent-https-protection-notes.md)
- [Compatibilidad con SO antiguos](../docs/legacy-os-compatibility-plan.md)
- [Guía de FastNetMon](../docs/fastnetmon-integration.md)

## Notas de seguridad

Nunca hagas commit de `.env`, `/etc/attack-analyzer*.env`, `state.json`, credenciales de Telegram ni claves privadas de firma de paquetes. Mantén separados los tokens Bearer de administración y de clúster. Los rangos integrados de loopback y RFC1918 siempre están en la lista blanca; añade explícitamente las redes de operadores y monitoreo mediante `ATTACK_ANALYZER_WHITELIST`.
