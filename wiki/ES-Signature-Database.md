# Base de datos de firmas

**Idiomas / Languages:** [English](Signature-Database) · [Русский](RU-Signature-Database) · [中文](ZH-CN-Signature-Database) · **Español** · [Français](FR-Signature-Database) · [Deutsch](DE-Signature-Database) · [Português](PT-BR-Signature-Database) · [العربية](AR-Signature-Database) · [हिन्दी](HI-Signature-Database) · [日本語](JA-Signature-Database) · [한국어](KO-Signature-Database)

La base de datos de firmas compilada combina reglas seleccionadas, feeds de amenazas importados e inteligencia de amenazas adicional. El motor utiliza coincidencia de múltiples patrones con SIMD para una primera etapa rápida y verificación de expresiones regulares lineales para la validación final.

## Fuentes de feeds

El proyecto admite:

- CISA KEV
- Plantillas Nuclei de ProjectDiscovery
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- Reglas seleccionadas integradas

El recuento activo y la versión del paquete se informan mediante `/api/v1/sigdb/stats` y `/api/v1/sigdb/bundle`.

## Ciclo de vida del paquete

1. Descargar feeds y reconstruir `bundle.json`.
2. Ejecutar la compuerta de seguridad contra falsos positivos.
3. Firmar el paquete con Ed25519.
4. Comprimirlo con zstd.
5. Publicar un manifiesto.
6. Opcionalmente desplegar una versión canario en los IDs de agente seleccionados.
7. Promoverlo en todo el clúster o revertir al paquete anterior.

Nunca publiques ni distribuyas una clave privada de firma a los agentes. Los agentes solo necesitan `ATTACK_ANALYZER_BUNDLE_PUBKEY`.

## Anulaciones locales

`overrides.json` puede cambiar el comportamiento de una regla sin editar el paquete fuente. Usa el modo auditoría para investigación o el modo deshabilitado para un falso positivo verificado específicamente.

## Prueba de reglas

Usa `POST /api/v1/sigdb/test` con una solicitud en bruto para inspeccionar qué regla coincidió y la latencia medida.

Usa `GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>` para buscar reglas compiladas.

## Compuerta de seguridad

La publicación se bloquea si la caída en reglas activas supera el umbral configurado. Usa `--force-bundle` solo después de verificar que el conjunto de reglas eliminado es intencional.

Para detalles de diseño y datos de benchmarks, lee la [arquitectura de rendimiento](../specs/002-exploit-signature-db/performance-architecture.md).
