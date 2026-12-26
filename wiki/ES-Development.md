# Desarrollo

**Idiomas / Languages:** [English](Development) · [Русский](RU-Development) · [中文](ZH-CN-Development) · **Español** · [Français](FR-Development) · [Deutsch](DE-Development) · [Português](PT-BR-Development) · [العربية](AR-Development) · [हिन्दी](HI-Development) · [日本語](JA-Development) · [한국어](KO-Development)

## Requisitos

- Toolchain de Rust 2021
- Dependencias de Cargo sin conexión en caché en el host de compilación
- Node.js solo para validar el JavaScript incrustado
- Privilegios de Linux para pruebas de integración de paquetes/cortafuegos

## Compilación y pruebas

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

Usa la opción sin conexión (`--offline`) para compilaciones reproducibles del repositorio.

## Validación de la UI incrustada

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## Benchmarks

```bash
cargo run --release --example bench_sigdb
```

## Ubicaciones de pruebas

- `tests/` para cobertura de integración
- `examples/bench_sigdb.rs` para rendimiento de firmas
- Pruebas unitarias a nivel de módulo para comportamiento de análisis y estado

## Antes de un cambio en producción

1. Añade una prueba enfocada al comportamiento modificado.
2. Ejecuta todos los targets.
3. Compila el binario de release.
4. Valida el JavaScript incrustado cuando cambie el código de la UI.
5. Verifica las invariantes de lista blanca y clúster.
6. Compila y verifica el paquete de firmas cuando cambie el código de feeds.
7. Usa la compuerta de seguridad contra falsos positivos (FP Safety Gate) y el despliegue canario para la promoción del paquete.

## Límites de contribución

- Solo Rust puro: sin tiempo de ejecución de Python, importadores, scripts de compilación ni instaladores
- Preserva las invariantes de lista blanca y anti-envenenamiento
- Mantén los secretos fuera del control de versiones
- No modifiques árboles de trabajo no relacionados ni infraestructura de operadores
