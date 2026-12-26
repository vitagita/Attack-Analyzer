# Aprendizaje y registros

**Idiomas / Languages:** [English](Learning-and-Logs) · [Русский](RU-Learning-and-Logs) · [中文](ZH-CN-Learning-and-Logs) · **Español** · [Français](FR-Learning-and-Logs) · [Deutsch](DE-Learning-and-Logs) · [Português](PT-BR-Learning-and-Logs) · [العربية](AR-Learning-and-Logs) · [हिन्दी](HI-Learning-and-Logs) · [日本語](JA-Learning-and-Logs) · [한국어](KO-Learning-and-Logs)

El subsistema de aprendizaje reduce los falsos positivos y calibra el comportamiento de los detectores frente al tráfico conocido.

## Modo de aprendizaje

El modo de aprendizaje puede habilitarse entre 1 y 720 horas:

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

Los eventos marcados en modo de aprendizaje son solo de auditoría y no contabilizan strikes ni activan bloqueos automáticos.

## Retroalimentación en un clic

- **No es un ataque**: desbloquea el objetivo, lo añade a la ruta permitida/corpus cuando corresponda y deshabilita o audita la regla implicada.
- **Confirmar ataque**: bloquea el objetivo, envía un delta de clúster y escala la regla implicada.

## Rutas permitidas

`allow_paths.json` contiene rutas de solicitud verificadas. Las formas evasivas siguen comprobándose antes de aplicar una excepción permitida, incluidos traversal, codificación, metacaracteres de shell y caracteres de control.

## Corpus limpio

`clean_corpus.json` proporciona solicitudes conocidas como válidas a la compuerta de seguridad contra falsos positivos (FP Safety Gate). También se usa para evitar reintroducir un falso positivo durante la reconstrucción del paquete.

## Vigilantes de registros

El vigilante *tail* en Rust puro puede seguir:

- Nginx y Angie
- Registros de autenticación SSH y SFTP
- Registros de FreePBX, FreeSWITCH y VoIP
- Patrones personalizados lineales de regex-automata

Sigue el reemplazo de logrotate y los cambios de inodo sin envoltorios en Python ni shell.

## Calibración

Usa la calibración de registros en modo de solo lectura antes de cambiar el comportamiento en producción:

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

La calibración informa coincidencias sin crear bloqueos ni modificar el estado.
