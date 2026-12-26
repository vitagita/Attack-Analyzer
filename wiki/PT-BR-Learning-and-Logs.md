# Aprendizado e logs

**Idiomas / Languages:** [English](Learning-and-Logs) · [Русский](RU-Learning-and-Logs) · [中文](ZH-CN-Learning-and-Logs) · [Español](ES-Learning-and-Logs) · [Français](FR-Learning-and-Logs) · [Deutsch](DE-Learning-and-Logs) · **Português** · [العربية](AR-Learning-and-Logs) · [हिन्दी](HI-Learning-and-Logs) · [日本語](JA-Learning-and-Logs) · [한국어](KO-Learning-and-Logs)

O subsistema de aprendizado reduz falsos positivos e calibra o comportamento do detector em relação ao tráfego conhecido.

## Modo de aprendizado

O modo de aprendizado pode ser habilitado de 1 a 720 horas:

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

Eventos marcados no modo de aprendizado são apenas para auditoria e não contabilizam strikes nem acionam bloqueios automáticos.

## Feedback em um clique

- **Não é um ataque**: desbloqueia o alvo, adiciona-o ao caminho permitido/corpus quando aplicável e desabilita ou audita a regra envolvida.
- **Confirmar ataque**: bloqueia o alvo, envia um delta de cluster e escala a regra envolvida.

## Caminhos permitidos

`allow_paths.json` contém caminhos de requisição verificados. Formas evasivas ainda são verificadas antes que uma exceção de permissão seja aplicada, incluindo traversal, codificação, metacaracteres de shell e caracteres de controle.

## Corpus limpo

`clean_corpus.json` fornece requisições sabidamente legítimas para o gate de segurança contra falsos positivos (FP Safety Gate). Ele também é usado para evitar a reintrodução de um falso positivo durante a reconstrução do pacote.

## Monitores de log

O monitor *tail* em Rust puro pode acompanhar:

- Nginx e Angie
- Logs de autenticação SSH e SFTP
- Logs de FreePBX, FreeSWITCH e VoIP
- Padrões personalizados lineares do regex-automata

Ele acompanha substituições do logrotate e mudanças de inode sem wrappers em Python ou shell.

## Calibração

Use a calibração de logs somente leitura antes de alterar o comportamento em produção:

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

A calibração relata ocorrências sem criar bloqueios ou alterar o estado.
