# Learning and logs

**Languages:** **English** · [Русский](RU-Learning-and-Logs) · [中文](ZH-CN-Learning-and-Logs) · [Español](ES-Learning-and-Logs) · [Français](FR-Learning-and-Logs) · [Deutsch](DE-Learning-and-Logs) · [Português](PT-BR-Learning-and-Logs) · [العربية](AR-Learning-and-Logs) · [हिन्दी](HI-Learning-and-Logs) · [日本語](JA-Learning-and-Logs) · [한국어](KO-Learning-and-Logs)

The learning subsystem reduces false positives and calibrates detector behavior against known traffic.

## Learning mode

Learning mode can be enabled for 1 to 720 hours:

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

Events marked in learning mode are audit-only and do not count strikes or trigger automatic bans.

## One-click feedback

- **Not an attack**: unblocks the target, adds it to the allow path/corpus where applicable, and disables or audits the implicated rule.
- **Confirm attack**: bans the target, sends a cluster delta, and escalates the implicated rule.

## Allow paths

`allow_paths.json` contains verified request paths. Evading forms are still checked before an allow exception is applied, including traversal, encoding, shell metacharacters, and control characters.

## Clean corpus

`clean_corpus.json` provides known-good requests to the FP Safety Gate. It is also used to avoid reintroducing a false positive during bundle rebuild.

## Log watchers

The Pure Rust tail watcher can follow:

- Nginx and Angie
- SSH and SFTP auth logs
- FreePBX, FreeSWITCH, and VoIP logs
- Custom linear regex-automata patterns

It follows logrotate replacement and inode changes without Python or shell tail wrappers.

## Calibration

Use read-only log calibration before changing production behavior:

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

Calibration reports hits without creating bans or changing state.
