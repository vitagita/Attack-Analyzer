# Feature Specification: Self-Learning Feedback Loop, Service Log Watchers & Dry-Run Calibration

**Feature Branch**: `005-self-learning-and-log-watch`

**Created**: 2026-12-25

**Status**: Implemented (v2.0.0 — Pure Rust, Zero Python)

**Input**: Пользовательское дообучение анализатора под разнородные сервисы (`HTTPS`, `SSH/SFTP`, кастомные демоны) без ложных блокировок: белый список маршрутов с защитой от обходов, локальный корпус «чистых» запросов для FP Safety Gate, обратная связь в 1 клик («Это не атака» / «Подтвердить атаку»), встроенный Pure Rust анализатор логов сервисов (`tail -F` с отслеживанием `inode`/logrotate), dry-run калибровка по историческим логам и режим `Learning Mode` (24–72 ч).

---

## User Scenarios & Testing *(mandatory)*

### User Story 1 - One-Click Feedback Loop (`allow_paths.json` + `clean_corpus.json` + `overrides.json`) (Priority: P1)

Оператор видит в Live Terminal / Forensic Drawer ложное срабатывание (например, обновление Android-клиента `GET /api/v1/client/version?platform=android` или скачивание `/api/v1/client/download/android-apk`). Одним нажатием **«✓ Не атака»** система:
1. Разбанивает IP (если был забанен) и публикует кластерную дельту `remove`.
2. Сохраняет маршрут в `allow_paths.json` (`exact` или `prefix`, метод, опционально `user_agent_contains` / `host_contains`) и немедленно обновляет `AllowPathHandle` в памяти без рестарта.
3. Добавляет запрос в `clean_corpus.json`, который автоматически проверяется в **FP Safety Gate** (`run_fp_safety_gate_with_corpus`) при каждом будущем обновлении фидов.
4. При наличии `SIG-...` добавляет локальный override (`disabled: true` или `mode: "audit"`) в `overrides.json` и перекомпилирует `sigdb`.

**Инвариант Anti-Evasion:** Любое правило из `allow_paths.json` автоматически отклоняется, если путь или query содержит символы обхода/инъекции (`..`, `%2e`, `%2f`, `\`, `<`, `>`, `;`, `|`, `${`, `\0`, `%00`, `'`, `"`, `` ` ``).

### User Story 2 - Pure Rust Service Log Watchers (`log_watches.json`) (Priority: P1)

Зашифрованные протоколы (`SSH` / `SFTP`) и HTTP-коды ответа (`200 OK` vs `401/403/404`) не видны в одном лишь HTTP-запросе или пакетах `AF_PACKET`. Модуль [`src/analyzer/log_watch.rs`](../../src/analyzer/log_watch.rs) работает как встроенный неблокирующий `tail -F` (с отслеживанием `inode` и ротации логов, старт с EOF, лимит строки `8 KB`):
- **`nginx` / `angie` / `apache`:** парсит Combined и JSON `access.log`, коррелирует `status_code`: `2xx` игнорируются для авто-банов, `401/429` → `log_http_bruteforce`, `403/404` на чувствительные пути (`/.env`, `/.git`, `/wp-login`, `/admin/config.php` и др.) → `log_http_scan`, прочие `4xx/5xx` проверяются через `CompiledSignatureDb` с учётом `AllowPathHandle`.
- **`sshd_sftp`:** парсит `/var/log/auth.log` / `/var/log/secure` / `journald` — `Failed password`, `Invalid user`, `kex_exchange_identification`, `Did not receive identification string` ведут к страйкам и бану в `nftables` + кластер `ban_seq`; успешные входы (`Accepted publickey/password`, `subsystem request for sftp`) получают **15-минутное окно доверия** (`recent_auth_ok`, макс. `4 096` IP).
- **`freepbx` / `asterisk`:** парсит `/var/log/asterisk/full` и `/var/log/asterisk/security` (`InvalidPassword`, `ChallengeResponseFailed`, `InvalidAccountID`, `FailedACL`, `Wrong password`, `No matching peer found`, `rejected because extension not found` → бан; `SuccessfulAuth`, `Registered SIP`, `is now Reachable` → 15m окно доверия).
- **`freeswitch`:** парсит `/var/log/freeswitch/freeswitch.log` (`SIP auth failure`, `Can't find user`, `Failed Registration`, `Rejected by acl` → бан; `Successfully registered`, `SIP auth OK` → 15m окно доверия). Режим `voip` автоматически пробует оба парсера.
- **`mail` (`postfix` / `dovecot` / `exim`):** парсит `/var/log/mail.log`, `/var/log/maillog`, `/var/log/exim4/mainlog` (`SASL ... authentication failed`, `Relay access denied`, `lost connection after AUTH`, `Aborted login (auth failed`, `password mismatch`, `authenticator failed`, `rejected RCPT` → бан; `Login: user=<...>` / `sasl_username=` → 15m окно доверия).
- **`database` (`postgres` / `mysql` / `mariadb` / `redis` / `mongodb`):** парсит логи БД (`password authentication failed`, `no pg_hba.conf entry`, `Access denied for user`, `Possible SECURITY ATTACK`, `WRONGPASS`, `Authentication failed` → бан; `connection authorized` → 15m окно доверия).
- **`auto` (файл или каталог рекурсивно):** `detect_log_format` / `discover_log_files` + `POST /api/v1/learning/discover-logs` и `attack-analyzer --learn-log /var/log`.
- **`custom`:** пользовательский линейный шаблон `regex-automata` (0 риска ReDoS) с именованной группой `(?P<ip>...)` (или fallback на первый валидный IP в строке).

### User Story 3 - Dry-Run Log Calibration (`--learn-log` & Web UI) (Priority: P2)

Перед включением жёстких блокировок на новом сервере администратор прогоняет исторический лог строго в read-only режиме (0 банов, 0 алертов):
- CLI: `attack-analyzer --learn-log /var/log/nginx/access.log --learn-format nginx` (или `sshd_sftp` / `custom --learn-regex '...'`).
- API: `POST /api/v1/learning/calibrate`.
- Отчёт `CalibrationReport` содержит: `fp_candidates` (правила, зацепившие `200 OK` или много разных IP), `allow_path_candidates` (частые `2xx`-маршруты) и `attack_candidates` (топ атакующих IP).

### User Story 4 - Learning Mode / Baseline Window (24–72 h) (Priority: P2)

В режиме `Learning Mode` (сохраняется в `state.json` как `learning_mode_until`) движок `Engine::record_event` переводит все автоматические срабатывания в `action = "learning_audit"` **без начисления страйков и без авто-бана**, собирая статистику по `SIG-...` / категориям (`hits`, `unique_ips`, `sample_target`) для обзора и исключения в 1 клик.

---

## API & Файлы состояния

| Метод | Путь | Назначение |
|---|---|---|
| `GET` | `/api/v1/learning/status` | Статус `Learning Mode`, счётчики `allow_paths`, `clean_corpus`, `log_watches` и живая статистика правил |
| `POST` | `/api/v1/learning/mode` | Включение на `duration_hours` (`1..=720`) или выключение `Learning Mode` |
| `GET` / `PUT` | `/api/v1/learning/allow-paths` | Просмотр и замена `allow_paths.json` с горячей перезагрузкой |
| `GET` | `/api/v1/learning/clean-corpus` | Просмотр пользовательских чистых запросов `clean_corpus.json` |
| `POST` | `/api/v1/learning/not-an-attack` | Обратная связь «Не атака»: разбан + `allow_paths` + `clean_corpus` + `overrides` (`disabled`/`audit`) |
| `POST` | `/api/v1/learning/confirm-attack` | Подтверждение атаки: бан + дельта на кластер + эскалация правила в `instant_ban` |
| `POST` | `/api/v1/learning/calibrate` | Dry-run сканирование лога (`nginx` / `sshd_sftp` / `freepbx` / `freeswitch` / `mail` / `database` / `auto` / `custom`), поддерживает `agent_id` для проксирования на агент |
| `POST` | `/api/v1/learning/discover-logs` | Рекурсивный поиск и классификация логов в каталоге, поддерживает `agent_id` для проксирования на агент |
| `GET` / `PUT` | `/api/v1/learning/log-watches` | Просмотр и сохранение `log_watches.json`, поддерживает `?agent_id=` для проксирования на агент |
| `GET` | `/api/v1/cluster/allow-paths` | Кластерная выдача `allow_paths.json` и SHA-256 `hash` для агентов (`agent_token`) |
| `POST` | `/api/v1/cluster/learning/calibrate` | Локальный dry-run скан лога на ноде агента (`agent_token`) |
| `POST` | `/api/v1/cluster/learning/discover-logs` | Локальный рекурсивный поиск логов на ноде агента (`agent_token`) |
| `GET` / `PUT` | `/api/v1/cluster/learning/log-watches` | Управление `log_watches.json` на ноде агента (`agent_token`) |

**Кластерная синхронизация обучения (`heartbeat`):**
- Центральный сервер возвращает `allow_paths_hash`, `learning_mode_active` и `learning_mode_until` в каждом ответе `POST /api/v1/cluster/heartbeat`.
- Агенты автоматически подтягивают и атомарно сохраняют `allow_paths.json` при смене SHA-256, а также синхронизируют `learning_mode_until` (отключая локальный `--sniff-autoban` и переводя события сниффера в `learning_audit`).
- При активном `Learning Mode` центральный сервер также не публикует `req.bans` из `POST /api/v1/cluster/reports` и переводит срабатывания `https_mirror` в `learning_audit`.
- **Единый экран обучения по всем нодам (`agent_id: "all"`):** `GET /api/v1/learning/log-watches?agent_id=all`, `POST /api/v1/learning/discover-logs` и `POST /api/v1/learning/calibrate` параллельно опрашивают центр и все онлайн-агенты (`JoinSet`), объединяют результаты с бейджами нод и статусом каждой ноды (`nodes[]`), а `LearningRuleStat.nodes` показывает, на каких серверах срабатывала каждая `SIG-...`.

**Файлы данных (`0600`, атомарная запись `tmp` + `rename`):**
- `allow_paths.json`
- `clean_corpus.json`
- `log_watches.json`
- `overrides.json`
- `state.json` (`learning_mode_until`)

---

## Инварианты безопасности

1. **Исключения не обходят инъекции:** `is_suspicious_uri_part()` блокирует `..`, `%2e`, `%2f`, `\`, `<`, `>`, `;`, `|`, `${`, `\0`, `%00`, `'`, `"`, `` ` `` до проверки любого правила из `allow_paths.json`.
2. **`audit_only`, `whitelist_skipped`, `learning_audit` и `dropped_by_nft` никогда не начисляют страйки и не вызывают `auto_blocked_ip`.**
3. **Пользовательские файлы (`allow_paths.json`, `clean_corpus.json`, `overrides.json`, `log_watches.json`) всегда имеют приоритет над внешними фидами** и сохраняются при ежедневных обновлениях `04:15 UTC`.
4. **Нулевой ReDoS:** пользовательские регулярные выражения компилируются только через линейный `regex-automata::meta::Regex`.
5. **Ограничения памяти:** `allow_paths` ≤ 512, `clean_corpus` ≤ 512, `recent_auth_ok` ≤ 4 096 IP (`15m`), `learning_stats` ≤ 256 ключей × 128 IP, строка лога ≤ `8 KB`.

---

## Реализация и проверка

- Модули: [`src/sigdb/learning.rs`](../../src/sigdb/learning.rs), [`src/analyzer/log_watch.rs`](../../src/analyzer/log_watch.rs), [`src/analyzer/engine.rs`](../../src/analyzer/engine.rs), [`src/sigdb/bundle.rs`](../../src/sigdb/bundle.rs), [`src/server/mod.rs`](../../src/server/mod.rs), [`src/store/mod.rs`](../../src/store/mod.rs), [`src/main.rs`](../../src/main.rs), [`web/index.html`](../../web/index.html) (`Learning & Logs` + кнопки в Forensic Drawer).
- Тесты: [`tests/learning_tests.rs`](../../tests/learning_tests.rs) (allow paths + anti-evasion, `clean_corpus` FP gate, парсеры Nginx/SSH-SFTP, grace window, dry-run калибровка, `Learning Mode`).
