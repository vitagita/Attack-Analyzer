# Заметки: План полной совместимости (Debian 10+, CentOS 6+, FreeBSD 8+)

**Проект:** `obwg-attack-analyzer`  
**Дата:** 2026-12-24  
**Статус:** На обсуждении (решение пока не принято, в код не внесено)  
**Текущий офлайн-комплект:** `dist/attack-analyzer-v2.0.0.tar.gz` (`8.8M`, SHA-256 `1b01b76d04038e3cfe33ec8aef9c5cd6b764c3a8e09e250b302f4d766bdd19af`)  
**Связанные спецификации:** [`003-agent-server-cluster`](../specs/003-agent-server-cluster/spec.md), [`004-tcp-udp-packet-sensor`](../specs/004-tcp-udp-packet-sensor/spec.md)

---

## 1. Текущее состояние требований

| Платформа / роль | Статус в `v2.0.0` | Что уже готово | Что осталось |
|---|---|---|---|
| **Debian 13 (Trixie) `x86_64`** (сервер и агент) | Готово | `linux-x86_64-musl` (`static-pie`, `6.3M`) и `linux-x86_64-gnu` (`6.2M`), `systemd`, `nftables`, `AF_PACKET`, `bundle.json` (`9 404` правил) | — |
| **Debian 10 / 11 / 12 `x86_64`** (агент) | Готово | Статический `musl` (без зависимости от `glibc`), автоматический fallback `nft` → `iptables` | Опционально: `ipset` для ускорения на Debian 10 без `nft` |
| **CentOS 7 / 8 / 9 `x86_64`** (агент) | Готово | Статический `musl`, `systemd`, `nftables` / `iptables`, `AF_PACKET` | — |
| **Debian 13 `arm64`** (сервер / агент) | Готово | `linux-arm64-gnu` (`5.4M`), проверено в продакшене | — |
| **CentOS 6 `x86_64`** (агент) | Best-effort | Статический `musl` (снят конфликт `glibc 2.12`) + `init/attack-analyzer-agent.initd` | Non-PIE `-static`, фикс `iptables -C`, smoke-test на ядре `2.6.32` |
| **FreeBSD 13 / 14+ `x86_64`** (агент) | Частично | Скрипт `init/attack-analyzer-agent.freebsd-rc` и инструкция нативной сборки | Реализация `BPF` + `pfctl`/`ipfw`, готовый бинарник в архиве |
| **FreeBSD 8–11 `x86_64`** (агент) | Не закрыто | — | Выбор стратегии (out-of-band / `sh`-синхронизатор vs тонкий C-агент) |

---

## 2. План по каждому пробелу

### 2.1. CentOS 6 `x86_64` (закрывается полностью)

1. **Non-PIE `-static` сборка `musl`** (вместо `static-pie`):
   - Убирает риск несовместимости загрузчика `ET_DYN` на старом ядре `2.6.32`.
   - Сборка с `-C relocation-model=static -C target-feature=+crt-static`.
2. **Совместимость `iptables 1.4.7` в `src/analyzer/firewall.rs`**:
   - В `iptables 1.4.7` (CentOS 6) отсутствует флаг `-C`, поэтому при повторных банах правила могут дублироваться в цепочке `ATTACK_ANALYZER`.
   - Варианты решения:
     - заменить проверку `-C` на разбор `iptables -S ATTACK_ANALYZER`;
     - **предпочтительно:** добавить поддержку `ipset` (`hash:net timeout 86400`), доступного на CentOS 6 — O(1) и нативный TTL без дублей.
3. **Smoke-test на реальном CentOS 6 (ядро `2.6.32`)**:
   - Проверить в VM/QEMU/Docker: `--version`, работу `tokio`/`mio`, `AF_PACKET`, `iptables`/`ipset`, `/etc/init.d/attack-analyzer-agent`.
   - Если стандартная библиотека Rust упрётся в старые syscalls ядра `2.6.32` (Rust std ориентирован на Linux `>= 3.2`) — либо собирать на старом тулчейне внутри CentOS 6 (`devtoolset`), либо перенести анализ/бан на современный узел через `mirror` / `syslog`.

---

### 2.2. FreeBSD 13 / 14+ `x86_64` (закрывается нативным Pure Rust)

Парсер пакетов и движок сигнатур в `src/analyzer/sniffer.rs` уже кроссплатформенные. Не хватает только системного слоя и сборки:

1. **Фаервол для FreeBSD (`#[cfg(target_os = "freebsd")]`) в `src/analyzer/firewall.rs`**:
   - поддержка таблиц `pfctl` (`pfctl -t attack_analyzer -T add/delete <IP>`);
   - опционально поддержка `ipfw table` (на FreeBSD распространены оба фаервола).
2. **Пассивный захват пакетов (`#[cfg(target_os = "freebsd")]`) в `src/analyzer/sniffer.rs`**:
   - чтение трафика через `/dev/bpf` (Berkeley Packet Filter) вместо Linux `AF_PACKET`.
3. **Готовый бинарник в `dist/`**:
   - Нативная сборка на FreeBSD 13 VM (`cargo build --release`) — бинарник со старшей совместимостью ABI пойдёт вверх на FreeBSD 14/15.
   - Положить в `bin/attack-analyzer-freebsd-x86_64` (установщик `install-agent.sh` уже умеет подхватывать этот файл).

---

### 2.3. FreeBSD 8–11 `x86_64` (выбор архитектуры)

Современный `rustc` физически не поддерживает FreeBSD 8–11 (ветки давно EOL, несовместимые ABI `kevent`, `stat`, `getrandom`, устаревший OpenSSL). Полноценный **Pure Rust** агент (`tokio` + `rustls`) туда не скомпилируется.

#### Вариант A — Без агента на FreeBSD 8–11 *(рекомендуемый, сохраняет 100% Pure Rust)*
- На FreeBSD 8–11 включается штатный **Nginx/Angie `mirror`** (или `syslog`/`rsyslog` / `pflog` / NetFlow) с отправкой данных на ближайший современный Linux-агент или центральный сервер Debian 13.
- Блокировка на самом FreeBSD 8–11 выполняется лёгким **POSIX `sh`-скриптом** (`sync-freebsd-pf.sh`, запуск по `cron`), который забирает `/api/v1/bans` и обновляет таблицу `pfctl -t attack_analyzer -T replace` или `ipfw table`.
- **Плюсы:** нулевой риск несовместимости со старым ядром, нет компиляции под EOL-ОС, все `9 404` сигнатур работают на Debian 13.
- **Минусы:** нет локального `BPF`-сниффера на самом хосте FreeBSD 8–11.

#### Вариант B — Ультратонкий нативный C-агент для FreeBSD 8–11
- Однофайловый C-демон (только libc + `/dev/bpf` + `pfctl`/`ipfw` + plain HTTP heartbeat по VPN/туннелю к Центральному серверу), собирается штатным `cc` прямо на FreeBSD 8.
- **Плюсы:** локальный процесс и захват пакетов прямо на FreeBSD 8–11.
- **Минусы:** отход от принципа *Pure Rust only*, отдельная кодовая база и сопровождение.

---

## 3. Предложенный порядок действий (когда примем решение)

1. В `src/analyzer/firewall.rs`: убрать зависимость от `iptables -C` (перейти на `ipset` или `iptables -S`) и добавить `pfctl` (и при необходимости `ipfw`).
2. В `src/analyzer/sniffer.rs`: добавить `#[cfg(target_os = "freebsd")]` захват через `/dev/bpf`.
3. Пересобрать `x86_64-unknown-linux-musl` как non-PIE `-static` для CentOS 6 (`2.6.32`) и обновить `dist/attack-analyzer-v2.0.0.tar.gz`.
4. Добавить в `dist/` POSIX `sh`-скрипт `sync-freebsd-pf.sh` для FreeBSD 8–11 (если выберем Вариант A).
5. При наличии FreeBSD 13 VM — собрать и положить в архив `bin/attack-analyzer-freebsd-x86_64`, а при наличии CentOS 6 VM — провести smoke-test.

---

## 4. Открытые вопросы

- Какой вариант выбираем для **FreeBSD 8–11**: **A** (без агента + `mirror`/`syslog` + `sync-freebsd-pf.sh`) или **B** (тонкий C-агент)?
- Какой фаервол используется на FreeBSD-хостах: **`pf`** (`pfctl`), **`ipfw`** или оба?
- Есть ли доступ к тестовым VM **CentOS 6** и **FreeBSD 13+** для сборки и smoke-test?
