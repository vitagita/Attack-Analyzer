# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**语言 / Languages:** [Русский](README.md) · [English](README.en.md) · **中文** · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

基于 **Pure Rust**（零 Python）构建的自主高性能集群网络攻击分析器：`tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + 批量 `nftables` sets + 内置 **Liquid Stealth SOC v2** UI。

## 概览与截图

| 封面 | 集群架构 |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**超出 `under_attack_pps` 阈值时自动发送到 Telegram 的 PPS 图表示例（Pure Rust PNG）：**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## 核心特性 (v2.0.0)

- **单一二进制文件支持 3 种模式：** `--mode standalone | server | agent`（Local-First 代理自治、防投毒 Anti-Poisoning、`ban_seq` 增量同步）。
- **`sigdb` 特征库（`9 535` 条规则，`Ed25519` 签名 + `zstd 346 KB`）：** `70` 条内置规则 + **8 个外部情报源**（**CISA KEV**、**Nuclei**、**ET Open**、**Abuse.ch Feodo Tracker**、**Spamhaus DROP**、**OWASP CRS 913–944**、**Neo23x0/signature-base**）— Stage 0–5 SIMD `aho-corasick` + 线性时间 `regex-automata`（`100k CVE`：`p50 = 0.33 µs`）、FP Safety Gate、`overrides.json`、回滚、灰度发布以及每日 `04:15 UTC` 的 `systemd` 定时器。
- **Linux `AF_PACKET` 被动传感器（`--sniff`、`--sniff-autoban`）：** 捕获所有网络接口（`SOCK_RAW`、`ETH_P_ALL`），解析 Ethernet II/VLAN/Raw-L3/HTTP，检测 TCP XMAS/NULL/SYN-FIN/SYN 扫描和高置信度 UDP 扫描器（`dpi_active_probe`、`:443` 上的 RFC 9000 GREASE `quic_scanner_probe`、`sip_scanner`、`http_udp_scanner`）。
- **批量 `nftables` 防火墙（`--firewall`）：** `inet attack_analyzer` 表（`priority -10`），O(1) 集合 `whitelist_v4/v6` 和 `blocked_v4/v6`（`flags interval, timeout`），每 `5s` 轮询一次 **`counter drop`** 并按节点上报遥测，CIDR 重叠保护、逐行重试以及 `iptables`/`ip6tables` 回退。来自已封禁 IP 的重复数据包标记为 `dropped_by_nft` 且不覆盖 TTL。
- **智能 Telegram 告警：** 直连 Bot API + 通过海外集群节点自动中继（`POST /api/v1/cluster/telegram/relay`），为纯俄罗斯集群提供可配置的 `telegram_api_base`（`ATTACK_ANALYZER_TG_API_BASE`），日志令牌脱敏，按级别/类别路由策略（`immediate` / `digest` / `off` / `inherit`），以及每小时 `dropped_by_nft` 汇总（支持手动 `POST /api/v1/telegram/digest/flush`）。
- **自学习与服务日志分析（`005`）：** 一键反馈（**“✓ 非攻击”** / **“⚠ 确认攻击”**）、自定义 `allow_paths.json`（防绕过保护）、FP Safety Gate 中的 `clean_corpus.json`、内置 Pure Rust `tail -F` 日志监控器（`nginx`/`angie`、带 15m 信任窗口的 `sshd_sftp`、基于线性 `regex-automata` 的 `custom`）、`--learn-log` 干跑校准和 `Learning Mode`（24–72 小时）。
- **面向 Nginx/Angie 的 fail-open HTTPS（`:443`）镜像：** `POST /api/v1/inspect`（`204 No Content`，超时 `50ms/100ms`，请求体上限 `64 KB`）。
- **Smokescreen DDoS 防护：** 独立受保护的 `critical_incidents` 缓冲区和优先 Telegram 通道（`biased;`）。
- **不可破坏的白名单：** 默认内置保护 `127.0.0.0/8`、`::1`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`，以及用户配置的 `whitelist_cidrs`、`trusted_ips` 和所有节点 IP。文档子网 `203.0.113.0/24` 和 `198.51.100.0/24` 仅作为测试/运营商地址示例，只有在加入 `ATTACK_ANALYZER_WHITELIST` 或 `whitelist_cidrs` 后才会受到保护。
- **Liquid Stealth SOC v2 UI（`web/index.html`）：** 5 节点实时拓扑、等距圆柱投影世界地图、带 `NFT DROP` / `BANNED` / `AUDIT` 标签的 Live Terminal、KPI 与节点卡片上的 `NFT drops` 计数器、情报源/规则包管理、Telegram 告警策略卡片、批量 IP/CIDR 封禁、SIMD Playground 以及实时 SSE。

## 文档

- **[Wiki](wiki/Home.md)** — 安装、配置、集群、API 与运维指南索引 *（英语）*
- **[docs/architecture.md](docs/architecture.md)** — 架构、Mermaid 图、5 节点生产拓扑、不变量、模块与性能 *（俄语）*
- **[docs/tech-stack.md](docs/tech-stack.md)** — 技术栈、`Cargo.toml` 依赖、`musl` 交叉编译与操作系统兼容矩阵 *（俄语）*
- **[docs/protocols.md](docs/protocols.md)** — 完整 REST/SSE API 契约（22 个端点）、集群协议、Nginx 镜像、`AF_PACKET`、`nftables`、文件格式与 `ENV` *（俄语）*
- **[AGENTS.md](AGENTS.md)** — AI 代理与开发者指南、规范状态和运维规则 *（俄语）*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — HTTPS 防护说明（Nginx / Angie / Apache）*（俄语）*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — CentOS 6 和 FreeBSD 8+ 兼容计划 *（俄语）*

## 规范（`specs/`）

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — 已实现
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — 已实现（[知识库](specs/002-exploit-signature-db/knowledge-base.md)、[性能架构](specs/002-exploit-signature-db/performance-architecture.md)）
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — 已实现
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — 已实现（`AF_PACKET`、`nftables counter drop`、TLS `JA3`/`JA4`、L7 解码器、Smokescreen CMS、NetFlow v5/v9/IPFIX、诱饵端口）
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — 已实现（`allow_paths.json`、`clean_corpus.json`、`log_watches.json`、`--learn-log`、`Learning Mode`、集群 `all` 模式）
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — 已实现（面向 100–400 Gbps 的 FastNetMon Community/Advanced 集成）

## 快速开始

```bash
# 检查、测试和发布构建
cargo test --offline --all-targets
cargo build --release --offline

# 本地运行（开发）
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# 生产环境：中心服务器
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# 生产环境：边缘代理（Linux root）
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

完整 API 和环境变量清单：**[docs/protocols.md](docs/protocols.md)**。

### 规范与文档
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`、TLS `JA3`/`JA4`、L7 解码器、Smokescreen CMS、NetFlow v5/v9/IPFIX、诱饵端口
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — 自学习、`allow_paths.json`、`log_watches.json`、集群 `all` 模式
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — 运营商级 FastNetMon 集成（100–400 Gbps）
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — FastNetMon Community & Advanced 配置指南
- [`.env.example`](.env.example) — 环境变量模板（密钥和真实 IP 绝不存入 Git）
