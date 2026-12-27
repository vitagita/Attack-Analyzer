# OBWG Attack Analyzer

**语言 / Languages:** [Русский](README.md) · [English](README.en.md) · **中文** · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

一个用 Rust 编写的服务，用于检测网络扫描器、常见 Web 漏洞利用和暴力破解行为，并通过 `nftables` 封禁来源地址（缺少 `nft` 时回退到 `iptables`）。编译后为单个约 7–8 MB 的二进制文件，无 Python 或其他外部运行时依赖。

| 概览 | 集群拓扑 |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![集群概览](docs/images/architecture-overview.jpg) |

## 工作方式

同一个二进制文件支持以下三种运行模式（`--mode`）：

- `standalone` — 在单个进程内提供检测、防火墙、API 和 Web UI。
- `server` — 中心节点，维护共享封禁列表、接收代理上报、分发特征包、发送 Telegram 告警并提供 Web UI。
- `agent` — 边缘代理，检查本地流量并在本地更新 `nftables`；即使中心服务器暂时不可达也能继续工作。

## 包含内容

- **特征库（`sigdb`）**：70 条内置规则加外部情报源（CISA KEV、Nuclei、ET Open、Abuse.ch Feodo Tracker、Spamhaus DROP、OWASP CRS 913–944、Neo23x0/signature-base）。匹配基于 `aho-corasick` 和线性时间 `regex-automata`（无 ReDoS）。规则包使用 `Ed25519` 签名、`zstd` 压缩，支持本地 `overrides.json`、灰度发布与回滚。
- **数据包传感器（`AF_PACKET`，Linux）**：在所有接口或指定 `--iface` 上被动抓包。检测 TCP 扫描（SYN、XMAS、NULL、SYN+FIN）、UDP 探测（DPI/QUIC/SIP/HTTP）以及放大探测（NTP、SNMP、SSDP、Memcached、DNS `ANY`）。同时解析 TLS `ClientHello`（`SNI`、`JA3`、`JA4`）和 L7 探测（SSH、Redis、Docker API、SMB、RDP）。内置可选诱饵端口和 NetFlow v5/v9/IPFIX 采集器。
- **防火墙（`nftables`）**：批量更新带超时和 `counter drop` 计数的 `blocked_v4`/`blocked_v6` 集合；若系统没有 `nft`，则回退至 `iptables`/`ip6tables`。已被封禁 IP 的重复数据包不会延长 TTL，并计入 `dropped_by_nft`。
- **PPS 峰值追踪**：使用固定 128 KB 的 Count-Min Sketch 和 16 槽位的 Space-Saving Top-K 追踪器监控 `--under-attack-pps`。触发后，波次摘要会记录排名前列的 `port/proto`、来源地址、检测事件与已执行的封禁。UI 实时显示各节点 PPS 图表，Telegram 会自动收到 PNG 图表。可选的 `/24` 聚合（`--auto-agg-24-threshold`）可在多个不同攻击源出现后封禁对应子网。
- **HTTPS 与日志检测**：支持 Nginx/Angie 的 fail-open `:443` 请求镜像（`POST /api/v1/inspect`，始终返回 `204`），内置针对服务日志的 `tail -F` 监控器（Nginx/Angie、SSH/SFTP、FreePBX/Asterisk、FreeSWITCH、邮件服务、数据库、自定义正则），并提供不执行封禁的 `Learning Mode` 用于校准。
- **白名单**：默认始终保护回环和 RFC1918 网段（`127.0.0.0/8`、`::1`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、受信任 IP 以及已注册的代理 IP。公网运营商子网（包括 `203.0.113.0/24` 等文档示例）只有在通过 `ATTACK_ANALYZER_WHITELIST` 或 `whitelist_cidrs` 添加后才会受保护。
- **Telegram 告警**：支持直连 Bot API、自定义 `telegram_api_base`，或通过海外集群代理中继。可按严重程度/类别设置路由（`immediate`、`digest`、`off`），重复的 `dropped_by_nft` 命中会归并到周期性摘要中。
- **FastNetMon（100–400 Gbps）**：支持 FastNetMon Community 和 Advanced 的 Webhook 集成，提供 `signal_only`（默认）或 `sync_bans` 模式，带速率限制、受保护前缀以及可选的经由代理中继。

![Telegram PPS 图表示例](docs/images/telegram-pps-chart.png)

## 限制

- 它**无法独自吸收大流量 DDoS**。保护链路容量需要上游清洗（带 BGP RTBH/FlowSpec 的 FastNetMon 或运营商流量清洗）。
- 单纯的高 PPS 不会触发封禁；只有命中特征规则或 L4 启发式规则的地址才会被封禁。
- `AF_PACKET` 和 `nftables` 仅限 Linux。Windows 构建支持 HTTP/API、特征匹配、日志校准以及不含原始抓包的 `agent` 模式。

## 快速开始

将 [`.env.example`](.env.example) 复制为 `.env`（或权限为 `0600` 的 `/etc/attack-analyzer.env`），然后设置令牌和 `ATTACK_ANALYZER_WHITELIST`。

```bash
# 测试并构建
cargo test --offline --all-targets
cargo build --release --offline

# 本地运行以供评估
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# 中心服务器
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Linux 边缘代理（需要 root 或 CAP_NET_RAW + CAP_NET_ADMIN）
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## 文档

- [Wiki](wiki/Home.md) — 安装、配置、API 和排障指南。
- [docs/architecture.md](docs/architecture.md) — 进程设计、数据包流向、不变量和模块映射*（俄语）*。
- [docs/tech-stack.md](docs/tech-stack.md) — 依赖项、`musl` 交叉编译和操作系统支持*（俄语）*。
- [docs/protocols.md](docs/protocols.md) — REST/SSE API、集群协议、Nginx 镜像、`nftables`、文件格式和环境变量*（俄语）*。
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — FastNetMon Community 和 Advanced 配置说明*（俄语）*。
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — HTTPS 镜像说明*（俄语）*。
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — CentOS 6 和 FreeBSD 8+ 说明*（俄语）*。
- [AGENTS.md](AGENTS.md) — 仓库约定和规范状态*（俄语）*。

## 规范（`specs/`）

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — 核心引擎、HTTP/UDP 陷阱、防火墙
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — 特征库和规则包（[知识库](specs/002-exploit-signature-db/knowledge-base.md)、[性能](specs/002-exploit-signature-db/performance-architecture.md)）
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — server/agent 集群与 SSH 部署
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`、TLS `JA3`/`JA4`、L7 解码器、Count-Min Sketch、NetFlow/IPFIX、诱饵端口
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`、日志校准、`Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — FastNetMon 集成
