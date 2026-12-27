# OBWG Attack Analyzer 维基

**语言 / Languages:** [English](Home) · [Русский](RU-Home) · **中文** · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer 是一款使用 Rust 编写的服务，用于检测网络扫描器、常见 Web 漏洞利用和暴力破解尝试，并通过 `nftables`（支持 `iptables` 回退）封禁攻击源地址。它编译为单个二进制文件，无 Python 依赖，可作为独立节点、中心服务器或边缘代理运行。

| 封面 | 架构 |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## 文档导航

- [安装](ZH-CN-Installation) — 二进制安装与服务模式
- [配置](ZH-CN-Configuration) — CLI 参数、环境变量、密钥与 `state.json`
- [架构](ZH-CN-Architecture) — 数据包流程、模块与不变量
- [集群](ZH-CN-Cluster) — 服务器/代理同步、波次遥测与 PPS 图表
- [REST 与 SSE API](ZH-CN-REST-and-SSE-API) — 端点与认证
- [特征库](ZH-CN-Signature-Database) — 威胁源、签名规则包、覆盖规则与测试
- [传感器与防火墙](ZH-CN-Sensor-and-Firewall) — `AF_PACKET`、`nftables`、PPS 峰值与诱饵服务
- [学习与日志](ZH-CN-Learning-and-Logs) — 误报反馈与日志校准
- [Telegram](ZH-CN-Telegram) — Bot API、中继、摘要与 PNG PPS 图表告警
- [FastNetMon](ZH-CN-FastNetMon) — 100–400 Gbps Webhook 集成
- [故障排查](ZH-CN-Troubleshooting) — 常见检查与修复
- [开发](ZH-CN-Development) — 构建、测试与基准测试命令

## 适用范围与限制

- 本工具无法单独阻止大流量链路拥塞；需配合 FastNetMon（BGP RTBH/FlowSpec）或上游清洗服务使用。
- 仅高 PPS 不会触发封禁，只有匹配特征库或 L4 启发式规则的流量才会被拦截。
- `AF_PACKET` 与 `nftables` 仅支持 Linux。

## 安全说明

切勿提交 `.env`、`/etc/attack-analyzer*.env`、`state.json`、Telegram 令牌或规则包签名私钥。请将管理员 Bearer 令牌与代理 Bearer 令牌分开保管。回环地址与 RFC1918 网段始终处于白名单中；请通过 `ATTACK_ANALYZER_WHITELIST` 显式添加公网运维网段。
