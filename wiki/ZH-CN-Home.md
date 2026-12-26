# OBWG Attack Analyzer 维基

**语言 / Languages:** [English](Home) · [Русский](RU-Home) · **中文** · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · [日本語](JA-Home) · [한국어](KO-Home)

OBWG Attack Analyzer 是一款使用纯 Rust 编写的自治高性能网络攻击分析器。它不依赖任何 Python 运行时，可作为独立节点、中心服务器或边缘代理运行。

| 封面 | 集群架构 |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## 文档导航

- [安装](ZH-CN-Installation) - 二进制安装与服务配置
- [配置](ZH-CN-Configuration) - CLI 参数、环境变量、密钥与状态文件
- [架构](ZH-CN-Architecture) - 处理流程与系统不变量
- [集群](ZH-CN-Cluster) - 服务器/代理协同运行与封禁同步
- [REST 与 SSE API](ZH-CN-REST-and-SSE-API) - 接口端点与认证方式
- [特征库](ZH-CN-Signature-Database) - 威胁源、规则包、金丝雀发布与规则测试
- [传感器与防火墙](ZH-CN-Sensor-and-Firewall) - AF_PACKET、nftables、计数器与诱饵服务
- [学习与日志](ZH-CN-Learning-and-Logs) - 误报反馈与日志校准
- [Telegram](ZH-CN-Telegram) - 直接通知、中继、策略与摘要投递
- [FastNetMon](ZH-CN-FastNetMon) - 运营商级 Webhook 集成
- [故障排查](ZH-CN-Troubleshooting) - 诊断与恢复
- [开发](ZH-CN-Development) - 构建、测试、基准测试与贡献流程

## 原始技术文档

- [架构](../docs/architecture.md)
- [技术栈](../docs/tech-stack.md)
- [协议与 API](../docs/protocols.md)
- [Nginx/Angie/Apache HTTPS 说明](../docs/agent-https-protection-notes.md)
- [旧版操作系统兼容性](../docs/legacy-os-compatibility-plan.md)
- [FastNetMon 指南](../docs/fastnetmon-integration.md)

## 安全说明

切勿提交 `.env`、`/etc/attack-analyzer*.env`、`state.json`、Telegram 凭据或规则包签名私钥。请将管理员 Bearer 令牌与集群 Bearer 令牌分开保管。内置的回环地址与 RFC1918 网段始终处于白名单中；请通过 `ATTACK_ANALYZER_WHITELIST` 显式添加运维与监控网段。
