# 配置

**语言 / Languages:** [English](Configuration) · [Русский](RU-Configuration) · **中文** · [Español](ES-Configuration) · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · [日本語](JA-Configuration) · [한국어](KO-Configuration)

配置来自 CLI 参数和 `ATTACK_ANALYZER_*` 环境变量。CLI 参数和环境变量由 `clap` 解析；持久化状态单独保存在 `state.json` 中。

使用 `.env.example` 作为不含密钥的配置模板：

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

切勿提交已填入真实值的配置文件。

## 核心设置

| 设置项 | 用途 |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`、`server` 或 `agent` |
| `ATTACK_ANALYZER_HTTP` | REST、SSE、Web UI 与陷阱监听地址 |
| `ATTACK_ANALYZER_STATE` | 原子写入的状态文件路径 |
| `ATTACK_ANALYZER_TOKEN` | 管理员 Bearer 令牌 |
| `ATTACK_ANALYZER_AGENT_TOKEN` | 集群代理 Bearer 令牌 |
| `ATTACK_ANALYZER_SERVER_URL` | 代理模式下的中心服务器 URL |
| `ATTACK_ANALYZER_AGENT_ID` | 唯一的边缘节点标识 |
| `ATTACK_ANALYZER_REGION` | 可选的节点区域标签 |

## 传感器与防火墙

| 设置项 | 用途 |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | 启用被动 `AF_PACKET` 抓包 |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | 将确认的扫描器检测结果封禁 24 小时 |
| `ATTACK_ANALYZER_IFACE` | 网卡名称；为空或 `all` 时监听所有接口 |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | 触发 `UNDER_ATTACK` 与 PNG 图表告警的 PPS 阈值（默认 `5000`） |
| `ATTACK_ANALYZER_AUTO_AGG_24` | 60 秒内触发封禁整个 `/24` 的唯一 IPv4 攻击者数量（`0` 表示禁用） |
| `ATTACK_ANALYZER_DECOY_TCP` | 逗号分隔的主动 TCP 诱饵端口 |
| `ATTACK_ANALYZER_DECOY_UDP` | 逗号分隔的主动 UDP 诱饵端口 |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | NetFlow v5/v9 UDP 监听地址（例如 `0.0.0.0:2055`） |
| `ATTACK_ANALYZER_IPFIX_ADDR` | IPFIX UDP 监听地址（例如 `0.0.0.0:4739`） |
| `ATTACK_ANALYZER_FIREWALL` | 将封禁集合与 `nftables` 或 `iptables` 同步 |
| `ATTACK_ANALYZER_FW_TABLE` | nftables 表名 |
| `ATTACK_ANALYZER_FW_CHAIN` | iptables 回退链名称 |
| `ATTACK_ANALYZER_UDP` | 可选的独立 UDP 探测传感器地址 |

## 网络防护

`ATTACK_ANALYZER_WHITELIST` 接受逗号分隔的 IP 与 CIDR。回环地址和私网网段始终受保护。`ATTACK_ANALYZER_TRUSTED_IPS` 用于标记在事件摄取与转发 IP 规则中应视为可信的基础设施。

切勿添加与受保护网段或已注册集群代理地址重叠的 CIDR。与白名单重叠的 CIDR 封禁请求会被拒绝。

## 特征库规则包

| 设置项 | 用途 |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | 下载的威胁源与 ETag 缓存目录 |
| `ATTACK_ANALYZER_BUNDLE_DIR` | 当前生效规则包与回滚存储目录 |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | 仅在服务器上使用的 Ed25519 私钥 |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | 用于校验规则包的 Ed25519 公钥 |
| `ATTACK_ANALYZER_CANARY_AGENTS` | 用于分阶段推广的逗号分隔代理 ID 列表 |

密钥只需生成一次，私钥必须保存在 Git 之外，仅将公钥分发给代理节点。

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`、`ATTACK_ANALYZER_TG_CHAT` 和 `ATTACK_ANALYZER_TG_API_BASE` 用于配置直接 Bot API 投递。集群代理可通过中心服务器或其他可达节点中继通知。

## 状态文件

`state.json` 以 `0600` 权限原子写入，其中包含配置、封禁记录、可信 IP、Telegram 设置以及特征库/学习状态。切勿对外提供该文件或将其复制到源代码仓库中。
