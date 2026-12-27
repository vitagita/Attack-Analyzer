# 故障排查

**语言 / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · **中文** · [Español](ES-Troubleshooting) · [Français](FR-Troubleshooting) · [Deutsch](DE-Troubleshooting) · [Português](PT-BR-Troubleshooting) · [العربية](AR-Troubleshooting) · [हिन्दी](HI-Troubleshooting) · [日本語](JA-Troubleshooting) · [한국어](KO-Troubleshooting)

## 健康检查

```bash
curl http://127.0.0.1:9095/api/v1/health
```

如需查看运行时详情，请携带管理员 Bearer 令牌访问 `/api/v1/status`。

## 认证失败

- 确认管理端点使用的 `ATTACK_ANALYZER_TOKEN`
- 确认集群端点使用的 `ATTACK_ANALYZER_AGENT_TOKEN`
- 对于已吊销的代理，请检查 `/api/v1/cluster/agents`
- 浏览器 EventSource 请求可使用 `?token=`

## 防火墙未丢包

检查以下项：

- 进程具有 root 权限或 `CAP_NET_ADMIN`
- `ATTACK_ANALYZER_FIREWALL=true`
- 系统已安装 nftables 或 iptables
- 目标不在白名单中
- 现有封禁 TTL 不是永久封禁，且未长于新请求的封禁时长
- 较大的 CIDR 不存在区间重叠

## 数据包传感器未捕获到流量

检查以下项：

- 进程具有 root 权限或 `CAP_NET_RAW`
- `ATTACK_ANALYZER_SNIFF=true`
- 网卡接口设置正确
- 镜像流量确实到达该节点
- 主机未运行在缺乏原始套接字权限的容器中

## 代理离线

检查以下项：

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- 集群令牌是否不匹配
- 服务器连通性
- 代理心跳日志

## 规则包校验失败

检查以下项：

- 公钥与签名私钥是否匹配
- 规则包 SHA-256 与 Ed25519 值是否完整
- 规则包目录是否可读
- 是否存在可供回滚的上一版本规则包

## 正常流量误报 `DDoS` 徽章

- 将 `ATTACK_ANALYZER_IFACE` 设置为对外网卡（例如 `eth0` 或 `ens160`），避免统计内部 VPN 或回环数据包。
- 将 `ATTACK_ANALYZER_UNDER_ATTACK_PPS` 提高至高于节点正常流量峰值。
- 查看代理卡片上的波次详情：如果威胁数为 `0` 且封禁数为 `0`，则该峰值属于正常流量。

## Telegram 未送达

检查以下项：

- Bot 令牌与聊天 ID
- `ATTACK_ANALYZER_TG_API_BASE`
- 类别投递策略与摘要间隔
- 集群中继连通性（对于 PNG 图表，请确保中继代理运行的是支持 `photo_b64` 的版本）

切勿将真实的 Bot 令牌或私钥粘贴到 GitHub Issue 或日志摘录中。
