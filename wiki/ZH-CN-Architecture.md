# 架构

**语言 / Languages:** [English](Architecture) · [Русский](RU-Architecture) · **中文** · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

分析器以单个纯 Rust 二进制文件运行，支持三种模式：

- **Standalone（独立模式）**：在单个进程中提供本地检测、防火墙、持久化、Web UI 与 API
- **Server（服务器模式）**：集群控制平面、代理注册表、封禁增量日志、特征库控制与 Web UI
- **Agent（代理模式）**：本地优先的检测与防火墙控制，并定期与服务器同步

```mermaid
flowchart TD
  Traffic["网络流量"] --> Packet["AF_PACKET 或 HTTPS 镜像"]
  Packet --> Detector["L4、UDP、HTTP 与特征检测器"]
  Detector --> Engine["引擎与白名单检查"]
  Engine -->|新封禁| Firewall["nftables 或 iptables 批处理"]
  Engine --> Events["事件通道与 SSE"]
  Engine --> Cluster["集群上报或封禁增量"]
  Cluster --> Agents["其他节点代理"]
  Events --> Telegram["Telegram 策略与摘要"]
```

## 检测流程

1. 解析 Ethernet/VLAN 或原始 IP 帧。
2. 检测 TCP 异常、UDP 探测、明文 HTTP、TLS 元数据或镜像的 HTTPS 请求。
3. 通过特征库对输入进行规范化并评估匹配。
4. 执行白名单、学习模式、审计与永久封禁规则。
5. 记录事件，并在适当时应用本地防火墙封禁。
6. 将事件发送至 SSE、Telegram 与集群同步模块。

## 核心模块

| 区域 | 职责 |
|---|---|
| `src/analyzer/engine.rs` | 评分、累计违例次数、TTL、白名单、事件通道 |
| `src/analyzer/ipset.rs` | IP/CIDR 匹配与重叠检查 |
| `src/analyzer/firewall.rs` | 批量更新 nftables/iptables 与计数器收集 |
| `src/analyzer/sniffer.rs` | Linux 被动 `AF_PACKET` 抓包与 `--iface` 绑定 |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch（128 KB）、Space-Saving Top-K（16 槽位）、`top_proto_ports`、`/24` 聚合 |
| `src/analyzer/tls_fp.rs` | TLS `ClientHello` 解析（`SNI`、`ALPN`、`JA3`、`JA4`） |
| `src/analyzer/l7_proto.rs` | L7 探测（SSH、Redis、Docker API、SMB、RDP、NTP、SNMP、SSDP、Memcached、DNS `ANY`） |
| `src/analyzer/netflow.rs` | NetFlow v5/v9 与 IPFIX 采集器 |
| `src/analyzer/decoy.rs` | 主动 TCP/UDP 诱饵监听器 |
| `src/analyzer/udp.rs` | UDP 探测分类与拟态应答 |
| `src/analyzer/log_watch.rs` | 支持 logrotate 的 `tail -F` 日志监视器 |
| `src/sigdb/` | 规则编译、威胁源、规则包与学习功能 |
| `src/cluster/` | 心跳、`wave`、`pps_history`、增量日志与规则包分发 |
| `src/server/` | REST、SSE、UI、Telegram（`sendPhoto`）、PNG 图表渲染器、FastNetMon、SSH 部署 |
| `src/store/` | 原子 `state.json` 持久化 |

## 安全不变量

- 回环地址和 RFC1918 网段永远不能作为封禁目标。
- 白名单检查覆盖已配置的 CIDR、可信 IP 以及已注册的代理地址。
- 永久封禁与更长 TTL 的封禁绝不会被降级。
- 审计与学习事件不计入违例次数，也不触发自动封禁。
- 服务器的自动封禁必须通过集群封禁增量日志发布。
- 来自已封禁 IP 的丢包计为 `dropped_by_nft`，不会重新封禁。
- Bearer 令牌采用常量时间比较。

## 运行缓冲区

- `strikes`：有界且生命周期短
- `events`：有界环形缓冲区
- `critical_incidents`：受保护的高优先级通道
- `deltas`：有界集群日志，支持全量同步回退
- HTTPS 检测：最大 64 KiB
- 被动 HTTP 载荷：最大 2 KiB
