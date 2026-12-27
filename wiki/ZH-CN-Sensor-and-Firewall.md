# 传感器与防火墙

**语言 / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · **中文** · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · [한국어](KO-Sensor-and-Firewall)

## AF_PACKET 传感器

Linux 上的被动传感器使用 `SOCK_RAW` 和 `ETH_P_ALL`，可解析 Ethernet II、VLAN 以及原始 L3 IPv4/IPv6 帧。

按如下方式启用：

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

需要 root 权限或 `CAP_NET_RAW`。

## 可检测信号

- TCP XMAS、NULL、SYN-FIN 以及大范围端口扫描
- DPI 主动探测
- UDP/443 上的 GREASE QUIC 探测
- SIP 扫描器
- HTTP-over-UDP 扫描器
- 明文 HTTP 漏洞利用特征
- TLS ClientHello 元数据与指纹信号

来自已封禁 IP 的重复数据包会被标记为 `dropped_by_nft`，且不会延长现有 TTL。

## nftables

防火墙使用命名集合管理已封禁与白名单 IPv4/IPv6 地址。更新每 50 ms 批量提交一次，计数器每五秒采集一次。

规则顺序如下：

1. 已建立/相关连接
2. 白名单
3. 带有 `counter drop` 的封禁 IP/CIDR 集合

需要 root 权限或 `CAP_NET_ADMIN`。

## CIDR 重叠处理

为避免区间重叠错误，封禁集合不使用 `auto-merge`。在添加较大的 CIDR 之前，请先移除任何与之重叠的单个 IP 条目。

## iptables 回退

如果 `nftables` 不可用，分析器可为 IPv4 和 IPv6 维护 `ATTACK_ANALYZER` 链。该回退方案在较旧的 iptables 版本上存在兼容性限制。

## PPS 峰值跟踪（Smokescreen CMS）

系统使用固定 128 KB 的 Count-Min Sketch 和 16 槽位的 Space-Saving Top-K 跟踪器，对比 `ATTACK_ANALYZER_UNDER_ATTACK_PPS`（默认 `5000`）监控流量。超过阈值时，代理会记录 `peak_at`、`total_wave_packets`、`heavy_hitters_seen`、`top_proto_ports`（例如 `443/udp`、`443/syn`）、`top_sources`、`smokescreen_events` 和 `wave_bans`。

仅高 PPS 不会封禁地址，只有匹配特征库或 L4 启发式规则的流量才会被拦截。设置 `ATTACK_ANALYZER_AUTO_AGG_24`（例如 `5`）后，若 60 秒内有达到该数量的不同 IPv4 攻击者命中，则自动封禁对应的 `/24` 网段（与白名单重叠的请求会被拒绝）。

`AF_PACKET` 与 `nftables` 仅支持 Linux。

## UDP 传感器与诱饵

可选的 UDP 监听器可提供 QUIC、DNS 或 SIP 拟态应答。应答大小绝不允许超过探测包大小，且每个 IP 限流为每两秒最多发送一次拟态响应。

也可以通过 `ATTACK_ANALYZER_DECOY_TCP` 和 `ATTACK_ANALYZER_DECOY_UDP` 配置主动 TCP/UDP 诱饵端口。
