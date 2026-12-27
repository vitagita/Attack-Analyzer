# 安装

**语言 / Languages:** [English](Installation) · [Русский](RU-Installation) · **中文** · [Español](ES-Installation) · [Français](FR-Installation) · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · [한국어](KO-Installation)

## 系统要求

- Linux 或受支持的类 Unix 操作系统
- 启用规则包的进程至少需要 128 MiB 内存
- 用于防火墙集成的 `nftables` 或 `iptables`
- 修改防火墙规则需要 root 权限或 `CAP_NET_ADMIN`
- 使用 `AF_PACKET` 需要 root 权限或 `CAP_NET_RAW`
- 多节点部署需要独立的集群代理令牌

## 离线分发

仓库发布压缩包应包含 `attack-analyzer` 二进制文件、特征库规则包、systemd 单元文件及安装说明。将其复制到目标主机后，在安装前校验 `SHA256SUMS`。

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## 独立模式

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth` 仅用于本地开发。

## 中心服务器

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

除非中心服务器明确充当边缘防火墙，否则请勿在其上启用 `nftables`。生产服务器通常使用 `--firewall=false`。

## 边缘代理

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_IFACE=eth0 \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

请将 `ATTACK_ANALYZER_IFACE` 设置为对外网卡名称，以免内部 VPN 或回环流量虚增 PPS 读数。

## HTTPS 镜像

配置 Nginx 或 Angie 镜像，使 `:443` 请求被复制到 `POST /api/v1/inspect`。镜像需保持故障开放（fail-open），即使分析器不可用也始终返回 `204 No Content`。详见[协议文档](../docs/protocols.md)。

## systemd

示例单元文件位于 [`deploy/systemd`](../deploy/systemd/)。更新服务与定时器应按配置的 UTC 计划执行威胁源刷新与规则包发布。
