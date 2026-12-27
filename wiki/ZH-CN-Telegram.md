# Telegram 通知

**语言 / Languages:** [English](Telegram) · [Русский](RU-Telegram) · **中文** · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

Telegram 投递支持直接 Bot API 调用、集群中继、按类别配置策略以及每小时摘要。

## 直接配置

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

设置以下变量：

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

默认 API 基础地址为 `https://api.telegram.org`。令牌在日志中会被脱敏隐藏。

## 投递策略

策略按类别分别配置：

- `immediate`：立即发送
- `digest`：累积至下次刷新时统一发送
- `off`：抑制通知
- `inherit`：继承默认类别行为

对于重复扫描器和 `dropped_by_nft` 事件，建议使用摘要（digest）投递。

## 集群中继

代理可通过 `POST /api/v1/cluster/telegram/relay` 将 Telegram 请求中继至中心服务器或其他可达节点。这样无需每个边缘节点都具备直连 Telegram 或访问外网的能力。

## PPS 图表告警

当节点超过 `ATTACK_ANALYZER_UNDER_ATTACK_PPS` 时，中心服务器会在内存中渲染一张 640×260 的索引色 PNG 图表（无外部 crate 依赖），并通过 `sendPhoto` 连同摘要说明（当前/峰值 PPS、数据包数、事件数、封禁数、Top `port/proto`、Top IP）一起发送。每个节点有 300 秒冷却时间，防止告警刷屏。

如果服务器无法直连 Telegram，PNG 会进行 Base64 编码，并通过在线的境外代理经由 `POST /api/v1/cluster/telegram/relay`（`photo_b64`、`caption`）中继发送。

## 手动操作

- 测试投递：`POST /api/v1/telegram/test`
- 发送节点当前 PPS 图表：`POST /api/v1/cluster/agents/{id}/send-chart`
- 立即刷新摘要：`POST /api/v1/telegram/digest/flush`

Web UI 会在每个代理卡片上展示当前策略、待发送的摘要桶以及图表发送按钮。
