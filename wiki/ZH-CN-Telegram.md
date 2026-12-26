# Telegram 通知

**语言 / Languages:** [English](Telegram) · [Русский](RU-Telegram) · **中文** · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · [日本語](JA-Telegram) · [한국어](KO-Telegram)

Telegram 投递支持直接 Bot API 调用、集群中继、按类别配置策略以及每小时摘要。

## 直接配置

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

## 手动操作

- 测试投递：`POST /api/v1/telegram/test`
- 立即刷新摘要：`POST /api/v1/telegram/digest/flush`

Web UI 会展示当前策略与待发送的摘要桶。
