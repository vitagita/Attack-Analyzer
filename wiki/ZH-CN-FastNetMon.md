# FastNetMon 集成

**语言 / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · **中文** · [Español](ES-FastNetMon) · [Français](FR-FastNetMon) · [Deutsch](DE-FastNetMon) · [Português](PT-BR-FastNetMon) · [العربية](AR-FastNetMon) · [हिन्दी](HI-FastNetMon) · [日本語](JA-FastNetMon) · [한국어](KO-FastNetMon)

运营商级集成接收 FastNetMon Community 与 Advanced 的信号，并执行由运维人员控制的封禁或仅记录信号的处理方式。

详见[详细集成指南](../docs/fastnetmon-integration.md)。

## 模式

- `signal_only`：仅记录事件，不执行本地拦截操作
- `sync_bans`：维护同步的黑名单状态
- `blackhole`：发布上游或 FastNetMon Advanced 黑洞动作
- `unban`：移除归属 FastNetMon 的封禁

## 配置

设置以下项：

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- 在分析器配置中设置受保护前缀与各模式策略

## 归属权

该集成仅应移除标记为 FastNetMon 归属的条目。归属分析器自身的封禁绝不能被 FastNetMon 的解封请求覆盖。

## 限流与重放防护

启用 Webhook 令牌校验、请求频率限制及受保护前缀检查。仅通过经过认证的集群端点将运营商信号中继至代理节点。
