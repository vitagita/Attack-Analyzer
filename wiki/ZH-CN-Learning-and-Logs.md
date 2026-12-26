# 学习与日志

**语言 / Languages:** [English](Learning-and-Logs) · [Русский](RU-Learning-and-Logs) · **中文** · [Español](ES-Learning-and-Logs) · [Français](FR-Learning-and-Logs) · [Deutsch](DE-Learning-and-Logs) · [Português](PT-BR-Learning-and-Logs) · [العربية](AR-Learning-and-Logs) · [हिन्दी](HI-Learning-and-Logs) · [日本語](JA-Learning-and-Logs) · [한국어](KO-Learning-and-Logs)

学习子系统用于降低误报，并针对已知流量校准检测器行为。

## 学习模式

学习模式可启用 1 至 720 小时：

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

在学习模式下标记的事件仅用于审计，不会累计违例次数或触发自动封禁。

## 一键反馈

- **非攻击（Not an attack）**：解封目标，在适用时将其加入放行路径/干净语料库，并将相关规则禁用或改为审计模式。
- **确认攻击（Confirm attack）**：封禁目标，发送集群增量更新，并升级相关规则处理级别。

## 放行路径

`allow_paths.json` 保存经验证的请求路径。在应用放行例外前，仍会检查规避变体，包括路径遍历、编码、Shell 元字符及控制字符。

## 干净语料库

`clean_corpus.json` 为误报安全闸门（FP Safety Gate）提供已知正常请求，也用于在规则包重建时避免重新引入误报。

## 日志监控器

纯 Rust 编写的 tail 监控器支持跟踪：

- Nginx 与 Angie
- SSH 与 SFTP 认证日志
- FreePBX、FreeSWITCH 与 VoIP 日志
- 自定义线性 regex-automata 模式

它无需 Python 或 Shell tail 包装脚本，即可跟踪 logrotate 轮转替换和 inode 变更。

## 校准

在更改生产行为前，请先使用只读日志校准：

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

校准仅报告命中情况，不会创建封禁或修改状态。
