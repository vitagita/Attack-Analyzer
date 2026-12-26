# 特征库

**语言 / Languages:** [English](Signature-Database) · [Русский](RU-Signature-Database) · **中文** · [Español](ES-Signature-Database) · [Français](FR-Signature-Database) · [Deutsch](DE-Signature-Database) · [Português](PT-BR-Signature-Database) · [العربية](AR-Signature-Database) · [हिन्दी](HI-Signature-Database) · [日本語](JA-Signature-Database) · [한국어](KO-Signature-Database)

编译后的特征库结合了精选规则、导入的威胁源以及额外的威胁情报。引擎在第一阶段使用 SIMD 多模式匹配实现高速筛选，并在最终验证阶段使用线性正则表达式匹配。

## 威胁源

项目支持以下来源：

- CISA KEV
- ProjectDiscovery Nuclei templates
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- 内置精选规则

当前生效规则数与规则包版本可通过 `/api/v1/sigdb/stats` 和 `/api/v1/sigdb/bundle` 获取。

## 规则包生命周期

1. 拉取威胁源并重建 `bundle.json`。
2. 运行误报安全闸门（FP Safety Gate）。
3. 使用 Ed25519 对规则包签名。
4. 使用 zstd 进行压缩。
5. 发布清单文件（manifest）。
6. 可选：向指定代理 ID 分阶段发布金丝雀版本。
7. 推广至整个集群，或回滚至上一版本规则包。

切勿将签名私钥发布或分发给代理节点。代理节点仅需要 `ATTACK_ANALYZER_BUNDLE_PUBKEY`。

## 本地覆写

`overrides.json` 可在不修改源规则包的情况下调整规则行为。排查问题时可使用审计模式，针对已确认的误报可使用禁用模式。

## 测试规则

使用 `POST /api/v1/sigdb/test` 提交原始请求，以查看命中的规则及测量耗时。

使用 `GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>` 搜索已编译规则。

## 安全闸门

如果生效规则数的下降幅度超过配置的阈值，发布将被阻止。仅在确认被移除的规则集符合预期后，才可使用 `--force-bundle`。

有关设计细节与基准测试数据，请阅读[性能架构](../specs/002-exploit-signature-db/performance-architecture.md)。
