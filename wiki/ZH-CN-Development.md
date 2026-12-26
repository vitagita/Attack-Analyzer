# 开发

**语言 / Languages:** [English](Development) · [Русский](RU-Development) · **中文** · [Español](ES-Development) · [Français](FR-Development) · [Deutsch](DE-Development) · [Português](PT-BR-Development) · [العربية](AR-Development) · [हिन्दी](HI-Development) · [日本語](JA-Development) · [한국어](KO-Development)

## 环境要求

- Rust 2021 工具链
- 构建主机上已缓存的离线 Cargo 依赖
- 仅在校验内嵌 JavaScript 时需要 Node.js
- 运行数据包/防火墙集成测试需要 Linux 相应权限

## 构建与测试

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

使用离线标志以确保仓库构建可复现。

## 内嵌 UI 校验

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## 基准测试

```bash
cargo run --release --example bench_sigdb
```

## 测试位置

- `tests/`：集成测试覆盖
- `examples/bench_sigdb.rs`：特征匹配性能基准
- 模块级单元测试：解析与状态行为测试

## 生产变更前检查

1. 为变更行为添加有针对性的测试。
2. 运行所有目标的测试。
3. 构建 release 二进制文件。
4. 如修改了 UI 代码，校验内嵌 JavaScript。
5. 验证白名单与集群不变量。
6. 如修改了威胁源相关代码，构建并验证特征库规则包。
7. 使用误报安全闸门（FP Safety Gate）和金丝雀发布推广规则包。

## 贡献边界

- 仅限纯 Rust：严禁引入 Python 运行时、导入器、构建脚本或安装器
- 保持白名单与防投毒不变量
- 严禁将密钥提交至源代码控制
- 切勿修改无关的 worktree 或运维基础设施
