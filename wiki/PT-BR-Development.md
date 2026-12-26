# Desenvolvimento

**Idiomas / Languages:** [English](Development) · [Русский](RU-Development) · [中文](ZH-CN-Development) · [Español](ES-Development) · [Français](FR-Development) · [Deutsch](DE-Development) · **Português** · [العربية](AR-Development) · [हिन्दी](HI-Development) · [日本語](JA-Development) · [한국어](KO-Development)

## Requisitos

- Toolchain Rust 2021
- Dependências offline do Cargo em cache no host de compilação
- Node.js apenas para validar o JavaScript embutido
- Privilégios do Linux para testes de integração de pacotes/firewall

## Compilação e testes

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

Use a flag offline (`--offline`) para compilações reproduzíveis do repositório.

## Validação da UI embutida

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## Benchmarks

```bash
cargo run --release --example bench_sigdb
```

## Locais de testes

- `tests/` para cobertura de integração
- `examples/bench_sigdb.rs` para desempenho de assinaturas
- Testes unitários em nível de módulo para comportamento de análise e estado

## Antes de uma mudança em produção

1. Adicione um teste focado para o comportamento alterado.
2. Execute todos os targets.
3. Compile o binário de release.
4. Valide o JavaScript embutido quando o código da UI mudar.
5. Verifique as invariantes de lista de permissões e cluster.
6. Compile e verifique o pacote de assinaturas quando o código de feeds mudar.
7. Use o gate de segurança contra falsos positivos (FP Safety Gate) e a implantação canário para promoção do pacote.

## Limites de contribuição

- Apenas Rust puro: sem tempo de execução Python, importadores, scripts de build ou instaladores
- Preserve as invariantes de lista de permissões e antienvenenamento
- Mantenha segredos fora do controle de versão
- Não modifique worktrees não relacionados nem infraestrutura de operadores
