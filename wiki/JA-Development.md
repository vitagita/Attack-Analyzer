# 開発

**言語 / Languages:** [English](Development) · [Русский](RU-Development) · [中文](ZH-CN-Development) · [Español](ES-Development) · [Français](FR-Development) · [Deutsch](DE-Development) · [Português](PT-BR-Development) · [العربية](AR-Development) · [हिन्दी](HI-Development) · **日本語** · [한국어](KO-Development)

## 要件

- Rust 2021 ツールチェーン
- ビルドホストにキャッシュされたオフライン Cargo 依存関係
- 組み込み JavaScript の検証専用としての Node.js
- パケット／ファイアウォール結合テスト用の Linux 権限

## ビルドとテスト

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

再現可能なリポジトリビルドのために offline フラグを使用してください。

## 組み込み UI 検証

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## ベンチマーク

```bash
cargo run --release --example bench_sigdb
```

## テストの配置

- `tests/`：結合テストカバレッジ
- `examples/bench_sigdb.rs`：シグネチャ性能ベンチマーク
- モジュールレベルの単体テスト：パースと状態遷移の動作

## 本番変更前の確認

1. 変更した動作に対する絞られたテストを追加する。
2. 全ターゲットのテストを実行する。
3. リリースバイナリをビルドする。
4. UI コードを変更した場合は組み込み JavaScript を検証する。
5. ホワイトリストおよびクラスターの不変条件を検証する。
6. フィードコードを変更した場合はシグネチャバンドルをビルド・検証する。
7. バンドル昇格には誤検知セーフティゲート（FP Safety Gate）とカナリア展開を使用する。

## コントリビュート境界

- Pure Rust のみ：Python ランタイム、インポーター、ビルドスクリプト、インストーラーは禁止
- ホワイトリストとアンチポイズニングの不変条件を維持する
- シークレットをソース管理に含めない
- 無関係なワークツリーや運用インフラを変更しない
