# OBWG Attack Analyzer Wiki

**言語 / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · **日本語** · [한국어](KO-Home)

OBWG Attack Analyzer は、Pure Rust で書かれた自律・高性能なネットワーク攻撃アナライザーです。Python ランタイムへの依存はなく、スタンドアロンノード、中央サーバー、またはエッジエージェントとして動作します。

| カバー | アーキテクチャ |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## ドキュメント一覧

- [インストール](JA-Installation) - バイナリのインストールとサービス設定
- [設定](JA-Configuration) - CLI フラグ、環境変数、シークレット、状態ファイル
- [アーキテクチャ](JA-Architecture) - 処理フローとシステム不変条件
- [クラスター](JA-Cluster) - サーバー／エージェント運用と遮断同期
- [REST および SSE API](JA-REST-and-SSE-API) - エンドポイントと認証
- [シグネチャデータベース](JA-Signature-Database) - フィード、バンドル、カナリア展開、シグネチャテスト
- [センサーとファイアウォール](JA-Sensor-and-Firewall) - AF_PACKET、nftables、カウンター、デコイサービス
- [学習とログ](JA-Learning-and-Logs) - 誤検知フィードバックとログキャリブレーション
- [Telegram](JA-Telegram) - 直接通知、リレー、ポリシー、ダイジェスト配信
- [FastNetMon](JA-FastNetMon) - キャリアグレード Webhook 連携
- [トラブルシューティング](JA-Troubleshooting) - 診断と復旧
- [開発](JA-Development) - ビルド、テスト、ベンチマーク、コントリビュート手順

## 元ドキュメント

- [アーキテクチャ](../docs/architecture.md)
- [技術スタック](../docs/tech-stack.md)
- [プロトコルと API](../docs/protocols.md)
- [Nginx/Angie/Apache HTTPS ノート](../docs/agent-https-protection-notes.md)
- [レガシー OS 互換性](../docs/legacy-os-compatibility-plan.md)
- [FastNetMon ガイド](../docs/fastnetmon-integration.md)

## セキュリティ上の注意

`.env`、`/etc/attack-analyzer*.env`、`state.json`、Telegram 認証情報、バンドル署名用秘密鍵は決してコミットしないでください。管理用 Bearer トークンとクラスター用 Bearer トークンは分離して保管してください。組み込みのループバックおよび RFC1918 範囲は常にホワイトリストに登録されています。運用および監視ネットワークは `ATTACK_ANALYZER_WHITELIST` で明示的に追加してください。
