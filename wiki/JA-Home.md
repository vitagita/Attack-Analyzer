# OBWG Attack Analyzer Wiki

**言語 / Languages:** [English](Home) · [Русский](RU-Home) · [中文](ZH-CN-Home) · [Español](ES-Home) · [Français](FR-Home) · [Deutsch](DE-Home) · [Português](PT-BR-Home) · [العربية](AR-Home) · [हिन्दी](HI-Home) · **日本語** · [한국어](KO-Home)

OBWG Attack Analyzer は、ネットワークスキャナー、一般的な Web エクスプロイト、およびブルートフォース攻撃を検出し、`nftables`（`iptables` フォールバック対応）で攻撃元アドレスを遮断する Rust 製サービスです。Python 依存のない単一バイナリとしてビルドされ、スタンドアロン、中央サーバー、またはエッジエージェントとして動作します。

| カバー | アーキテクチャ |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](../docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg) |

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

## ドキュメント一覧

- [インストール](JA-Installation) — バイナリのセットアップとサービスモード
- [設定](JA-Configuration) — CLI フラグ、環境変数、シークレット、`state.json`
- [アーキテクチャ](JA-Architecture) — パケットフロー、モジュール、不変条件
- [クラスター](JA-Cluster) — サーバー／エージェント同期、波テレメトリ、PPS チャート
- [REST および SSE API](JA-REST-and-SSE-API) — エンドポイントと認証
- [シグネチャデータベース](JA-Signature-Database) — フィード、署名済みバンドル、オーバーライド、テスト
- [センサーとファイアウォール](JA-Sensor-and-Firewall) — `AF_PACKET`、`nftables`、PPS スパイク、デコイ
- [学習とログ](JA-Learning-and-Logs) — 誤検知フィードバックとログキャリブレーション
- [Telegram](JA-Telegram) — Bot API、リレー、ダイジェスト、PNG PPS チャートアラート
- [FastNetMon](JA-FastNetMon) — 100–400 Gbps Webhook 連携
- [トラブルシューティング](JA-Troubleshooting) — よくある確認項目と対処法
- [開発](JA-Development) — ビルド、テスト、ベンチマークコマンド

## 適用範囲と制限

- 単体では大容量トラフィックによる回線飽和を防げません。FastNetMon（BGP RTBH/FlowSpec）や上位プロバイダのスクラビングと併用してください。
- 高 PPS のみではアドレスを遮断しません。シグネチャまたは L4 ヒューリスティックに一致するトラフィックのみがブロックされます。
- `AF_PACKET` および `nftables` は Linux 専用です。

## セキュリティ上の注意

`.env`、`/etc/attack-analyzer*.env`、`state.json`、Telegram トークン、バンドル署名用秘密鍵は決してコミットしないでください。管理用 Bearer トークンとエージェント用 Bearer トークンは分離して保管してください。ループバックおよび RFC1918 範囲は常にホワイトリストに登録されています。パブリックな運用ネットワークは `ATTACK_ANALYZER_WHITELIST` で明示的に追加してください。
