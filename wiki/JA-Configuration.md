# 設定

**言語 / Languages:** [English](Configuration) · [Русский](RU-Configuration) · [中文](ZH-CN-Configuration) · [Español](ES-Configuration) · [Français](FR-Configuration) · [Deutsch](DE-Configuration) · [Português](PT-BR-Configuration) · [العربية](AR-Configuration) · [हिन्दी](HI-Configuration) · **日本語** · [한국어](KO-Configuration)

設定は CLI オプションと `ATTACK_ANALYZER_*` 環境変数から読み込みます。CLI 値と環境変数は `clap` でパースされ、永続状態は `state.json` に別途保存されます。

シークレットを含まない設定テンプレートとして `.env.example` を使用してください：

```bash
cp .env.example /etc/attack-analyzer.env
chmod 0600 /etc/attack-analyzer.env
```

値を入力したファイルはコミットしないでください。

## 基本設定

| 設定項目 | 用途 |
|---|---|
| `ATTACK_ANALYZER_MODE` | `standalone`、`server`、または `agent` |
| `ATTACK_ANALYZER_HTTP` | REST、SSE、UI、トラップのリッスンアドレス |
| `ATTACK_ANALYZER_STATE` | アトミック保存する状態ファイルのパス |
| `ATTACK_ANALYZER_TOKEN` | 管理用 Bearer トークン |
| `ATTACK_ANALYZER_AGENT_TOKEN` | クラスターエージェント用 Bearer トークン |
| `ATTACK_ANALYZER_SERVER_URL` | エージェントモードでの中央サーバー URL |
| `ATTACK_ANALYZER_AGENT_ID` | 一意のエッジノード識別子 |
| `ATTACK_ANALYZER_REGION` | 任意のノードリージョンラベル |

## センサーとファイアウォール

| 設定項目 | 用途 |
|---|---|
| `ATTACK_ANALYZER_SNIFF` | パッシブ `AF_PACKET` キャプチャを有効化 |
| `ATTACK_ANALYZER_SNIFF_AUTOBAN` | 確認されたスキャナー検出を 24 時間遮断 |
| `ATTACK_ANALYZER_IFACE` | インターフェース名（空または `all` で全インターフェースを監視） |
| `ATTACK_ANALYZER_UNDER_ATTACK_PPS` | `UNDER_ATTACK` および PNG チャートアラートを発生させる PPS しきい値（デフォルト `5000`） |
| `ATTACK_ANALYZER_AUTO_AGG_24` | 60 秒以内に `/24` を遮断するユニーク IPv4 攻撃者数（`0` で無効） |
| `ATTACK_ANALYZER_DECOY_TCP` | カンマ区切りのアクティブ TCP デコイポート |
| `ATTACK_ANALYZER_DECOY_UDP` | カンマ区切りのアクティブ UDP デコイポート |
| `ATTACK_ANALYZER_NETFLOW_ADDR` | NetFlow v5/v9 UDP リッスンアドレス（例: `0.0.0.0:2055`） |
| `ATTACK_ANALYZER_IPFIX_ADDR` | IPFIX UDP リッスンアドレス（例: `0.0.0.0:4739`） |
| `ATTACK_ANALYZER_FIREWALL` | ブロックセットを `nftables` または `iptables` と同期 |
| `ATTACK_ANALYZER_FW_TABLE` | nftables テーブル名 |
| `ATTACK_ANALYZER_FW_CHAIN` | iptables フォールバックチェーン名 |
| `ATTACK_ANALYZER_UDP` | 任意のスタンドアロン UDP プローブセンサーアドレス |

## ネットワーク保護

`ATTACK_ANALYZER_WHITELIST` はカンマ区切りの IP および CIDR を受け取ります。ループバックおよびプライベート範囲は常に保護されます。`ATTACK_ANALYZER_TRUSTED_IPS` はイベント取り込みおよび転送 IP ルールで信頼済みとして扱うインフラを指定します。

保護範囲や登録済みクラスターエージェントのアドレスと重複する CIDR は追加しないでください。ホワイトリストと重複する CIDR の遮断リクエストは拒否されます。

## シグネチャバンドル

| 設定項目 | 用途 |
|---|---|
| `ATTACK_ANALYZER_FEEDS_DIR` | ダウンロードしたフィードおよび ETag キャッシュ |
| `ATTACK_ANALYZER_BUNDLE_DIR` | 有効なバンドルおよびロールバック保存先 |
| `ATTACK_ANALYZER_BUNDLE_SIGNING_KEY` | サーバー専用で使用する Ed25519 秘密鍵 |
| `ATTACK_ANALYZER_BUNDLE_PUBKEY` | バンドル検証用の Ed25519 公開鍵 |
| `ATTACK_ANALYZER_CANARY_AGENTS` | 段階的昇格用のカンマ区切りエージェント ID 一覧 |

鍵は一度だけ生成し、秘密鍵は Git 外に保管して、公開鍵のみをエージェントに配布してください。

## Telegram

`ATTACK_ANALYZER_TG_TOKEN`、`ATTACK_ANALYZER_TG_CHAT`、および `ATTACK_ANALYZER_TG_API_BASE` で直接 Bot API 配信を設定します。クラスターエージェントは中央サーバーまたは到達可能な別ノードを経由して通知をリレーできます。

## 状態ファイル

`state.json` はパーミッション `0600` でアトミックに書き込まれます。設定、遮断記録、信頼済み IP、Telegram 設定、シグネチャ／学習状態が含まれるため、公開配信やソース管理へのコピーは絶対に行わないでください。
