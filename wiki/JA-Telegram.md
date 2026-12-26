# Telegram 通知

**言語 / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · **日本語** · [한국어](KO-Telegram)

Telegram 配信は、直接 Bot API 呼び出し、クラスターリレー、ルート別ポリシー、および毎時のダイジェストをサポートしています。

## 直接設定

以下を設定します：

- `ATTACK_ANALYZER_TG_TOKEN`
- `ATTACK_ANALYZER_TG_CHAT`
- `ATTACK_ANALYZER_TG_API_BASE`

デフォルトの API ベースは `https://api.telegram.org` です。トークンはログ上でマスクされます。

## 配信ポリシー

ポリシーはカテゴリごとに設定します：

- `immediate`：即座に送信
- `digest`：次回のフラッシュまで蓄積
- `off`：抑制
- `inherit`：デフォルトのカテゴリ動作を継承

繰り返されるスキャナーや `dropped_by_nft` イベントにはダイジェスト配信が有効です。

## クラスターリレー

エージェントは `POST /api/v1/cluster/telegram/relay` を使用して、中央サーバーまたは到達可能な別ノードへ Telegram リクエストをリレーできます。これにより、すべてのエッジノードが Telegram への直接接続や外部ネットワークアクセスを持つ必要がなくなります。

## 手動操作

- 配信テスト：`POST /api/v1/telegram/test`
- ダイジェストのフラッシュ：`POST /api/v1/telegram/digest/flush`

UI には現在のポリシーと保留中のダイジェストバケットが表示されます。
