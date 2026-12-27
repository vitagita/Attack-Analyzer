# Telegram 通知

**言語 / Languages:** [English](Telegram) · [Русский](RU-Telegram) · [中文](ZH-CN-Telegram) · [Español](ES-Telegram) · [Français](FR-Telegram) · [Deutsch](DE-Telegram) · [Português](PT-BR-Telegram) · [العربية](AR-Telegram) · [हिन्दी](HI-Telegram) · **日本語** · [한국어](KO-Telegram)

Telegram 配信は、直接 Bot API 呼び出し、クラスターリレー、ルート別ポリシー、および毎時のダイジェストをサポートしています。

## 直接設定

![Telegram DDoS PPS Chart](../docs/images/telegram-pps-chart.png)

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

## PPS チャートアラート

ノードが `ATTACK_ANALYZER_UNDER_ATTACK_PPS` を超えると、中央サーバーはメモリ上で 640×260 のインデックスカラー PNG チャートをレンダリングし（外部クレート不要）、サマリーキャプション（現在／ピーク PPS、パケット数、イベント数、遮断数、上位 `port/proto`、上位 IP）とともに `sendPhoto` で送信します。アラートの連続送信を防ぐため、ノードごとに 300 秒のクールダウンがあります。

サーバーから Telegram への直接接続が失敗した場合、PNG は Base64 エンコードされ、オンラインの外部エージェント経由で `POST /api/v1/cluster/telegram/relay`（`photo_b64`、`caption`）からリレー送信されます。

## 手動操作

- 配信テスト：`POST /api/v1/telegram/test`
- ノードの現在の PPS チャート送信：`POST /api/v1/cluster/agents/{id}/send-chart`
- ダイジェストのフラッシュ：`POST /api/v1/telegram/digest/flush`

UI では各エージェントカードに現在のポリシー、保留中のダイジェストバケット、チャート送信ボタンが表示されます。
