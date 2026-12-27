# トラブルシューティング

**言語 / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · [Español](ES-Troubleshooting) · [Français](FR-Troubleshooting) · [Deutsch](DE-Troubleshooting) · [Português](PT-BR-Troubleshooting) · [العربية](AR-Troubleshooting) · [हिन्दी](HI-Troubleshooting) · **日本語** · [한국어](KO-Troubleshooting)

## ヘルスチェック

```bash
curl http://127.0.0.1:9095/api/v1/health
```

ランタイムの詳細には管理用 Bearer トークン付きで `/api/v1/status` を使用してください。

## 認証失敗

- 管理エンドポイント用の `ATTACK_ANALYZER_TOKEN` を確認
- クラスターエンドポイント用の `ATTACK_ANALYZER_AGENT_TOKEN` を確認
- 失効済みエージェントについては `/api/v1/cluster/agents` を確認
- ブラウザの EventSource リクエストでは `?token=` を使用可能

## ファイアウォールがドロップしない

以下を確認してください：

- プロセスに root 権限または `CAP_NET_ADMIN` があるか
- `ATTACK_ANALYZER_FIREWALL=true` になっているか
- nftables または iptables が存在するか
- 対象がホワイトリストに含まれていないか
- 既存の遮断 TTL が永久または要求より長くないか
- 広い CIDR で区間重複が発生していないか

## パケットセンサーがトラフィックを見られない

以下を確認してください：

- プロセスに root 権限または `CAP_NET_RAW` があるか
- `ATTACK_ANALYZER_SNIFF=true` になっているか
- インターフェース設定が正しいか
- ミラーされたトラフィックがノードに到達しているか
- ホストが raw ソケット権限のないコンテナ内で動作していないか

## エージェントがオフライン

以下を確認してください：

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- クラスター用トークンの不一致
- サーバーへの到達性
- エージェントのハートビートログ

## バンドル検証に失敗する

以下を確認してください：

- 公開鍵が署名用秘密鍵と一致しているか
- バンドルの SHA-256 および Ed25519 値が破損していないか
- バンドルディレクトリが読み取り可能か
- ロールバック用の直前バンドルが存在するか

## 通常トラフィックでの誤った `DDoS` バッジ

- 内部 VPN やループバックのパケットがカウントされないよう、`ATTACK_ANALYZER_IFACE` を外部向け NIC（例: `eth0` や `ens160`）に設定してください。
- `ATTACK_ANALYZER_UNDER_ATTACK_PPS` をノードの通常ピークトラフィックより高い値に引き上げてください。
- エージェントカードの波内訳を確認してください。脅威数が `0` で遮断数が `0` の場合、そのスパイクは正常なトラフィックです。

## Telegram が届かない

以下を確認してください：

- Bot トークンとチャット ID
- `ATTACK_ANALYZER_TG_API_BASE`
- カテゴリポリシーとダイジェスト間隔
- クラスターリレーの到達性（PNG チャートの場合、リレーエージェントが `photo_b64` 対応ビルドで動作していることを確認してください）

実際の Bot トークンや秘密鍵を GitHub Issue やログ抜粋に貼り付けないでください。
