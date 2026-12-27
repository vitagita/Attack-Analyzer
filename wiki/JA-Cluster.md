# クラスター運用

**言語 / Languages:** [English](Cluster) · [Русский](RU-Cluster) · [中文](ZH-CN-Cluster) · [Español](ES-Cluster) · [Français](FR-Cluster) · [Deutsch](DE-Cluster) · [Português](PT-BR-Cluster) · [العربية](AR-Cluster) · [हिन्दी](HI-Cluster) · **日本語** · [한국어](KO-Cluster)

クラスターは 1 台の中央サーバーと 1 台以上のローカル優先エッジエージェントで構成されます。

```mermaid
flowchart LR
  Agent1["edge-01"] -->|ハートビートと報告| Server["中央サーバー"]
  Agent2["edge-02"] -->|ハートビートと報告| Server
  Agent3["edge-03"] -->|ハートビートと報告| Server
  Server -->|遮断差分| Agent1
  Server -->|遮断差分| Agent2
  Server -->|遮断差分| Agent3
  Server -->|署名済みバンドルマニフェスト| Agent1
```

## サーバー

サーバーはエージェントを登録し、報告された遮断をアンチポイズニング規則で検証し、`ban_seq` を維持し、すべてのサーバー自動遮断を差分ジャーナルへ公開します。

## エージェント

エージェントは中央サーバーが利用不可の場合でもローカルの検出とブロックを即座に適用します。定期的にイベントとローカル遮断を報告し、遮断の増分差分を取得します。

## 認証

すべてのクラスター呼び出しで `ATTACK_ANALYZER_AGENT_TOKEN` を使用します：

- `Authorization: Bearer <agent-token>`
- 管理 UI では `ATTACK_ANALYZER_TOKEN` を使用
- 失効済みエージェントは `403 Forbidden` を受信

管理トークンをクラスター用トークンとして流用しないでください。

## 同期

遮断差分エンドポイントは `since_seq=N` を受け取ります：

- `add`：遮断の追加または置換
- `remove`：遮断の解除
- `full_sync=true`：差分ウィンドウを超過した後にエージェント側の状態を全置換

サーバーは署名済みバンドルマニフェストおよびバンドルダウンロードのエンドポイントも提供します。エージェントはバンドルをホットロードする前に Ed25519 署名を検証します。

## アンチポイズニング

報告された遮断を受け入れる前に、サーバーは以下を実行します：

- IP または CIDR の妥当性検証
- ホワイトリストと重複する対象の拒否
- 登録済みエージェント IP の拒否
- 既存の永久遮断に対する TTL ダウングレードからの保護

## エージェント健全性と PPS テレメトリ

サーバーはハートビートの鮮度に基づいてエージェントを `online` または `offline` と分類し、ノードごとに直近 60 サンプルのローリング `pps_history` を保持します。ハートビートには最新の `wave` サマリー（`peak_at`、`total_wave_packets`、`heavy_hitters_seen`、`smokescreen_events`、`wave_bans`、`top_proto_ports`、`top_sources`）も含まれます。

UI ではエージェントカード上のインラインスパークライン、統合ライブ PPS チャート、およびノードの PNG チャートを Telegram に手動送信するボタン（`POST /api/v1/cluster/agents/{id}/send-chart`）を提供します。
