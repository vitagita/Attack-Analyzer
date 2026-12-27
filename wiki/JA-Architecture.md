# アーキテクチャ

**言語 / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · **日本語** · [한국어](KO-Architecture)

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

アナライザーは単一の Pure Rust バイナリとして動作し、3 つのモードを備えています：

- **Standalone（スタンドアロン）**：1 プロセスでローカル検出、ファイアウォール、永続化、UI、API を提供
- **Server（サーバー）**：クラスター制御プレーン、エージェント登録簿、遮断差分ジャーナル、シグネチャ制御、UI
- **Agent（エージェント）**：ローカル優先の検出とファイアウォール制御を行い、定期的にサーバーと同期

```mermaid
flowchart TD
  Traffic["ネットワークトラフィック"] --> Packet["AF_PACKET または HTTPS ミラー"]
  Packet --> Detector["L4・UDP・HTTP・シグネチャ検出器"]
  Detector --> Engine["エンジンとホワイトリスト検証"]
  Engine -->|新規遮断| Firewall["nftables または iptables バッチ"]
  Engine --> Events["イベントレーンと SSE"]
  Engine --> Cluster["クラスター報告または遮断差分"]
  Cluster --> Agents["他のエージェント"]
  Events --> Telegram["Telegram ポリシーとダイジェスト"]
```

## 検出フロー

1. Ethernet/VLAN または生 IP フレームをパースします。
2. TCP 異常、UDP プローブ、平文 HTTP、TLS メタデータ、またはミラーされた HTTPS リクエストを検出します。
3. シグネチャデータベースを通して入力を正規化・評価します。
4. ホワイトリスト、学習モード、監査、永久遮断ルールを適用します。
5. イベントを記録し、必要に応じてローカルファイアウォール遮断を適用します。
6. SSE、Telegram、クラスター同期へイベントを送信します。

## コアモジュール

| 領域 | 責務 |
|---|---|
| `src/analyzer/engine.rs` | スコアリング、ストライク、TTL、ホワイトリスト、イベントレーン |
| `src/analyzer/ipset.rs` | IP/CIDR マッチングと重複チェック |
| `src/analyzer/firewall.rs` | nftables/iptables のバッチ更新とカウンター収集 |
| `src/analyzer/sniffer.rs` | Linux パッシブ `AF_PACKET` キャプチャと `--iface` バインド |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch（128 KB）、Space-Saving Top-K（16 スロット）、`top_proto_ports`、`/24` 集約 |
| `src/analyzer/tls_fp.rs` | TLS `ClientHello` パース（`SNI`、`ALPN`、`JA3`、`JA4`） |
| `src/analyzer/l7_proto.rs` | L7 プローブ（SSH、Redis、Docker API、SMB、RDP、NTP、SNMP、SSDP、Memcached、DNS `ANY`） |
| `src/analyzer/netflow.rs` | NetFlow v5/v9 および IPFIX コレクター |
| `src/analyzer/decoy.rs` | アクティブ TCP/UDP デコイリスナー |
| `src/analyzer/udp.rs` | UDP プローブ分類とミミクリ応答 |
| `src/analyzer/log_watch.rs` | logrotate 対応 `tail -F` ウォッチャー |
| `src/sigdb/` | ルールコンパイル、フィード、バンドル、学習機能 |
| `src/cluster/` | ハートビート、`wave`、`pps_history`、差分、バンドル配布 |
| `src/server/` | REST、SSE、UI、Telegram（`sendPhoto`）、PNG チャートレンダラー、FastNetMon、SSH デプロイ |
| `src/store/` | アトミックな `state.json` 永続化 |

## セキュリティ不変条件

- ループバックおよび RFC1918 範囲は決して遮断対象になりません。
- ホワイトリスト検証は設定済み CIDR、信頼済み IP、登録済みエージェントアドレスを対象とします。
- 永久遮断およびより長い TTL の遮断は決してダウングレードされません。
- 監査イベントおよび学習イベントはストライクにカウントされず、自動遮断も行いません。
- サーバーの自動遮断はクラスター遮断差分ジャーナルを通じて公開されなければなりません。
- 既に遮断済みの IP からのドロップパケットは `dropped_by_nft` として計上され、再遮断は行いません。
- Bearer トークンは定数時間で比較されます。

## 運用バッファ

- `strikes`：有界かつ短寿命
- `events`：有界リングバッファ
- `critical_incidents`：保護された高優先度レーン
- `deltas`：フル同期フォールバック付きの有界クラスタージャーナル
- HTTPS 検査：最大 64 KiB
- パッシブ HTTP ペイロード：最大 2 KiB
