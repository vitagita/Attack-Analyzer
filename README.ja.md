# OBWG Attack Analyzer

**言語 / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · **日本語** · [한국어](README.ko.md)

ネットワークスキャナー、一般的な Web エクスプロイト、ブルートフォース試行を検出し、`nftables`（`nft` がない場合は `iptables` にフォールバック）で送信元アドレスをブロックする Rust サービスです。Python や外部ランタイムに依存せず、約 7–8 MB の単一バイナリとしてコンパイルされます。

| 概要 | クラスタ構成 |
| :---: | :---: |
| ![OBWG Attack Analyzer](docs/images/hero-cover.jpg) | ![クラスタ概要](docs/images/architecture-overview.jpg) |

## 動作方式

同一バイナリが 3 つのモード（`--mode`）のいずれかで動作します。

- `standalone` — 検出、ファイアウォール、API、Web UI を単一プロセスで実行します。
- `server` — 共有 BAN リストの保持、エージェントレポートの受信、シグネチャバンドルの配布、Telegram 通知の送信、Web UI の提供を行うセントラルノードです。
- `agent` — ローカルトラフィックを検査し、セントラルサーバーが一時的に到達不能でもローカルで `nftables` を更新するエッジエージェントです。

## 主な構成要素

- **シグネチャデータベース（`sigdb`）**：組み込み 70 ルールと外部フィード（CISA KEV、Nuclei、ET Open、Abuse.ch Feodo Tracker、Spamhaus DROP、OWASP CRS 913–944、Neo23x0/signature-base）。マッチングには `aho-corasick` と線形時間の `regex-automata` を使用します（ReDoS なし）。バンドルは `Ed25519` で署名、`zstd` で圧縮され、ローカルの `overrides.json`、カナリア展開、ロールバックに対応します。
- **パケットセンサー（`AF_PACKET`、Linux）**：全インターフェースまたは `--iface` で指定したインターフェースをパッシブキャプチャします。TCP スキャン（SYN、XMAS、NULL、SYN+FIN）、UDP プローブ（DPI/QUIC/SIP/HTTP）、増幅攻撃プローブ（NTP、SNMP、SSDP、Memcached、DNS `ANY`）を検出します。TLS `ClientHello`（`SNI`、`JA3`、`JA4`）と L7 プローブ（SSH、Redis、Docker API、SMB、RDP）も解析します。オプションのデコイポートと NetFlow v5/v9/IPFIX コレクターを内蔵しています。
- **ファイアウォール（`nftables`）**：タイムアウトと `counter drop` カウンター付きの `blocked_v4`/`blocked_v6` セットをバッチ更新し、`nft` がない場合は `iptables`/`ip6tables` にフォールバックします。BAN 済み IP からの再送パケットは TTL を延長せず、`dropped_by_nft` としてカウントされます。
- **PPS スパイク追跡**：固定 128 KB の Count-Min Sketch と 16 スロットの Space-Saving Top-K トラッカーで `--under-attack-pps` を監視します。発動時のサマリーには上位の `port/proto` ペア、上位送信元、検出イベント、適用された BAN が記録されます。UI にはノード別 PPS チャートがリアルタイム表示され、Telegram には PNG チャートが自動送信されます。オプションの `/24` 集約（`--auto-agg-24-threshold`）により、異なる攻撃元が一定数に達したサブネットをブロックできます。
- **HTTPS・ログ検査**：Nginx/Angie からの fail-open `:443` リクエストミラー（`POST /api/v1/inspect`、常に `204` を返す）、サービスログ用の組み込み `tail -F` ウォッチャー（Nginx/Angie、SSH/SFTP、FreePBX/Asterisk、FreeSWITCH、メール、データベース、カスタム正規表現）、および校正用の BAN なし `Learning Mode` を備えています。
- **ホワイトリスト**：ループバックと RFC1918 範囲（`127.0.0.0/8`、`::1`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、信頼済み IP、登録済みエージェント IP は常に保護されます。パブリックなオペレーターサブネット（`203.0.113.0/24` などのドキュメント例を含む）は、`ATTACK_ANALYZER_WHITELIST` または `whitelist_cidrs` で追加した場合のみ保護されます。
- **Telegram 通知**：直接 Bot API、カスタム `telegram_api_base`、または海外クラスタエージェント経由のリレーに対応します。重要度/カテゴリごとにルーティング（`immediate`、`digest`、`off`）を設定でき、繰り返しの `dropped_by_nft` は定期ダイジェストにまとめられます。
- **FastNetMon（100–400 Gbps）**：FastNetMon Community および Advanced 向けの Webhook 連携。`signal_only`（デフォルト）または `sync_bans` モードで動作し、レート制限、保護プレフィックス、エージェント経由のオプションリレーに対応します。

![Telegram PPS チャートのサンプル](docs/images/telegram-pps-chart.png)

## 制限事項

- 本サービス**単独ではボリューメトリック DDoS を吸収できません**。回線容量を守るには上流での緩和措置（BGP RTBH/FlowSpec を用いた FastNetMon やプロバイダー側のスクラビング）が必要です。
- 高 PPS だけでは BAN は発動しません。シグネチャまたは L4 ヒューリスティックに一致したアドレスのみがブロックされます。
- `AF_PACKET` と `nftables` は Linux 専用です。Windows ビルドでは生パケットキャプチャなしで HTTP/API、シグネチャマッチング、ログ校正、`agent` モードを利用できます。

## クイックスタート

[`.env.example`](.env.example) を `.env`（またはパーミッション `0600` の `/etc/attack-analyzer.env`）にコピーし、トークンと `ATTACK_ANALYZER_WHITELIST` を設定してください。

```bash
# テストとビルド
cargo test --offline --all-targets
cargo build --release --offline

# 評価用ローカル実行
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# セントラルサーバー
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# Linux エッジエージェント（root または CAP_NET_RAW + CAP_NET_ADMIN）
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_IFACE="eth0" \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

## ドキュメント

- [Wiki](wiki/Home.md) — セットアップ、設定、API、トラブルシューティングガイド。
- [docs/architecture.md](docs/architecture.md) — プロセス設計、パケットフロー、不変条件、モジュール構成*（ロシア語）*。
- [docs/tech-stack.md](docs/tech-stack.md) — 依存関係、`musl` クロスコンパイル、OS サポート*（ロシア語）*。
- [docs/protocols.md](docs/protocols.md) — REST/SSE API、クラスタプロトコル、Nginx ミラー、`nftables`、ファイル形式、環境変数*（ロシア語）*。
- [docs/fastnetmon-integration.md](docs/fastnetmon-integration.md) — FastNetMon Community および Advanced のセットアップ*（ロシア語）*。
- [docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md) — HTTPS ミラーに関するノート*（ロシア語）*。
- [docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md) — CentOS 6 および FreeBSD 8+ に関するノート*（ロシア語）*。
- [AGENTS.md](AGENTS.md) — リポジトリ規約と仕様ステータス*（ロシア語）*。

## 仕様（`specs/`）

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — コアエンジン、HTTP/UDP トラップ、ファイアウォール
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — シグネチャ DB とバンドル（[ナレッジベース](specs/002-exploit-signature-db/knowledge-base.md)、[パフォーマンス](specs/002-exploit-signature-db/performance-architecture.md)）
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — server/agent クラスタと SSH デプロイ
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`、TLS `JA3`/`JA4`、L7 デコーダー、Count-Min Sketch、NetFlow/IPFIX、デコイポート
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — `allow_paths.json`、ログ校正、`Learning Mode`
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — FastNetMon 連携
