# OBWG Attack Analyzer v2.0.0 (Pure Rust)

**言語 / Languages:** [Русский](README.md) · [English](README.en.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português](README.pt-BR.md) · [العربية](README.ar.md) · [हिन्दी](README.hi.md) · **日本語** · [한국어](README.ko.md)

**Pure Rust**（Python ゼロ）で構築された自律型・高性能クラスタ対応ネットワーク攻撃アナライザー：`tokio` + `axum` + SIMD `aho-corasick` + `regex-automata` + `ipnet` + Linux `AF_PACKET` + バッチ `nftables` sets + 組み込み **Liquid Stealth SOC v2** UI。

## 概要とスクリーンショット

| カバー | クラスタ構成 |
| :---: | :---: |
| ![OBWG Attack Analyzer Cover](docs/images/hero-cover.jpg) | ![OBWG Attack Analyzer Architecture](docs/images/architecture-overview.jpg) |

**`under_attack_pps` 超過時に Telegram へ自動送信される PPS グラフ例（Pure Rust PNG）：**

![Telegram DDoS PPS Chart](docs/images/telegram-pps-chart.png)

## 主な機能 (v2.0.0)

- **3 モード対応の単一バイナリ：** `--mode standalone | server | agent`（Local-First エージェント自律動作、Anti-Poisoning、`ban_seq` 差分同期）。
- **`sigdb` シグネチャデータベース（`9,535` ルール、`Ed25519` 署名 + `zstd 346 KB`）：** 組み込み `70` ルール + **8 つの外部フィード**（**CISA KEV**、**Nuclei**、**ET Open**、**Abuse.ch Feodo Tracker**、**Spamhaus DROP**、**OWASP CRS 913–944**、**Neo23x0/signature-base**）— Stage 0–5 SIMD `aho-corasick` + 線形時間 `regex-automata`（`100k CVE`：`p50 = 0.33 µs`）、FP Safety Gate、`overrides.json`、ロールバック、カナリア展開、`04:15 UTC` の日次 `systemd` タイマー。
- **パッシブ Linux `AF_PACKET` センサー（`--sniff`、`--sniff-autoban`）：** 全ネットワークインターフェース（`SOCK_RAW`、`ETH_P_ALL`）をキャプチャし、Ethernet II/VLAN/Raw-L3/HTTP を解析。TCP XMAS/NULL/SYN-FIN/SYN スキャンおよび高精度 UDP スキャナー（`dpi_active_probe`、`:443` 上の RFC 9000 GREASE `quic_scanner_probe`、`sip_scanner`、`http_udp_scanner`）を検出。
- **バッチ `nftables` ファイアウォール（`--firewall`）：** `inet attack_analyzer` テーブル（`priority -10`）、O(1) セット `whitelist_v4/v6` および `blocked_v4/v6`（`flags interval, timeout`）、`5s` ごとにポーリングしてエージェント別にテレメトリを収集する **`counter drop`**、CIDR 重複保護、行単位リトライ、`iptables`/`ip6tables` へのフォールバック。BAN 済み IP からの再送パケットは TTL を上書きせず `dropped_by_nft` としてマーク。
- **スマート Telegram 通知：** 直接 Bot API + 海外クラスタノード経由の自動リレー（`POST /api/v1/cluster/telegram/relay`）、ロシア国内限定クラスタ向けの設定可能な `telegram_api_base`（`ATTACK_ANALYZER_TG_API_BASE`）、ログ内のトークンマスク、重要度/カテゴリ別ルーティングポリシー（`immediate` / `digest` / `off` / `inherit`）、1 時間ごとの `dropped_by_nft` サマリー（手動 `POST /api/v1/telegram/digest/flush` 対応）。
- **自己学習とサービスログ解析（`005`）：** 1 クリックフィードバック（**「✓ 攻撃ではない」** / **「⚠ 攻撃として確定」**）、カスタム `allow_paths.json`（回避対策付き）、FP Safety Gate の `clean_corpus.json`、組み込み Pure Rust `tail -F` ログウォッチャー（`nginx`/`angie`、15m 信頼ウィンドウ付き `sshd_sftp`、線形 `regex-automata` ベースの `custom`）、`--learn-log` ドライラン校正、`Learning Mode`（24–72 時間）。
- **Nginx/Angie 向け fail-open HTTPS（`:443`）ミラー：** `POST /api/v1/inspect`（`204 No Content`、タイムアウト `50ms/100ms`、ボディ上限 `64 KB`）。
- **Smokescreen DDoS 対策：** 専用の保護バッファ `critical_incidents` と優先 Telegram チャネル（`biased;`）。
- **破れないホワイトリスト：** デフォルトで保護されるのは `127.0.0.0/8`、`::1`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、およびユーザー設定の `whitelist_cidrs`、`trusted_ips`、全エージェント IP。ドキュメント用サブネット `203.0.113.0/24` と `198.51.100.0/24` はテスト/オペレーター用アドレスの例であり、`ATTACK_ANALYZER_WHITELIST` または `whitelist_cidrs` に追加した場合のみ保護されます。
- **Liquid Stealth SOC v2 UI（`web/index.html`）：** 5 ノードのライブトポロジー、正距円筒図法ワールドマップ、`NFT DROP` / `BANNED` / `AUDIT` バッジ付き Live Terminal、KPI とエージェントカード上の `NFT drops` カウンター、フィード/バンドル管理、Telegram 通知ポリシーカード、IP/CIDR 一括 BAN、SIMD Playground、リアルタイム SSE。

## ドキュメント

- **[Wiki](wiki/Home.md)** — インストール、設定、クラスタ、API、運用ガイド一覧 *（英語）*
- **[docs/architecture.md](docs/architecture.md)** — アーキテクチャ、Mermaid 図、本番 5 ノードトポロジー、不変条件、モジュール、パフォーマンス *（ロシア語）*
- **[docs/tech-stack.md](docs/tech-stack.md)** — 技術スタック、`Cargo.toml` 依存関係、`musl` クロスビルド、OS 互換性マトリクス *（ロシア語）*
- **[docs/protocols.md](docs/protocols.md)** — REST/SSE API 全契約（22 エンドポイント）、クラスタプロトコル、Nginx ミラー、`AF_PACKET`、`nftables`、ファイル形式、`ENV` *（ロシア語）*
- **[AGENTS.md](AGENTS.md)** — AI エージェントおよび開発者向けガイド、仕様ステータス、運用ルール *（ロシア語）*
- **[docs/agent-https-protection-notes.md](docs/agent-https-protection-notes.md)** — HTTPS 保護に関するノート（Nginx / Angie / Apache）*（ロシア語）*
- **[docs/legacy-os-compatibility-plan.md](docs/legacy-os-compatibility-plan.md)** — CentOS 6 / FreeBSD 8+ 対応計画 *（ロシア語）*

## 仕様（`specs/`）

- [`001-attack-analyzer-core`](specs/001-attack-analyzer-core/spec.md) — 実装済み
- [`002-exploit-signature-db`](specs/002-exploit-signature-db/spec.md) — 実装済み（[ナレッジベース](specs/002-exploit-signature-db/knowledge-base.md)、[パフォーマンス](specs/002-exploit-signature-db/performance-architecture.md)）
- [`003-agent-server-cluster`](specs/003-agent-server-cluster/spec.md) — 実装済み
- [`004-tcp-udp-packet-sensor`](specs/004-tcp-udp-packet-sensor/spec.md) — 実装済み（`AF_PACKET`、`nftables counter drop`、TLS `JA3`/`JA4`、L7 デコーダー、Smokescreen CMS、NetFlow v5/v9/IPFIX、デコイポート）
- [`005-self-learning-and-log-watch`](specs/005-self-learning-and-log-watch/spec.md) — 実装済み（`allow_paths.json`、`clean_corpus.json`、`log_watches.json`、`--learn-log`、`Learning Mode`、クラスタ `all` モード）
- [`006-fastnetmon-carrier-integration`](specs/006-fastnetmon-carrier-integration/spec.md) — 実装済み（100–400 Gbps 向け FastNetMon Community/Advanced 連携）

## クイックスタート

```bash
# チェック、テスト、リリースビルド
cargo test --offline --all-targets
cargo build --release --offline

# ローカル実行（dev）
./target/release/attack-analyzer --http 127.0.0.1:9095 --no-auth --state ./data/state.json

# 本番：セントラルサーバー
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:777 --state /var/lib/attack-analyzer/state.json

# 本番：エッジエージェント（Linux root）
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./target/release/attack-analyzer --http 0.0.0.0:9095 --udp 0.0.0.0:51821 --sniff --sniff-autoban --firewall
```

API と環境変数の完全リファレンス：**[docs/protocols.md](docs/protocols.md)**。

### 仕様とドキュメント
- [`specs/004-tcp-udp-packet-sensor/spec.md`](specs/004-tcp-udp-packet-sensor/spec.md) — `AF_PACKET`、TLS `JA3`/`JA4`、L7 デコーダー、Smokescreen CMS、NetFlow v5/v9/IPFIX、デコイポート
- [`specs/005-self-learning-and-log-watch/spec.md`](specs/005-self-learning-and-log-watch/spec.md) — 自己学習、`allow_paths.json`、`log_watches.json`、クラスタ `all` モード
- [`specs/006-fastnetmon-carrier-integration/spec.md`](specs/006-fastnetmon-carrier-integration/spec.md) — キャリアグレード FastNetMon 連携（100–400 Gbps）
- [`docs/fastnetmon-integration.md`](docs/fastnetmon-integration.md) — FastNetMon Community & Advanced セットアップガイド
- [`.env.example`](.env.example) — 環境変数テンプレート（シークレットや実 IP は Git に保存しません）
