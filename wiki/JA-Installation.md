# インストール

**言語 / Languages:** [English](Installation) · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · [Español](ES-Installation) · [Français](FR-Installation) · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · **日本語** · [한국어](KO-Installation)

## 要件

- Linux またはサポートされている Unix 系 OS
- バンドル有効時のプロセス用に最低 128 MiB の RAM
- ファイアウォール連携用の `nftables` または `iptables`
- ファイアウォール変更用の root 権限または `CAP_NET_ADMIN`
- `AF_PACKET` 用の root 権限または `CAP_NET_RAW`
- マルチノード構成用の独立したクラスターエージェントトークン

## オフライン配布

リポジトリのリリースターボールには `attack-analyzer` バイナリ、シグネチャバンドル、systemd ユニット、およびインストール手順が含まれています。対象ホストにコピーし、インストール前に `SHA256SUMS` を検証してください。

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## スタンドアロン

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth` はローカル開発専用です。

## 中央サーバー

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

意図的にエッジファイアウォールとして動作させる場合を除き、中央サーバーで `nftables` を有効にしないでください。本番サーバーでは通常 `--firewall=false` を使用します。

## エッジエージェント

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_IFACE=eth0 \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

内部 VPN やループバックのトラフィックで PPS 値が膨らまないよう、`ATTACK_ANALYZER_IFACE` には外部向け NIC を指定してください。

## HTTPS ミラー

`:443` のリクエストが `POST /api/v1/inspect` にコピーされるよう、Nginx または Angie のミラー設定を配置してください。フェイルオープンを維持し、アナライザーが停止していても常に `204 No Content` を返すようにしてください。詳細は[プロトコルドキュメント](../docs/protocols.md)を参照してください。

## systemd

サンプルユニットは [`deploy/systemd`](../deploy/systemd/) にあります。更新サービスとタイマーは、設定された UTC スケジュールでフィード更新とバンドル公開を実行するようにしてください。
