# センサーとファイアウォール

**言語 / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · **日本語** · [한국어](KO-Sensor-and-Firewall)

## AF_PACKET センサー

Linux 上のパッシブセンサーは `SOCK_RAW` と `ETH_P_ALL` を使用します。Ethernet II、VLAN、および生の L3 IPv4/IPv6 フレームをパースできます。

以下のように有効化します：

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

root 権限または `CAP_NET_RAW` が必要です。

## 検出可能なシグナル

- TCP XMAS、NULL、SYN-FIN、および広範囲ポートスキャン
- DPI アクティブプローブ
- UDP/443 上の GREASE QUIC プローブ
- SIP スキャナー
- HTTP-over-UDP スキャナー
- 平文 HTTP エクスプロイトシグネチャ
- TLS ClientHello メタデータとフィンガープリントシグナル

既に遮断済みの IP からの再送パケットは `dropped_by_nft` としてマークされ、既存の TTL は延長されません。

## nftables

ファイアウォールは遮断済みおよびホワイトリストの IPv4/IPv6 アドレスに名前付きセットを使用します。更新は 50 ms ごとにバッチ処理され、カウンターは 5 秒ごとに収集されます。

ルール順序は以下のとおりです：

1. 確立済み／関連接続（established/related）
2. ホワイトリスト
3. `counter drop` 付き遮断 IP/CIDR セット

root 権限または `CAP_NET_ADMIN` が必要です。

## CIDR 重複処理

区間重複エラーを避けるため、遮断セットでは `auto-merge` を使用していません。広い CIDR を追加する前に、重複する単一 IP エントリを削除してください。

## iptables フォールバック

`nftables` が利用不可の場合、アナライザーは IPv4 および IPv6 用に `ATTACK_ANALYZER` チェーンを維持できます。このフォールバックは古いバージョンの iptables で互換性上の制限があります。

## UDP センサーとデコイ

任意の UDP リスナーは QUIC、DNS、または SIP のミミクリ応答を提供できます。応答サイズは決してプローブサイズを超えないように制限されており、各 IP は 2 秒あたり最大 1 回のミミクリ応答にスロットリングされます。

また、`ATTACK_ANALYZER_DECOY_TCP` と `ATTACK_ANALYZER_DECOY_UDP` を通じてアクティブ TCP/UDP デコイポートを設定することもできます。
