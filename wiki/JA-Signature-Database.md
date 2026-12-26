# シグネチャデータベース

**言語 / Languages:** [English](Signature-Database) · [Русский](RU-Signature-Database) · [中文](ZH-CN-Signature-Database) · [Español](ES-Signature-Database) · [Français](FR-Signature-Database) · [Deutsch](DE-Signature-Database) · [Português](PT-BR-Signature-Database) · [العربية](AR-Signature-Database) · [हिन्दी](HI-Signature-Database) · **日本語** · [한국어](KO-Signature-Database)

コンパイル済みシグネチャデータベースは、厳選されたルール、インポートした脅威フィード、および追加の脅威インテリジェンスを統合したものです。エンジンは第 1 段階で高速な SIMD マルチパターンマッチングを使用し、最終検証で線形正規表現照合を実行します。

## フィードソース

プロジェクトでは以下をサポートしています：

- CISA KEV
- ProjectDiscovery Nuclei templates
- Emerging Threats Open
- Abuse.ch Feodo Tracker
- Spamhaus DROP
- OWASP CRS 913-944
- Neo23x0 signature-base
- 組み込みの厳選ルール

有効ルール数とバンドルバージョンは `/api/v1/sigdb/stats` および `/api/v1/sigdb/bundle` から取得できます。

## バンドルライフサイクル

1. フィードを取得し、`bundle.json` を再構築します。
2. 誤検知セーフティゲート（FP Safety Gate）を実行します。
3. Ed25519 でバンドルに署名します。
4. zstd で圧縮します。
5. マニフェストを公開します。
6. 任意で選択したエージェント ID にカナリア配信を行います。
7. クラスター全体へ昇格させるか、以前のバンドルへロールバックします。

署名用秘密鍵は決してエージェントに公開・配布しないでください。エージェントに必要なのは `ATTACK_ANALYZER_BUNDLE_PUBKEY` のみです。

## ローカルオーバーライド

`overrides.json` を使用すると、元バンドルを編集せずにルール動作を変更できます。調査には監査モードを、確認済みの特定の誤検知には無効化モードを使用してください。

## ルールのテスト

`POST /api/v1/sigdb/test` に生リクエストを送信し、一致したルールと計測レイテンシを確認できます。

`GET /api/v1/sigdb/rules?q=<query>&source=<source>&limit=<limit>` でコンパイル済みルールを検索できます。

## セーフティゲート

有効ルール数の減少幅が設定したしきい値を超えた場合、公開はブロックされます。削除されたルールセットが意図したものであることを確認した場合にのみ `--force-bundle` を使用してください。

設計詳細とベンチマークデータについては[パフォーマンスアーキテクチャ](../specs/002-exploit-signature-db/performance-architecture.md)を参照してください。
