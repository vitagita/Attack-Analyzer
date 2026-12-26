# FastNetMon 連携

**言語 / Languages:** [English](FastNetMon) · [Русский](RU-FastNetMon) · [中文](ZH-CN-FastNetMon) · [Español](ES-FastNetMon) · [Français](FR-FastNetMon) · [Deutsch](DE-FastNetMon) · [Português](PT-BR-FastNetMon) · [العربية](AR-FastNetMon) · [हिन्दी](HI-FastNetMon) · **日本語** · [한국어](KO-FastNetMon)

キャリア連携は FastNetMon Community および Advanced のシグナルを受け取り、オペレーター管理の遮断またはシグナル専用処理を適用します。

詳細は[詳細な連携ガイド](../docs/fastnetmon-integration.md)を参照してください。

## モード

- `signal_only`：ローカル遮断を行わずインシデントのみ記録
- `sync_bans`：同期されたブラックリスト状態を維持
- `blackhole`：アップストリームまたは FastNetMon Advanced のブラックホールアクションを発行
- `unban`：FastNetMon 所有の遮断を解除

## 設定

以下を設定します：

- `ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN`
- `ATTACK_ANALYZER_FNM_API_PASS`
- アナライザー設定内の保護プレフィックスおよびモード別ポリシー

## 所有権

この連携によって削除すべきなのは FastNetMon 所有としてマークされたエントリのみです。アナライザー所有の遮断は FastNetMon の unban リクエストで上書きされてはいけません。

## レート制限とリプレイ保護

Webhook トークン検証、リクエスト制限、保護プレフィックス検証を適用してください。キャリアシグナルのエージェントへのリレーは、認証済みクラスターエンドポイント経由でのみ行ってください。
