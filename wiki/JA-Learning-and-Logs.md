# 学習とログ

**言語 / Languages:** [English](Learning-and-Logs) · [Русский](RU-Learning-and-Logs) · [中文](ZH-CN-Learning-and-Logs) · [Español](ES-Learning-and-Logs) · [Français](FR-Learning-and-Logs) · [Deutsch](DE-Learning-and-Logs) · [Português](PT-BR-Learning-and-Logs) · [العربية](AR-Learning-and-Logs) · [हिन्दी](HI-Learning-and-Logs) · **日本語** · [한국어](KO-Learning-and-Logs)

学習サブシステムは誤検知を低減し、既知のトラフィックに対して検出器の動作をキャリブレーションします。

## 学習モード

学習モードは 1 時間から 720 時間の範囲で有効化できます：

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

学習モードで記録されたイベントは監査専用であり、ストライクのカウントや自動遮断のトリガーにはなりません。

## ワンクリックフィードバック

- **攻撃ではない（Not an attack）**：対象の遮断を解除し、該当する場合は許可パス／クリーンコーパスに追加し、関連ルールを無効化または監査モードに変更します。
- **攻撃を確認（Confirm attack）**：対象を遮断し、クラスター差分を送信し、関連ルールの扱いをエスカレーションします。

## 許可パス

`allow_paths.json` には検証済みのリクエストパスが保存されます。許可例外を適用する前にも、パストラバーサル、エンコーディング、シェルメタ文字、制御文字などの回避表現のチェックが行われます。

## クリーンコーパス

`clean_corpus.json` は誤検知セーフティゲート（FP Safety Gate）に既知の正常リクエストを提供します。バンドル再構築時に誤検知が再発しないようにするためにも使用されます。

## ログウォッチャー

Pure Rust の tail ウォッチャーは以下を追跡できます：

- Nginx および Angie
- SSH および SFTP 認証ログ
- FreePBX、FreeSWITCH、および VoIP ログ
- カスタム線形 regex-automata パターン

Python やシェルの tail ラッパーを使わずに、logrotate による差し替えや inode 変更に追従します。

## キャリブレーション

本番動作を変更する前に、読み取り専用のログキャリブレーションを使用してください：

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

キャリブレーションはヒット結果を報告するだけで、遮断の作成や状態の変更は行いません。
