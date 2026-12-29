# 🧤 Glovebox

[中文](README.md) · [English](README.en.md) · [한국어](README.ko.md)

> クリーンルームへのガラス窓。ガラスには作業用グローブが付いている。
> AI は中で働き、あなたは外から観察し、選択し、監査する。

Glovebox は **MCP 内蔵スキルライブラリ＋可視化ワークベンチ**です。任意のホスト Agent（DSH、Claude Code、Codex、ZCode など）で AI にタスクを渡すと、AI はワークベンチの MCP 経由で実行し、あなたはどの MCP を呼び、各 MCP がどの内蔵スキルを使ったかをリアルタイムで確認できます。定義済みの選択アクションで介入も可能です。成功した経験はあなたの承認を経てマニュアルとしてライブラリに蓄積され、使うほど厚くなります。

ワークベンチ自体は思考も実行もしません。頭脳はホスト Agent、手はツールチェーン MCP のもの。Glovebox が担うのは中間の配車台とマニュアルライブラリです。

## 核心メカニズム

- **キーワード／タグルーティング**：タスクのキーワードがマニュアルを起動し、MCP は領域・能力・優先タグでスキルライブラリ内を自動ルーティングします。
- **三段階の選択**：① バインド済みスキル優先 → ② 同タグ自動マッチ → ③ 隣接タグ探索（例：リバース失敗時にペネトレーションのマニュアルで新しい道を探る）→ ④ 汎用フォールバック。
- **多様性バインディング**：同じマニュアルが複数の MCP 内で同時に優先スキルになれます。バインディングは多対多で、優先度は組み合わせの属性です。組み合わせごとの成功率を個別に記録します。
- **選択モード切替**：デフォルトは AI 自律選択、スイッチでユーザー選択に切替可能。経験の取り込みは常にあなたの承認が必要です。
- **取り込みパイプライン**：MCP はプローブ検査（ツールスナップショットのハッシュ、リスク分類、試行）後に試用入り。スキルは形式検査、セキュリティスキャン、重複確認、リプレイ検証、人手レビューを経ます。**AI は MCP 追加を提案できるだけで、自分では追加できません。**

## アーキテクチャ

互換性と軽量さを優先：Rust カーネル（`glovebox-core`）、SQLite（bundled）、Tauri 2 デスクトップシェル（システム WebView、Chromium 非同梱）、ゼロビルドの素の Web フロントエンド、ワークベンチ MCP サーバー（stdio）＋ CLI。CLI バイナリは約 2.7 MB（release、strip 済み）。

## クイックスタート

```bash
cargo build --release -p glovebox
./target/release/glovebox --db glovebox.db seed
./target/release/glovebox --db glovebox.db route "逆向 SampleApp.exe 找授权校验逻辑"
```

ホスト Agent への接続は MCP stdio で `glovebox --db <path> mcp` を指定してください。ツール（21）：`route_task`、`start_run`、`report_checkpoint`、`fail_and_reroute`、`complete_run`、`run_trajectory`、`report_outcome`、`submit_skill_draft`、`propose_add_mcp`、`list_library`、`load_skill`、`doctor`、`guardrail_check`、`fault_injection`、`advance_stage`、`list_registry`、`classify_intent`、`export_checkpoint`、`chain_call`、`replay_skills`、`similar_report`。介入・backup/restore・registry install は人間専用（CLI/ワークベンチ）。

## 状態とライセンス

v0.1 カーネル：レジストリ、三段階タグルーティング、組み合わせ成功率、stdio+HTTP 深プローブ（実呼び出し後のみ昇格）、provenance 硬門付き取り込み状態機械、AI 提案キュー、scope 凍結・段階門・断点再開付き run、トークン会計付き分節ロード、意図 schema、proof level、registry 配布、回放検証、チェーン呼び出し（深度≤3・権限は縮小のみ・追跡）、WAL 多プロセス保存と人間専用 backup/verify/restore、CLI と 21 ツール MCP サーバー。逆向垂直は実接続済み（REA/frida/r2mcp/jadx/GhidraMCP/ReVa）、IDA は正規環境なしで trial のまま。`cargo test` 26+1、故障注入 18/18（ローカル）。詳細は docs/round9-evidence-2026-12-29.md。デスクトップ実ウィンドウは未検証（gdk/webkit 不足）。

MIT ライセンス。あなたのライブラリは常にあなたのマシンに残ります。
