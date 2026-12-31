# LCM-Hardened Brainmaxxing

Brainmaxxing の Markdown Vault・索引注入・学習ループを土台に、LCM の安全境界（Security Scope・入口汚染ゲート・追記監査・判断継続・MY-CONTEXT 分離）を組み合わせた永続記憶システム。

## 必須規律
- **論理 slug 境界**: Vault の読み書きは常に `lcm vault` / `lcm decision` / `lcm handoff` 経由で行う。実ファイルパス（`~/.lcm/vaults/...`）を露出・直読みしない。
- **追記原則と削除の分離**: 古いノートの退役は `lcm vault archive`（`archive/notes/` 退避）で行う。直接削除（`rm`）は禁止。完全削除は人間明示の `lcm vault purge --id <id> --apply`（`derived_links` 全伝播＋ランダム不透明 ID の tombstone）のみ。
- **判断継続**: 決定の更新は現行 `rev_id` 一致の `--replaces`・`--reason`・`--refs` を必須とする。外部操作・確定直前は `lcm decision check --key <k> --expect-id <rev>` を実行する。
- **MY-CONTEXT 分離**: 相手別の口調・約束・私的判断は `MY-CONTEXT`（人間管理・保存専用）の領域であり、LCM Vault へ書き込まない。
- **3 段階信頼境界**: Vault 内整理のみ `lcm vault` で適用可。リポジトリ側の非セキュリティ手順変更は `proposals/` パッチ提案、セキュリティ・ゲート・正典・校正の変更は独立敵対検証＋人間承認を必須とする。
- **外部スキル自動導入禁止**: 未検証外部スキルの検索・自動インストールを行わない。
