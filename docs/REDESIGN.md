# Brainmaxxing → LCM-Hardened Fork 再設計書（全 36 ファイル監査に基づく設計）

- **作成日**: 2026-12-31
- **対象リポジトリ**: `daiki-lova/brainmaxxing`（`poteto/brainmaxxing` commit `ec4d8e4` のフォーク、`main` は `upstream/main` 同期用に無改変維持）
- **ライセンス継承**: MIT License（`LICENSE`・Copyright (c) 2026 Lauren Tan）をそのまま保持する。
- **関連文書（`lcm_project_v8` 側）**:
  - 方針承認記録（D1〜D5）: `lcm_project_v8/docs/records/2026-12-31-brainmaxxing-redesign-approval.md`
  - 全体再設計仕様: `lcm_project_v8/docs/design/2026-12-31-brainmaxxing-first-redesign.md`
  - Phase 0〜4 実行計画: `lcm_project_v8/docs/plans/2026-12-31-brainmaxxing-phase0-plan.md`
- **凍結の扱い**: `lcm_project_v8` への機能追加および実機 `~/.lcm`・フックの変更は 2027-01-04 まで凍結を維持する。本書はフォーク上の全 36 ファイル（テキスト 35 本・1,321 行＋画像 1 本）と上流 PR #1 を実査したうえでのファイル単位再設計である。

---

## 0. リポジトリ戦略（なぜこのフォークを主戦場にするか）

`poteto/brainmaxxing` をフォークして全 36 ファイル（1,321 行）を突き合わせた結果、**旧 117 ファイルの `lcm_project_v8/apps/capture/src` の中へ Brainmaxxing を押し込むのではなく、このフォーク（`daiki-lova/brainmaxxing`）をベースに最小 LCM Kernel を移植する方が構造上圧倒的に清潔**だと判明した。

| 役割 | リポジトリ／ブランチ | 意味 |
|---|---|---|
| **`B0`（原型基準線）** | `daiki-lova/brainmaxxing` の `main`（`upstream/main` と同一 `ec4d8e4`） | 上流 `poteto/brainmaxxing` の変更を常にクリーンに追従・比較できる基準線 |
| **`L0`（現行 LCM 基準線）** | `lcm_project_v8`（現行実装・凍結維持） | 過去証跡 `state/`・`v0.6-D3` 凍結 SHA-256・`spec_lint.mjs`・現行 dogfood を無傷で保持 |
| **`B1`（再設計本命）** | `daiki-lova/brainmaxxing` の開発ブランチ（凍結解除後に構築） | Brainmaxxing Core（Vault＋6 スキル＋改訂原則）＋ `lcm_project_v8` から厳選移植した ~15 モジュールの Minimal LCM Kernel |

**この分離の利点**:
1. 3-arm 対決（`B0` vs `L0` vs `B1`）を 1 バイトの汚染もなく同一条件で比較できる。
2. `lcm_project_v8` の 2027-01-04 凍結・`spec_lint.mjs`・日次証跡 worktree（`evidence/r0a-daily`）を壊さない。
3. 確認試験（Phase 0〜3）通過後、`~/.lcm` のフックと CLI バイナリを新系統へ切り替えるだけで移行でき、旧 100 超モジュールの負債を引き継がない。

---

## 1. フォーク全ファイル監査で見つかった具体欠陥（行番号つき）

上流 PR #1（`fix: harden extract-conversations.py and auto-index-brain.sh edge cases`）の指摘を含め、全 35 テキストファイルを精読して特定した具体欠陥一覧。

| # | ファイルと行番号 | 確認された欠陥・リスク | 再設計での処置 |
|---|---|---|---|
| **F1** | `.claude/settings.json:14-24` | `PostToolUse` の `matcher: "brain/"` はツール名でなくパス片を指定しており壊れやすい。Codex / T3 Code には存在しないフック。 | `PostToolUse` フックと `auto-index-brain.sh` を**廃止**し、`lcm vault write/archive/purge` が Node.js で原子的に `index.md` を再生成する。 |
| **F2** | `.claude/hooks/auto-index-brain.sh:18,19,39,48` | ① 行 18 `! -name "index.md"` が **`brain/plans/index.md` まで除外**し、`brain/index.md:23` の `- [[plans/index]]` を実行のたびに黙って消す。② 行 48 `sed 's/./\U&/'` は macOS BSD `sed` で `## Ucodebase` / `## Uplans` を出す（実測済み・上流 PR #1 でも報告）。③ 行 39 `grep '/'` はサブディレクトリ 0 件時に `set -euo pipefail` で異常終了（PR #1）。④ 行 19 `sed` の区切り `\|` や正規表現メタ文字でパス破壊（PR #1）。⑤ 任意ファイル名を無検査で `index.md` に出す（注入経路）。 | Node.js 版 `rebuildIndex()` へ完全置換。許可リスト `^[a-z0-9][a-z0-9/_-]{0,79}$`＋`gateMemoryWrite` で slug 検証し、ルート `index.md` だけを除外（サブディレクトリの `plans/index` は保持）。 |
| **F3** | `.claude/hooks/inject-brain.sh:4-9` | 対象リポジトリ内 `$CLAUDE_PROJECT_DIR/brain/index.md` を無条件に `cat`。① 他社・OSS repo を汚す ② git worktree ごとに分裂（LCM 実測 44.89% 不可視） ③ Claude 単独 ④ 前回の続き・現行決定・`recheckRequired` なし ⑤ 予算上限・MY-CONTEXT 案内なし ⑥ 失敗ログなし。 | 薄いマルチクライアント `SessionStart` シム（Claude `~/.claude/settings.json`・Codex `~/.codex/hooks.json` trust 保持）から `lcm context --repo "$REPO" --client <c>` を呼ぶ構成へ置換（`node`/`cli.js` 絶対パス焼込み、常に `exit 0`）。 |
| **F4** | `.agents/skills/meditate/scripts/snapshot.sh:9-15`, `meditate/SKILL.md:17-18`, `ruminate/SKILL.md:16`, `meditate/references/agents.md:8,19,36` | 全記憶スナップショットを**全ユーザーから読める固定パス `/tmp/brain-snapshot.md`・`/tmp/skills-snapshot.md`** に書き出し、後始末も記載なし（symlink 攻撃・漏洩・実ファイルパス露出・Scope 未フィルタ）。 | `snapshot.sh` を廃止し、`lcm vault snapshot`（Scope フィルタ済み・論理 slug ヘッダのみ・`0700` 一時ディレクトリ＋終了時自動削除）へ置換。 |
| **F5** | `.agents/skills/ruminate/scripts/extract-conversations.py:58-59,81,95,117,133` | ① PR #1 欠陥: `--batches 0` で `ZeroDivisionError`、未エスケープ `glob.glob`、`encoding="utf-8"` 欠落、`.replace(".jsonl", "")`。② **Claude JSONL 単独**で Codex の日付階層 `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` を拾えない。③ 行 58–59 が `<system-reminder>` のみ除外しており、`<hook_prompt>`・`# AGENTS.md`・LCM 自身の注入文を除外せず**自己採掘ループ**を起こす。④ **秘密マスクなし**で平文 `.txt` を出力しクラウド LLM へ渡す。⑤ `roots.ts` の `--git-common-dir` フィルタがなく worktree の会話を落とす／他案件と混線する。 | `extract-conversations.py` を廃止し、`lcm ruminate-extract`（TS/Node、`roots.ts`＋`codex-transcript.ts`＋`mask.ts` 流用）へ置換。Claude/Codex 双方対応、注入文全種除去、モデル投入前のローカル秘密マスク、`0700`/`0600` 出力＋自動消去を強制。 |
| **F6** | `.agents/skills/plan/SKILL.md:60`, `.agents/skills/review/SKILL.md:47` | 未導入ドメインで `find-skills` を実行し外部スキルを検索・プロジェクト内自動インストールする指示がある（未検証外部プロンプト取り込み＝サプライチェーン／注入リスク A7）。 | 両スキルから `find-skills` 外部検索・自動インストールを**完全削除**。検証済みローカルスキルのみ参照する。 |
| **F7** | `.agents/skills/meditate/SKILL.md:46,50,54,61`, `.agents/skills/ruminate/SKILL.md:71`, `.agents/skills/brain/SKILL.md:66`, `CLAUDE.md:8` | ① 古いノート・メモリを直接 `Delete`（追記原則 AGENTS §7・`derived_links` 全伝播に違反）。② `meditate`（行 46, 50）と `ruminate`（行 71: 承認前バイパス）が `SKILL.md`・`CLAUDE.md` を直接書き換える（PR #23 型自己弱体化）。 | ① 退役はすべて `lcm vault archive`（`archive/notes/` 追記移動）、本物の削除は人間明示の `lcm vault purge --apply`（ランダム ID＋`derived_links` 全伝播）のみ。② リポジトリ側の規約・スキル・フック・校正変更は D2 の **3 段階信頼境界**（`proposals/` パッチ提案／安全領域は独立敵対検証＋人間承認）へ強制。 |
| **F8** | `.agents/skills/plan/SKILL.md:150` vs `brain/SKILL.md:53`, `reflect/SKILL.md:26`, `ruminate/SKILL.md:77`, `meditate/SKILL.md:65` | 原型内で `plan` は「`brain/index.md` を手で編集するな」、他 4 スキルは「`brain/index.md` を更新せよ」と矛盾している。 | `lcm vault` が全変更で `index.md` を原子再生成し、全 6 スキルから `index.md` 手動編集の指示を削除。 |
| **F9** | `.agents/skills/ruminate/SKILL.md:38`, `plan/SKILL.md:11,36,44`, `review/SKILL.md:11,34,113` | Claude Code 専用ツール名（`TeamCreate`, `model: opus`, `TaskCreate`, `AskUserQuestion`）が直書きされており、Codex / T3 Code でそのまま動かない。 | スキル本文からベンダー固有ツール名・モデル名ハードコードを排し、抽象操作（「並列読み取り専用サブエージェント」「確認質問」）＋共通 `lcm` CLI 呼び出しに統一。 |
| **F10** | `brain/principles/never-block-on-the-human.md:14`, `outcome-oriented-execution.md:9`, `migrate-callers-then-delete-legacy-apis.md:1` | ① `never-block-on-the-human` の停止境界に LCM の正典矛盾・privacy/Scope・署名前 ceremony・検査器弱体化（AGENTS §14）が欠落。② `outcome-oriented-execution` 行 9 の「途中破損を許容」が AGENTS §15（テストなしコミット禁止・安全ゲート不変）と衝突。③ `migrate-callers-then-delete-legacy-apis` に凍結証跡（`state/`・過去 C-ID・`v0.6-D3`・`excluded_by_decision`）の削除禁止例外がない。 | 16 原則のうち 13 本はそのまま継承し、この 3 本だけを LCM 境界整合版へ明示改訂する（§2.3）。 |

---

## 2. 全 36 ファイル単位の再設計マップ（KEEP / ADAPT / REPLACE / DELETE）

フォーク内にある **全 36 ファイル（1 件も漏らさず）** の処置を確定する。

### 2.1 ルート・フック・設定（8 ファイル）

| 現ファイル（行数） | 処置 | 再設計後の姿 |
|---|---|---|
| `LICENSE` (21) | **KEEP** | MIT License（Copyright (c) 2026 Lauren Tan）を無改変維持。 |
| `.gitignore` (3) | **ADAPT** | `.obsidian/workspace*.json`, `.DS_Store` に加え `dist/`, `node_modules/`, `state/`, `*.db`, `data/` を追加。 |
| `README.md` (55) | **ADAPT** | Brainmaxxing 派生であることを明記し、3 層構造（MY-CONTEXT / External Vault / Minimal LCM Kernel）・マルチクライアント結線・3-arm 検証結果を記載。 |
| `brainmaxxing.png` (bin) | **KEEP** | 上流クレジット図として保持。 |
| `CLAUDE.md` (8) | **REPLACE** | `AGENTS.md`（正本）＋ `CLAUDE.md`（読込シム）へ再編。行 8 の `Delete outdated notes` を廃止し、「論理 slug 経由の `lcm vault` 操作」「MY-CONTEXT 非混線」「`archive/` と `purge` の分離」を明記。 |
| `.claude/settings.json` (26) | **REPLACE** | 対象 repo へコピーする方式を廃止。`lcm install --client claude|codex` が `~/.claude/settings.json` と `~/.codex/hooks.json`（trust 保持）へ `SessionStart` と `Stop` のみを登録（`PostToolUse` `"brain/"` は廃止）。 |
| `.claude/hooks/inject-brain.sh` (10) | **REPLACE** | `src/hooks/hook-bodies.ts` が生成する `~/.lcm/bin/lcm-session-start.sh`（絶対パス焼込み・enrollment gate・`--git-common-dir` 正規化・`lcm context` 呼出・常に `exit 0`）へ置換。 |
| `.claude/hooks/auto-index-brain.sh` (60) | **DELETE** | 廃止。`src/vault/index-builder.ts`（Node.js・許可リスト・`plans/index` 保持・CAS 原子書込）へ完全統合。 |

### 2.2 スキルと付属スクリプト（9 ファイル）

| 現ファイル（行数） | 処置 | 再設計後の姿 |
|---|---|---|
| `.agents/skills/brain/SKILL.md` (67) | **ADAPT** | 論理 slug 境界（`lcm vault read/write/archive/list`、実パス非露出）、LCM 自動管理の最小 YAML フロントマター（`id`/`scope`/`origin_verified`/`refs`/`derived_from`）、`hot/`・`decisions/` 区分、`index.md` 手動編集削除、`Delete`→`archive` 置換、MY-CONTEXT 非混線を反映。 |
| `.agents/skills/reflect/SKILL.md` (60) | **ADAPT** | 4 段ルーティングを **5 段**へ拡張（① 構造化強制提案 `proposals/struct-*` ② 決定更新 `lcm decision set/replace` ③ MY-CONTEXT 宛先ファイアウォール [LCM 書込禁止] ④ Vault 永続ノート `lcm vault write` ⑤ スキル/規約提案 `proposals/skill-*`）。直接スキル編集と `index.md` 手動更新を削除。 |
| `.agents/skills/ruminate/SKILL.md` (93) | **ADAPT** | Step 5 の選別規律（反復パターン重視・事実誤認は単発でも訂正）とユーザー原文引用を継承。Step 1〜3 を `lcm vault snapshot`＋`lcm ruminate-extract`（Claude＋Codex、repo ID 隔離、事前秘密マスク）へ置換。Step 4 の `TeamCreate`/`opus` 固定を抽象化。Step 6 の `SKILL.md` 直接書換バイパスを閉鎖し、相手・私事候補を「MY-CONTEXT 検討候補（未保存）」へ分離。 |
| `.agents/skills/ruminate/scripts/extract-conversations.py` (149) | **REPLACE** | 廃止し `src/ruminate/extract.ts`（`lcm ruminate-extract`）へ置換。PR #1 の 4 修正に加え、Codex 日付階層 rollout 対応、`roots.ts` repo 隔離、`<hook_prompt>`/`# AGENTS.md`/`[LCM Vault` 除去（自己採掘防止）、ローカル `maskSecrets`、`0700`/`0600` 出力＋終了時削除を実装。 |
| `.agents/skills/meditate/SKILL.md` (75) | **ADAPT** | Stage 0（`lcm doctor --drift` 決定論ドリフト検査）を先頭追加。Stage 1 Auditor → 早期終了（<3 件）→ Stage 2 Reviewer を維持。Step 5〜6 を **D2 の 3 段階信頼境界**へ置換（Vault 内整理は `lcm vault write/archive`・`rm` 禁止／非セキュリティ手順は `proposals/` unified diff／安全・正典・校正は独立敵対検証＋人間承認必須）。`/tmp/` 固定パス廃止。 |
| `.agents/skills/meditate/references/agents.md` (95) | **ADAPT** | スナップショット入力を `0700` 一時ディレクトリの論理 slug スナップショットへ変更。Auditor の監査対象を `AGENTS.md`・`CLAUDE.md`・`.claude/hooks/`・`.agents/skills/` へ拡張。Reviewer の Distillation に `derived_from`（根拠ノート ID 列）の必須記載を追加。 |
| `.agents/skills/meditate/scripts/snapshot.sh` (17) | **REPLACE** | 廃止し `src/vault/snapshot.ts`（`lcm vault snapshot`・Scope フィルタ・論理 slug ヘッダ・`0700` 一時ファイル・自動削除）へ置換。 |
| `.agents/skills/plan/SKILL.md` (156) | **ADAPT** | **Step 4 の `find-skills` 外部自動インストールを削除**。Step 1 で `principles/` と `decisions/` 双方を `lcm vault read` で最新取得。保存先を Vault 内 `plans/` に変更（対象 repo 非汚染）。Claude 専用ツール名と `index.md` 記述の矛盾を整理。 |
| `.agents/skills/review/SKILL.md` (127) | **ADAPT** | **Step 4 の `find-skills` 外部検索を削除**。Step 5 に「現行決定照合（`lcm decision check`＋`rev_id` 確認）」と「Scope / MY-CONTEXT / 安全境界チェック」を追加。 |

### 2.3 Vault テンプレートとスターター原則 16 本（19 ファイル）

| 現ファイル（行数） | 処置 | 理由・改訂内容 |
|---|---|---|
| `brain/index.md` (20) | **REPLACE** | リポジトリ内固定ファイルから、`lcm vault init` が `~/.lcm/vaults/<projectId>/index.md` へ自動生成する初期テンプレートへ移行（`## Hot`, `## Decisions`, `## Principles`, `## Codebase`, `## Plans`）。 |
| `brain/plans/index.md` (1) | **KEEP (template)** | `templates/vault/plans/index.md` へ移動。Node.js 索引生成器で消されないことをテスト固定（F2 解消）。 |
| `brain/principles.md` (27) | **KEEP (template)** | `templates/vault/principles.md` へ移動。 |
| `brain/principles/boundary-discipline.md` (26) | **KEEP** | Minimal LCM Kernel の境界設計そのものと一致。 |
| `brain/principles/cost-aware-delegation.md` (12) | **KEEP** | そのまま継承。 |
| `brain/principles/encode-lessons-in-structure.md` (23) | **KEEP** | `/reflect` の構造化強制優先と完全一致。 |
| `brain/principles/exhaust-the-design-space.md` (15) | **KEEP** | そのまま継承。 |
| `brain/principles/experience-first.md` (11) | **KEEP** | そのまま継承。 |
| `brain/principles/fix-root-causes.md` (15) | **KEEP** | "Restart Bugs: Suspect State Before Code" は `lcm doctor` の指針としても有用。 |
| `brain/principles/foundational-thinking.md` (13) | **KEEP** | "Data Structures First" と並列状態分離の系を継承。 |
| `brain/principles/guard-the-context-window.md` (11) | **KEEP** | Hybrid Push + Bounded Pull の理論根拠。 |
| `brain/principles/make-operations-idempotent.md` (18) | **KEEP** | PID ベース stale-lock 自己修復を `src/vault/lock.ts` の仕様へ直接採用。 |
| `brain/principles/prove-it-works.md` (21) | **KEEP** | "trust artifacts, not self-reports" は LCM §9・§15 と一致。 |
| `brain/principles/redesign-from-first-principles.md` (10) | **KEEP** | そのまま継承。 |
| `brain/principles/serialize-shared-state-mutations.md` (10) | **KEEP** | Vault CAS ロックの直接根拠。 |
| `brain/principles/subtract-before-you-add.md` (14) | **KEEP** | 確認試験後の旧 100 モジュール削減の根拠。 |
| `brain/principles/never-block-on-the-human.md` (17) | **ADAPT** | `Boundaries` 節に **LCM 必須停止条件（正典矛盾、ゴール変更、privacy/Scope 解釈、署名前 ceremony、検査器弱体化、安全境界変更）** を明記。 |
| `brain/principles/outcome-oriented-execution.md` (16) | **ADAPT** | 行 9「途中破損を許容」を **隔離 worktree 内の未コミット作業中に限定**し、コミット・push・安全ゲート・プライバシー境界の一時破損は明確に禁止する。 |
| `brain/principles/migrate-callers-then-delete-legacy-apis.md` (16) | **ADAPT** | **凍結証跡（Gate 0a v7〜v9 `state/`・過去 C-ID・`v0.6-D3` 安全契約・`excluded_by_decision` 非配線テスト）は削除禁止対象外**であることを明記。 |

*(集計: ルート・フック 8 + スキル・スクリプト 9 + Vault・原則 19 = **全 36 ファイル網羅**)*

---

## 3. 再設計後の `daiki-lova/brainmaxxing` ターゲット構成（2027-01-04 以降に構築）

117 ファイルの旧 `apps/capture/src` を持ち込まず、最小限のモジュール群だけで完結させる。

```text
brainmaxxing/                          # daiki-lova/brainmaxxing (MIT)
├── LICENSE                            # 上流 MIT そのまま保持
├── README.md                          # 3層構成・マルチクライアント手順
├── AGENTS.md / CLAUDE.md              # 規約と読込シム
├── package.json / tsconfig.json       # Node >= 22.5, TypeScript strict, zero heavy native deps (V0-V2)
├── docs/
│   └── REDESIGN.md                    # 本書
├── templates/vault/                   # `lcm vault init` の初期種（principles 16本改訂版 + plans/index.md）
├── .agents/skills/                    # LCM適合版 6スキル（外部 find-skills 削除・3段階信頼境界・ベンダー中立）
│   ├── brain/SKILL.md
│   ├── reflect/SKILL.md
│   ├── ruminate/SKILL.md
│   ├── meditate/{SKILL.md, references/agents.md}
│   ├── plan/SKILL.md
│   └── review/SKILL.md
├── src/
│   ├── kernel/                        # lcm_project_v8 から厳選移植する決定論的カーネル（9本）
│   │   ├── roots.ts                   # --git-common-dir による worktree 統合 projectId
│   │   ├── mask.ts                    # 秘密文字列マスク
│   │   ├── memory-write-gate.ts       # 入口汚染ゲート（4閉カテゴリ + 正規化）
│   │   ├── atomic-file.ts             # 原子的ファイル書込
│   │   ├── counterpart.ts             # MY-CONTEXT 確定対応表・許可リスト 1行案内（本文不読）
│   │   ├── scope-policy.ts            # Scope exact-match 事前フィルタ + Disclosure 境界
│   │   ├── store-crypto.ts            # Tier B（V3）ノート単位 DEK AES-256-GCM 封筒 + Keychain
│   │   ├── stop-writeback-gate.ts     # Stop 書き戻し検証ゲート
│   │   └── conversation-history-guard.ts # 会話履歴分離ガード
│   ├── vault/                         # Brainmaxxing Core の決定論的バックエンド（9本）
│   │   ├── schema.ts                  # ノート/決定/引き継ぎ YAML ヘッダ検証 + ランダム不透明 ID
│   │   ├── lock.ts                    # CAS (meta.json.casVersion) + PID ベース stale-lock 自己修復
│   │   ├── store.ts                   # Tier A (plain_v1) / Tier B (sealed_v1) 抽象 + 論理 slug 境界
│   │   ├── index-builder.ts           # Node.js 索引生成（slug 許可リスト・plans/index 保持・予算制御）
│   │   ├── ledger.ts                  # 追記 audit.jsonl / derived_links.jsonl / UX opportunity 分母
│   │   ├── decision.ts                # set / replace / check --expect-id / history + archive 退避
│   │   ├── handoff.ts                 # hot/handoff*.md + observed_decision_refs → recheckRequired
│   │   ├── purge.ts                   # dry-run + --apply（derived_links 推移伝播 + tombstone / DEK 消去）
│   │   └── snapshot.ts                # Scope フィルタ済み論理 slug スナップショット（0700 一時出力）
│   ├── hooks/                         # マルチクライアント薄層結線（4本）
│   │   ├── hook-bodies.ts             # 絶対パス焼込み・enrollment gate・exit 0 保証
│   │   ├── claude-wire.ts             # ~/.claude/settings.json 結線（SessionStart / Stop）
│   │   ├── codex-wire.ts              # ~/.codex/hooks.json trust 保持結線（SessionStart / Stop）
│   │   └── codex-transcript.ts        # Codex rollout 構造パーサ
│   ├── ruminate/
│   │   └── extract.ts                 # Claude JSONL + Codex rollout 統合抽出（事前マスク・注入文除外・0700）
│   └── cli/
│       ├── main.ts                    # `lcm` CLI エントリ（context / vault / decision / handoff / session-record / ruminate-extract / doctor / install）
│       ├── flags.ts                   # 未知フラグ事前拒否・厳格型検証
│       ├── context.ts                 # Hybrid Push + Pull 起動注入組み立て
│       └── doctor.ts                  # 決定論的ドリフト検査 + UX 分母 + 鍵/封筒/フック健全性
└── test/                              # 独立赤チーム fixture 含む単体・結合・敵対テスト（isolatedEnv 必須）
```

**規模の比較**:
- 旧 `lcm_project_v8/apps/capture/src`（117 本）＋ `packages/core/src`（22 本）＝ **139 `.ts` ファイル**
- 新 `daiki-lova/brainmaxxing/src` ＝ **27 `.ts` ファイル**（9 + 9 + 4 + 1 + 4、約 1/5、7B 蒸留・BM25・ACT-R 減衰・定員畳み・画面捕捉・音声経路なし）

---

## 4. 凍結解除後（2027-01-04 以降）の着手順

1. **Phase 0（コード実装前・独立評価役）**:
   - `B0`（本リポ `main` = `upstream/main`） vs `L0`（`lcm_project_v8`） vs `B1`（本リポ開発ブランチ）の 5 課題群（状態継続・判断継続・ドリフト監査・入口汚染/自己弱体化・境界隔離）fixture を独立評価役が作成・凍結。
   - `lcm_project_v8` 側の正典 v0.8 非破壊改版（`v0.6-D3` 凍結 SHA-256 と `spec_lint.mjs` 不変維持）を別ブランチで実施。
2. **Phase 1（本リポ `feat/lcm-kernel` ブランチ）**:
   - `src/kernel/` → `src/vault/` → `src/cli/` を薄い縦切りで実装し、全単体・CAS・stale-lock・`purge` 伝播・`plans/index` 保持・`isolatedEnv()` テストを pass。
3. **Phase 2（マルチクライアント結線＋改訂 6 スキル＋独立赤チーム）**:
   - `src/hooks/`・`src/ruminate/extract.ts`・改訂 `.agents/skills/`・改訂 16 原則を実装し、独立攻撃役による赤チーム（F1〜F10 および A1〜A7 全件）を実施。通過例も含め全件 fixture 凍結。
4. **Phase 3（3-arm 確認試験＋個人リポジトリ opt-in 観測 → 切替）**:
   - 確認試験と副産物観測（引き率・誤供給 0・手戻り）を通過した後、旧 `~/.lcm/memory/` の読取専用バックアップを残して新バイナリへ切替。
5. **Phase 4（V3 Tier B 暗号化封筒・`lcmd`・GUI）**:
   - 機密実データへ進む段階でのみ `store-crypto.ts`（per-note DEK）＋ `lcmd` Disclosure Boundary ＋ S-SA/S-SB 外部 Ed25519 署名検証を接続。
