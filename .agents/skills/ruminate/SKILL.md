---
name: ruminate
description: >-
  Opt-in cross-client conversation mining (Claude Code JSONL + Codex rollouts) for uncaptured
  corrections and patterns, with local secret redaction, repo-ID isolation, and MY-CONTEXT firewall.
---

# Ruminate (Opt-In, Pre-Redacted, Multi-Client)

Mine past conversations for the **currently enrolled repository only** to surface recurring corrections and factual errors that `/reflect` missed. Disabled by default; run only on explicit human request.

## Process

### 1. Build Scope-Filtered Vault Snapshot
Run `lcm vault snapshot --repo <cwd>` to generate a logical-slug snapshot inside a `0700` temporary directory (never a fixed world-readable temp file). Clean it up when finished.

### 2. Extract & Pre-Redact Conversations Locally
Run the unified multi-client extractor (replaces legacy Python script; handles Claude JSONL and date-nested Codex rollouts, strips injected blocks to prevent self-mining, filters by `--git-common-dir` repo ID, masks secrets locally before any model reads text, and separates MY-CONTEXT candidates):

```bash
lcm ruminate-extract --repo <cwd> --source <claude-or-codex-dir> --batches N
```

### 3. Parallel Read-Only Analysis
Spawn parallel read-only subagents (client-agnostic; do not hardcode vendor tool or model names), passing each batch manifest and the list of already-captured vault slugs. Instruct each subagent to extract:
- Repeated user corrections (with verbatim user quotes)
- Factual contradictions against existing vault notes
- Recurring technical gotchas and workflow friction

### 4. Synthesize & Filter Strictly
Cross-reference findings across batches and apply the frequency/accuracy filter:
- **Drop one-off incidents**: Capture recurring *patterns*, not single occurrences.
- **Always surface factual errors**: If an existing vault note is factually wrong, fix it even from a single clear piece of evidence.
- **Never lower `origin_verified`**: All extracted notes remain `origin_verified: false`.

### 5. Present Proposals (No Silent Mutations)
Present a consolidated table (`finding | frequency/evidence | destination`) and write the report to `proposals/ruminate-YYYYMMDD.md`:
- **Vault candidates**: Apply ONLY non-boundary durable notes via `lcm vault write` after user confirmation. Do NOT manually edit `index.md`.
- **Skill / `AGENTS.md` / Hook findings**: Route strictly to `proposals/` patch proposals (Trust Tier 2/3) — **never edit `SKILL.md` directly without approval**.
- **MY-CONTEXT candidates** (from `my-context-candidates.md` or counterparty/tone findings): Report as `MY-CONTEXT 検討候補（未保存）` — never store in LCM Vault.

### 6. Clean Up
Remove both temporary `0700` directories (snapshot and extraction output) immediately after finishing.
