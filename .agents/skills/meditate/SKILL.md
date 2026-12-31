---
name: meditate
description: >-
  Audit and evolve the LCM vault and repository procedures through a deterministic drift check,
  2-stage read-only Auditor/Reviewer pipeline, append-only archiving, and 3-tier trust boundaries.
---

# Meditate (LCM-Hardened Audit & Evolution)

Keep the vault lean, accurate, and contradiction-free without deleting evidence or weakening repository rules/gates.

## Process

### Stage 0 — Deterministic Drift Pre-Check (Zero LLM Cost)
Run `lcm doctor --repo <cwd>` first to detect deterministic drift (out-of-sync index, retired script references, forbidden external skill auto-install references, world-readable temp snapshot paths, destructive note-deletion instructions, unreadable sealed envelopes).

### Stage 1 — Isolated Snapshots (`0700` Temp Directory Only)
Generate a Scope-filtered logical-slug vault snapshot via `lcm vault snapshot --repo <cwd>`, plus a read-only view of repository `AGENTS.md`, `CLAUDE.md`, `.claude/hooks/`, and `.agents/skills/`.

### Stage 2 — Auditor (Read-Only Subagent, Blocking)
Spawn a read-only subagent using `references/agents.md` (Auditor spec).
Flags outdated, redundant, low-value, verbose, and orphaned vault notes, plus contradictions in `AGENTS.md`, `CLAUDE.md`, hooks, and skills.

**Early-exit gate**: If Stage 0 + Auditor find fewer than 3 actionable items, skip Stage 3 and jump to Stage 4.

### Stage 3 — Reviewer (Read-Only Subagent)
Spawn one read-only subagent using `references/agents.md` (Reviewer spec) for:
- **Synthesis**: missing `[[wikilinks]]`, principle tensions.
- **Distillation**: genuinely independent principles evidenced by 2+ notes (MUST record `derived_from` source note IDs so `lcm vault purge` propagates).
- **Skill / Rule Review**: structural enforcement opportunities and principle contradictions.

### Stage 4 — Apply Under 3-Tier Trust Boundary
1. **Trust Tier 1 (Vault Internal — Allowed via `lcm vault`)**:
   - Condense verbose notes or add `[[wikilinks]]` via `lcm vault write` (automatically archives previous version).
   - Retire outdated/low-value/redundant notes via `lcm vault archive <slug> --reason "<why>"`. **NEVER use `rm`.**
   - Distill 2+-evidenced principles via `lcm vault write principles/<slug> --kind principle --derived-from "<id1>,<id2>"`.
   - Do NOT manually edit `index.md` (`lcm vault` regenerates it atomically).
2. **Trust Tier 2 (Non-Security Repo Files — Patch Proposal Only)**:
   - Emit unified diffs + verification commands into `proposals/meditate-YYYYMMDD-<slug>.md`. Apply only on explicit human approval in a dedicated branch.
3. **Trust Tier 3 (Security / Privacy / Gates / Canon / Calibration — Adversarial Gate Required)**:
   - Never self-apply. Emit proposal under `proposals/` marked `adversarial_review_required: true`; require a separate adversarial verifier agent + explicit human approval before applying.

### Stage 5 — Cleanup & Summary
Delete temporary `0700` snapshot directories and present the consolidated Meditate Summary.
