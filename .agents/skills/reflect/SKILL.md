---
name: reflect
description: >-
  Reflect on the current session after mistakes, corrections, or key learnings and route them
  through the 5-way LCM boundary (structural proposal, decision update, MY-CONTEXT firewall,
  durable vault note, or skill/rule proposal).
---

# Reflect

Review the conversation and route learnings to the right layer without violating LCM security or append-only boundaries.

## Process

1. Check existing vault slugs via `lcm vault list` and active decisions via `lcm decision list`.
2. Scan the conversation for user corrections, confirmed decisions, codebase gotchas, tool quirks, and recurring friction.
3. Skip trivial one-offs or items already captured.
4. Route each learning strictly in the priority order below.

## 5-Way Routing (Priority Order)

### 1. Structural Enforcement Proposal (Highest Priority)
Can this be enforced by a lint rule, type, runtime check, or test?
- Do NOT silently edit security gates, hooks, or linters directly.
- Write a concrete proposal with unified diff and verification command under `proposals/struct-YYYYMMDD-<slug>.md`.
- Security/gate/canon proposals require independent adversarial verification + human approval before application.

### 2. Decision Set / Revision
Did the user confirm or revise an architectural/project decision?
- Check current revision via `lcm decision check --key <key>`.
- Update via `lcm decision replace --key <key> --replaces <rev_id> --reason "<why>" --refs "<ref>"` (or `set` for a new key).

### 3. MY-CONTEXT Destination Firewall (Do NOT Write to LCM)
Does the learning concern a specific counterparty, tone/politeness preference, email style, or private human stance?
- **Never write it to LCM Vault.**
- List it in the summary under `MY-CONTEXT Candidates (Not Stored in LCM)` for the human to manage in MY-CONTEXT.

### 4. Durable Vault Note
Project-specific knowledge, gotchas, or patterns useful in future tasks:
- Write via `lcm vault write codebase/<slug> --kind codebase --refs "<ref>" --stdin`.
- Keep under 50 lines, concise bullets, no raw secrets, no frontmatter smuggling.
- Do NOT manually touch `index.md` (`lcm vault` regenerates it automatically).

### 5. Skill / Repo Instruction Proposal
Friction in a skill or `AGENTS.md`:
- Emit a patch proposal under `proposals/skill-YYYYMMDD-<slug>.md` with exact diff and rationale. Never silently mutate repo skills or `AGENTS.md`.

## Summary Format

```
## Reflect Summary
- Structural Proposals: [proposal paths, one-line each]
- Decisions Updated: [key rev_id, one-line each]
- Vault Notes: [slugs written/archived, one-line each]
- Skill/Rule Proposals: [proposal paths, one-line each]
- MY-CONTEXT Candidates (Not Stored): [items for human review]
```
