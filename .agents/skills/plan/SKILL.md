---
name: plan
description: >-
  Break down medium-to-large tasks into small phased plans grounded in vault principles and active
  decisions. Planning only — does not implement.
---

# Plan (LCM-Hardened)

Produce phased implementation plans grounded in current vault principles and active decisions. **Do NOT implement anything — the plan is the deliverable.**

## Step 0 — Triage Complexity

- **Trivially small (1–2 files, obvious approach)**: Say no plan is needed and suggest implementing directly. Stop here.
- **Needs planning (3+ files, new architecture, multiple valid approaches, cross-cutting concerns)**: Proceed.

## Step 1 — Load Principles & Active Decisions Fresh

1. Run `lcm vault list` and `lcm decision list`.
2. Read all relevant `principles/*` and active `decisions/*` via `lcm vault read <slug>`.
3. Never rely on memorized rules or stale handoffs; if `recheckRequired` is flagged, verify current revisions first.

## Step 2 — Define Scope, Boundaries & Constraints

Clarify scope, non-goals, security/privacy boundaries, and done criteria before large exploration.

## Step 3 — Explore Codebase

Delegate broad codebase reading to parallel read-only subagents (keep main context clean).

## Step 4 — Check Vetted Local Skills Only

Inspect ONLY already-installed, vetted local skills under `.agents/skills/`.
**NEVER search for or auto-install external third-party skills from the internet** (untrusted supply-chain and prompt-injection vector).

## Step 5 — Write the Plan into the Vault

Store plans in the LCM Vault via `lcm vault write plans/<slug> --kind plan --refs "<ref>" --stdin` (avoid polluting target repositories unless the user explicitly asks for a repo-committed doc under `docs/plans/`).

- Keep phases small (1 type/function + tests, <= 2–3 files per phase).
- Apply `redesign-from-first-principles` and `subtract-before-you-add`.
- Sketch 2–3 concrete alternatives for non-obvious architectural choices and state why one was chosen.
- Do NOT manually edit `index.md` (`lcm vault` maintains it atomically).

## Step 6 — Verification Strategy

Every phase MUST specify both:
- **Static checks**: typecheck, lint, unit/boundary tests (with isolated git environment).
- **Runtime / Adversarial proof**: direct end-to-end execution and, for security/gate changes, independent adversarial verification by a separate agent.

## Step 7 — Present Plan & Stop

Present the phased plan summary, scope boundaries, and verification commands. Wait for direction before implementing.
