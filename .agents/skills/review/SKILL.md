---
name: review
description: >-
  Principle- and decision-grounded review of code changes, PRs, or plans. Read-only — reports
  numbered issues with severity, options, and decision/boundary verification.
---

# Review (LCM-Hardened)

Thorough read-only review grounded in current vault principles, active decisions, and security boundaries. **Do NOT make changes — the review is the deliverable.**

## Step 1 — Load Principles & Active Decisions Fresh

Read relevant `principles/*` and `decisions/*` via `lcm vault read <slug>` and check active revisions with `lcm decision list`. Never rely on memory.

## Step 2 — Determine Scope & Mode

- **BIG CHANGE** (50+ lines, 3+ files, or architectural/security change): Full pipeline, up to 4 top issues per section.
- **SMALL CHANGE**: Focused single top issue per section.

## Step 3 — Gather Context & Vetted Local Skills

Delegate large diff exploration to read-only subagents. Check ONLY already-installed vetted local skills under `.agents/skills/` — **never fetch or auto-install external skills**.

## Step 4 — Assessment Pipeline

1. **Scope & Decision Compliance**: Verify changes against the assigned plan phase AND active decisions (`lcm decision check --key <k> --expect-id <rev>`). Flag stale-decision reliance or MY-CONTEXT / Scope boundary violations as **high** severity.
2. **Architecture & Security Boundaries**: Component boundaries, ingress/egress gates, secret masking, fail-closed error handling, CAS/locking on shared state, append-only vs `purge` separation.
3. **Code Quality**: DRY, edge cases, over-engineering (`subtract-before-you-add`, `redesign-from-first-principles`).
4. **Tests & Verification**: Behavior-focused assertions, failure paths, isolated git environment (`isolatedEnv`), independent adversarial tests for security/gate changes (`prove-it-works`).
5. **Performance & Context Hygiene**: Unbounded loops, context-window bloat, startup latency.

## Step 5 — Issue Format & Verdict

Number every issue (`1, 2, 3...`) with file/line references, severity (`high | medium | low`), 2–3 lettered options (`A, B, C`), trade-offs, recommended option mapped to principles/decisions, and concrete verification method.

End with an explicit verdict:
- **Accept**: All checks pass, boundaries clean, tests verified.
- **Accept with notes**: Low-severity follow-ups only.
- **Revise**: High-severity issues or boundary violations found.
