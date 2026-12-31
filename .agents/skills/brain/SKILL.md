---
name: brain
description: >-
  Read and write durable project memory through the LCM-hardened Markdown vault CLI (`lcm vault`,
  `lcm decision`, `lcm handoff`). Use for persisting knowledge, reflection, planning, or archiving.
---

# Brain (LCM-Hardened Vault)

Persistent per-repository memory stored outside the target repository and accessed strictly through logical slugs via `lcm vault` / `lcm decision` / `lcm handoff`.

## Before Writing

1. Run `lcm vault list` (or read the startup Vault Index) to check existing slugs.
2. Read relevant notes via `lcm vault read <slug>` — never read raw `~/.lcm/vaults/` paths directly.
3. For decisions, always inspect the current revision with `lcm decision check --key <key>` before replacing.

## Categories (Logical Slugs)

- `decisions/<key>` — active structured decisions (managed only via `lcm decision set/replace`)
- `principles/<slug>` — durable engineering/design principles (<= 50 lines)
- `codebase/<slug>` — project-specific knowledge, architecture, gotchas (<= 50 lines)
- `plans/<slug>` — phased implementation plans

## Rules

- One topic per slug. Lowercase ASCII slugs only (`^[a-z0-9][a-z0-9/_-]{0,79}$`).
- Metadata frontmatter (`id`, `scope`, `origin_verified`, `refs`, `derived_from`) is generated and enforced by `lcm vault write` — never smuggle frontmatter headers inside note bodies.
- Every write requires verifiable `--refs` (`git:<sha>`, `record:<id>#<loc>`, `session:<id>`, `note:<id>`).
- Do NOT manually edit `index.md` — `lcm vault` regenerates it atomically on every mutation.
- **MY-CONTEXT Firewall**: Never store counterparty-specific tone, personal stance, or client/employee private notes in LCM Vault; surface them to the human as MY-CONTEXT candidates only.
- **Append-Only Maintenance**: Never delete notes with `rm`. Retire obsolete notes with `lcm vault archive <slug> --reason "<why>"`. True erasure is strictly human-triggered `lcm vault purge --id <id> --apply`.

## Durability Test

Ask: "Would I include this for a *different* task in this repository?"
- **Yes (technical/project knowledge)** → `lcm vault write codebase/<slug>`
- **Yes (decision/policy)** → `lcm decision set` / `replace`
- **No (counterparty / personal judgment)** → report as MY-CONTEXT candidate (do not store in LCM)
- **No (structural/skill/rule improvement)** → write a patch proposal under `proposals/` (never edit repo rules/skills silently)
