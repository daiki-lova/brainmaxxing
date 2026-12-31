# Outcome-Oriented Execution (LCM-Adapted)

Optimize for the intended, verifiable end state rather than preserving unnecessary transitional compatibility layers inside an isolated refactor wave.

**Core Rule:**
- Prioritize end-state integrity over transitional dual-path debt.
- Final static, runtime, and adversarial verification is non-negotiable.

**Mandatory Guardrails (LCM Safety — NEVER Violate):**
- Temporary intermediate breakage is permitted **only** inside uncommitted local work within an isolated worktree before final verification.
- **Never commit or push failing tests, broken typechecks, or weakened linters.**
- **Never temporarily break security gates, privacy/Scope filters, secret masking, or append-only audit invariants — even mid-refactor.**
