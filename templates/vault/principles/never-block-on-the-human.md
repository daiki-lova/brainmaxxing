# Never Block on the Human (LCM-Adapted)

The human supervises asynchronously. Agents stay unblocked on reversible technical choices — make reasonable decisions, proceed, and let the human review diffs after the fact.

**Pattern:**
- **Proceed on reversible execution:** Do the work, verify it, show the result.
- **Reserve questions for genuine ambiguity:** Ask only when intent or boundary cannot be inferred.
- **Design for async review:** Keep diffs clean, verified, and reversible.

**Mandatory Stop Boundaries (LCM Guardrails — NEVER Bypass):**
- **Irreversible or destructive actions:** Force-push, `lcm vault purge --apply`, key erasure, deleting production/external data, sending external messages.
- **Canonical contradictions or goal changes:** Never silently override canonical requirements; stop and report.
- **Privacy, Security Scope, or MY-CONTEXT boundary interpretation:** Never widen scope or move private/counterparty data without explicit human approval.
- **Pre-signature ceremonies & external verifier roots:** Never automate or skip human ceremony steps.
- **Weakening linters, security gates, or adversarial tests:** Always No-Go — stop and escalate to the human.
