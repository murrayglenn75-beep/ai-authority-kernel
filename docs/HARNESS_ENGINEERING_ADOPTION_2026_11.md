# Harness engineering adoption plan — 29 November 2026

**Status:** design and verification plan only. This document does **not** certify that code, tests, deployments, or the recommendations below have been implemented. The review branch should be merged only after project-specific maintainer approval.

## Research interpretation

Research reference: *Harness Engineering: Anatomy, Architecture, and Evolution of Coding Agents* (arXiv:2609.00006). The distinction between model-generated proposals and the harness controlling tool access, context, execution, and safety is useful. A code-architecture study is **not** proof that any chosen implementation is secure or faster.

## Shared requirements, where an agent is involved

1. **Bounded execution**: explicit maximum iterations, elapsed time, token/spend budgets, cancellation, and fail-closed outcomes.
2. **Typed tool contracts**: documented parameter schemas, output validation, allowlisted effect types, rejection of unexpected fields, and untrusted tool results treated as data.
3. **Independent authorization**: actor, action, exact resource, scope, expiry, and state checked *outside* the LLM immediately before side effects. Model statements are not approvals.
4. **Durable semantics**: idempotency keys for writes, persisted checkpoints, explicit at-least-once retry assumptions and crash recovery tests; checkpointing alone is not exactly-once execution.
5. **Grounded memory**: provenance, owner/tenant scope, source timestamps, contradictory evidence handling, retention limits and revalidation of stale facts.
6. **Observable outcomes**: structured trace IDs linking request → proposal → policy decision → tool invocation → postcondition verification → human-visible receipt, with secrets and PII redacted.
7. **Independent acceptance**: tests of actual external effects, not just generated text or model self-evaluation. Human review for irreversible or high-impact decisions.
8. **Lean by default**: start with one agent and a few tools. Add delegation, recursive optimization or retrieval graphs only when a measured evaluation demonstrates net benefit.
9. **Skill/dependency gate**: pin commits and hashes, verify sources/licenses, inspect permissions and network access, and scan third-party skills before installation. Scanner scores alone never grant authority.
10. **No uncontrolled self-modification**: model prompts, skills and harness variants may be proposed for evaluation, but the independent policy layer and original Murray Laws remain immutable without explicit human review.

## Release acceptance evidence

- Test matrix with fixture IDs, expected tool effects and actual outcomes, including denial and crash/retry scenarios.
- Published commands and environment to reproduce unit/integration/end-to-end results.
- CI evidence with commit SHA and statuses; no implied green result until run is observed.
- P50/P95 latency, cost per completed task, tool-call count, failure/abstain rates and trace completeness, from comparable workloads.
- Human sign-off for security-sensitive configuration, data movement and irreversible actions.
- Clear separation between proposed, implemented, tested, merged and deployed statuses.

## Project-specific adoption

### AI Authority Kernel

**Existing architectural fit:** Independent deny-by-default execution and authorization reference monitor.

**Priority work and test cases:** Test approval/resource binding, capability replay, expiration, target substitution, credential leakage, post-crash retries, tool-output injection and audit receipts; preserve independence from model prompts.

**Implementation condition:** create targeted production changes only after checking the actual runtime, current tests and repository constraints; keep this document non-executable.

**Initial acceptance:** attach baseline test evidence and a failing regression fixture for the chosen gap, implement the smallest change, rerun the suite, and verify tool effects independently.

## Change log

- 2026-11-29: Repository-specific harness engineering review plan added. No production logic changed.
