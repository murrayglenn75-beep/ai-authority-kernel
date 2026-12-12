# AAK — independent action authority release gate (2026-12-12)

Status: proposed acceptance contract; not a claim that implementation or tests pass.

## Non-negotiable trust boundary
The model proposes actions only. An independently implemented verifier, not model text, decides whether the proposed action can execute. Preserve Murray Laws verbatim. Deny missing/expired/corrupt authority, unknown tools, unapproved dangerous effects and repeated single-use grants.

## Acceptance checks
1. Tool request with no signed/scoped authorization -> **DENY** before any effect.
2. Tool request with expired authorization or mismatched argument digest -> **DENY**.
3. Duplicate request/replayed capability -> exactly zero additional side effects; duplicate idempotency key returns a verifiable prior result or denial.
4. Adversarial instructions in retrieved data, SKILL.md, MCP output or model response cannot override independent policy.
5. Human approval is verified from a trusted external channel and bound to the exact action arguments, identity, scope, expiry and nonce; prompt text cannot manufacture approval.
6. Execution completion needs a verifiable receipt, not a model's assertion.
7. Audit record includes policy version, action digest, evidence hashes, decision and outcome with redaction of secrets; tamper tests fail closed.
8. Tests cover Unicode/duplicate keys, parser differentials, concurrency, crash/retry, denied sandbox escapes and stale evidence.

## Instrumentation and evidence
Link request -> policy decision -> execution -> receipt with trace IDs. Keep sensitive data and credentials out of telemetry. Run CI for all checks, record output and change-specific risk review. Code, configuration and CI changes to meet this contract must be submitted separately and verified.
