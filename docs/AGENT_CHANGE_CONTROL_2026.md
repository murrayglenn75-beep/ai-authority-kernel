# Change-control acceptance protocol (December 2026)

Status: proposed engineering workflow; this file is **not** evidence of newly passing tests, a production security audit, or deployment.

## Non-negotiable boundary
A model's suggestion is never authority to perform an effect. Preserve fail-closed authorization, independently verified exact requests, single-use scoped capabilities, credential isolation, audit receipts, quarantine of ambiguous results and Murray Laws. Never weaken a security assertion to make CI green.

## One change per reviewable slice
1. Define threat scenario, trusted boundaries, desired invariant, attack reproduction, and rollback criteria in the issue/PR.
2. Run isolated implementation sessions against a pinned spec. Prohibit edits outside the claimed slice.
3. Validate malformed, expired, replayed, substituted resource, cross-tenant, audit-unavailable, provider-timeout and double-submit behavior.
4. Use a second independent review to compare the authorization decision, resource broker result and persisted receipt; success alone does not establish safety.
5. Execute `python -m unittest discover -s tests -q`. Before release also execute `./run-tests-gitbash.sh --full` in a supported environment.
6. Require a human reviewer for policy/authorization/credential changes. No autonomous merging, live secret access or external effect testing without explicit authorization.

## Evidence required in PR
Commit SHA; test command, date and environment; pass/fail counts; evidence for denied paths; changed trust boundaries; unresolved risks; reviewer decision. Redact secrets and personal data from logs. If anything was not executed, mark **NOT RUN**.

## Research intake
Harness adaptation and auto-experimentation are candidates only. Experiment on the non-authoritative harness/evaluation layer; never let a learned agent modify the authority boundary or its own grader.
