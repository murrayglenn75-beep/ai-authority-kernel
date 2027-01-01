# Tool definition digest gate (experimental, opt-in)

Research intake: 2027-01-01. The gate is additive and is **not wired into existing AAK execution paths**. No live MCP calls, approvals or production changes occur automatically.

## Boundary
- Register the full tool definition from a trusted source; check the canonical SHA-256 digest.
- An authorized human or trusted administrative workflow must review the exact digest *before* calling `approve(name, digest)`. Model-generated text is never sufficient authorization.
- On changed or unknown definitions, fail closed. Only expose selected full schemas after approval.
- Immediately before execution, call `check(name, runtime_definition)`. Then enforce independent identity, argument allowlists, permission scopes, expiry, action approval, sandboxing and audit receipts using the existing AAK policy engine.
- This module uses in-memory state only. It is not safe for multi-process deployment without a transactional, authenticated approval store and revocation propagation.
- `discover` performs basic substring filtering; it is not an embedding-based ranking system and does not verify tool relevance.
- Recheck also against on-wire tool descriptions and schema to defend against MCP server drift; don't trust a model-supplied definition.

## Validation
`python -m unittest tests.test_tool_schema_gate -v`

The isolated prototype was exercised with nine unit tests in the local working copy. Integration, cross-process, CI and adversarial tests remain outstanding.
