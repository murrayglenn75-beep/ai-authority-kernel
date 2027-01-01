# Tool schema change approval (research pilot)

This isolated module is an additive proof-of-concept, not wired into the
production AAK action gateway. It makes a critical assumption explicit:
a tool name alone is not sufficient authorization. A principal must approve
the exact version of a tool schema, represented by a stable SHA-256 digest.

## Workflow
1. Fetch tool definition via a trusted discovery path.
2. Canonically hash the JSON-compatible schema; fail on invalid JSON.
3. Register name/digest. Changing the digest revokes all old approvals.
4. A trusted human/policy actor may approve exact (principal, name, digest).
5. Before execution, require the digest that actually describes the tool.
6. **Separately enforce** actor authority, input validation, user approvals
   for effects, run budgets, sandboxing, and structured audit receipts.

Never let the LLM approve itself, treat embeddings as authorization,
or assume that passing the registry gate authorizes arbitrary execution.
For deployment, persist approvals in a transactional durable store and bind
them to server identity, tool origin, expiry, policy version, and audit ID.

Run local unit tests:
```bash
python -m unittest discover -s tests -p 'test_tool_schema_registry.py'
```

Status: isolated implementation with targeted unit tests; not production integrated.
