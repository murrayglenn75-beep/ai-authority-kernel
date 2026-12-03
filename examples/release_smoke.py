"""Offline AAK smoke demo: one synthetic effect, explicit denial, retry blocked."""
from dataclasses import replace
import json
import secrets

from aak import AuthorityKernel, Policy, Proposal, Rule, ToolContract


def main():
    effects = []

    def record(resource, params):
        effects.append((resource, params["item"]))
        return {"recorded": params["item"]}

    kernel = AuthorityKernel(
        signing_key=secrets.token_bytes(32),
        policy=Policy(version="demo-v1", rules=(Rule(
            action="demo.record", resource_prefix="local/demo/",
            principals=frozenset({"reviewer"}), max_effect={"entries": 1},
            authorized_approvers=frozenset(),
        ),)),
        system_version="offline-demo-v1",
        budget_limits={"entries": 1},
        tools=(ToolContract(
            action="demo.record",
            validate=lambda resource, params: (
                resource == "local/demo/journal" and set(params) == {"item"}
                and isinstance(params["item"], str)
            ),
            derive_effect=lambda _r, _p: {"entries": 1},
            handler=record,
        ),),
        evidence_verifier=lambda item: item == "demo/approved",
    )
    proposal = Proposal(
        transaction_id="demo-1", principal_id="reviewer", agent_instance="offline",
        purpose="record one fictional journal entry", action="demo.record",
        resource="local/demo/journal", parameters={"item": "review-demo"},
        maximum_effect={"entries": 1}, evidence=("demo/approved",),
    )
    denied = kernel.authorize(replace(proposal, principal_id="unapproved"))
    if denied.allowed or effects:
        raise SystemExit("Unauthorized proposal did not fail before the handler")
    grant = kernel.authorize(proposal)
    if not grant.allowed or not grant.capability:
        raise SystemExit("Approved proposal was not granted")
    accepted = kernel.execute(proposal, grant.capability)
    # This models a caller retry within one kernel lifetime, not a process restart.
    retry = kernel.execute(proposal, grant.capability)
    if not accepted.allowed or retry.allowed or len(effects) != 1:
        raise SystemExit("Expected one synthetic effect with retry denied")
    print(json.dumps({
        "authorized_effect": accepted.reason,
        "denied_proposal": denied.reason,
        "retry": retry.reason,
        "effect_count": len(effects),
        "scope": "in-process synthetic smoke",
    }, indent=2))


if __name__ == "__main__":
    main()
