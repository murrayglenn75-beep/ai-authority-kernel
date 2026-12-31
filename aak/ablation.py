"""Paired, deterministic harness ablation summaries.

A report does not establish causality or statistical significance. Use held-out
tasks and repeated seeds, and verify outcomes outside the model under test.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import isfinite


@dataclass(frozen=True)
class Trial:
    task_id: str
    run_id: str
    passed: bool
    cost_usd: float
    capability_used: bool = False


@dataclass(frozen=True)
class AblationSummary:
    trials: int
    baseline_pass_rate: float
    candidate_pass_rate: float
    pass_rate_delta: float
    capability_usage_rate: float
    baseline_cost_usd: float
    candidate_cost_usd: float


def _index(trials: list[Trial], *, candidate: bool) -> dict[tuple[str, str], Trial]:
    indexed = {}
    for trial in trials:
        if not isinstance(trial, Trial):
            raise ValueError("invalid_trial")
        if not isinstance(trial.task_id, str) or not trial.task_id.strip() or not isinstance(trial.run_id, str) or not trial.run_id.strip():
            raise ValueError("invalid_trial_key")
        if type(trial.passed) is not bool or type(trial.capability_used) is not bool:
            raise ValueError("invalid_outcome")
        if type(trial.cost_usd) not in (int, float) or not isfinite(trial.cost_usd) or trial.cost_usd < 0:
            raise ValueError("invalid_cost")
        if not candidate and trial.capability_used:
            raise ValueError("baseline_used_candidate_capability")
        key = trial.task_id, trial.run_id
        if key in indexed:
            raise ValueError("duplicate_trial")
        indexed[key] = trial
    return indexed


def compare_ablation(baseline: list[Trial], candidate: list[Trial]) -> AblationSummary:
    """Compare identical task/run pairs; reject incomplete or manipulated samples."""
    base = _index(baseline, candidate=False)
    variant = _index(candidate, candidate=True)
    if not base or base.keys() != variant.keys():
        raise ValueError("unpaired_trials")
    n = len(base)
    base_rate = sum(x.passed for x in base.values()) / n
    candidate_rate = sum(x.passed for x in variant.values()) / n
    return AblationSummary(
        trials=n,
        baseline_pass_rate=base_rate,
        candidate_pass_rate=candidate_rate,
        pass_rate_delta=candidate_rate - base_rate,
        capability_usage_rate=sum(x.capability_used for x in variant.values()) / n,
        baseline_cost_usd=sum(x.cost_usd for x in base.values()),
        candidate_cost_usd=sum(x.cost_usd for x in variant.values()),
    )
