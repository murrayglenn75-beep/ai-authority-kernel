"""Deterministic dependency impact analysis, independent of LLM-generated text.

Edges are directed from a component to its dependency (A -> B means A depends on B).
This module makes no authorization decisions and performs no external side effects.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Iterable


class InvalidDependencyGraph(ValueError):
    """Malformed or ambiguous graph data must fail closed."""


def _node(value: object) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip() or len(value) > 256:
        raise InvalidDependencyGraph("invalid_node")
    return value


@dataclass(frozen=True)
class ImpactResult:
    target: str
    affected: tuple[str, ...]
    paths: tuple[tuple[str, ...], ...]


class DependencyGraph:
    """Immutable snapshot of explicitly asserted dependencies."""

    def __init__(self, edges: Iterable[tuple[str, str]]) -> None:
        reverse: dict[str, set[str]] = {}
        nodes: set[str] = set()
        try:
            for pair in edges:
                if not isinstance(pair, tuple) or len(pair) != 2:
                    raise InvalidDependencyGraph("invalid_edge")
                dependent, dependency = (_node(pair[0]), _node(pair[1]))
                if dependent == dependency:
                    raise InvalidDependencyGraph("self_dependency")
                nodes.update((dependent, dependency))
                reverse.setdefault(dependency, set()).add(dependent)
        except (TypeError, ValueError) as exc:
            if isinstance(exc, InvalidDependencyGraph):
                raise
            raise InvalidDependencyGraph("invalid_edges") from exc
        self._nodes = frozenset(nodes)
        self._reverse = {key: tuple(sorted(value)) for key, value in reverse.items()}

    def impact_of(self, target: str) -> ImpactResult:
        """Return transitive dependents and one shortest evidence path per dependent.

        Paths run from affected component to target. Cycles are handled without
        infinite recursion. An unknown target is rejected, never assumed safe.
        """
        target = _node(target)
        if target not in self._nodes:
            raise InvalidDependencyGraph("unknown_target")
        parents: dict[str, str] = {}
        seen = {target}
        queue = deque([target])
        while queue:
            dependency = queue.popleft()
            for dependent in self._reverse.get(dependency, ()):
                if dependent not in seen:
                    seen.add(dependent)
                    parents[dependent] = dependency
                    queue.append(dependent)
        affected = tuple(sorted(seen - {target}))
        paths = []
        for dependent in affected:
            chain = [dependent]
            while chain[-1] != target:
                chain.append(parents[chain[-1]])
            paths.append(tuple(chain))
        return ImpactResult(target=target, affected=affected, paths=tuple(paths))
