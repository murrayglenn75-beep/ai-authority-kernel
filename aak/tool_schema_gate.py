"""Opt-in MCP/tool schema approval gate. Does not replace per-action authorization."""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any, Mapping

def schema_digest(definition: Mapping[str, Any]) -> str:
    """Canonical JSON digest, independent of dictionary key order."""
    if not isinstance(definition, Mapping):
        raise TypeError("tool definition must be a mapping")
    data = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")
    return sha256(data).hexdigest()

@dataclass(frozen=True)
class ToolDecision:
    allowed: bool
    reason: str
    digest: str | None = None

class ToolSchemaGate:
    """Fail closed on unknown or changed definitions. Caller must securely persist approvals."""
    def __init__(self) -> None:
        self._definitions: dict[str, dict[str, Any]] = {}
        self._approved: dict[str, str] = {}

    def register(self, name: str, definition: Mapping[str, Any]) -> ToolDecision:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("tool name must be nonempty")
        if not isinstance(definition, Mapping) or definition.get("name") != name:
            raise ValueError("definition name must match registry key")
        digest = schema_digest(definition)
        self._definitions[name] = json.loads(json.dumps(definition, allow_nan=False))
        if self._approved.get(name) != digest:
            self._approved.pop(name, None)
            return ToolDecision(False, "definition changed or is not approved", digest)
        return ToolDecision(True, "definition unchanged and approved", digest)

    def approve(self, name: str, expected_digest: str) -> ToolDecision:
        current = self._definitions.get(name)
        if current is None:
            return ToolDecision(False, "unknown tool")
        actual = schema_digest(current)
        if actual != expected_digest:
            return ToolDecision(False, "reviewed digest does not match current definition", actual)
        self._approved[name] = actual
        return ToolDecision(True, "definition approved", actual)

    def revoke(self, name: str) -> None:
        self._approved.pop(name, None)

    def check(self, name: str, definition: Mapping[str, Any] | None = None) -> ToolDecision:
        current = self._definitions.get(name)
        if current is None:
            return ToolDecision(False, "unknown tool")
        digest = schema_digest(current)
        if definition is not None and schema_digest(definition) != digest:
            return ToolDecision(False, "runtime definition differs from registered definition", digest)
        if self._approved.get(name) != digest:
            return ToolDecision(False, "definition not approved", digest)
        return ToolDecision(True, "definition approved", digest)

    def discover(self, query: str) -> list[str]:
        """Only names are exposed; unapproved full schemas are not given to the model."""
        needle = query.casefold().strip()
        return sorted(name for name, spec in self._definitions.items()
                      if needle in (name + " " + str(spec.get("description", ""))).casefold())

    def approved_schema(self, name: str) -> dict[str, Any] | None:
        if not self.check(name).allowed:
            return None
        return json.loads(json.dumps(self._definitions[name]))
