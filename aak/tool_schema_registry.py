"""Fail-closed tool-schema approval for MCP registries.

This module approves *definitions*, not executions. Callers must still verify
principal, arguments, action authority, and user approval at execution time.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping


def schema_digest(schema: Mapping[str, Any]) -> str:
    """Return a stable SHA-256 digest of a JSON-compatible schema.

    Reject non-JSON values and non-finite floats instead of hashing repr()
    or silently normalizing invalid inputs.
    """
    if not isinstance(schema, Mapping):
        raise TypeError("schema must be a mapping")
    encoded = json.dumps(
        schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class ToolApproval:
    principal: str
    tool_name: str
    schema_sha256: str


class ToolSchemaRegistry:
    """Definition-change gate; approvals are scoped to principal and digest."""

    def __init__(self) -> None:
        self._definitions: dict[str, str] = {}
        self._approvals: set[ToolApproval] = set()

    def register(self, tool_name: str, schema: Mapping[str, Any]) -> str:
        if not tool_name or not isinstance(tool_name, str):
            raise ValueError("tool_name must be a nonempty string")
        digest = schema_digest(schema)
        old = self._definitions.get(tool_name)
        self._definitions[tool_name] = digest
        if old is not None and old != digest:
            # Even reverting to an old digest requires fresh approval.
            self._approvals = {
                approval for approval in self._approvals
                if approval.tool_name != tool_name
            }
        return digest

    def approve(self, principal: str, tool_name: str, digest: str) -> None:
        if not principal or not isinstance(principal, str):
            raise ValueError("principal must be a nonempty string")
        if self._definitions.get(tool_name) != digest:
            raise PermissionError("tool definition is absent or has changed")
        self._approvals.add(ToolApproval(principal, tool_name, digest))

    def permitted(self, principal: str, tool_name: str, digest: str) -> bool:
        """Caller-supplied digest must match the current definition exactly."""
        return (
            bool(principal)
            and self._definitions.get(tool_name) == digest
            and ToolApproval(principal, tool_name, digest) in self._approvals
        )

    def require_approved(self, principal: str, tool_name: str, digest: str) -> None:
        if not self.permitted(principal, tool_name, digest):
            raise PermissionError("unapproved tool definition; deny by default")
