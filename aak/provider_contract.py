"""Defensive cross-provider response checks at the adapter boundary.

An adapter must call these helpers BEFORE treating a provider response as a
satisfied tool-call contract or using provider usage to bill/report costs.
This module is deliberately provider-agnostic and performs no network calls.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Mapping

class ProviderContractError(ValueError):
    """Provider response did not satisfy an explicitly required contract."""

def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}

def require_tool_invocation(response: Mapping[str, Any]) -> None:
    """Fail closed if a required tool choice produces no actual tool invocation.

    Supports Chat Completions tool_calls and Responses API function_call
    output entries. A provider saying 'completed' is not proof of a tool call.
    """
    if not isinstance(response, Mapping):
        raise ProviderContractError("response must be a mapping")
    choices = response.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            calls = _map(_map(choice).get("message")).get("tool_calls")
            if isinstance(calls, list) and any(
                isinstance(c, Mapping) and _map(c.get("function")).get("name")
                for c in calls
            ):
                return
    output = response.get("output")
    if isinstance(output, list) and any(
        _map(item).get("type") == "function_call" and _map(item).get("name")
        for item in output
    ):
        return
    raise ProviderContractError("required tool invocation not present")

@dataclass(frozen=True)
class TokenUsage:
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int

def normalize_token_usage(usage: Mapping[str, Any]) -> TokenUsage:
    """Prefer one cache counter rather than adding provider aliases.

    Some adapters report cached tokens in two locations. Both may refer to
    exactly the same cached portion of the prompt.
    """
    if not isinstance(usage, Mapping):
        raise ProviderContractError("usage must be a mapping")
    def nonnegative(value: Any, label: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ProviderContractError(f"invalid {label}")
        return value
    input_count = nonnegative(
        usage.get("prompt_tokens", usage.get("input_tokens", 0)), "input_tokens"
    )
    output_count = nonnegative(
        usage.get("completion_tokens", usage.get("output_tokens", 0)), "output_tokens"
    )
    details = _map(usage.get("prompt_tokens_details"))
    primary = details.get("cached_tokens")
    alias = usage.get("prompt_cache_hit_tokens")
    cached_count = nonnegative(
        primary if primary is not None else (alias if alias is not None else 0),
        "cached_tokens",
    )
    if cached_count > input_count:
        raise ProviderContractError("cached tokens exceed total input tokens")
    return TokenUsage(input_count, cached_count, output_count)

def should_retry(status: int, code: str | int | None = None) -> bool:
    """Retry transient throttling, never missing funds/quota or credentials.

    This intentionally does not auto-retry tool effects, which need
    idempotency/reconciliation at the resource boundary.
    """
    code_text = str(code or "").lower()
    if any(term in code_text for term in (
        "insufficient", "balance", "quota_exhausted", "1113", "billing", "payment"
    )):
        return False
    if status in (408, 500, 502, 503, 504):
        return True
    if status == 429:
        return code_text not in ("non_retryable", "permanent")
    return False
