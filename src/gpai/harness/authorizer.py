"""Authority- and asset-scoped tool authorizer for agent/policy clients."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from gpai.contracts import Authority


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    tenant: str
    site: str
    cell: str
    max_authority: Authority
    allowed_assets: frozenset[str]


@dataclass(frozen=True)
class ToolCall:
    name: str
    authority: Authority
    asset_id: str | None = None
    arguments: Mapping[str, Any] | None = None


GOVERNED_ACTION_TOOLS = frozenset(
    {"propose_bounded_action", "request_approval", "execute_bounded_action"}
)


class ToolAuthorizer:
    """Enforce strict authority and mandatory asset-scope boundaries."""

    def __init__(self, identity: AgentIdentity) -> None:
        self.identity = identity

    def authorize(self, call: ToolCall) -> None:
        if call.authority > self.identity.max_authority:
            raise PermissionError(
                f"authority {call.authority.name.lower()} exceeds agent grant "
                f"{self.identity.max_authority.name.lower()}"
            )
        if call.authority >= Authority.PROPOSE:
            if not call.asset_id:
                raise PermissionError("asset_id is mandatory for PROPOSE/APPROVE/EXECUTE calls")
            if call.asset_id not in self.identity.allowed_assets:
                raise PermissionError(f"asset {call.asset_id!r} is outside agent grant")
            if call.name not in GOVERNED_ACTION_TOOLS:
                raise PermissionError("physical authority requires a governed action tool")
        elif call.asset_id is not None and call.asset_id not in self.identity.allowed_assets:
            raise PermissionError(f"asset {call.asset_id!r} is outside agent grant")

        if call.authority == Authority.EXECUTE and call.name != "execute_bounded_action":
            raise PermissionError("execute authority is restricted to execute_bounded_action")

    def dispatch(
        self,
        call: ToolCall,
        handlers: Mapping[str, Callable[[Mapping[str, Any]], Any]],
    ) -> Any:
        self.authorize(call)
        if call.name not in handlers:
            raise KeyError(f"unknown tool: {call.name}")
        return handlers[call.name](call.arguments or {})
