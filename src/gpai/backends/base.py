"""Swappable execution backend protocol for sim twins and industrial HIL."""

from __future__ import annotations

from typing import Protocol

from gpai.contracts import CommandAck, CommandEnvelope, Observation


class ExecutionBackend(Protocol):
    """Unified interface implemented by both physics twins and HIL benches."""

    asset_id: str

    def observe(self, *, observation_id: str, target_position: float) -> Observation:
        ...

    def apply(self, command: CommandEnvelope) -> CommandAck:
        ...

    def close(self) -> None:
        ...
