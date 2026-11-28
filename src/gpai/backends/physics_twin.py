"""Deterministic headless physics twin backend (1D damped positioning/conveyor cell)."""

from __future__ import annotations

import time

from gpai.contracts import CommandAck, CommandEnvelope, Observation


class PhysicsTwinBackend:
    """In-process physics twin with real monotonic timing and realistic dynamics."""

    def __init__(
        self,
        *,
        asset_id: str = "cell-conveyor-01",
        dt: float = 0.05,
        damping: float = 0.10,
        initial_position: float = -1.2,
        initial_velocity: float = 0.0,
        ambient_temp_c: float = 35.0,
    ) -> None:
        self.asset_id = asset_id
        self.dt = dt
        self.damping = damping
        self.position = float(initial_position)
        self.velocity = float(initial_velocity)
        self.temperature_c = float(ambient_temp_c)
        self._ambient_temp_c = float(ambient_temp_c)

    def reset(self, *, position: float = -1.2, velocity: float = 0.0) -> None:
        self.position = float(position)
        self.velocity = float(velocity)
        self.temperature_c = self._ambient_temp_c

    def observe(self, *, observation_id: str, target_position: float) -> Observation:
        now_ms = time.monotonic() * 1000.0
        return Observation(
            observation_id=observation_id,
            asset_id=self.asset_id,
            timestamp_ms=now_ms,
            position=round(self.position, 6),
            velocity=round(self.velocity, 6),
            target_position=float(target_position),
            temperature_c=round(self.temperature_c, 3),
            metadata={"backend": "physics_twin"},
        )

    def apply(self, command: CommandEnvelope) -> CommandAck:
        t0 = time.monotonic_ns()
        u = float(command.action[0])
        self.position = self.position + self.velocity * self.dt + 0.5 * u * (self.dt ** 2)
        self.velocity = (1.0 - self.damping * self.dt) * self.velocity + u * self.dt
        # Simple thermal balance: actuation heats, ambient cools
        self.temperature_c += 0.02 * abs(u) - 0.01 * (self.temperature_c - self._ambient_temp_c)
        applied_ms = time.monotonic() * 1000.0
        rtt_ms = (time.monotonic_ns() - t0) / 1_000_000.0
        return CommandAck(
            session_id=command.session_id,
            sequence=command.sequence,
            observation_id=command.observation_id,
            asset_id=command.asset_id,
            status="applied",
            action=(round(u, 6),),
            applied_at_ms=applied_ms,
            transport_rtt_ms=round(rtt_ms, 4),
        )

    def close(self) -> None:
        return None
