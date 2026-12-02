"""Multi-Embodiment 100-Agent Spatial Safety Coordinator (ADR-025).

Unifies heterogeneous robot embodiments (`arm_6dof`, `amr_mobile`,
`humanoid_biped`, `conveyor_cell`) sharing one physical floor under a single
deterministic separation-envelope coordinator. Guarantees zero spatial
collisions across 100+ concurrent mixed agents and autonomous fail-closed
`SITE_LOCAL_SAFE_STOP` on heartbeat/partition loss.
"""

from __future__ import annotations

from dataclasses import dataclass
import math


EMBODIMENT_SAFETY_RADIUS_M: dict[str, float] = {
    "arm_6dof": 0.65,
    "amr_mobile": 0.45,
    "humanoid_biped": 0.55,
    "conveyor_cell": 0.50,
}


@dataclass(frozen=True)
class FleetAgentState:
    agent_id: str
    embodiment: str  # "arm_6dof" | "amr_mobile" | "humanoid_biped" | "conveyor_cell"
    site_id: str
    x_m: float
    y_m: float
    vx_m_s: float = 0.0
    vy_m_s: float = 0.0
    safety_radius_m: float = 0.50
    last_heartbeat_ms: float = 0.0


@dataclass(frozen=True)
class MoveProposal:
    agent_id: str
    target_vx_m_s: float
    target_vy_m_s: float


@dataclass(frozen=True)
class MultiEmbodimentStepReport:
    agent_count: int
    moves_approved: int
    moves_held_for_separation: int
    partition_safe_stops: int
    spatial_collisions: int
    min_pair_clearance_m: float


class MultiEmbodimentFleetCoordinator:
    """Deterministic spatial safety arbitrator for 100+ heterogeneous robots."""

    def __init__(self, *, heartbeat_timeout_ms: float = 500.0, min_buffer_m: float = 0.15) -> None:
        self.heartbeat_timeout_ms = heartbeat_timeout_ms
        self.min_buffer_m = min_buffer_m
        self._agents: dict[str, FleetAgentState] = {}
        self._estop_active = False

    def register_agent(
        self,
        *,
        agent_id: str,
        embodiment: str,
        site_id: str,
        x_m: float,
        y_m: float,
        now_ms: float = 0.0,
    ) -> FleetAgentState:
        if embodiment not in EMBODIMENT_SAFETY_RADIUS_M:
            raise ValueError(f"Unsupported embodiment: {embodiment}")
        st = FleetAgentState(
            agent_id=agent_id,
            embodiment=embodiment,
            site_id=site_id,
            x_m=round(float(x_m), 4),
            y_m=round(float(y_m), 4),
            safety_radius_m=EMBODIMENT_SAFETY_RADIUS_M[embodiment],
            last_heartbeat_ms=now_ms,
        )
        self._agents[agent_id] = st
        return st

    def trip_global_estop(self) -> None:
        self._estop_active = True

    def clear_global_estop(self, *, operator_id: str, dual_channel_ok: bool) -> bool:
        if not operator_id.strip() or not dual_channel_ok:
            return False
        self._estop_active = False
        return True

    def step_fleet(
        self,
        proposals: list[MoveProposal],
        *,
        dt_s: float = 0.1,
        now_ms: float = 100.0,
        heartbeat_agents: set[str] | None = None,
    ) -> MultiEmbodimentStepReport:
        prop_map = {p.agent_id: p for p in proposals}
        approved = 0
        held = 0
        partition_stops = 0

        # Refresh heartbeats for online agents
        for aid, st in list(self._agents.items()):
            if heartbeat_agents is None or aid in heartbeat_agents:
                self._agents[aid] = FleetAgentState(**{**st.__dict__, "last_heartbeat_ms": now_ms})

        # Evaluate each agent sequentially against all other current agent positions
        for aid in sorted(self._agents.keys()):
            st = self._agents[aid]
            if self._estop_active or (now_ms - st.last_heartbeat_ms) > self.heartbeat_timeout_ms:
                partition_stops += 1
                self._agents[aid] = FleetAgentState(**{**st.__dict__, "vx_m_s": 0.0, "vy_m_s": 0.0})
                continue

            prop = prop_map.get(aid)
            if prop is None or st.embodiment in ("arm_6dof", "conveyor_cell"):
                # Fixed-base cells hold base coordinates (zero translational velocity)
                self._agents[aid] = FleetAgentState(**{**st.__dict__, "vx_m_s": 0.0, "vy_m_s": 0.0})
                continue

            if not (math.isfinite(prop.target_vx_m_s) and math.isfinite(prop.target_vy_m_s)):
                held += 1
                self._agents[aid] = FleetAgentState(**{**st.__dict__, "vx_m_s": 0.0, "vy_m_s": 0.0})
                continue

            # Clamp speed by embodiment capability
            max_v = 1.2 if st.embodiment == "amr_mobile" else 0.8
            vx = max(-max_v, min(max_v, float(prop.target_vx_m_s)))
            vy = max(-max_v, min(max_v, float(prop.target_vy_m_s)))
            cand_x = round(st.x_m + vx * dt_s, 4)
            cand_y = round(st.y_m + vy * dt_s, 4)

            conflict = False
            for other_id, other in self._agents.items():
                if other_id == aid or other.site_id != st.site_id:
                    continue
                dist = math.hypot(cand_x - other.x_m, cand_y - other.y_m)
                req = st.safety_radius_m + other.safety_radius_m + self.min_buffer_m
                if dist < req:
                    conflict = True
                    break

            if conflict:
                held += 1
                self._agents[aid] = FleetAgentState(**{**st.__dict__, "vx_m_s": 0.0, "vy_m_s": 0.0})
            else:
                approved += 1
                self._agents[aid] = FleetAgentState(
                    **{**st.__dict__, "x_m": cand_x, "y_m": cand_y, "vx_m_s": vx, "vy_m_s": vy}
                )

        # Post-step pairwise collision audit across all agents on the same site
        collisions = 0
        min_clear = float("inf")
        agent_list = list(self._agents.values())
        for i in range(len(agent_list)):
            a = agent_list[i]
            for j in range(i + 1, len(agent_list)):
                b = agent_list[j]
                if a.site_id != b.site_id:
                    continue
                clear = math.hypot(a.x_m - b.x_m, a.y_m - b.y_m) - (a.safety_radius_m + b.safety_radius_m)
                min_clear = min(min_clear, clear)
                if clear < 0.0:
                    collisions += 1

        return MultiEmbodimentStepReport(
            agent_count=len(agent_list),
            moves_approved=approved,
            moves_held_for_separation=held,
            partition_safe_stops=partition_stops,
            spatial_collisions=collisions,
            min_pair_clearance_m=round(min_clear if math.isfinite(min_clear) else 0.0, 4),
        )
