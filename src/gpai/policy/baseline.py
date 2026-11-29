"""Reference and candidate control policies for the governed manipulation/conveyor cell."""

from __future__ import annotations

from dataclasses import dataclass

from gpai.contracts import ActionProposal, Observation


@dataclass(frozen=True)
class ReferenceLQRPolicy:
    """Discrete LQR-derived feedback policy for 1D double-integrator positioning.

    Gains (kp=1.6, kd=1.8) are tuned for dt=0.05s, damping=0.1, u in [-2.0, 2.0].
    """

    version: str = "baseline-v1"
    kp: float = 1.6
    kd: float = 1.8
    deadline_budget_ms: float = 500.0

    def propose(self, obs: Observation, *, proposal_id: str, mode: str = "autonomous") -> ActionProposal:
        pos_err = obs.target_position - obs.position
        accel = self.kp * pos_err - self.kd * obs.velocity
        return ActionProposal(
            proposal_id=proposal_id,
            policy_version=self.version,
            asset_id=obs.asset_id,
            action=(round(accel, 6),),
            observation_id=obs.observation_id,
            observation_time_ms=obs.timestamp_ms,
            deadline_ms=obs.timestamp_ms + self.deadline_budget_ms,
            mode=mode,
            metadata={"controller": "lqr_reference", "pos_err": round(pos_err, 6)},
        )


@dataclass(frozen=True)
class CandidatePolicy:
    """Configurable candidate policy (e.g., distilled RL or DAgger policy).

    Can be configured as well-tuned (safe) or aggressive/unsafe to prove the
    MPC safety filter and non-compensatory promotion gate work end-to-end.
    """

    version: str = "candidate-v2"
    kp: float = 2.1
    kd: float = 1.95
    bias: float = 0.0
    deadline_budget_ms: float = 500.0

    def propose(self, obs: Observation, *, proposal_id: str, mode: str = "autonomous") -> ActionProposal:
        pos_err = obs.target_position - obs.position
        accel = self.kp * pos_err - self.kd * obs.velocity + self.bias
        return ActionProposal(
            proposal_id=proposal_id,
            policy_version=self.version,
            asset_id=obs.asset_id,
            action=(round(accel, 6),),
            observation_id=obs.observation_id,
            observation_time_ms=obs.timestamp_ms,
            deadline_ms=obs.timestamp_ms + self.deadline_budget_ms,
            mode=mode,
            metadata={"controller": "candidate_policy", "pos_err": round(pos_err, 6)},
        )
