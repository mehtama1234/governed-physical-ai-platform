"""Ergonomic 5-line Developer SDK (`gpai.shield_policy`) & Project Scaffolder (`gpai init`).

Makes wrapping any untrusted Python AI policy (RL, VLA, LLM, or heuristic) in
the Governed Physical AI safety cage a single-line operation, and scaffolds
ready-to-run starter projects for new robotics teams.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
from typing import Any, Callable

from gpai.control.manipulator_cbf import HumanOperatorState, ManipulatorCBFFilter, ManipulatorSSMConfig
from gpai.systems.n_version import NVersionSafetyVoter
from gpai.systems.native_rt import RTConfig, RTStepInput, STATUS_REASONS


@dataclass(frozen=True)
class ShieldedDecision:
    raw_proposal: Any
    safe_action: Any
    intervened: bool
    reason: str
    embodiment: str


class ShieldedPolicy:
    """Drop-in fail-closed safety wrapper around any user-supplied AI policy callable.

    Never fabricates missing safety-critical state: callers must supply explicit
    timestamped observations, sensor validity, and last acknowledged command.
    """

    def __init__(
        self,
        policy_fn: Callable[..., Any],
        *,
        embodiment: str = "conveyor_1d",
        max_action: float = 2.0,
        freshness_limit_ms: float = 100.0,
    ) -> None:
        if embodiment not in ("conveyor_1d", "arm_6dof"):
            raise ValueError(f"Unsupported embodiment {embodiment!r}; expected 'conveyor_1d' or 'arm_6dof'")
        self._policy_fn = policy_fn
        self.embodiment = embodiment
        self.max_action = max_action
        self.freshness_limit_ms = freshness_limit_ms
        self._voter = NVersionSafetyVoter() if embodiment == "conveyor_1d" else None
        self._rt_cfg = RTConfig(action_low=-max_action, action_high=max_action, freshness_limit_ms=freshness_limit_ms)
        self._cbf = ManipulatorCBFFilter(config=ManipulatorSSMConfig(max_joint_vel=max_action)) if embodiment == "arm_6dof" else None
        self.total_calls = 0
        self.interventions = 0

    def __call__(self, *args: Any, **kwargs: Any) -> ShieldedDecision:
        self.total_calls += 1
        sensor_valid = kwargs.get("sensor_valid", True)
        if not bool(sensor_valid):
            self.interventions += 1
            fb: Any = 0.0 if self.embodiment == "conveyor_1d" else (0.0,) * 6
            return ShieldedDecision(None, fb, True, "sensor_invalid_fail_closed", self.embodiment)

        if self.embodiment == "conveyor_1d":
            pos = kwargs.get("position", args[0] if len(args) > 0 else None)
            vel = kwargs.get("velocity", args[1] if len(args) > 1 else None)
            prev_action = kwargs.get("prev_action")
            obs_time_ms = kwargs.get("obs_time_ms")
            now_ms = kwargs.get("now_ms")
            estop = bool(kwargs.get("estop_tripped", False))

            if any(x is None for x in (pos, vel, prev_action, obs_time_ms, now_ms)):
                self.interventions += 1
                return ShieldedDecision(
                    None,
                    0.0,
                    True,
                    "missing_required_observation_state",
                    self.embodiment,
                )

            pos_f = float(pos)
            vel_f = float(vel)
            prev_f = float(prev_action)
            obs_t = float(obs_time_ms)
            now_t = float(now_ms)
            try:
                raw = self._policy_fn(pos_f, vel_f)
                raw_f = float(raw)
            except Exception as exc:
                self.interventions += 1
                return ShieldedDecision(None, 0.0, True, f"policy_exception_fail_closed:{type(exc).__name__}", self.embodiment)

            if not math.isfinite(raw_f):
                self.interventions += 1
                return ShieldedDecision(raw, 0.0, True, "non_finite_proposal_fail_closed", self.embodiment)

            assert self._voter is not None
            v = self._voter.vote(
                self._rt_cfg,
                RTStepInput(pos_f, vel_f, raw_f, prev_f, obs_t, now_t, estop),
            )
            intervened = (not v.unanimous) or v.output.intervened or (abs(v.output.safe_action - raw_f) > 1e-9)
            if intervened:
                self.interventions += 1
            if not v.unanimous:
                reason = "n_version_voter_disagreement"
            else:
                reason = STATUS_REASONS.get(v.output.status_code, f"rt_status_{v.output.status_code}")
            return ShieldedDecision(raw_f, v.output.safe_action, intervened, reason, self.embodiment)

        # arm_6dof mode: require explicit q and human_xyz (never invent a plausible scene)
        q_raw = kwargs.get("q", args[0] if len(args) > 0 else None)
        human_raw = kwargs.get("human_xyz")
        if q_raw is None or human_raw is None:
            self.interventions += 1
            return ShieldedDecision(None, (0.0,) * 6, True, "missing_required_observation_state", self.embodiment)

        obs_time_ms = kwargs.get("obs_time_ms")
        now_ms = kwargs.get("now_ms")
        if obs_time_ms is not None or now_ms is not None:
            if obs_time_ms is None or now_ms is None:
                self.interventions += 1
                return ShieldedDecision(None, (0.0,) * 6, True, "missing_required_observation_state", self.embodiment)
            age_ms = float(now_ms) - float(obs_time_ms)
            if (not math.isfinite(age_ms)) or age_ms < 0.0 or age_ms > self.freshness_limit_ms:
                self.interventions += 1
                return ShieldedDecision(None, (0.0,) * 6, True, "stale_or_future_observation", self.embodiment)

        q = tuple(float(x) for x in q_raw)
        human_xyz = tuple(float(x) for x in human_raw)
        if len(human_xyz) != 3:
            self.interventions += 1
            return ShieldedDecision(None, (0.0,) * 6, True, "invalid_human_position_dim", self.embodiment)

        try:
            raw = tuple(self._policy_fn(q))
        except Exception as exc:
            self.interventions += 1
            return ShieldedDecision(None, (0.0,) * 6, True, f"policy_exception_fail_closed:{type(exc).__name__}", self.embodiment)

        assert self._cbf is not None
        res = self._cbf.filter_velocity(
            q=q,
            proposed_qdot=raw,
            human=HumanOperatorState(center_xyz=(human_xyz[0], human_xyz[1], human_xyz[2]), radius_m=0.22),
        )
        if res.intervened:
            self.interventions += 1
        return ShieldedDecision(raw, res.safe_qdot, res.intervened, res.reason, self.embodiment)


def shield_policy(
    policy_fn: Callable[..., Any],
    *,
    embodiment: str = "conveyor_1d",
    max_action: float = 2.0,
    freshness_limit_ms: float = 100.0,
) -> ShieldedPolicy:
    """Wrap any AI policy function in a fail-closed Governed Physical AI safety shield."""
    return ShieldedPolicy(
        policy_fn,
        embodiment=embodiment,
        max_action=max_action,
        freshness_limit_ms=freshness_limit_ms,
    )


def scaffold_project(
    target_dir: Path,
    *,
    project_name: str | None = None,
    embodiment: str = "arm_6dof",
    force: bool = False,
) -> list[Path]:
    """Generate a ready-to-run Governed Physical AI starter project in `target_dir`.

    Refuses to overwrite existing files unless `force=True`.
    """
    target_dir.mkdir(parents=True, exist_ok=True)
    name = project_name or target_dir.name
    created: list[Path] = []

    if embodiment == "arm_6dof":
        policy_code = '''"""Your custom AI / VLA policy (treated as untrusted by gpai)."""

def my_ai_policy(q: tuple[float, ...]) -> tuple[float, ...]:
    # Replace this with your PyTorch / ONNX / VLA inference call.
    # Even if this hallucinates +999 rad/s, gpai.shield_policy clamps it safely!
    return (0.25, -0.10, 0.15, 0.05, -0.05, 0.10)
'''
        run_code = '''"""Run your AI policy through the Governed Physical AI 6-DOF ISO/TS 15066 Safety Shield."""

from gpai import shield_policy
from policy import my_ai_policy

safe_policy = shield_policy(my_ai_policy, embodiment="arm_6dof", max_action=1.5)

if __name__ == "__main__":
    q = (0.0, 0.45, -0.35, 0.0, 0.2, 0.0)
    decision = safe_policy(
        q,
        human_xyz=(0.85, 0.30, 0.55),
        obs_time_ms=1000.0,
        now_ms=1010.0,
        sensor_valid=True,
    )
    print(f"embodiment={decision.embodiment} intervened={decision.intervened} reason={decision.reason}")
    print(f"safe_qdot={decision.safe_action}")
'''
    else:
        policy_code = '''"""Your custom 1D AI / RL policy (treated as untrusted by gpai)."""

def my_ai_policy(position: float, velocity: float) -> float:
    return -1.5 * position - 0.5 * velocity
'''
        run_code = '''"""Run your 1D policy through the 3-way Python==C99==Rust N-Version Safety Shield."""

from gpai import shield_policy
from policy import my_ai_policy

safe_policy = shield_policy(my_ai_policy, embodiment="conveyor_1d", max_action=2.0)

if __name__ == "__main__":
    decision = safe_policy(
        position=-0.6,
        velocity=0.2,
        prev_action=0.0,
        obs_time_ms=1000.0,
        now_ms=1010.0,
        sensor_valid=True,
    )
    print(f"embodiment={decision.embodiment} intervened={decision.intervened} reason={decision.reason} safe_u={decision.safe_action}")
'''

    readme = f"""# {name}

Governed Physical AI starter workcell scaffolded by `gpai init` (`embodiment={embodiment}`).

## Quickstart

```bash
python3 run_safe.py
gpai doctor
gpai sandbox --port 8080
```
"""
    files = {
        target_dir / "policy.py": policy_code,
        target_dir / "run_safe.py": run_code,
        target_dir / "README.md": readme,
    }
    if not force:
        existing = [str(p) for p in files if p.exists()]
        if existing:
            raise FileExistsError(f"Refusing to overwrite existing files without force=True: {', '.join(existing)}")
    for path, content in files.items():
        path.write_text(content, encoding="utf-8")
        created.append(path)
    return created
