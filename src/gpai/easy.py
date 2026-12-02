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
from gpai.systems.native_rt import RTConfig, RTStepInput


@dataclass(frozen=True)
class ShieldedDecision:
    raw_proposal: Any
    safe_action: Any
    intervened: bool
    reason: str
    embodiment: str


class ShieldedPolicy:
    """Drop-in fail-closed safety wrapper around any user-supplied AI policy callable."""

    def __init__(
        self,
        policy_fn: Callable[..., Any],
        *,
        embodiment: str = "conveyor_1d",
        max_action: float = 2.0,
    ) -> None:
        if embodiment not in ("conveyor_1d", "arm_6dof"):
            raise ValueError(f"Unsupported embodiment {embodiment!r}; expected 'conveyor_1d' or 'arm_6dof'")
        self._policy_fn = policy_fn
        self.embodiment = embodiment
        self.max_action = max_action
        self._voter = NVersionSafetyVoter() if embodiment == "conveyor_1d" else None
        self._rt_cfg = RTConfig(action_low=-max_action, action_high=max_action)
        self._cbf = ManipulatorCBFFilter(config=ManipulatorSSMConfig(max_joint_vel=max_action)) if embodiment == "arm_6dof" else None
        self.total_calls = 0
        self.interventions = 0

    def __call__(self, *args: Any, **kwargs: Any) -> ShieldedDecision:
        self.total_calls += 1
        if self.embodiment == "conveyor_1d":
            pos = float(kwargs.get("position", args[0] if len(args) > 0 else 0.0))
            vel = float(kwargs.get("velocity", args[1] if len(args) > 1 else 0.0))
            estop = bool(kwargs.get("estop_tripped", False))
            try:
                raw = self._policy_fn(pos, vel)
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
                RTStepInput(pos, vel, raw_f, 0.0, 1000.0, 1010.0, estop),
            )
            intervened = (not v.unanimous) or v.output.intervened or (abs(v.output.safe_action - raw_f) > 1e-9)
            if intervened:
                self.interventions += 1
            reason = "n_version_safe_clamped" if intervened else "accepted"
            return ShieldedDecision(raw_f, v.output.safe_action, intervened, reason, self.embodiment)

        # arm_6dof mode
        q = tuple(kwargs.get("q", args[0] if len(args) > 0 else (0.0,) * 6))
        human_xyz = tuple(kwargs.get("human_xyz", (1.2, 0.4, 0.55)))
        try:
            raw = tuple(self._policy_fn(q))
        except Exception as exc:
            self.interventions += 1
            return ShieldedDecision(None, (0.0,) * 6, True, f"policy_exception_fail_closed:{type(exc).__name__}", self.embodiment)

        assert self._cbf is not None
        res = self._cbf.filter_velocity(
            q=q,
            proposed_qdot=raw,
            human=HumanOperatorState(center_xyz=human_xyz, radius_m=0.22),
        )
        if res.intervened:
            self.interventions += 1
        return ShieldedDecision(raw, res.safe_qdot, res.intervened, res.reason, self.embodiment)


def shield_policy(
    policy_fn: Callable[..., Any],
    *,
    embodiment: str = "conveyor_1d",
    max_action: float = 2.0,
) -> ShieldedPolicy:
    """Wrap any AI policy function in a fail-closed Governed Physical AI safety shield."""
    return ShieldedPolicy(policy_fn, embodiment=embodiment, max_action=max_action)


def scaffold_project(target_dir: Path, *, project_name: str | None = None, embodiment: str = "arm_6dof") -> list[Path]:
    """Generate a ready-to-run Governed Physical AI starter project in `target_dir`."""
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
    decision = safe_policy(q, human_xyz=(0.85, 0.30, 0.55))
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
    decision = safe_policy(position=-0.6, velocity=0.2)
    print(f"embodiment={decision.embodiment} intervened={decision.intervened} safe_u={decision.safe_action}")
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
    for path, content in files.items():
        path.write_text(content, encoding="utf-8")
        created.append(path)
    return created
