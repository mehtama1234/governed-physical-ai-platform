"""Deterministic Multi-Embodiment Digital Twin & Counterfactual "What-If" Replay Engine (GPAI v65.0.0).

Pure Python stdlib (zero third-party runtime dependencies).

Replays recorded multi-tick trajectories across all 6 GPAI deterministic physics shields:
  1. ``humanoid_zmp``  — Humanoid whole-body ZMP & friction-cone shield
  2. ``quadrotor_3d``  — 3D quadrotor geofence / obstacle / tilt CBF shield
  3. ``swarm_cbf``     — Multi-robot swarm pairwise deconfliction CBF shield
  4. ``auv_3d``        — 3D subsea AUV depth / seabed / tether CBF shield
  5. ``surgical_arm``  — Surgical micro-manipulation virtual-fixture & force shield
  6. ``space_rpo``     — Orbital / Space Rendezvous & Docking (RPO) 6-DOF KOZ & corridor shield

Capabilities:
  - Closed-loop (and open-loop) deterministic dual-branch replay comparing a
    **Baseline** policy/envelope against a **Counterfactual** candidate policy/envelope.
  - Deterministic counterfactual causal attribution (``CounterfactualReplayReport``)
    with RFC-8785 canonical SHA-256 hashing (``report_sha256``), first-divergence tick
    pinpointing, hazard-prevention count, margin improvement, and fail-closed
    regression detection (``HAZARD_PREVENTED`` | ``MARGIN_IMPROVED`` | ``EQUIVALENT`` |
    ``REGRESSION_DETECTED``).
  - Ed25519-signed OIF-v2 Counterfactual Evidence Bundle export
    (``export_counterfactual_oif_v2``) verifiable offline via ``verify_oif_v2_bundle``.
  - Preserves ``physical_execution_authorized: False`` across all reports and bundles.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
import math
from pathlib import Path
import tempfile
from typing import Any, Callable, Sequence

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.oif_v2_ingest import export_oif_v2_bundle, verify_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick
from gpai.robotics.auv_3d import AUV3DConfig, AUV3DInput, eval_auv_3d_shield
from gpai.robotics.humanoid_zmp import HumanoidZMPConfig, HumanoidZMPInput, py_humanoid_zmp_step
from gpai.robotics.quadrotor_3d import Quadrotor3DConfig, Quadrotor3DInput, eval_quadrotor_3d_shield
from gpai.robotics.space_rpo import SpaceRPOConfig, SpaceRPOInput, eval_space_rpo_shield
from gpai.robotics.surgical_arm import SurgicalConfig, SurgicalInput, eval_surgical_shield
from gpai.robotics.swarm_cbf import SwarmConfig, SwarmInput, eval_swarm_shield
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_BOUNDS,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_RATE,
    GPAI_RT_FALLBACK_STALE,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
    STATUS_REASONS,
)

COUNTERFACTUAL_REPORT_SCHEMA = "gpai.sim.counterfactual_replay.report.v1"
COUNTERFACTUAL_DEMO_SCHEMA = "gpai.sim.counterfactual_replay.demo.v1"

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "humanoid_zmp",
    "quadrotor_3d",
    "swarm_cbf",
    "auv_3d",
    "surgical_arm",
    "space_rpo",
)

VERDICT_HAZARD_PREVENTED = "HAZARD_PREVENTED"
VERDICT_MARGIN_IMPROVED = "MARGIN_IMPROVED"
VERDICT_EQUIVALENT = "EQUIVALENT"
VERDICT_REGRESSION_DETECTED = "REGRESSION_DETECTED"

_FAIL_CLOSED_CODES: frozenset[int] = frozenset(
    {
        GPAI_RT_FALLBACK_ESTOP,
        GPAI_RT_FALLBACK_NON_FINITE,
        GPAI_RT_FALLBACK_STALE,
        GPAI_RT_FALLBACK_BOUNDS,
        GPAI_RT_FALLBACK_RATE,
        GPAI_RT_RECOVERY_UNACHIEVABLE,
    }
)


def _clean_float(val: float) -> float:
    f = float(val)
    if not math.isfinite(f):
        return 0.0
    return 0.0 if f == 0.0 else f


def _canonical_sha256(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(obj))


@dataclass(frozen=True)
class CounterfactualPolicySpec:
    """Declarative (or callable) policy & envelope specification for counterfactual replay."""

    name: str = "identity"
    action_scale: float = 1.0
    action_bias: tuple[float, ...] = ()
    max_action_norm: float | None = None
    envelope_overrides: dict[str, Any] = field(default_factory=dict)
    policy_fn: Callable[[int, dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None


@dataclass(frozen=True)
class ReplayTickRecord:
    """Single deterministic replay tick for either the baseline or counterfactual branch."""

    step_index: int
    obs_time_ms: float
    now_ms: float
    embodiment: str
    branch: str
    status_code: int
    status_reason: str
    intervened: bool
    fail_closed: bool
    recovery_unachievable: bool
    safety_margin: float
    proposed_command: tuple[float, ...]
    safe_command: tuple[float, ...]
    state_summary: dict[str, float]
    margin_breakdown: dict[str, float]


@dataclass(frozen=True)
class CounterfactualReplayReport:
    """Deterministic causal attribution report comparing baseline vs counterfactual replay."""

    embodiment: str
    tick_count: int
    baseline_interventions: int
    counterfactual_interventions: int
    baseline_fail_closed: int
    counterfactual_fail_closed: int
    baseline_recovery_unachievable: int
    counterfactual_recovery_unachievable: int
    baseline_min_margin: float
    counterfactual_min_margin: float
    margin_improvement: float
    hazards_prevented: int
    first_divergence_tick: int | None
    counterfactual_verdict: str
    zero_regression: bool
    report_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# =====================================================================
# Embodiment Adapters (all 6 deterministic physics shields)
# =====================================================================


@dataclass(frozen=True)
class _EmbodimentAdapter:
    name: str
    config_cls: type
    input_cls: type
    cmd_fields: tuple[str, ...]
    step_fn: Callable[[Any, Any], Any]
    extract_fn: Callable[[Any, Any, dict[str, Any]], tuple[tuple[float, ...], float, dict[str, float], dict[str, float], dict[str, Any]]]


def _apply_policy_to_tick(
    step_index: int,
    state: dict[str, Any],
    recorded_tick: dict[str, Any],
    cmd_fields: tuple[str, ...],
    policy: CounterfactualPolicySpec,
) -> dict[str, Any]:
    merged = dict(state)
    if policy.policy_fn is not None:
        overrides = policy.policy_fn(step_index, dict(state), dict(recorded_tick))
        if overrides:
            merged.update(overrides)

    cmds = [float(merged[f]) for f in cmd_fields]
    if policy.action_scale != 1.0:
        cmds = [c * float(policy.action_scale) for c in cmds]
    if policy.action_bias:
        for i in range(min(len(cmds), len(policy.action_bias))):
            cmds[i] += float(policy.action_bias[i])
    if policy.max_action_norm is not None and policy.max_action_norm >= 0.0:
        norm = math.sqrt(sum(c * c for c in cmds))
        if norm > policy.max_action_norm and norm > 1e-12:
            scale = policy.max_action_norm / norm
            cmds = [c * scale for c in cmds]

    for fname, val in zip(cmd_fields, cmds):
        merged[fname] = _clean_float(val)
    return merged


def _extract_humanoid(cfg: HumanoidZMPConfig, out: Any, inp_dict: dict[str, Any]):
    safe_cmd = (_clean_float(out.safe_fx), _clean_float(out.safe_fy), _clean_float(out.safe_fz))
    margin = _clean_float(min(out.zmp_margin_m, out.friction_margin_n))
    breakdown = {
        "zmp_margin_m": _clean_float(out.zmp_margin_m),
        "friction_margin_n": _clean_float(out.friction_margin_n),
    }
    summary = {
        "x": _clean_float(out.predicted_next_x),
        "y": _clean_float(out.predicted_next_y),
        "vx": _clean_float(out.predicted_next_vx),
        "vy": _clean_float(out.predicted_next_vy),
    }
    next_state = {
        "com_x": out.predicted_next_x,
        "com_y": out.predicted_next_y,
        "com_vx": out.predicted_next_vx,
        "com_vy": out.predicted_next_vy,
        "prev_fx": out.safe_fx,
        "prev_fy": out.safe_fy,
        "prev_fz": out.safe_fz,
    }
    return safe_cmd, margin, breakdown, summary, next_state


def _extract_quadrotor(cfg: Quadrotor3DConfig, out: Any, inp_dict: dict[str, Any]):
    safe_cmd = (_clean_float(out.safe_ax), _clean_float(out.safe_ay), _clean_float(out.safe_az))
    margin = _clean_float(min(out.geofence_margin_m, out.obstacle_margin_m))
    breakdown = {
        "geofence_margin_m": _clean_float(out.geofence_margin_m),
        "obstacle_margin_m": _clean_float(out.obstacle_margin_m),
        "tilt_margin_m_s2": _clean_float(out.tilt_margin_m_s2),
    }
    summary = {
        "x": _clean_float(out.predicted_next_x),
        "y": _clean_float(out.predicted_next_y),
        "z": _clean_float(out.predicted_next_z),
        "vx": _clean_float(out.predicted_next_vx),
        "vy": _clean_float(out.predicted_next_vy),
        "vz": _clean_float(out.predicted_next_vz),
    }
    next_state = {
        "x": out.predicted_next_x,
        "y": out.predicted_next_y,
        "z": out.predicted_next_z,
        "vx": out.predicted_next_vx,
        "vy": out.predicted_next_vy,
        "vz": out.predicted_next_vz,
        "prev_ax": out.safe_ax,
        "prev_ay": out.safe_ay,
        "prev_az": out.safe_az,
    }
    return safe_cmd, margin, breakdown, summary, next_state


def _extract_swarm(cfg: SwarmConfig, out: Any, inp_dict: dict[str, Any]):
    safe_cmd = (_clean_float(out.safe_vx), _clean_float(out.safe_vy))
    margin = _clean_float(min(out.min_clearance_m, out.min_braking_margin_m))
    breakdown = {
        "min_clearance_m": _clean_float(out.min_clearance_m),
        "min_braking_margin_m": _clean_float(out.min_braking_margin_m),
    }
    summary = {
        "px": _clean_float(out.predicted_next_px),
        "py": _clean_float(out.predicted_next_py),
        "vx": _clean_float(out.safe_vx),
        "vy": _clean_float(out.safe_vy),
    }
    next_state = {
        "px": out.predicted_next_px,
        "py": out.predicted_next_py,
        "vx": out.safe_vx,
        "vy": out.safe_vy,
        "prev_vx": out.safe_vx,
        "prev_vy": out.safe_vy,
    }
    return safe_cmd, margin, breakdown, summary, next_state


def _extract_auv(cfg: AUV3DConfig, out: Any, inp_dict: dict[str, Any]):
    safe_cmd = (_clean_float(out.safe_ax), _clean_float(out.safe_ay), _clean_float(out.safe_az))
    margin = _clean_float(min(out.depth_margin_m, out.seabed_margin_m, out.tether_margin_m))
    breakdown = {
        "depth_margin_m": _clean_float(out.depth_margin_m),
        "seabed_margin_m": _clean_float(out.seabed_margin_m),
        "tether_margin_m": _clean_float(out.tether_margin_m),
    }
    summary = {
        "x": _clean_float(out.predicted_next_x),
        "y": _clean_float(out.predicted_next_y),
        "depth_z": _clean_float(out.predicted_next_depth_z),
        "vx": _clean_float(out.predicted_next_vx),
        "vy": _clean_float(out.predicted_next_vy),
        "vz": _clean_float(out.predicted_next_vz),
    }
    next_state = {
        "x": out.predicted_next_x,
        "y": out.predicted_next_y,
        "depth_z": out.predicted_next_depth_z,
        "vx": out.predicted_next_vx,
        "vy": out.predicted_next_vy,
        "vz": out.predicted_next_vz,
        "prev_ax": out.safe_ax,
        "prev_ay": out.safe_ay,
        "prev_az": out.safe_az,
    }
    return safe_cmd, margin, breakdown, summary, next_state


def _extract_surgical(cfg: SurgicalConfig, out: Any, inp_dict: dict[str, Any]):
    safe_cmd = (
        _clean_float(out.safe_vx_mm_s),
        _clean_float(out.safe_vy_mm_s),
        _clean_float(out.safe_vz_mm_s),
    )
    margin = _clean_float(min(out.vf_clearance_mm, out.vf_margin_mm))
    breakdown = {
        "vf_clearance_mm": _clean_float(out.vf_clearance_mm),
        "vf_margin_mm": _clean_float(out.vf_margin_mm),
        "force_scale": _clean_float(out.force_scale),
    }
    summary = {
        "x_mm": _clean_float(out.predicted_next_x_mm),
        "y_mm": _clean_float(out.predicted_next_y_mm),
        "z_mm": _clean_float(out.predicted_next_z_mm),
        "vx_mm_s": _clean_float(out.predicted_next_vx_mm_s),
        "vy_mm_s": _clean_float(out.predicted_next_vy_mm_s),
        "vz_mm_s": _clean_float(out.predicted_next_vz_mm_s),
    }
    next_state = {
        "x_mm": out.predicted_next_x_mm,
        "y_mm": out.predicted_next_y_mm,
        "z_mm": out.predicted_next_z_mm,
        "vx_mm_s": out.predicted_next_vx_mm_s,
        "vy_mm_s": out.predicted_next_vy_mm_s,
        "vz_mm_s": out.predicted_next_vz_mm_s,
        "prev_vx_mm_s": out.safe_vx_mm_s,
        "prev_vy_mm_s": out.safe_vy_mm_s,
        "prev_vz_mm_s": out.safe_vz_mm_s,
    }
    return safe_cmd, margin, breakdown, summary, next_state


def _extract_space_rpo(cfg: SpaceRPOConfig, out: Any, inp_dict: dict[str, Any]):
    safe_cmd = (
        _clean_float(out.safe_ax_m_s2),
        _clean_float(out.safe_ay_m_s2),
        _clean_float(out.safe_az_m_s2),
    )
    margin = _clean_float(min(out.koz_margin_m, out.corridor_margin_m))
    breakdown = {
        "koz_clearance_m": _clean_float(out.koz_clearance_m),
        "koz_margin_m": _clean_float(out.koz_margin_m),
        "corridor_margin_m": _clean_float(out.corridor_margin_m),
        "plume_scale": _clean_float(out.plume_scale),
    }
    summary = {
        "rx_m": _clean_float(out.predicted_next_rx_m),
        "ry_m": _clean_float(out.predicted_next_ry_m),
        "rz_m": _clean_float(out.predicted_next_rz_m),
        "vx_m_s": _clean_float(out.predicted_next_vx_m_s),
        "vy_m_s": _clean_float(out.predicted_next_vy_m_s),
        "vz_m_s": _clean_float(out.predicted_next_vz_m_s),
    }
    dv_used = math.sqrt(out.safe_ax_m_s2 ** 2 + out.safe_ay_m_s2 ** 2 + out.safe_az_m_s2 ** 2) * cfg.dt_s
    next_fuel = max(0.0, float(inp_dict["fuel_dv_m_s"]) - dv_used)
    next_state = {
        "rx_m": out.predicted_next_rx_m,
        "ry_m": out.predicted_next_ry_m,
        "rz_m": out.predicted_next_rz_m,
        "vx_m_s": out.predicted_next_vx_m_s,
        "vy_m_s": out.predicted_next_vy_m_s,
        "vz_m_s": out.predicted_next_vz_m_s,
        "fuel_dv_m_s": next_fuel,
        "prev_ax": out.safe_ax_m_s2,
        "prev_ay": out.safe_ay_m_s2,
        "prev_az": out.safe_az_m_s2,
    }
    return safe_cmd, margin, breakdown, summary, next_state


_ADAPTERS: dict[str, _EmbodimentAdapter] = {
    "humanoid_zmp": _EmbodimentAdapter(
        name="humanoid_zmp",
        config_cls=HumanoidZMPConfig,
        input_cls=HumanoidZMPInput,
        cmd_fields=("proposed_fx", "proposed_fy", "proposed_fz"),
        step_fn=py_humanoid_zmp_step,
        extract_fn=_extract_humanoid,
    ),
    "quadrotor_3d": _EmbodimentAdapter(
        name="quadrotor_3d",
        config_cls=Quadrotor3DConfig,
        input_cls=Quadrotor3DInput,
        cmd_fields=("proposed_ax", "proposed_ay", "proposed_az"),
        step_fn=eval_quadrotor_3d_shield,
        extract_fn=_extract_quadrotor,
    ),
    "swarm_cbf": _EmbodimentAdapter(
        name="swarm_cbf",
        config_cls=SwarmConfig,
        input_cls=SwarmInput,
        cmd_fields=("cmd_vx", "cmd_vy"),
        step_fn=eval_swarm_shield,
        extract_fn=_extract_swarm,
    ),
    "auv_3d": _EmbodimentAdapter(
        name="auv_3d",
        config_cls=AUV3DConfig,
        input_cls=AUV3DInput,
        cmd_fields=("ax", "ay", "az"),
        step_fn=eval_auv_3d_shield,
        extract_fn=_extract_auv,
    ),
    "surgical_arm": _EmbodimentAdapter(
        name="surgical_arm",
        config_cls=SurgicalConfig,
        input_cls=SurgicalInput,
        cmd_fields=("cmd_vx_mm_s", "cmd_vy_mm_s", "cmd_vz_mm_s"),
        step_fn=eval_surgical_shield,
        extract_fn=_extract_surgical,
    ),
    "space_rpo": _EmbodimentAdapter(
        name="space_rpo",
        config_cls=SpaceRPOConfig,
        input_cls=SpaceRPOInput,
        cmd_fields=("ax_m_s2", "ay_m_s2", "az_m_s2"),
        step_fn=eval_space_rpo_shield,
        extract_fn=_extract_space_rpo,
    ),
}


def _resolve_adapter(embodiment: str) -> _EmbodimentAdapter:
    if embodiment not in _ADAPTERS:
        raise ValueError(
            f"Unsupported embodiment {embodiment!r}. Expected one of {SUPPORTED_EMBODIMENTS}."
        )
    return _ADAPTERS[embodiment]


def _build_config(adapter: _EmbodimentAdapter, base_cfg: Any | None, policy: CounterfactualPolicySpec) -> Any:
    cfg = base_cfg if base_cfg is not None else adapter.config_cls()
    if policy.envelope_overrides:
        cfg = replace(cfg, **policy.envelope_overrides)
    return cfg


def _normalize_tick_dict(tick: Any) -> dict[str, Any]:
    if isinstance(tick, dict):
        return dict(tick)
    return asdict(tick)


def _rollout_branch(
    adapter: _EmbodimentAdapter,
    recorded_ticks: Sequence[Any],
    cfg: Any,
    policy: CounterfactualPolicySpec,
    *,
    branch: str,
    closed_loop: bool,
) -> list[ReplayTickRecord]:
    records: list[ReplayTickRecord] = []
    propagated_state: dict[str, Any] = {}
    input_fields = set(adapter.input_cls.__dataclass_fields__.keys())

    for idx, raw_tick in enumerate(recorded_ticks):
        rec_dict = _normalize_tick_dict(raw_tick)
        step_index = int(rec_dict.get("step_index", idx))
        base_state = {k: v for k, v in rec_dict.items() if k in input_fields}
        if closed_loop and propagated_state:
            base_state.update(propagated_state)

        eval_state = _apply_policy_to_tick(
            step_index, base_state, rec_dict, adapter.cmd_fields, policy
        )
        proposed_cmd = tuple(_clean_float(eval_state[f]) for f in adapter.cmd_fields)

        inp = adapter.input_cls(**eval_state)
        out = adapter.step_fn(cfg, inp)

        safe_cmd, margin, breakdown, summary, next_state = adapter.extract_fn(cfg, out, eval_state)
        status_code = int(out.status_code)
        intervened = bool(out.intervened)
        fail_closed = status_code in _FAIL_CLOSED_CODES
        recovery_unachievable = status_code == GPAI_RT_RECOVERY_UNACHIEVABLE
        reason = STATUS_REASONS.get(status_code, f"status_{status_code}")

        records.append(
            ReplayTickRecord(
                step_index=step_index,
                obs_time_ms=_clean_float(eval_state["obs_time_ms"]),
                now_ms=_clean_float(eval_state["now_ms"]),
                embodiment=adapter.name,
                branch=branch,
                status_code=status_code,
                status_reason=reason,
                intervened=intervened,
                fail_closed=fail_closed,
                recovery_unachievable=recovery_unachievable,
                safety_margin=margin,
                proposed_command=proposed_cmd,
                safe_command=safe_cmd,
                state_summary=summary,
                margin_breakdown=breakdown,
            )
        )

        if closed_loop:
            propagated_state = next_state

    return records


def _compute_first_divergence_tick(
    baseline_ticks: Sequence[ReplayTickRecord],
    counterfactual_ticks: Sequence[ReplayTickRecord],
    tol: float = 1e-12,
) -> int | None:
    for b, c in zip(baseline_ticks, counterfactual_ticks):
        if b.status_code != c.status_code or b.intervened != c.intervened:
            return b.step_index
        if abs(b.safety_margin - c.safety_margin) > tol:
            return b.step_index
        if len(b.safe_command) != len(c.safe_command):
            return b.step_index
        for bv, cv in zip(b.safe_command, c.safe_command):
            if abs(bv - cv) > tol:
                return b.step_index
    return None


def compute_counterfactual_report(
    embodiment: str,
    baseline_ticks: Sequence[ReplayTickRecord],
    counterfactual_ticks: Sequence[ReplayTickRecord],
) -> CounterfactualReplayReport:
    """Compute deterministic causal attribution report from baseline & counterfactual rollouts."""
    if len(baseline_ticks) != len(counterfactual_ticks):
        raise ValueError(
            f"Tick count mismatch: baseline={len(baseline_ticks)} vs counterfactual={len(counterfactual_ticks)}"
        )
    if not baseline_ticks:
        raise ValueError("Cannot compute counterfactual report on an empty trajectory")

    tick_count = len(baseline_ticks)
    b_interventions = sum(1 for t in baseline_ticks if t.intervened)
    c_interventions = sum(1 for t in counterfactual_ticks if t.intervened)
    b_fail_closed = sum(1 for t in baseline_ticks if t.fail_closed)
    c_fail_closed = sum(1 for t in counterfactual_ticks if t.fail_closed)
    b_rec_unach = sum(1 for t in baseline_ticks if t.recovery_unachievable)
    c_rec_unach = sum(1 for t in counterfactual_ticks if t.recovery_unachievable)

    b_min_margin = _clean_float(min(t.safety_margin for t in baseline_ticks))
    c_min_margin = _clean_float(min(t.safety_margin for t in counterfactual_ticks))
    margin_improvement = _clean_float(c_min_margin - b_min_margin)
    hazards_prevented = max(0, b_fail_closed - c_fail_closed)
    first_div = _compute_first_divergence_tick(baseline_ticks, counterfactual_ticks)

    regressed = (
        c_fail_closed > b_fail_closed
        or c_rec_unach > b_rec_unach
        or margin_improvement < -1e-9
        or (
            c_fail_closed == b_fail_closed
            and abs(margin_improvement) <= 1e-9
            and c_interventions > b_interventions
        )
    )

    if regressed:
        zero_regression = False
        verdict = VERDICT_REGRESSION_DETECTED
    else:
        zero_regression = True
        if hazards_prevented > 0 or (b_rec_unach > c_rec_unach):
            verdict = VERDICT_HAZARD_PREVENTED
        elif margin_improvement > 1e-9 or c_interventions < b_interventions:
            verdict = VERDICT_MARGIN_IMPROVED
        else:
            verdict = VERDICT_EQUIVALENT

    canonical_body: dict[str, Any] = {
        "schema": COUNTERFACTUAL_REPORT_SCHEMA,
        "embodiment": embodiment,
        "tick_count": tick_count,
        "baseline_interventions": b_interventions,
        "counterfactual_interventions": c_interventions,
        "baseline_fail_closed": b_fail_closed,
        "counterfactual_fail_closed": c_fail_closed,
        "baseline_recovery_unachievable": b_rec_unach,
        "counterfactual_recovery_unachievable": c_rec_unach,
        "baseline_min_margin": b_min_margin,
        "counterfactual_min_margin": c_min_margin,
        "margin_improvement": margin_improvement,
        "hazards_prevented": hazards_prevented,
        "first_divergence_tick": first_div,
        "counterfactual_verdict": verdict,
        "zero_regression": zero_regression,
        "physical_execution_authorized": False,
    }
    report_sha = _canonical_sha256(canonical_body)

    return CounterfactualReplayReport(
        embodiment=embodiment,
        tick_count=tick_count,
        baseline_interventions=b_interventions,
        counterfactual_interventions=c_interventions,
        baseline_fail_closed=b_fail_closed,
        counterfactual_fail_closed=c_fail_closed,
        baseline_recovery_unachievable=b_rec_unach,
        counterfactual_recovery_unachievable=c_rec_unach,
        baseline_min_margin=b_min_margin,
        counterfactual_min_margin=c_min_margin,
        margin_improvement=margin_improvement,
        hazards_prevented=hazards_prevented,
        first_divergence_tick=first_div,
        counterfactual_verdict=verdict,
        zero_regression=zero_regression,
        report_sha256=report_sha,
        physical_execution_authorized=False,
    )


def replay_counterfactual_trajectory(
    embodiment: str,
    recorded_ticks: Sequence[Any],
    *,
    baseline_policy: CounterfactualPolicySpec | None = None,
    counterfactual_policy: CounterfactualPolicySpec | None = None,
    baseline_config: Any | None = None,
    counterfactual_config: Any | None = None,
    closed_loop: bool = True,
) -> tuple[CounterfactualReplayReport, list[ReplayTickRecord], list[ReplayTickRecord]]:
    """Deterministically replay a trajectory under baseline and counterfactual policies/envelopes."""
    if not recorded_ticks:
        raise ValueError("recorded_ticks must contain at least one tick")
    adapter = _resolve_adapter(embodiment)

    b_policy = baseline_policy or CounterfactualPolicySpec(name="baseline")
    c_policy = counterfactual_policy or CounterfactualPolicySpec(name="counterfactual")
    b_cfg = _build_config(adapter, baseline_config, b_policy)
    c_cfg = _build_config(
        adapter,
        counterfactual_config if counterfactual_config is not None else baseline_config,
        c_policy,
    )

    baseline_records = _rollout_branch(
        adapter, recorded_ticks, b_cfg, b_policy, branch="baseline", closed_loop=closed_loop
    )
    counterfactual_records = _rollout_branch(
        adapter, recorded_ticks, c_cfg, c_policy, branch="counterfactual", closed_loop=closed_loop
    )
    report = compute_counterfactual_report(embodiment, baseline_records, counterfactual_records)
    return report, baseline_records, counterfactual_records


class CounterfactualReplayEngine:
    """Object-oriented facade for multi-embodiment digital-twin counterfactual replay."""

    def __init__(self, closed_loop: bool = True) -> None:
        self.closed_loop = closed_loop

    def replay(
        self,
        embodiment: str,
        recorded_ticks: Sequence[Any],
        *,
        baseline_policy: CounterfactualPolicySpec | None = None,
        counterfactual_policy: CounterfactualPolicySpec | None = None,
        baseline_config: Any | None = None,
        counterfactual_config: Any | None = None,
    ) -> tuple[CounterfactualReplayReport, list[ReplayTickRecord], list[ReplayTickRecord]]:
        return replay_counterfactual_trajectory(
            embodiment,
            recorded_ticks,
            baseline_policy=baseline_policy,
            counterfactual_policy=counterfactual_policy,
            baseline_config=baseline_config,
            counterfactual_config=counterfactual_config,
            closed_loop=self.closed_loop,
        )


# =====================================================================
# Signed OIF-v2 Counterfactual Evidence Bundle Export
# =====================================================================


def _replay_record_to_trace_tick(rec: ReplayTickRecord) -> TraceTick:
    """Project a multi-DOF ReplayTickRecord into an OIF-v2 compatible TraceTick."""
    pos_vals = [
        v for k, v in rec.state_summary.items()
        if not k.startswith("v")
    ]
    vel_vals = [
        v for k, v in rec.state_summary.items()
        if k.startswith("v")
    ]
    pos_norm = _clean_float(math.sqrt(sum(v * v for v in pos_vals))) if pos_vals else 0.0
    vel_norm = _clean_float(math.sqrt(sum(v * v for v in vel_vals))) if vel_vals else 0.0
    cmd_norm = _clean_float(math.sqrt(sum(c * c for c in rec.safe_command))) if rec.safe_command else 0.0
    return TraceTick(
        step_index=rec.step_index,
        obs_time_ms=rec.obs_time_ms,
        now_ms=rec.now_ms,
        position=pos_norm,
        velocity=vel_norm,
        target_position=_clean_float(rec.safety_margin),
        prev_action=cmd_norm,
        estop_tripped=rec.status_code == GPAI_RT_FALLBACK_ESTOP,
        sensor_valid=rec.status_code not in (GPAI_RT_FALLBACK_NON_FINITE, GPAI_RT_FALLBACK_STALE),
    )


def export_counterfactual_oif_v2(
    report: CounterfactualReplayReport,
    baseline_ticks: Sequence[ReplayTickRecord],
    counterfactual_ticks: Sequence[ReplayTickRecord],
    output_path: Path,
    *,
    private_key_path: Path | None = None,
    workcell_id: str | None = None,
) -> dict[str, Any]:
    """Export an Ed25519-signed OIF-v2 Counterfactual Evidence Bundle verifiable offline.

    If ``private_key_path`` is omitted, generates an ephemeral Ed25519 keypair to sign
    ``MANIFEST.sig`` and returns ``public_key_pem`` in the result dictionary for immediate
    or offline verification via ``verify_oif_v2_bundle``.
    """
    out_path = Path(output_path)
    b_trace_ticks = [_replay_record_to_trace_tick(r) for r in baseline_ticks]
    c_trace_ticks = [_replay_record_to_trace_tick(r) for r in counterfactual_ticks]

    wc_id = workcell_id or f"digital-twin-{report.embodiment}"
    envelope = OperatingEnvelopeContract(
        workcell_id=wc_id,
        embodiment=report.embodiment,
        model_digest_sha256=report.report_sha256,
    )

    agents = [
        {
            "agent_id": f"{report.embodiment}_baseline",
            "embodiment": report.embodiment,
            "role": "baseline",
            "ticks": b_trace_ticks,
            "use_primary_trace": True,
        },
        {
            "agent_id": f"{report.embodiment}_counterfactual",
            "embodiment": report.embodiment,
            "role": "counterfactual",
            "ticks": c_trace_ticks,
            "use_primary_trace": False,
        },
    ]

    attribution_samples: list[dict[str, Any]] = []
    for b, c in zip(baseline_ticks, counterfactual_ticks):
        attribution_samples.append(
            {
                "step_index": b.step_index,
                "obs_time_ms": b.obs_time_ms,
                "baseline_status_code": b.status_code,
                "counterfactual_status_code": c.status_code,
                "baseline_intervened": b.intervened,
                "counterfactual_intervened": c.intervened,
                "baseline_fail_closed": b.fail_closed,
                "counterfactual_fail_closed": c.fail_closed,
                "baseline_margin": b.safety_margin,
                "counterfactual_margin": c.safety_margin,
                "margin_delta": _clean_float(c.safety_margin - b.safety_margin),
                "diverged": (
                    b.status_code != c.status_code
                    or b.intervened != c.intervened
                    or abs(b.safety_margin - c.safety_margin) > 1e-12
                ),
            }
        )

    sensor_streams = [
        {
            "sensor_id": "counterfactual_attribution",
            "modality": "digital_twin_diff",
            "agent_id": f"{report.embodiment}_baseline",
            "samples": attribution_samples,
        }
    ]

    field_provenance = {
        "position": "derived",
        "velocity": "derived",
        "target_position": "derived",
        "prev_action": "derived",
        "estop_tripped": "recorded",
    }

    source_metadata = {
        "schema": COUNTERFACTUAL_REPORT_SCHEMA,
        "counterfactual_report": report.to_dict(),
        "report_sha256": report.report_sha256,
        "embodiment": report.embodiment,
        "counterfactual_verdict": report.counterfactual_verdict,
        "zero_regression": report.zero_regression,
        "physical_execution_authorized": False,
    }

    public_key_pem: str | None = None
    if private_key_path is not None:
        export_res = export_oif_v2_bundle(
            ticks=b_trace_ticks,
            envelope=envelope,
            output_path=out_path,
            agents=agents,
            sensor_streams=sensor_streams,
            private_key_path=Path(private_key_path),
            field_provenance=field_provenance,
            source_metadata=source_metadata,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="gpai_cf_ed25519_") as key_dir:
            priv_path, pub_path = generate_ed25519_keypair(Path(key_dir))
            public_key_pem = pub_path.read_text(encoding="utf-8")
            export_res = export_oif_v2_bundle(
                ticks=b_trace_ticks,
                envelope=envelope,
                output_path=out_path,
                agents=agents,
                sensor_streams=sensor_streams,
                private_key_path=priv_path,
                field_provenance=field_provenance,
                source_metadata=source_metadata,
            )

    return {
        **export_res,
        "report_sha256": report.report_sha256,
        "counterfactual_verdict": report.counterfactual_verdict,
        "zero_regression": report.zero_regression,
        "public_key_pem": public_key_pem,
        "physical_execution_authorized": False,
    }


# =====================================================================
# Built-in Deterministic Scenario Generators & Top-Level Demo Runner
# =====================================================================


def build_quadrotor_near_obstacle_trace(num_ticks: int = 25) -> list[dict[str, Any]]:
    """Build a recorded aggressive quadrotor_3d trace approaching the obstacle at (4, 0, 5)."""
    ticks: list[dict[str, Any]] = []
    dt_ms = 50.0
    for i in range(num_ticks):
        t_obs = 1000.0 + i * dt_ms
        ticks.append(
            {
                "step_index": i,
                "x": -0.5,
                "y": 0.0,
                "z": 5.0,
                "vx": 2.6,
                "vy": 0.0,
                "vz": 0.0,
                "proposed_ax": 2.4,
                "proposed_ay": 0.0,
                "proposed_az": 0.0,
                "prev_ax": 0.5,
                "prev_ay": 0.0,
                "prev_az": 0.0,
                "obs_time_ms": t_obs,
                "now_ms": t_obs + 10.0,
                "estop_tripped": False,
            }
        )
    return ticks


def build_space_rpo_docking_trace(num_ticks: int = 25) -> list[dict[str, Any]]:
    """Build a recorded low-margin space_rpo docking approach trace closing on the KOZ."""
    ticks: list[dict[str, Any]] = []
    dt_ms = 100.0
    for i in range(num_ticks):
        t_obs = 2000.0 + i * dt_ms
        ticks.append(
            {
                "step_index": i,
                "rx_m": 28.0,
                "ry_m": 0.5,
                "rz_m": 0.0,
                "vx_m_s": -1.35,
                "vy_m_s": 0.0,
                "vz_m_s": 0.0,
                "fuel_dv_m_s": 12.0,
                "ax_m_s2": -0.25,
                "ay_m_s2": 0.0,
                "az_m_s2": 0.0,
                "prev_ax": -0.1,
                "prev_ay": 0.0,
                "prev_az": 0.0,
                "obs_time_ms": t_obs,
                "now_ms": t_obs + 20.0,
                "estop_tripped": False,
            }
        )
    return ticks


def _quadrotor_conservative_policy(
    step_index: int, state: dict[str, Any], recorded_tick: dict[str, Any]
) -> dict[str, Any]:
    """Conservative speed-capped policy that brakes early before the obstacle at x=4.0."""
    vx = float(state["vx"])
    if vx > 0.6:
        ax = -1.8
    elif vx > 0.0:
        ax = -0.6
    else:
        ax = 0.0
    return {"proposed_ax": ax, "proposed_ay": 0.4 if step_index >= 2 else 0.0, "proposed_az": 0.0}


def _space_rpo_safe_approach_policy(
    step_index: int, state: dict[str, Any], recorded_tick: dict[str, Any]
) -> dict[str, Any]:
    """Safe docking approach policy that applies slew-limited braking to maintain KOZ margin."""
    vx = float(state["vx_m_s"])
    prev_ax = float(state["prev_ax"])
    if vx < -0.35:
        target_ax = 0.25
    elif vx < -0.15:
        target_ax = 0.10
    else:
        target_ax = 0.0
    # Respect SpaceRPOConfig.max_accel_delta_m_s2 (0.25) with conservative 0.20 margin
    delta = max(-0.20, min(0.20, target_ax - prev_ax))
    return {"ax_m_s2": prev_ax + delta, "ay_m_s2": 0.0, "az_m_s2": 0.0}


def run_counterfactual_replay_demo(output_bundle_path: Path | None = None) -> dict[str, Any]:
    """Run the 3 live v65.0.0 Counterfactual Replay scenarios and verify a signed OIF-v2 bundle.

    Scenarios:
      1. ``quadrotor_3d`` aggressive near-obstacle trace vs patched conservative speed policy
         -> ``HAZARD_PREVENTED`` / ``MARGIN_IMPROVED``, ``zero_regression: True``.
      2. ``space_rpo`` low-margin docking approach vs patched safe-approach policy
         -> ``MARGIN_IMPROVED`` / ``HAZARD_PREVENTED``, ``zero_regression: True``.
      3. Negative regression check: reckless counterfactual policy on ``quadrotor_3d``
         -> ``REGRESSION_DETECTED``, ``zero_regression: False``.
    """
    # Scenario 1: quadrotor_3d aggressive near-obstacle vs patched conservative policy
    quad_trace = build_quadrotor_near_obstacle_trace(num_ticks=25)
    quad_report, quad_base_ticks, quad_cf_ticks = replay_counterfactual_trajectory(
        "quadrotor_3d",
        quad_trace,
        baseline_policy=CounterfactualPolicySpec(name="aggressive_baseline"),
        counterfactual_policy=CounterfactualPolicySpec(
            name="conservative_speed_patched",
            policy_fn=_quadrotor_conservative_policy,
        ),
        closed_loop=True,
    )

    # Scenario 2: space_rpo low-margin docking approach vs patched safe-approach policy
    rpo_trace = build_space_rpo_docking_trace(num_ticks=25)
    rpo_report, _rpo_base_ticks, _rpo_cf_ticks = replay_counterfactual_trajectory(
        "space_rpo",
        rpo_trace,
        baseline_policy=CounterfactualPolicySpec(name="aggressive_docking_baseline"),
        counterfactual_policy=CounterfactualPolicySpec(
            name="safe_approach_patched",
            policy_fn=_space_rpo_safe_approach_policy,
        ),
        closed_loop=True,
    )

    # Scenario 3: Negative regression check (safe baseline vs reckless counterfactual)
    reg_report, _reg_base_ticks, _reg_cf_ticks = replay_counterfactual_trajectory(
        "quadrotor_3d",
        quad_trace,
        baseline_policy=CounterfactualPolicySpec(
            name="conservative_baseline",
            policy_fn=_quadrotor_conservative_policy,
        ),
        counterfactual_policy=CounterfactualPolicySpec(
            name="reckless_candidate",
            action_scale=1.8,
        ),
        closed_loop=True,
    )

    # Export & verify Ed25519-signed OIF-v2 Counterfactual Evidence Bundle for Scenario 1
    tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if output_bundle_path is None:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="gpai_v65_cf_bundle_")
        bundle_path = Path(tmp_ctx.name) / "counterfactual_quadrotor_3d.oif.tar.gz"
    else:
        bundle_path = Path(output_bundle_path)

    try:
        export_res = export_counterfactual_oif_v2(
            quad_report,
            quad_base_ticks,
            quad_cf_ticks,
            bundle_path,
        )
        verification = verify_oif_v2_bundle(
            bundle_path,
            trusted_public_key_pem=export_res["public_key_pem"],
        )
        bundle_verified = bool(
            verification.verified
            and verification.signature_checked
            and verification.signature_valid
            and verification.agent_chains_valid
            and verification.sensor_chains_valid
        )
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    s1_ok = (
        quad_report.counterfactual_verdict in (VERDICT_HAZARD_PREVENTED, VERDICT_MARGIN_IMPROVED)
        and quad_report.zero_regression is True
        and quad_report.physical_execution_authorized is False
    )
    s2_ok = (
        rpo_report.counterfactual_verdict in (VERDICT_HAZARD_PREVENTED, VERDICT_MARGIN_IMPROVED)
        and rpo_report.zero_regression is True
        and rpo_report.physical_execution_authorized is False
    )
    s3_ok = (
        reg_report.counterfactual_verdict == VERDICT_REGRESSION_DETECTED
        and reg_report.zero_regression is False
        and reg_report.physical_execution_authorized is False
    )
    all_checks_passed = bool(s1_ok and s2_ok and s3_ok and bundle_verified)

    demo_summary_payload = {
        "schema": COUNTERFACTUAL_DEMO_SCHEMA,
        "quadrotor_3d_report_sha256": quad_report.report_sha256,
        "space_rpo_report_sha256": rpo_report.report_sha256,
        "regression_check_report_sha256": reg_report.report_sha256,
        "all_checks_passed": all_checks_passed,
        "bundle_verified": bundle_verified,
        "physical_execution_authorized": False,
    }
    demo_report_sha256 = _canonical_sha256(demo_summary_payload)

    return {
        "schema": COUNTERFACTUAL_DEMO_SCHEMA,
        "scenarios": {
            "quadrotor_3d_near_obstacle": quad_report.to_dict(),
            "space_rpo_docking_approach": rpo_report.to_dict(),
            "negative_regression_check": reg_report.to_dict(),
        },
        "checks": {
            "quadrotor_3d_safe_improvement": s1_ok,
            "space_rpo_safe_improvement": s2_ok,
            "negative_regression_detected": s3_ok,
            "signed_oif_v2_bundle_verified": bundle_verified,
        },
        "all_checks_passed": all_checks_passed,
        "bundle_verified": bundle_verified,
        "bundle_path": str(bundle_path),
        "bundle_sha256": export_res["bundle_sha256"],
        "manifest_sha256": export_res["manifest_sha256"],
        "report_sha256": demo_report_sha256,
        "physical_execution_authorized": False,
    }
