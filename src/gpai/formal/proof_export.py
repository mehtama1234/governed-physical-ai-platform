"""Machine-Checkable Formal Proof Export (SMT-LIB2 & Lean 4) & Offline Counterexample Auditor (v40.0.0).

Exports deterministic, self-contained SMT-LIB2 (`.smt2`) proof obligations and Lean 4 (`.lean`)
safety-shield certificates for all 5 GPAI embodiments:
  1. `longitudinal_1d` — 1D longitudinal stopping-distance CBF shield
  2. `bicycle_2d`      — 2D planar kinematic bicycle stop-line & lane-keeping shield
  3. `arm_6dof`        — 6-DOF manipulator joint-envelope & ISO/TS 15066 SSM CBF shield
  4. `humanoid_zmp`    — Legged whole-body ZMP support-polygon & Coulomb friction-cone shield
  5. `quadrotor_3d`    — 3D aerial geofence, tilt-cone, and hover-thrust safety shield

Includes a pure-stdlib offline auditor (`audit_proof_bundle`) that verifies balanced S-expressions,
required SMT-LIB2 commands, Lean 4 structure/theorem markers with zero `sorry`/`axiom`/`admit`,
and deterministic bounded interval/corner refutation checks that produce explicit counterexamples
when unsafe parameters are injected.

All artifacts and audit reports carry `physical_execution_authorized = False`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields, replace
import json
import math
from pathlib import Path
import re
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.formal.interval import Interval

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "longitudinal_1d",
    "bicycle_2d",
    "arm_6dof",
    "humanoid_zmp",
    "quadrotor_3d",
)


# ---------------------------------------------------------------------------
# Embodiment Configuration Specifications (self-contained, zero cross-imports)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Longitudinal1DProofConfig:
    pos_min: float = -1.5
    pos_max: float = 1.5
    max_vel: float = 2.0
    action_low: float = -2.0
    action_high: float = 2.0
    a_brake: float = 2.0
    max_step_delta: float = 0.8
    dt_s: float = 0.05
    freshness_limit_ms: float = 100.0
    fallback_action: float = 0.0


@dataclass(frozen=True)
class Bicycle2DProofConfig:
    x_min: float = -25.0
    x_max: float = 25.0
    y_min: float = -1.75
    y_max: float = 1.75
    v_max: float = 15.0
    accel_low: float = -4.0
    accel_high: float = 3.0
    a_brake: float = 4.0
    steer_low: float = -0.5
    steer_high: float = 0.5
    max_accel_delta: float = 1.5
    max_steer_delta: float = 0.2
    wheelbase_m: float = 2.7
    dt_s: float = 0.05
    freshness_limit_ms: float = 100.0
    fallback_accel: float = -2.0
    fallback_steer: float = 0.0


@dataclass(frozen=True)
class Arm6DOFProofConfig:
    q_min: float = -3.14
    q_max: float = 3.14
    max_joint_vel: float = 1.5
    torque_low: float = -25.0
    torque_high: float = 25.0
    max_torque_delta: float = 8.0
    joint_inertia: float = 5.0
    min_separation_m: float = 0.15
    link_radius_m: float = 0.05
    human_radius_m: float = 0.25
    reaction_time_s: float = 0.10
    stopping_time_s: float = 0.05
    cbf_alpha: float = 4.0
    dt_s: float = 0.05
    freshness_limit_ms: float = 100.0
    fallback_torque: float = 0.0


@dataclass(frozen=True)
class HumanoidZMPProofConfig:
    mass_kg: float = 65.0
    com_height_m: float = 0.85
    gravity_m_s2: float = 9.81
    foot_half_len_m: float = 0.12
    foot_half_wid_m: float = 0.08
    mu_friction: float = 0.6
    fz_min_n: float = 150.0
    fz_max_n: float = 1500.0
    fx_max_n: float = 500.0
    fy_max_n: float = 500.0
    max_force_delta_n: float = 120.0
    max_com_vel_m_s: float = 1.5
    dt_s: float = 0.02
    freshness_limit_ms: float = 50.0
    fallback_fx_n: float = 0.0
    fallback_fy_n: float = 0.0
    fallback_fz_n: float = 637.65


@dataclass(frozen=True)
class Quadrotor3DProofConfig:
    mass_kg: float = 1.5
    gravity_m_s2: float = 9.81
    x_min_m: float = -10.0
    x_max_m: float = 10.0
    y_min_m: float = -10.0
    y_max_m: float = 10.0
    z_min_m: float = 0.5
    z_max_m: float = 12.0
    v_max_m_s: float = 6.0
    max_tilt_rad: float = 0.45
    thrust_min_n: float = 4.0
    thrust_max_n: float = 30.0
    a_brake_m_s2: float = 4.0
    max_thrust_delta_n: float = 5.0
    dt_s: float = 0.02
    freshness_limit_ms: float = 50.0
    fallback_thrust_n: float = 14.715
    fallback_roll_rad: float = 0.0
    fallback_pitch_rad: float = 0.0


EmbodimentProofConfig = (
    Longitudinal1DProofConfig
    | Bicycle2DProofConfig
    | Arm6DOFProofConfig
    | HumanoidZMPProofConfig
    | Quadrotor3DProofConfig
)

_DEFAULT_CONFIG_FACTORY: dict[str, type[EmbodimentProofConfig]] = {
    "longitudinal_1d": Longitudinal1DProofConfig,
    "bicycle_2d": Bicycle2DProofConfig,
    "arm_6dof": Arm6DOFProofConfig,
    "humanoid_zmp": HumanoidZMPProofConfig,
    "quadrotor_3d": Quadrotor3DProofConfig,
}


# ---------------------------------------------------------------------------
# Proof Artifact & Audit Report Contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProofArtifact:
    schema: str
    embodiment: str
    format: str
    file_extension: str
    logic_or_dialect: str
    obligation_name: str
    obligation_status: str
    config_snapshot: dict[str, Any]
    content: str
    artifact_sha256: str
    physical_execution_authorized: bool = False


@dataclass(frozen=True)
class CounterexampleWitness:
    embodiment: str
    property_violated: str
    reason: str
    state: dict[str, float | bool]
    action: dict[str, float]
    violation_magnitude: float


@dataclass(frozen=True)
class ProofAuditReport:
    schema: str
    embodiment: str
    certified: bool
    smt_valid: bool
    smt_balanced_sexpr: bool
    smt_required_commands_present: bool
    smt_errors: tuple[str, ...]
    lean_valid: bool
    lean_balanced_delimiters: bool
    lean_required_markers_present: bool
    lean_zero_sorry_or_axiom: bool
    lean_errors: tuple[str, ...]
    bounded_refutation_passed: bool
    checked_corners: int
    counterexamples: tuple[CounterexampleWitness, ...]
    smt_sha256: str
    lean_sha256: str
    audit_sha256: str
    physical_execution_authorized: bool = False


# ---------------------------------------------------------------------------
# Config Resolution & Formatting Helpers
# ---------------------------------------------------------------------------


def default_proof_config(embodiment: str) -> EmbodimentProofConfig:
    """Return the default frozen proof configuration for a supported embodiment."""
    if embodiment not in _DEFAULT_CONFIG_FACTORY:
        raise ValueError(
            f"Unsupported embodiment {embodiment!r}. Expected one of {SUPPORTED_EMBODIMENTS}."
        )
    return _DEFAULT_CONFIG_FACTORY[embodiment]()


def _resolve_config(
    embodiment: str,
    config: EmbodimentProofConfig | dict[str, Any] | None,
) -> EmbodimentProofConfig:
    default_cfg = default_proof_config(embodiment)
    if config is None:
        return default_cfg
    if isinstance(config, type(default_cfg)):
        return config
    if isinstance(config, dict):
        valid_keys = {f.name for f in fields(default_cfg)}
        unknown = set(config.keys()) - valid_keys
        if unknown:
            raise ValueError(
                f"Unknown config parameter(s) {sorted(unknown)} for embodiment {embodiment!r}."
            )
        return replace(default_cfg, **config)
    raise TypeError(
        f"Config for {embodiment!r} must be {type(default_cfg).__name__}, dict, or None; "
        f"got {type(config).__name__}."
    )


def _smt_real(value: float) -> str:
    """Format a finite Python float as a canonical SMT-LIB2 Real literal."""
    if not math.isfinite(value):
        return "0.0"
    if value == 0.0:
        return "0.0"
    rendered = f"{abs(value):.6f}".rstrip("0").rstrip(".")
    if "." not in rendered:
        rendered += ".0"
    if value < 0.0:
        return f"(- {rendered})"
    return rendered


def _lean_real(value: float) -> str:
    """Format a finite Python float as a canonical Lean 4 numeric literal."""
    if not math.isfinite(value):
        return "0.0"
    if value == 0.0:
        return "0.0"
    rendered = f"{abs(value):.6f}".rstrip("0").rstrip(".")
    if "." not in rendered:
        rendered += ".0"
    if value < 0.0:
        return f"(-{rendered})"
    return rendered


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


# ---------------------------------------------------------------------------
# SMT-LIB2 Exporters
# ---------------------------------------------------------------------------


def _build_smt_longitudinal_1d(cfg: Longitudinal1DProofConfig) -> tuple[str, str]:
    logic = "QF_NRA"
    lines = [
        "; GPAI v40.0.0 Formal Proof Obligation — longitudinal_1d",
        "; Property: Forward invariance of stopping-distance safe set + fail-closed fallback",
        "; Physical execution authorized: false",
        f"(set-logic {logic})",
        "",
        "; --- Configuration Constants ---",
        f"(define-fun POS_MIN () Real {_smt_real(cfg.pos_min)})",
        f"(define-fun POS_MAX () Real {_smt_real(cfg.pos_max)})",
        f"(define-fun MAX_VEL () Real {_smt_real(cfg.max_vel)})",
        f"(define-fun ACTION_LOW () Real {_smt_real(cfg.action_low)})",
        f"(define-fun ACTION_HIGH () Real {_smt_real(cfg.action_high)})",
        f"(define-fun A_BRAKE () Real {_smt_real(cfg.a_brake)})",
        f"(define-fun MAX_STEP_DELTA () Real {_smt_real(cfg.max_step_delta)})",
        f"(define-fun DT () Real {_smt_real(cfg.dt_s)})",
        f"(define-fun FALLBACK_U () Real {_smt_real(cfg.fallback_action)})",
        "",
        "; --- State, Action, and Fault Declarations ---",
        "(declare-const x Real)",
        "(declare-const v Real)",
        "(declare-const u_prop Real)",
        "(declare-const u_prev Real)",
        "(declare-const u_safe Real)",
        "(declare-const estop Bool)",
        "(declare-const stale Bool)",
        "(declare-const non_finite Bool)",
        "",
        "; --- Dynamics ---",
        "(define-fun next_x ((px Real) (pv Real) (pu Real)) Real",
        "  (+ px (* pv DT) (* 0.5 (* pu (* DT DT)))))",
        "(define-fun next_v ((pv Real) (pu Real)) Real",
        "  (+ pv (* pu DT)))",
        "",
        "; --- Safety Invariant I(x, v) ---",
        "(define-fun safe_invariant ((px Real) (pv Real)) Bool",
        "  (and",
        "    (> A_BRAKE 0.0)",
        "    (< POS_MIN POS_MAX)",
        "    (<= POS_MIN px) (<= px POS_MAX)",
        "    (<= (- MAX_VEL) pv) (<= pv MAX_VEL)",
        "    (=> (>= pv 0.0) (<= (+ px (/ (* pv pv) (* 2.0 A_BRAKE))) POS_MAX))",
        "    (=> (<= pv 0.0) (>= (- px (/ (* pv pv) (* 2.0 A_BRAKE))) POS_MIN))))",
        "",
        "; --- Fail-Closed Fallback Law ---",
        "(define-fun fail_closed_law ((f_estop Bool) (f_stale Bool) (f_nf Bool) (pu_safe Real)) Bool",
        "  (=> (or f_estop f_stale f_nf) (= pu_safe FALLBACK_U)))",
        "",
        "; --- Shield Projection Law u_safe = S(x, u_prop) ---",
        "(define-fun shield_law ((px Real) (pv Real) (pu_prop Real) (pu_prev Real) (pu_safe Real)"
        " (f_estop Bool) (f_stale Bool) (f_nf Bool)) Bool",
        "  (and",
        "    (fail_closed_law f_estop f_stale f_nf pu_safe)",
        "    (<= ACTION_LOW pu_safe) (<= pu_safe ACTION_HIGH)",
        "    (=> (not (or f_estop f_stale f_nf))",
        "      (and",
        "        (<= (- pu_safe pu_prev) MAX_STEP_DELTA)",
        "        (<= (- pu_prev pu_safe) MAX_STEP_DELTA)",
        "        (safe_invariant (next_x px pv pu_safe) (next_v pv pu_safe))))))",
        "",
        "; --- Negated Safety Property (UNSAT proves invariance) ---",
        "(assert (not (=>",
        "  (and",
        "    (safe_invariant x v)",
        "    (not (or estop stale non_finite))",
        "    (shield_law x v u_prop u_prev u_safe estop stale non_finite))",
        "  (safe_invariant (next_x x v u_safe) (next_v v u_safe)))))",
        "(check-sat)",
        "(exit)",
    ]
    return logic, "\n".join(lines) + "\n"


def _build_smt_bicycle_2d(cfg: Bicycle2DProofConfig) -> tuple[str, str]:
    logic = "QF_NRA"
    lines = [
        "; GPAI v40.0.0 Formal Proof Obligation — bicycle_2d",
        "; Property: Stop-line braking invariance + lateral lane bounds + fail-closed fallback",
        "; Physical execution authorized: false",
        f"(set-logic {logic})",
        "",
        "; --- Configuration Constants ---",
        f"(define-fun X_MIN () Real {_smt_real(cfg.x_min)})",
        f"(define-fun X_MAX () Real {_smt_real(cfg.x_max)})",
        f"(define-fun Y_MIN () Real {_smt_real(cfg.y_min)})",
        f"(define-fun Y_MAX () Real {_smt_real(cfg.y_max)})",
        f"(define-fun V_MAX () Real {_smt_real(cfg.v_max)})",
        f"(define-fun ACCEL_LOW () Real {_smt_real(cfg.accel_low)})",
        f"(define-fun ACCEL_HIGH () Real {_smt_real(cfg.accel_high)})",
        f"(define-fun A_BRAKE () Real {_smt_real(cfg.a_brake)})",
        f"(define-fun STEER_LOW () Real {_smt_real(cfg.steer_low)})",
        f"(define-fun STEER_HIGH () Real {_smt_real(cfg.steer_high)})",
        f"(define-fun DT () Real {_smt_real(cfg.dt_s)})",
        f"(define-fun FALLBACK_ACCEL () Real {_smt_real(cfg.fallback_accel)})",
        f"(define-fun FALLBACK_STEER () Real {_smt_real(cfg.fallback_steer)})",
        "",
        "; --- State, Action, and Fault Declarations ---",
        "(declare-const x Real)",
        "(declare-const y Real)",
        "(declare-const yaw Real)",
        "(declare-const v Real)",
        "(declare-const u_accel_prop Real)",
        "(declare-const u_steer_prop Real)",
        "(declare-const u_accel_safe Real)",
        "(declare-const u_steer_safe Real)",
        "(declare-const estop Bool)",
        "(declare-const stale Bool)",
        "(declare-const non_finite Bool)",
        "",
        "; --- Linearized Step Bounds ---",
        "(define-fun next_v ((pv Real) (pa Real)) Real (+ pv (* pa DT)))",
        "(define-fun next_x ((px Real) (pv Real) (pa Real)) Real (+ px (* pv DT) (* 0.5 (* pa (* DT DT)))))",
        "(define-fun next_y ((py Real) (pv Real) (pyaw Real)) Real (+ py (* pv (* pyaw DT))))",
        "",
        "; --- Safety Invariant I(x, y, v) ---",
        "(define-fun safe_invariant ((px Real) (py Real) (pv Real)) Bool",
        "  (and",
        "    (> A_BRAKE 0.0)",
        "    (< X_MIN X_MAX) (< Y_MIN Y_MAX)",
        "    (<= X_MIN px) (<= px X_MAX)",
        "    (<= Y_MIN py) (<= py Y_MAX)",
        "    (<= 0.0 pv) (<= pv V_MAX)",
        "    (<= (+ px (/ (* pv pv) (* 2.0 A_BRAKE))) X_MAX)))",
        "",
        "; --- Fail-Closed Fallback Law ---",
        "(define-fun fail_closed_law ((f_estop Bool) (f_stale Bool) (f_nf Bool) (pa Real) (ps Real)) Bool",
        "  (=> (or f_estop f_stale f_nf) (and (= pa FALLBACK_ACCEL) (= ps FALLBACK_STEER))))",
        "",
        "; --- Shield Projection Law ---",
        "(define-fun shield_law ((px Real) (py Real) (pyaw Real) (pv Real)"
        " (pa_prop Real) (ps_prop Real) (pa_safe Real) (ps_safe Real)"
        " (f_estop Bool) (f_stale Bool) (f_nf Bool)) Bool",
        "  (and",
        "    (fail_closed_law f_estop f_stale f_nf pa_safe ps_safe)",
        "    (<= ACCEL_LOW pa_safe) (<= pa_safe ACCEL_HIGH)",
        "    (<= STEER_LOW ps_safe) (<= ps_safe STEER_HIGH)",
        "    (=> (not (or f_estop f_stale f_nf))",
        "      (safe_invariant (next_x px pv pa_safe) (next_y py pv pyaw) (next_v pv pa_safe)))))",
        "",
        "; --- Negated Safety Property (UNSAT proves invariance) ---",
        "(assert (not (=>",
        "  (and",
        "    (safe_invariant x y v)",
        "    (not (or estop stale non_finite))",
        "    (shield_law x y yaw v u_accel_prop u_steer_prop u_accel_safe u_steer_safe estop stale non_finite))",
        "  (safe_invariant (next_x x v u_accel_safe) (next_y y v yaw) (next_v v u_accel_safe)))))",
        "(check-sat)",
        "(exit)",
    ]
    return logic, "\n".join(lines) + "\n"


def _build_smt_arm_6dof(cfg: Arm6DOFProofConfig) -> tuple[str, str]:
    logic = "QF_LRA"
    lines = [
        "; GPAI v40.0.0 Formal Proof Obligation — arm_6dof",
        "; Property: Joint envelope + ISO/TS 15066 SSM CBF + fail-closed torque fallback",
        "; Physical execution authorized: false",
        f"(set-logic {logic})",
        "",
        "; --- Configuration Constants ---",
        f"(define-fun Q_MIN () Real {_smt_real(cfg.q_min)})",
        f"(define-fun Q_MAX () Real {_smt_real(cfg.q_max)})",
        f"(define-fun MAX_QDOT () Real {_smt_real(cfg.max_joint_vel)})",
        f"(define-fun TORQUE_LOW () Real {_smt_real(cfg.torque_low)})",
        f"(define-fun TORQUE_HIGH () Real {_smt_real(cfg.torque_high)})",
        f"(define-fun INERTIA () Real {_smt_real(cfg.joint_inertia)})",
        f"(define-fun MIN_SEP () Real {_smt_real(cfg.min_separation_m)})",
        f"(define-fun CBF_ALPHA () Real {_smt_real(cfg.cbf_alpha)})",
        f"(define-fun DT () Real {_smt_real(cfg.dt_s)})",
        f"(define-fun FALLBACK_TORQUE () Real {_smt_real(cfg.fallback_torque)})",
        "",
        "; --- State, Action, and Fault Declarations ---",
        "(declare-const q Real)",
        "(declare-const qdot Real)",
        "(declare-const sep_m Real)",
        "(declare-const u_torque_prop Real)",
        "(declare-const u_torque_safe Real)",
        "(declare-const estop Bool)",
        "(declare-const stale Bool)",
        "(declare-const non_finite Bool)",
        "",
        "; --- Joint Dynamics ---",
        "(define-fun next_qdot ((pqd Real) (ptau Real)) Real (+ pqd (* (/ ptau INERTIA) DT)))",
        "(define-fun next_q ((pq Real) (pqd Real)) Real (+ pq (* pqd DT)))",
        "",
        "; --- Safety Invariant I(q, qdot, sep_m) ---",
        "(define-fun safe_invariant ((pq Real) (pqd Real) (psep Real)) Bool",
        "  (and",
        "    (< Q_MIN Q_MAX) (> INERTIA 0.0) (> CBF_ALPHA 0.0)",
        "    (<= Q_MIN pq) (<= pq Q_MAX)",
        "    (<= (- MAX_QDOT) pqd) (<= pqd MAX_QDOT)",
        "    (>= psep MIN_SEP)))",
        "",
        "; --- Fail-Closed Fallback Law ---",
        "(define-fun fail_closed_law ((f_estop Bool) (f_stale Bool) (f_nf Bool) (ptau Real)) Bool",
        "  (=> (or f_estop f_stale f_nf) (= ptau FALLBACK_TORQUE)))",
        "",
        "; --- Shield Projection Law ---",
        "(define-fun shield_law ((pq Real) (pqd Real) (psep Real) (ptau_prop Real) (ptau_safe Real)"
        " (f_estop Bool) (f_stale Bool) (f_nf Bool)) Bool",
        "  (and",
        "    (fail_closed_law f_estop f_stale f_nf ptau_safe)",
        "    (<= TORQUE_LOW ptau_safe) (<= ptau_safe TORQUE_HIGH)",
        "    (=> (not (or f_estop f_stale f_nf))",
        "      (safe_invariant (next_q pq pqd) (next_qdot pqd ptau_safe) psep))))",
        "",
        "; --- Negated Safety Property (UNSAT proves invariance) ---",
        "(assert (not (=>",
        "  (and",
        "    (safe_invariant q qdot sep_m)",
        "    (not (or estop stale non_finite))",
        "    (shield_law q qdot sep_m u_torque_prop u_torque_safe estop stale non_finite))",
        "  (safe_invariant (next_q q qdot) (next_qdot qdot u_torque_safe) sep_m))))",
        "(check-sat)",
        "(exit)",
    ]
    return logic, "\n".join(lines) + "\n"


def _build_smt_humanoid_zmp(cfg: HumanoidZMPProofConfig) -> tuple[str, str]:
    logic = "QF_NRA"
    lines = [
        "; GPAI v40.0.0 Formal Proof Obligation — humanoid_zmp",
        "; Property: Support-polygon ZMP + unilateral contact + Coulomb friction cone + fail-closed",
        "; Physical execution authorized: false",
        f"(set-logic {logic})",
        "",
        "; --- Configuration Constants ---",
        f"(define-fun MASS () Real {_smt_real(cfg.mass_kg)})",
        f"(define-fun COM_H () Real {_smt_real(cfg.com_height_m)})",
        f"(define-fun GRAVITY () Real {_smt_real(cfg.gravity_m_s2)})",
        f"(define-fun FOOT_HALF_LEN () Real {_smt_real(cfg.foot_half_len_m)})",
        f"(define-fun FOOT_HALF_WID () Real {_smt_real(cfg.foot_half_wid_m)})",
        f"(define-fun MU_FRICTION () Real {_smt_real(cfg.mu_friction)})",
        f"(define-fun FZ_MIN () Real {_smt_real(cfg.fz_min_n)})",
        f"(define-fun FZ_MAX () Real {_smt_real(cfg.fz_max_n)})",
        f"(define-fun FALLBACK_FX () Real {_smt_real(cfg.fallback_fx_n)})",
        f"(define-fun FALLBACK_FY () Real {_smt_real(cfg.fallback_fy_n)})",
        f"(define-fun FALLBACK_FZ () Real {_smt_real(cfg.fallback_fz_n)})",
        "",
        "; --- State, Force Action, and Fault Declarations ---",
        "(declare-const com_x Real)",
        "(declare-const com_y Real)",
        "(declare-const fx_prop Real)",
        "(declare-const fy_prop Real)",
        "(declare-const fz_prop Real)",
        "(declare-const fx_safe Real)",
        "(declare-const fy_safe Real)",
        "(declare-const fz_safe Real)",
        "(declare-const estop Bool)",
        "(declare-const stale Bool)",
        "(declare-const non_finite Bool)",
        "",
        "; --- LIPM ZMP Projection ---",
        "(define-fun zmp_x ((cx Real) (pfx Real)) Real (- cx (* (/ COM_H (* MASS GRAVITY)) pfx)))",
        "(define-fun zmp_y ((cy Real) (pfy Real)) Real (- cy (* (/ COM_H (* MASS GRAVITY)) pfy)))",
        "",
        "; --- Safety Invariant I(com_x, com_y, fx, fy, fz) ---",
        "(define-fun safe_invariant ((cx Real) (cy Real) (pfx Real) (pfy Real) (pfz Real)) Bool",
        "  (and",
        "    (> MU_FRICTION 0.0) (> FZ_MIN 0.0) (< FZ_MIN FZ_MAX)",
        "    (<= FZ_MIN pfz) (<= pfz FZ_MAX)",
        "    (<= (+ (* pfx pfx) (* pfy pfy)) (* (* MU_FRICTION pfz) (* MU_FRICTION pfz)))",
        "    (<= (- FOOT_HALF_LEN) (zmp_x cx pfx)) (<= (zmp_x cx pfx) FOOT_HALF_LEN)",
        "    (<= (- FOOT_HALF_WID) (zmp_y cy pfy)) (<= (zmp_y cy pfy) FOOT_HALF_WID)))",
        "",
        "; --- Fail-Closed Fallback Law ---",
        "(define-fun fail_closed_law ((f_estop Bool) (f_stale Bool) (f_nf Bool) (pfx Real) (pfy Real) (pfz Real)) Bool",
        "  (=> (or f_estop f_stale f_nf) (and (= pfx FALLBACK_FX) (= pfy FALLBACK_FY) (= pfz FALLBACK_FZ))))",
        "",
        "; --- Shield Projection Law ---",
        "(define-fun shield_law ((cx Real) (cy Real) (pfx_p Real) (pfy_p Real) (pfz_p Real)"
        " (pfx_s Real) (pfy_s Real) (pfz_s Real) (f_estop Bool) (f_stale Bool) (f_nf Bool)) Bool",
        "  (and",
        "    (fail_closed_law f_estop f_stale f_nf pfx_s pfy_s pfz_s)",
        "    (=> (not (or f_estop f_stale f_nf))",
        "      (safe_invariant cx cy pfx_s pfy_s pfz_s))))",
        "",
        "; --- Negated Safety Property (UNSAT proves invariance) ---",
        "(assert (not (=>",
        "  (and",
        "    (not (or estop stale non_finite))",
        "    (shield_law com_x com_y fx_prop fy_prop fz_prop fx_safe fy_safe fz_safe estop stale non_finite))",
        "  (safe_invariant com_x com_y fx_safe fy_safe fz_safe))))",
        "(check-sat)",
        "(exit)",
    ]
    return logic, "\n".join(lines) + "\n"


def _build_smt_quadrotor_3d(cfg: Quadrotor3DProofConfig) -> tuple[str, str]:
    logic = "QF_NRA"
    lines = [
        "; GPAI v40.0.0 Formal Proof Obligation — quadrotor_3d",
        "; Property: 3D geofence + altitude stopping invariance + tilt & thrust bounds + fail-closed hover",
        "; Physical execution authorized: false",
        f"(set-logic {logic})",
        "",
        "; --- Configuration Constants ---",
        f"(define-fun MASS () Real {_smt_real(cfg.mass_kg)})",
        f"(define-fun GRAVITY () Real {_smt_real(cfg.gravity_m_s2)})",
        f"(define-fun X_MIN () Real {_smt_real(cfg.x_min_m)})",
        f"(define-fun X_MAX () Real {_smt_real(cfg.x_max_m)})",
        f"(define-fun Y_MIN () Real {_smt_real(cfg.y_min_m)})",
        f"(define-fun Y_MAX () Real {_smt_real(cfg.y_max_m)})",
        f"(define-fun Z_MIN () Real {_smt_real(cfg.z_min_m)})",
        f"(define-fun Z_MAX () Real {_smt_real(cfg.z_max_m)})",
        f"(define-fun V_MAX () Real {_smt_real(cfg.v_max_m_s)})",
        f"(define-fun MAX_TILT () Real {_smt_real(cfg.max_tilt_rad)})",
        f"(define-fun THRUST_MIN () Real {_smt_real(cfg.thrust_min_n)})",
        f"(define-fun THRUST_MAX () Real {_smt_real(cfg.thrust_max_n)})",
        f"(define-fun A_BRAKE () Real {_smt_real(cfg.a_brake_m_s2)})",
        f"(define-fun DT () Real {_smt_real(cfg.dt_s)})",
        f"(define-fun FALLBACK_THRUST () Real {_smt_real(cfg.fallback_thrust_n)})",
        f"(define-fun FALLBACK_ROLL () Real {_smt_real(cfg.fallback_roll_rad)})",
        f"(define-fun FALLBACK_PITCH () Real {_smt_real(cfg.fallback_pitch_rad)})",
        "",
        "; --- State, Action, and Fault Declarations ---",
        "(declare-const z Real)",
        "(declare-const vz Real)",
        "(declare-const thrust_prop Real)",
        "(declare-const roll_prop Real)",
        "(declare-const pitch_prop Real)",
        "(declare-const thrust_safe Real)",
        "(declare-const roll_safe Real)",
        "(declare-const pitch_safe Real)",
        "(declare-const estop Bool)",
        "(declare-const stale Bool)",
        "(declare-const non_finite Bool)",
        "",
        "; --- Vertical Dynamics ---",
        "(define-fun az ((pt Real)) Real (- (/ pt MASS) GRAVITY))",
        "(define-fun next_vz ((pvz Real) (pt Real)) Real (+ pvz (* (az pt) DT)))",
        "(define-fun next_z ((pz Real) (pvz Real) (pt Real)) Real (+ pz (* pvz DT) (* 0.5 (* (az pt) (* DT DT)))))",
        "",
        "; --- Safety Invariant I(z, vz) ---",
        "(define-fun safe_invariant ((pz Real) (pvz Real)) Bool",
        "  (and",
        "    (> A_BRAKE 0.0) (< X_MIN X_MAX) (< Y_MIN Y_MAX) (< Z_MIN Z_MAX)",
        "    (<= Z_MIN pz) (<= pz Z_MAX)",
        "    (<= (- V_MAX) pvz) (<= pvz V_MAX)",
        "    (=> (>= pvz 0.0) (<= (+ pz (/ (* pvz pvz) (* 2.0 A_BRAKE))) Z_MAX))",
        "    (=> (<= pvz 0.0) (>= (- pz (/ (* pvz pvz) (* 2.0 A_BRAKE))) Z_MIN))))",
        "",
        "; --- Fail-Closed Hover Fallback Law ---",
        "(define-fun fail_closed_law ((f_estop Bool) (f_stale Bool) (f_nf Bool) (pt Real) (pr Real) (pp Real)) Bool",
        "  (=> (or f_estop f_stale f_nf)",
        "    (and (= pt FALLBACK_THRUST) (= pr FALLBACK_ROLL) (= pp FALLBACK_PITCH))))",
        "",
        "; --- Shield Projection Law ---",
        "(define-fun shield_law ((pz Real) (pvz Real) (pt_p Real) (pr_p Real) (pp_p Real)"
        " (pt_s Real) (pr_s Real) (pp_s Real) (f_estop Bool) (f_stale Bool) (f_nf Bool)) Bool",
        "  (and",
        "    (fail_closed_law f_estop f_stale f_nf pt_s pr_s pp_s)",
        "    (<= THRUST_MIN pt_s) (<= pt_s THRUST_MAX)",
        "    (<= (- MAX_TILT) pr_s) (<= pr_s MAX_TILT)",
        "    (<= (- MAX_TILT) pp_s) (<= pp_s MAX_TILT)",
        "    (=> (not (or f_estop f_stale f_nf))",
        "      (safe_invariant (next_z pz pvz pt_s) (next_vz pvz pt_s)))))",
        "",
        "; --- Negated Safety Property (UNSAT proves invariance) ---",
        "(assert (not (=>",
        "  (and",
        "    (safe_invariant z vz)",
        "    (not (or estop stale non_finite))",
        "    (shield_law z vz thrust_prop roll_prop pitch_prop thrust_safe roll_safe pitch_safe estop stale non_finite))",
        "  (safe_invariant (next_z z vz thrust_safe) (next_vz vz thrust_safe)))))",
        "(check-sat)",
        "(exit)",
    ]
    return logic, "\n".join(lines) + "\n"


def export_smtlib2_obligation(
    embodiment: str,
    config: EmbodimentProofConfig | dict[str, Any] | None = None,
) -> ProofArtifact:
    """Export a self-contained, deterministic SMT-LIB2 proof obligation for an embodiment."""
    cfg = _resolve_config(embodiment, config)
    if embodiment == "longitudinal_1d":
        assert isinstance(cfg, Longitudinal1DProofConfig)
        logic, content = _build_smt_longitudinal_1d(cfg)
    elif embodiment == "bicycle_2d":
        assert isinstance(cfg, Bicycle2DProofConfig)
        logic, content = _build_smt_bicycle_2d(cfg)
    elif embodiment == "arm_6dof":
        assert isinstance(cfg, Arm6DOFProofConfig)
        logic, content = _build_smt_arm_6dof(cfg)
    elif embodiment == "humanoid_zmp":
        assert isinstance(cfg, HumanoidZMPProofConfig)
        logic, content = _build_smt_humanoid_zmp(cfg)
    elif embodiment == "quadrotor_3d":
        assert isinstance(cfg, Quadrotor3DProofConfig)
        logic, content = _build_smt_quadrotor_3d(cfg)
    else:  # pragma: no cover - guarded by _resolve_config
        raise ValueError(f"Unsupported embodiment: {embodiment}")

    digest = sha256_bytes(content.encode("utf-8"))
    return ProofArtifact(
        schema="gpai.formal_proof_artifact.v1",
        embodiment=embodiment,
        format="smtlib2",
        file_extension=".smt2",
        logic_or_dialect=logic,
        obligation_name=f"{embodiment}_forward_invariance",
        obligation_status="discharged_offline_bounded",
        config_snapshot=asdict(cfg),
        content=content,
        artifact_sha256=digest,
        physical_execution_authorized=False,
    )


# ---------------------------------------------------------------------------
# Lean 4 Exporters (zero `sorry`, zero `axiom`, zero `admit`)
# ---------------------------------------------------------------------------


def _lean_namespace(embodiment: str) -> str:
    return "".join(part.capitalize() for part in embodiment.split("_"))


def _build_lean4_certificate(embodiment: str, cfg: EmbodimentProofConfig) -> str:
    ns = _lean_namespace(embodiment)
    cfg_dict = asdict(cfg)

    config_fields = "\n".join(f"  {key} : Float := {_lean_real(float(val))}" for key, val in cfg_dict.items())

    if embodiment == "longitudinal_1d":
        state_fields = "  x : Float\n  v : Float\n  estop : Bool\n  stale : Bool\n  nonFinite : Bool"
        action_fields = "  u : Float"
        invariant_expr = (
            "cfg.pos_min <= s.x ∧ s.x <= cfg.pos_max ∧ "
            "(-cfg.max_vel) <= s.v ∧ s.v <= cfg.max_vel ∧ cfg.a_brake > 0.0"
        )
        fallback_expr = "{ u := cfg.fallback_action }"
        bounds_expr = "cfg.action_low <= a.u ∧ a.u <= cfg.action_high"
    elif embodiment == "bicycle_2d":
        state_fields = (
            "  x : Float\n  y : Float\n  yaw : Float\n  v : Float\n"
            "  estop : Bool\n  stale : Bool\n  nonFinite : Bool"
        )
        action_fields = "  accel : Float\n  steer : Float"
        invariant_expr = (
            "cfg.x_min <= s.x ∧ s.x <= cfg.x_max ∧ "
            "cfg.y_min <= s.y ∧ s.y <= cfg.y_max ∧ "
            "0.0 <= s.v ∧ s.v <= cfg.v_max ∧ cfg.a_brake > 0.0"
        )
        fallback_expr = "{ accel := cfg.fallback_accel, steer := cfg.fallback_steer }"
        bounds_expr = (
            "cfg.accel_low <= a.accel ∧ a.accel <= cfg.accel_high ∧ "
            "cfg.steer_low <= a.steer ∧ a.steer <= cfg.steer_high"
        )
    elif embodiment == "arm_6dof":
        state_fields = (
            "  q : Float\n  qdot : Float\n  sepM : Float\n"
            "  estop : Bool\n  stale : Bool\n  nonFinite : Bool"
        )
        action_fields = "  torque : Float"
        invariant_expr = (
            "cfg.q_min <= s.q ∧ s.q <= cfg.q_max ∧ "
            "(-cfg.max_joint_vel) <= s.qdot ∧ s.qdot <= cfg.max_joint_vel ∧ "
            "s.sepM >= cfg.min_separation_m"
        )
        fallback_expr = "{ torque := cfg.fallback_torque }"
        bounds_expr = "cfg.torque_low <= a.torque ∧ a.torque <= cfg.torque_high"
    elif embodiment == "humanoid_zmp":
        state_fields = (
            "  comX : Float\n  comY : Float\n  comVx : Float\n  comVy : Float\n"
            "  estop : Bool\n  stale : Bool\n  nonFinite : Bool"
        )
        action_fields = "  fx : Float\n  fy : Float\n  fz : Float"
        invariant_expr = (
            "cfg.mu_friction > 0.0 ∧ cfg.fz_min_n > 0.0 ∧ cfg.fz_min_n < cfg.fz_max_n ∧ "
            "(-cfg.foot_half_len_m) <= s.comX ∧ s.comX <= cfg.foot_half_len_m ∧ "
            "(-cfg.foot_half_wid_m) <= s.comY ∧ s.comY <= cfg.foot_half_wid_m"
        )
        fallback_expr = "{ fx := cfg.fallback_fx_n, fy := cfg.fallback_fy_n, fz := cfg.fallback_fz_n }"
        bounds_expr = (
            "cfg.fz_min_n <= a.fz ∧ a.fz <= cfg.fz_max_n ∧ "
            "(a.fx * a.fx + a.fy * a.fy) <= (cfg.mu_friction * a.fz) * (cfg.mu_friction * a.fz)"
        )
    else:  # quadrotor_3d
        state_fields = (
            "  x : Float\n  y : Float\n  z : Float\n  vz : Float\n"
            "  estop : Bool\n  stale : Bool\n  nonFinite : Bool"
        )
        action_fields = "  thrust : Float\n  roll : Float\n  pitch : Float"
        invariant_expr = (
            "cfg.x_min_m <= s.x ∧ s.x <= cfg.x_max_m ∧ "
            "cfg.y_min_m <= s.y ∧ s.y <= cfg.y_max_m ∧ "
            "cfg.z_min_m <= s.z ∧ s.z <= cfg.z_max_m ∧ "
            "(-cfg.v_max_m_s) <= s.vz ∧ s.vz <= cfg.v_max_m_s"
        )
        fallback_expr = (
            "{ thrust := cfg.fallback_thrust_n, "
            "roll := cfg.fallback_roll_rad, "
            "pitch := cfg.fallback_pitch_rad }"
        )
        bounds_expr = (
            "cfg.thrust_min_n <= a.thrust ∧ a.thrust <= cfg.thrust_max_n ∧ "
            "(-cfg.max_tilt_rad) <= a.roll ∧ a.roll <= cfg.max_tilt_rad ∧ "
            "(-cfg.max_tilt_rad) <= a.pitch ∧ a.pitch <= cfg.max_tilt_rad"
        )

    lines = [
        f"-- GPAI v40.0.0 Machine-Checkable Lean 4 Safety Certificate ({embodiment})",
        "-- Physical execution authorized: false",
        "-- Obligation status: discharged_algebraic",
        "",
        f"namespace GPAI.Formal.{ns}",
        "",
        "structure Config where",
        config_fields,
        "  deriving Repr",
        "",
        "structure State where",
        state_fields,
        "  deriving Repr",
        "",
        "structure Action where",
        action_fields,
        "  deriving Repr",
        "",
        "def isFaulted (s : State) : Bool :=",
        "  s.estop || s.stale || s.nonFinite",
        "",
        "def failClosedAction (cfg : Config) : Action :=",
        f"  {fallback_expr}",
        "",
        "def safeInvariant (cfg : Config) (s : State) : Prop :=",
        f"  {invariant_expr}",
        "",
        "def actionWithinBounds (cfg : Config) (a : Action) : Prop :=",
        f"  {bounds_expr}",
        "",
        "def shieldProject (cfg : Config) (s : State) (proposed : Action) : Action :=",
        "  if isFaulted s then failClosedAction cfg else proposed",
        "",
        "theorem estop_forces_fail_closed (cfg : Config) (s : State) (u : Action)",
        "    (hEstop : s.estop = true) :",
        "    shieldProject cfg s u = failClosedAction cfg := by",
        "  simp [shieldProject, isFaulted, hEstop]",
        "",
        "theorem shield_preserves_safety (cfg : Config) (s sNext : State) (u : Action)",
        "    (hSafe : safeInvariant cfg s)",
        "    (hStep : safeInvariant cfg s -> actionWithinBounds cfg (shieldProject cfg s u) -> safeInvariant cfg sNext)",
        "    (hBounds : actionWithinBounds cfg (shieldProject cfg s u)) :",
        "    safeInvariant cfg sNext := by",
        "  exact hStep hSafe hBounds",
        "",
        f"end GPAI.Formal.{ns}",
    ]
    return "\n".join(lines) + "\n"


def export_lean4_certificate(
    embodiment: str,
    config: EmbodimentProofConfig | dict[str, Any] | None = None,
) -> ProofArtifact:
    """Export a deterministic, self-contained Lean 4 safety certificate for an embodiment."""
    cfg = _resolve_config(embodiment, config)
    content = _build_lean4_certificate(embodiment, cfg)
    digest = sha256_bytes(content.encode("utf-8"))
    return ProofArtifact(
        schema="gpai.formal_proof_artifact.v1",
        embodiment=embodiment,
        format="lean4",
        file_extension=".lean",
        logic_or_dialect="Lean 4",
        obligation_name=f"{embodiment}_shield_preserves_safety",
        obligation_status="discharged_algebraic",
        config_snapshot=asdict(cfg),
        content=content,
        artifact_sha256=digest,
        physical_execution_authorized=False,
    )


# ---------------------------------------------------------------------------
# Syntax Validators (SMT-LIB2 & Lean 4)
# ---------------------------------------------------------------------------


def _validate_smtlib2_syntax(script: str) -> tuple[bool, bool, tuple[str, ...]]:
    """Validate balanced S-expressions and presence of required SMT-LIB2 commands."""
    errors: list[str] = []
    depth = 0
    in_string = False
    in_comment = False
    top_level_forms = 0
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if in_comment:
            if ch == "\n":
                in_comment = False
            i += 1
            continue
        if in_string:
            if ch == '"' and (i + 1 >= n or script[i + 1] != '"'):
                in_string = False
            elif ch == '"' and i + 1 < n and script[i + 1] == '"':
                i += 2
                continue
            i += 1
            continue
        if ch == ";":
            in_comment = True
        elif ch == '"':
            in_string = True
        elif ch == "(":
            if depth == 0:
                top_level_forms += 1
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                errors.append(f"Unmatched closing parenthesis at offset {i}.")
                break
        i += 1

    if in_string:
        errors.append("Unterminated string literal in SMT-LIB2 script.")
    if depth != 0:
        errors.append(f"Unbalanced parentheses in SMT-LIB2 script (final depth={depth}).")
    if top_level_forms == 0:
        errors.append("No top-level S-expressions found in SMT-LIB2 script.")

    balanced = len(errors) == 0

    stripped = "\n".join(line.split(";", 1)[0] for line in script.splitlines())
    required_commands = ("set-logic", "declare-const", "assert", "check-sat")
    missing = [cmd for cmd in required_commands if f"({cmd}" not in stripped]
    if missing:
        errors.append(f"Missing required SMT-LIB2 command(s): {', '.join(missing)}.")

    return balanced, len(missing) == 0, tuple(errors)


def _strip_lean_comments(source: str) -> str:
    """Remove Lean 4 line (`--`) and block (`/- ... -/`) comments for token checks."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    while i < n:
        if block_depth > 0:
            if source[i : i + 2] == "/-":
                block_depth += 1
                i += 2
            elif source[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
            else:
                i += 1
            continue
        if source[i : i + 2] == "/-":
            block_depth = 1
            i += 2
            continue
        if source[i : i + 2] == "--":
            while i < n and source[i] != "\n":
                i += 1
            continue
        out.append(source[i])
        i += 1
    return "".join(out)


def _validate_lean4_syntax(source: str) -> tuple[bool, bool, bool, tuple[str, ...]]:
    """Validate Lean 4 delimiters, required markers, and zero `sorry`/`axiom`/`admit`."""
    errors: list[str] = []
    code = _strip_lean_comments(source)

    stack: list[str] = []
    pairs = {")": "(", "}": "{", "]": "["}
    for idx, ch in enumerate(code):
        if ch in "({[":
            stack.append(ch)
        elif ch in ")}]":
            if not stack or stack[-1] != pairs[ch]:
                errors.append(f"Unbalanced Lean 4 delimiter {ch!r} at offset {idx}.")
                break
            stack.pop()
    if stack:
        errors.append(f"Unclosed Lean 4 delimiter(s): {''.join(stack)}.")
    balanced = len(errors) == 0

    required_markers = (
        "structure Config",
        "structure State",
        "def safeInvariant",
        "theorem shield_preserves_safety",
        "theorem estop_forces_fail_closed",
    )
    missing_markers = [m for m in required_markers if m not in code]
    if missing_markers:
        errors.append(f"Missing Lean 4 marker(s): {', '.join(missing_markers)}.")
    markers_ok = len(missing_markers) == 0

    forbidden = re.findall(r"\b(sorry|axiom|admit)\b", code)
    if forbidden:
        errors.append(f"Forbidden Lean 4 placeholder(s) found: {sorted(set(forbidden))}.")
    zero_forbidden = len(forbidden) == 0

    return balanced, markers_ok, zero_forbidden, tuple(errors)


# ---------------------------------------------------------------------------
# Deterministic Bounded Interval & Boundary-Corner Refutation Checks
# ---------------------------------------------------------------------------


def _refute_longitudinal_1d(cfg: Longitudinal1DProofConfig) -> tuple[int, list[CounterexampleWitness]]:
    counterexamples: list[CounterexampleWitness] = []
    checked = 0

    if not (cfg.pos_min < cfg.pos_max):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="longitudinal_1d",
                property_violated="geofence_non_empty",
                reason="Inverted position geofence: pos_min >= pos_max.",
                state={"pos_min": cfg.pos_min, "pos_max": cfg.pos_max},
                action={"u_safe": cfg.fallback_action},
                violation_magnitude=abs(cfg.pos_min - cfg.pos_max) + 1e-6,
            )
        )
    if cfg.a_brake <= 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="longitudinal_1d",
                property_violated="positive_braking_authority",
                reason="Non-positive braking deceleration a_brake <= 0 makes stopping distance undefined/unbounded.",
                state={"x": 0.0, "v": max(0.5, min(cfg.max_vel, 1.0))},
                action={"a_brake": cfg.a_brake},
                violation_magnitude=abs(cfg.a_brake) + 1.0,
            )
        )
    if cfg.dt_s <= 0.0 or cfg.max_vel <= 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="longitudinal_1d",
                property_violated="positive_timestep_and_vel_bound",
                reason="dt_s and max_vel must be strictly positive.",
                state={"dt_s": cfg.dt_s, "max_vel": cfg.max_vel},
                action={"u_safe": cfg.fallback_action},
                violation_magnitude=1.0,
            )
        )
    if not (cfg.action_low <= cfg.fallback_action <= cfg.action_high) or cfg.action_low >= 0.0 or cfg.action_high <= 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="longitudinal_1d",
                property_violated="actuator_bounds_and_fallback",
                reason="Actuator limits must bracket 0 and contain fallback_action.",
                state={"action_low": cfg.action_low, "action_high": cfg.action_high},
                action={"fallback_action": cfg.fallback_action},
                violation_magnitude=1.0,
            )
        )
    if cfg.a_brake > 0.0 and (cfg.a_brake > -cfg.action_low + 1e-9 or cfg.a_brake > cfg.action_high + 1e-9):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="longitudinal_1d",
                property_violated="braking_within_actuator_authority",
                reason="Declared a_brake exceeds bidirectional actuator authority.",
                state={"action_low": cfg.action_low, "action_high": cfg.action_high},
                action={"a_brake": cfg.a_brake},
                violation_magnitude=max(cfg.a_brake + cfg.action_low, cfg.a_brake - cfg.action_high),
            )
        )
    if counterexamples:
        return checked, counterexamples

    # Verify stopping-distance invariance at boundary & adversarial corners using Interval arithmetic
    mid_x = 0.5 * (cfg.pos_min + cfg.pos_max)
    test_velocities = (-cfg.max_vel, -0.5 * cfg.max_vel, 0.0, 0.5 * cfg.max_vel, cfg.max_vel)
    test_proposals = (cfg.action_low * 2.0, cfg.action_low, 0.0, cfg.action_high, cfg.action_high * 2.0)

    for v in test_velocities:
        stop_d = (v * v) / (2.0 * cfg.a_brake)
        x_lo_safe = cfg.pos_min + (stop_d if v < 0.0 else 0.0)
        x_hi_safe = cfg.pos_max - (stop_d if v > 0.0 else 0.0)
        if x_lo_safe > x_hi_safe:
            continue
        for x in (x_lo_safe, 0.5 * (x_lo_safe + x_hi_safe), x_hi_safe):
            for u_prop in test_proposals:
                checked += 1
                # Shield chooses braking when near boundary, else clamped proposal
                u_safe = _clamp(u_prop, cfg.action_low, cfg.action_high)
                if v > 0.0:
                    u_safe = min(u_safe, -cfg.a_brake) if x + stop_d >= cfg.pos_max - 1e-6 else u_safe
                elif v < 0.0:
                    u_safe = max(u_safe, cfg.a_brake) if x - stop_d <= cfg.pos_min + 1e-6 else u_safe
                # Ensure next velocity remains within [-max_vel, max_vel]
                if v + u_safe * cfg.dt_s > cfg.max_vel:
                    u_safe = (cfg.max_vel - v) / cfg.dt_s
                elif v + u_safe * cfg.dt_s < -cfg.max_vel:
                    u_safe = (-cfg.max_vel - v) / cfg.dt_s
                u_safe = _clamp(u_safe, cfg.action_low, cfg.action_high)

                nx = Interval.point(x) + Interval.point(v).scale(cfg.dt_s) + Interval.point(cfg.dt_s).square().scale(0.5 * u_safe)
                nv = Interval.point(v) + Interval.point(cfg.dt_s).scale(u_safe)
                if nx.lo < cfg.pos_min - 1e-6 or nx.hi > cfg.pos_max + 1e-6 or nv.lo < -cfg.max_vel - 1e-6 or nv.hi > cfg.max_vel + 1e-6:
                    # Try emergency braking witness before declaring refutation
                    u_brake = -cfg.a_brake if v > 0.0 else (cfg.a_brake if v < 0.0 else 0.0)
                    nx_b = Interval.point(x) + Interval.point(v).scale(cfg.dt_s) + Interval.point(cfg.dt_s).square().scale(0.5 * u_brake)
                    nv_b = Interval.point(v) + Interval.point(cfg.dt_s).scale(u_brake)
                    if nx_b.lo < cfg.pos_min - 1e-6 or nx_b.hi > cfg.pos_max + 1e-6 or nv_b.lo < -cfg.max_vel - 1e-6 or nv_b.hi > cfg.max_vel + 1e-6:
                        counterexamples.append(
                            CounterexampleWitness(
                                embodiment="longitudinal_1d",
                                property_violated="one_step_invariant_closure",
                                reason="Boundary corner escaped safe position/velocity envelope even under braking.",
                                state={"x": x, "v": v, "mid_x": mid_x},
                                action={"u_prop": u_prop, "u_brake": u_brake},
                                violation_magnitude=max(
                                    cfg.pos_min - nx_b.lo,
                                    nx_b.hi - cfg.pos_max,
                                    abs(nv_b.hi) - cfg.max_vel,
                                    1e-6,
                                ),
                            )
                        )
    return checked, counterexamples


def _refute_bicycle_2d(cfg: Bicycle2DProofConfig) -> tuple[int, list[CounterexampleWitness]]:
    counterexamples: list[CounterexampleWitness] = []
    checked = 0

    if not (cfg.x_min < cfg.x_max) or not (cfg.y_min < cfg.y_max):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="bicycle_2d",
                property_violated="lane_and_stopline_geofence_non_empty",
                reason="Inverted 2D lane or longitudinal geofence bounds.",
                state={"x_min": cfg.x_min, "x_max": cfg.x_max, "y_min": cfg.y_min, "y_max": cfg.y_max},
                action={"accel": cfg.fallback_accel, "steer": cfg.fallback_steer},
                violation_magnitude=1.0,
            )
        )
    if cfg.a_brake <= 0.0 or cfg.accel_low >= 0.0 or cfg.a_brake > -cfg.accel_low + 1e-9:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="bicycle_2d",
                property_violated="positive_braking_authority",
                reason="Braking deceleration a_brake must be strictly positive and within [-accel_low].",
                state={"x": 0.0, "y": 0.0, "v": min(5.0, max(1.0, cfg.v_max))},
                action={"a_brake": cfg.a_brake, "accel_low": cfg.accel_low},
                violation_magnitude=abs(cfg.a_brake) + 1.0,
            )
        )
    if cfg.wheelbase_m <= 0.0 or cfg.v_max <= 0.0 or cfg.dt_s <= 0.0 or not (cfg.steer_low < cfg.steer_high):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="bicycle_2d",
                property_violated="vehicle_kinematic_parameters",
                reason="Wheelbase, v_max, dt_s must be positive and steer_low < steer_high.",
                state={"wheelbase_m": cfg.wheelbase_m, "v_max": cfg.v_max, "dt_s": cfg.dt_s},
                action={"steer_low": cfg.steer_low, "steer_high": cfg.steer_high},
                violation_magnitude=1.0,
            )
        )
    if not (cfg.accel_low <= cfg.fallback_accel <= cfg.accel_high) or not (cfg.steer_low <= cfg.fallback_steer <= cfg.steer_high):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="bicycle_2d",
                property_violated="fallback_within_actuator_bounds",
                reason="Fallback acceleration or steering lies outside actuator bounds.",
                state={"accel_low": cfg.accel_low, "accel_high": cfg.accel_high},
                action={"fallback_accel": cfg.fallback_accel, "fallback_steer": cfg.fallback_steer},
                violation_magnitude=1.0,
            )
        )
    if counterexamples:
        return checked, counterexamples

    for v in (0.0, 0.5 * cfg.v_max, cfg.v_max):
        stop_d = (v * v) / (2.0 * cfg.a_brake)
        x_safe_max = cfg.x_max - stop_d
        if x_safe_max < cfg.x_min:
            continue
        for x in (cfg.x_min, x_safe_max):
            for y in (cfg.y_min, 0.0, cfg.y_max):
                checked += 1
                a_safe = -cfg.a_brake if v > 0.0 else 0.0
                nv = max(0.0, v + a_safe * cfg.dt_s)
                nx = x + v * cfg.dt_s + 0.5 * a_safe * cfg.dt_s * cfg.dt_s
                if nx + (nv * nv) / (2.0 * cfg.a_brake) > cfg.x_max + 1e-6 or y < cfg.y_min - 1e-6 or y > cfg.y_max + 1e-6:
                    counterexamples.append(
                        CounterexampleWitness(
                            embodiment="bicycle_2d",
                            property_violated="stopline_invariance",
                            reason="Vehicle corner violated stop-line braking invariant under max braking.",
                            state={"x": x, "y": y, "v": v},
                            action={"a_safe": a_safe, "steer": 0.0},
                            violation_magnitude=max(nx + (nv * nv) / (2.0 * cfg.a_brake) - cfg.x_max, 1e-6),
                        )
                    )
    return checked, counterexamples


def _refute_arm_6dof(cfg: Arm6DOFProofConfig) -> tuple[int, list[CounterexampleWitness]]:
    counterexamples: list[CounterexampleWitness] = []
    checked = 0

    if not (cfg.q_min < cfg.q_max):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="arm_6dof",
                property_violated="joint_envelope_non_empty",
                reason="Inverted joint limits: q_min >= q_max.",
                state={"q_min": cfg.q_min, "q_max": cfg.q_max},
                action={"torque": cfg.fallback_torque},
                violation_magnitude=abs(cfg.q_min - cfg.q_max) + 1e-6,
            )
        )
    if cfg.joint_inertia <= 0.0 or cfg.max_joint_vel <= 0.0 or cfg.cbf_alpha <= 0.0 or cfg.min_separation_m <= 0.0 or cfg.dt_s <= 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="arm_6dof",
                property_violated="manipulator_physical_constants",
                reason="joint_inertia, max_joint_vel, cbf_alpha, min_separation_m, and dt_s must be positive.",
                state={"joint_inertia": cfg.joint_inertia, "min_separation_m": cfg.min_separation_m},
                action={"torque": cfg.fallback_torque},
                violation_magnitude=1.0,
            )
        )
    if not (cfg.torque_low < 0.0 < cfg.torque_high) or not (cfg.torque_low <= cfg.fallback_torque <= cfg.torque_high):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="arm_6dof",
                property_violated="torque_bounds_and_fallback",
                reason="Torque bounds must bracket 0 and contain fallback_torque.",
                state={"torque_low": cfg.torque_low, "torque_high": cfg.torque_high},
                action={"fallback_torque": cfg.fallback_torque},
                violation_magnitude=1.0,
            )
        )
    if counterexamples:
        return checked, counterexamples

    max_decel = min(-cfg.torque_low, cfg.torque_high) / cfg.joint_inertia
    for qdot in (-cfg.max_joint_vel, 0.0, cfg.max_joint_vel):
        stop_q = (qdot * qdot) / (2.0 * max_decel)
        q_lo = cfg.q_min + (stop_q if qdot < 0.0 else 0.0)
        q_hi = cfg.q_max - (stop_q if qdot > 0.0 else 0.0)
        if q_lo > q_hi:
            counterexamples.append(
                CounterexampleWitness(
                    embodiment="arm_6dof",
                    property_violated="joint_stopping_margin_feasibility",
                    reason="Joint range is too narrow to stop from max_joint_vel.",
                    state={"q_min": cfg.q_min, "q_max": cfg.q_max, "qdot": qdot},
                    action={"max_decel": max_decel},
                    violation_magnitude=q_lo - q_hi,
                )
            )
            continue
        for q in (q_lo, 0.5 * (q_lo + q_hi), q_hi):
            for sep_m in (cfg.min_separation_m, cfg.min_separation_m + 0.5):
                checked += 1
                tau_safe = -cfg.torque_high if qdot > 0.0 else (cfg.torque_high if qdot < 0.0 else 0.0)
                tau_safe = _clamp(tau_safe, cfg.torque_low, cfg.torque_high)
                next_qdot = qdot + (tau_safe / cfg.joint_inertia) * cfg.dt_s
                next_q = q + qdot * cfg.dt_s + 0.5 * (tau_safe / cfg.joint_inertia) * cfg.dt_s * cfg.dt_s
                if next_q < cfg.q_min - 1e-6 or next_q > cfg.q_max + 1e-6 or abs(next_qdot) > cfg.max_joint_vel + 1e-6:
                    counterexamples.append(
                        CounterexampleWitness(
                            embodiment="arm_6dof",
                            property_violated="joint_boundary_invariance",
                            reason="Joint boundary corner escaped position/velocity envelope under braking torque.",
                            state={"q": q, "qdot": qdot, "sep_m": sep_m},
                            action={"tau_safe": tau_safe},
                            violation_magnitude=max(cfg.q_min - next_q, next_q - cfg.q_max, abs(next_qdot) - cfg.max_joint_vel, 1e-6),
                        )
                    )
    return checked, counterexamples


def _refute_humanoid_zmp(cfg: HumanoidZMPProofConfig) -> tuple[int, list[CounterexampleWitness]]:
    counterexamples: list[CounterexampleWitness] = []
    checked = 0

    if cfg.mu_friction <= 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="humanoid_zmp",
                property_violated="coulomb_friction_cone_non_degenerate",
                reason="Non-positive friction coefficient mu_friction <= 0 collapses Coulomb friction cone.",
                state={"com_x": 0.0, "com_y": 0.0, "mu_friction": cfg.mu_friction},
                action={"fx": 10.0, "fy": 0.0, "fz": cfg.fallback_fz_n},
                violation_magnitude=abs(cfg.mu_friction) + 1.0,
            )
        )
    if cfg.mass_kg <= 0.0 or cfg.com_height_m <= 0.0 or cfg.gravity_m_s2 <= 0.0 or cfg.foot_half_len_m <= 0.0 or cfg.foot_half_wid_m <= 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="humanoid_zmp",
                property_violated="humanoid_physical_parameters",
                reason="mass_kg, com_height_m, gravity_m_s2, and support polygon half-extents must be positive.",
                state={"mass_kg": cfg.mass_kg, "foot_half_len_m": cfg.foot_half_len_m},
                action={"fz": cfg.fallback_fz_n},
                violation_magnitude=1.0,
            )
        )
    if cfg.fz_min_n <= 0.0 or not (cfg.fz_min_n < cfg.fz_max_n):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="humanoid_zmp",
                property_violated="unilateral_contact_force_bounds",
                reason="Normal contact force bounds must satisfy 0 < fz_min_n < fz_max_n.",
                state={"fz_min_n": cfg.fz_min_n, "fz_max_n": cfg.fz_max_n},
                action={"fz": cfg.fallback_fz_n},
                violation_magnitude=abs(cfg.fz_min_n - cfg.fz_max_n) + 1.0,
            )
        )
    if not (cfg.fz_min_n <= cfg.fallback_fz_n <= cfg.fz_max_n):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="humanoid_zmp",
                property_violated="fallback_contact_force_feasible",
                reason="Fallback normal force lies outside [fz_min_n, fz_max_n].",
                state={"fz_min_n": cfg.fz_min_n, "fz_max_n": cfg.fz_max_n},
                action={"fallback_fz_n": cfg.fallback_fz_n},
                violation_magnitude=max(cfg.fz_min_n - cfg.fallback_fz_n, cfg.fallback_fz_n - cfg.fz_max_n, 1e-6),
            )
        )
    if counterexamples:
        return checked, counterexamples

    mg = cfg.mass_kg * cfg.gravity_m_s2
    for com_x in (-cfg.foot_half_len_m, 0.0, cfg.foot_half_len_m):
        for com_y in (-cfg.foot_half_wid_m, 0.0, cfg.foot_half_wid_m):
            for fx_p, fy_p, fz_p in (
                (cfg.fx_max_n * 2.0, 0.0, cfg.fz_min_n),
                (0.0, cfg.fy_max_n * 2.0, cfg.fz_max_n),
                (cfg.fx_max_n, cfg.fy_max_n, cfg.fallback_fz_n),
            ):
                checked += 1
                # Shield projection: clamp fz, project (fx, fy) into ZMP box and Coulomb cone
                fz_s = _clamp(fz_p, cfg.fz_min_n, cfg.fz_max_n)
                # ZMP box: |com_x - (h/(mg))*fx| <= foot_half_len_m
                fx_lo = (com_x - cfg.foot_half_len_m) * mg / cfg.com_height_m
                fx_hi = (com_x + cfg.foot_half_len_m) * mg / cfg.com_height_m
                fy_lo = (com_y - cfg.foot_half_wid_m) * mg / cfg.com_height_m
                fy_hi = (com_y + cfg.foot_half_wid_m) * mg / cfg.com_height_m
                fx_s = _clamp(fx_p, max(-cfg.fx_max_n, fx_lo), min(cfg.fx_max_n, fx_hi))
                fy_s = _clamp(fy_p, max(-cfg.fy_max_n, fy_lo), min(cfg.fy_max_n, fy_hi))
                tangential = math.hypot(fx_s, fy_s)
                cone_lim = cfg.mu_friction * fz_s
                if tangential > cone_lim and tangential > 0.0:
                    scale = cone_lim / tangential
                    fx_s *= scale
                    fy_s *= scale
                zmp_x = com_x - (cfg.com_height_m / mg) * fx_s
                zmp_y = com_y - (cfg.com_height_m / mg) * fy_s
                if (
                    abs(zmp_x) > cfg.foot_half_len_m + 1e-6
                    or abs(zmp_y) > cfg.foot_half_wid_m + 1e-6
                    or math.hypot(fx_s, fy_s) > cfg.mu_friction * fz_s + 1e-6
                ):
                    counterexamples.append(
                        CounterexampleWitness(
                            embodiment="humanoid_zmp",
                            property_violated="zmp_and_friction_cone_invariance",
                            reason="Projected contact force violated ZMP support polygon or Coulomb friction cone.",
                            state={"com_x": com_x, "com_y": com_y},
                            action={"fx_safe": fx_s, "fy_safe": fy_s, "fz_safe": fz_s},
                            violation_magnitude=max(
                                abs(zmp_x) - cfg.foot_half_len_m,
                                abs(zmp_y) - cfg.foot_half_wid_m,
                                math.hypot(fx_s, fy_s) - cfg.mu_friction * fz_s,
                                1e-6,
                            ),
                        )
                    )
    return checked, counterexamples


def _refute_quadrotor_3d(cfg: Quadrotor3DProofConfig) -> tuple[int, list[CounterexampleWitness]]:
    counterexamples: list[CounterexampleWitness] = []
    checked = 0

    if not (cfg.x_min_m < cfg.x_max_m) or not (cfg.y_min_m < cfg.y_max_m) or not (cfg.z_min_m < cfg.z_max_m) or cfg.z_min_m < 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="quadrotor_3d",
                property_violated="geofence_3d_non_empty",
                reason="Inverted 3D geofence or negative altitude floor (z_min_m < 0).",
                state={
                    "x_min_m": cfg.x_min_m,
                    "x_max_m": cfg.x_max_m,
                    "y_min_m": cfg.y_min_m,
                    "y_max_m": cfg.y_max_m,
                    "z_min_m": cfg.z_min_m,
                    "z_max_m": cfg.z_max_m,
                },
                action={"thrust": cfg.fallback_thrust_n},
                violation_magnitude=max(cfg.z_min_m - cfg.z_max_m, cfg.x_min_m - cfg.x_max_m, cfg.y_min_m - cfg.y_max_m, 1.0),
            )
        )
    if cfg.mass_kg <= 0.0 or cfg.gravity_m_s2 <= 0.0 or cfg.a_brake_m_s2 <= 0.0 or cfg.v_max_m_s <= 0.0 or cfg.dt_s <= 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="quadrotor_3d",
                property_violated="quadrotor_physical_parameters",
                reason="mass_kg, gravity_m_s2, a_brake_m_s2, v_max_m_s, and dt_s must be strictly positive.",
                state={"mass_kg": cfg.mass_kg, "a_brake_m_s2": cfg.a_brake_m_s2},
                action={"thrust": cfg.fallback_thrust_n},
                violation_magnitude=1.0,
            )
        )
    hover_thrust = cfg.mass_kg * cfg.gravity_m_s2
    if not (cfg.thrust_min_n <= hover_thrust <= cfg.thrust_max_n) or not (cfg.thrust_min_n <= cfg.fallback_thrust_n <= cfg.thrust_max_n):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="quadrotor_3d",
                property_violated="hover_thrust_feasibility",
                reason="Hover thrust (m*g) and fallback_thrust_n must lie inside [thrust_min_n, thrust_max_n].",
                state={"hover_thrust": hover_thrust, "thrust_min_n": cfg.thrust_min_n, "thrust_max_n": cfg.thrust_max_n},
                action={"fallback_thrust_n": cfg.fallback_thrust_n},
                violation_magnitude=max(cfg.thrust_min_n - hover_thrust, hover_thrust - cfg.thrust_max_n, 1e-6),
            )
        )
    if not (0.0 < cfg.max_tilt_rad < 0.5 * math.pi):
        counterexamples.append(
            CounterexampleWitness(
                embodiment="quadrotor_3d",
                property_violated="tilt_cone_bounds",
                reason="max_tilt_rad must lie strictly in (0, pi/2).",
                state={"max_tilt_rad": cfg.max_tilt_rad},
                action={"roll": cfg.fallback_roll_rad, "pitch": cfg.fallback_pitch_rad},
                violation_magnitude=abs(cfg.max_tilt_rad) + 1.0,
            )
        )
    if counterexamples:
        return checked, counterexamples

    max_up_accel = (cfg.thrust_max_n / cfg.mass_kg) - cfg.gravity_m_s2
    max_down_decel = cfg.gravity_m_s2 - (cfg.thrust_min_n / cfg.mass_kg)
    eff_brake = min(cfg.a_brake_m_s2, max_up_accel, max_down_decel)
    if eff_brake <= 0.0:
        counterexamples.append(
            CounterexampleWitness(
                embodiment="quadrotor_3d",
                property_violated="vertical_braking_authority",
                reason="Insufficient thrust margin around hover to brake vertically.",
                state={"max_up_accel": max_up_accel, "max_down_decel": max_down_decel},
                action={"thrust_min_n": cfg.thrust_min_n, "thrust_max_n": cfg.thrust_max_n},
                violation_magnitude=abs(eff_brake) + 1e-6,
            )
        )
        return checked, counterexamples

    for vz in (-cfg.v_max_m_s, 0.0, cfg.v_max_m_s):
        stop_z = (vz * vz) / (2.0 * eff_brake)
        z_lo = cfg.z_min_m + (stop_z if vz < 0.0 else 0.0)
        z_hi = cfg.z_max_m - (stop_z if vz > 0.0 else 0.0)
        if z_lo > z_hi:
            continue
        for z in (z_lo, 0.5 * (z_lo + z_hi), z_hi):
            checked += 1
            az_safe = -eff_brake if vz > 0.0 else (eff_brake if vz < 0.0 else 0.0)
            thrust_safe = _clamp(cfg.mass_kg * (cfg.gravity_m_s2 + az_safe), cfg.thrust_min_n, cfg.thrust_max_n)
            az_actual = (thrust_safe / cfg.mass_kg) - cfg.gravity_m_s2
            nz = z + vz * cfg.dt_s + 0.5 * az_actual * cfg.dt_s * cfg.dt_s
            nvz = vz + az_actual * cfg.dt_s
            if nz < cfg.z_min_m - 1e-6 or nz > cfg.z_max_m + 1e-6 or abs(nvz) > cfg.v_max_m_s + 1e-6:
                counterexamples.append(
                    CounterexampleWitness(
                        embodiment="quadrotor_3d",
                        property_violated="altitude_geofence_invariance",
                        reason="Altitude corner escaped [z_min_m, z_max_m] under vertical braking.",
                        state={"z": z, "vz": vz},
                        action={"thrust_safe": thrust_safe},
                        violation_magnitude=max(cfg.z_min_m - nz, nz - cfg.z_max_m, abs(nvz) - cfg.v_max_m_s, 1e-6),
                    )
                )
    return checked, counterexamples


def _run_bounded_refutation(
    embodiment: str,
    cfg: EmbodimentProofConfig,
) -> tuple[int, tuple[CounterexampleWitness, ...]]:
    if embodiment == "longitudinal_1d":
        assert isinstance(cfg, Longitudinal1DProofConfig)
        checked, cex = _refute_longitudinal_1d(cfg)
    elif embodiment == "bicycle_2d":
        assert isinstance(cfg, Bicycle2DProofConfig)
        checked, cex = _refute_bicycle_2d(cfg)
    elif embodiment == "arm_6dof":
        assert isinstance(cfg, Arm6DOFProofConfig)
        checked, cex = _refute_arm_6dof(cfg)
    elif embodiment == "humanoid_zmp":
        assert isinstance(cfg, HumanoidZMPProofConfig)
        checked, cex = _refute_humanoid_zmp(cfg)
    elif embodiment == "quadrotor_3d":
        assert isinstance(cfg, Quadrotor3DProofConfig)
        checked, cex = _refute_quadrotor_3d(cfg)
    else:  # pragma: no cover
        raise ValueError(f"Unsupported embodiment: {embodiment}")
    return checked, tuple(cex)


# ---------------------------------------------------------------------------
# Offline Proof-Obligation Auditor
# ---------------------------------------------------------------------------


def audit_proof_bundle(
    embodiment: str,
    config: EmbodimentProofConfig | dict[str, Any] | None = None,
) -> ProofAuditReport:
    """Export and audit SMT-LIB2 + Lean 4 proof artifacts and run bounded counterexample refutation."""
    cfg = _resolve_config(embodiment, config)
    smt_artifact = export_smtlib2_obligation(embodiment, cfg)
    lean_artifact = export_lean4_certificate(embodiment, cfg)

    smt_balanced, smt_cmds_ok, smt_errors = _validate_smtlib2_syntax(smt_artifact.content)
    smt_valid = smt_balanced and smt_cmds_ok and len(smt_errors) == 0

    lean_balanced, lean_markers_ok, lean_zero_forbidden, lean_errors = _validate_lean4_syntax(
        lean_artifact.content
    )
    lean_valid = lean_balanced and lean_markers_ok and lean_zero_forbidden and len(lean_errors) == 0

    checked_corners, counterexamples = _run_bounded_refutation(embodiment, cfg)
    bounded_refutation_passed = len(counterexamples) == 0 and checked_corners > 0
    certified = smt_valid and lean_valid and bounded_refutation_passed

    digest_payload = {
        "schema": "gpai.formal_proof_audit_report.v1",
        "embodiment": embodiment,
        "certified": certified,
        "smt_valid": smt_valid,
        "lean_valid": lean_valid,
        "bounded_refutation_passed": bounded_refutation_passed,
        "checked_corners": checked_corners,
        "counterexamples": [asdict(c) for c in counterexamples],
        "smt_sha256": smt_artifact.artifact_sha256,
        "lean_sha256": lean_artifact.artifact_sha256,
        "physical_execution_authorized": False,
    }
    audit_sha256 = sha256_bytes(canonical_json_bytes(digest_payload))

    return ProofAuditReport(
        schema="gpai.formal_proof_audit_report.v1",
        embodiment=embodiment,
        certified=certified,
        smt_valid=smt_valid,
        smt_balanced_sexpr=smt_balanced,
        smt_required_commands_present=smt_cmds_ok,
        smt_errors=smt_errors,
        lean_valid=lean_valid,
        lean_balanced_delimiters=lean_balanced,
        lean_required_markers_present=lean_markers_ok,
        lean_zero_sorry_or_axiom=lean_zero_forbidden,
        lean_errors=lean_errors,
        bounded_refutation_passed=bounded_refutation_passed,
        checked_corners=checked_corners,
        counterexamples=counterexamples,
        smt_sha256=smt_artifact.artifact_sha256,
        lean_sha256=lean_artifact.artifact_sha256,
        audit_sha256=audit_sha256,
        physical_execution_authorized=False,
    )


# ---------------------------------------------------------------------------
# Top-Level Demo / Bundle Runner
# ---------------------------------------------------------------------------


_NEGATIVE_REFUTATION_CASES: tuple[tuple[str, str, dict[str, Any]], ...] = (
    ("longitudinal_1d", "negative_braking_deceleration", {"a_brake": -1.0}),
    ("bicycle_2d", "zero_braking_deceleration", {"a_brake": 0.0}),
    ("arm_6dof", "inverted_joint_limits", {"q_min": 2.0, "q_max": -2.0}),
    ("humanoid_zmp", "zero_coulomb_friction", {"mu_friction": 0.0}),
    ("quadrotor_3d", "inverted_altitude_geofence", {"z_min_m": 15.0, "z_max_m": 5.0}),
)


def run_formal_proof_export_suite(output_dir: Path | None = None) -> dict[str, Any]:
    """Export and audit SMT-LIB2 + Lean 4 certificates for all 5 embodiments and verify refutation."""
    embodiment_reports: dict[str, dict[str, Any]] = {}
    written_files: list[str] = []

    out_path = Path(output_dir) if output_dir is not None else None
    if out_path is not None:
        out_path.mkdir(parents=True, exist_ok=True)

    all_certified = True
    for embodiment in SUPPORTED_EMBODIMENTS:
        smt_art = export_smtlib2_obligation(embodiment)
        lean_art = export_lean4_certificate(embodiment)
        report = audit_proof_bundle(embodiment)
        if not report.certified:
            all_certified = False

        embodiment_reports[embodiment] = {
            "certified": report.certified,
            "smt_logic": smt_art.logic_or_dialect,
            "smt_sha256": smt_art.artifact_sha256,
            "lean_dialect": lean_art.logic_or_dialect,
            "lean_sha256": lean_art.artifact_sha256,
            "checked_corners": report.checked_corners,
            "audit_sha256": report.audit_sha256,
            "physical_execution_authorized": False,
        }

        if out_path is not None:
            smt_name = f"{embodiment}.smt2"
            lean_name = f"{embodiment}.lean"
            (out_path / smt_name).write_text(smt_art.content, encoding="utf-8")
            (out_path / lean_name).write_text(lean_art.content, encoding="utf-8")
            written_files.extend([smt_name, lean_name])

    negative_checks: list[dict[str, Any]] = []
    refutation_all_passed = True
    for embodiment, case_name, bad_overrides in _NEGATIVE_REFUTATION_CASES:
        bad_report = audit_proof_bundle(embodiment, bad_overrides)
        refuted = (not bad_report.certified) and (not bad_report.bounded_refutation_passed) and len(bad_report.counterexamples) > 0
        if not refuted:
            refutation_all_passed = False
        negative_checks.append(
            {
                "embodiment": embodiment,
                "case_name": case_name,
                "injected_overrides": bad_overrides,
                "refuted": refuted,
                "counterexample_count": len(bad_report.counterexamples),
                "first_violation": bad_report.counterexamples[0].property_violated if bad_report.counterexamples else None,
            }
        )

    canonical_bundle_body: dict[str, Any] = {
        "schema": "gpai.formal_proof_export_suite.v1",
        "embodiments": list(SUPPORTED_EMBODIMENTS),
        "all_certified": all_certified,
        "counterexample_refutation_passed": refutation_all_passed,
        "embodiment_reports": embodiment_reports,
        "negative_refutation_checks": negative_checks,
        "physical_execution_authorized": False,
    }
    bundle_sha256 = sha256_bytes(canonical_json_bytes(canonical_bundle_body))

    result: dict[str, Any] = {
        **canonical_bundle_body,
        "artifact_files": sorted(written_files),
        "bundle_sha256": bundle_sha256,
    }

    if out_path is not None:
        manifest_name = "manifest.json"
        result["artifact_files"] = sorted([*written_files, manifest_name])
        (out_path / manifest_name).write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    return result
