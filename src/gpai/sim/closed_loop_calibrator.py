"""Closed-Loop Sim-to-Real Auto-Calibrator & Safe Envelope Tightener (GPAI v95.0.0 — WS3).

Pure Python 3.12 stdlib implementation (zero third-party runtime dependencies).

Provides:
1. Data models:
   - ``PhysicsParams``: ``(mass_kg, friction_coeff, actuator_lag_ms)``
   - ``SafetyEnvelopeBounds``: ``(max_vel_mps, max_torque_nm, min_clearance_m)``
   - ``CalibrationProposal``: full system-ID, conformal, and safety-envelope audit record
2. ``ClosedLoopSimCalibrator``:
   - Pure-stdlib bounded coordinate-descent system identification fitting
     ``(mass_kg, friction_coeff, actuator_lag_ms)`` against real-world trajectory
     observations to minimize RMSE within physical bounds.
   - Finite-sample split-conformal residual quantile ``q_alpha`` (default ``alpha=0.05``)
     computed on held-out calibration residuals.
   - Monotonic Safety-Envelope Invariant: auto-calibration may ONLY tighten or
     preserve safety bounds (``max_vel_mps <=``, ``max_torque_nm <=``,
     ``min_clearance_m >=``). Any loosening attempt without 2 distinct verified
     operator HMAC signatures AND conformal coverage verification is fail-closed
     rejected with ``ENVELOPE_LOOSENING_BLOCKED``.
   - Fail-closed rejection on non-finite telemetry or insufficient calibration
     samples (``< 10``).
   - HMAC-SHA256 signed OIF-v2 Calibration Proof Bundle export and offline
     verification (``export_calibration_oif_v2_bundle``,
     ``verify_calibration_oif_v2_bundle``).
3. Deterministic 5-scenario benchmark suite (``run_v95_closed_loop_calibrator_suite``).

Safety Invariant:
Every calibration proposal, proof bundle, and suite output strictly enforces
``physical_execution_authorized: False``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import json
import math
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = "gpai.v95.closed_loop_calibrator.v1"
PROPOSAL_SCHEMA = "gpai.v95.calibration_proposal.v1"
OIF_V2_CALIBRATION_BUNDLE_SCHEMA = "gpai.oif_v2.closed_loop_calibration_bundle.v1"

SIM_GENESIS = "genesis"
SIM_MUJOCO_MENAGERIE = "mujoco_menagerie"
SIM_ISAAC_LAB = "isaac_lab"

SUPPORTED_SIM_BACKENDS: tuple[str, ...] = (
    SIM_GENESIS,
    SIM_MUJOCO_MENAGERIE,
    SIM_ISAAC_LAB,
)

_SIM_BACKEND_ALIASES: dict[str, str] = {
    "genesis": SIM_GENESIS,
    "mujoco_menagerie": SIM_MUJOCO_MENAGERIE,
    "mujoco menagerie": SIM_MUJOCO_MENAGERIE,
    "mujoco-menagerie": SIM_MUJOCO_MENAGERIE,
    "isaac_lab": SIM_ISAAC_LAB,
    "isaac lab": SIM_ISAAC_LAB,
    "isaac-lab": SIM_ISAAC_LAB,
}

GRAVITY_MPS2 = 9.81
MIN_CALIBRATION_SAMPLES = 10

REASON_ENVELOPE_LOOSENING_BLOCKED = "ENVELOPE_LOOSENING_BLOCKED"
REASON_DUPLICATE_OPERATOR_SIGNER = "DUPLICATE_OPERATOR_SIGNER"
REASON_INSUFFICIENT_OPERATOR_SIGNATURES = "INSUFFICIENT_OPERATOR_SIGNATURES"
REASON_INVALID_OPERATOR_SIGNATURE = "INVALID_OPERATOR_SIGNATURE"
REASON_CONFORMAL_COVERAGE_NOT_VERIFIED = "CONFORMAL_COVERAGE_NOT_VERIFIED"
REASON_NON_FINITE_TELEMETRY = "NON_FINITE_TELEMETRY"
REASON_INSUFFICIENT_CALIBRATION_SAMPLES = "INSUFFICIENT_CALIBRATION_SAMPLES"
REASON_INVALID_SIM_BACKEND = "INVALID_SIM_BACKEND"
REASON_INVALID_PHYSICS_PARAMS = "INVALID_PHYSICS_PARAMS"
REASON_INVALID_ENVELOPE_BOUNDS = "INVALID_ENVELOPE_BOUNDS"

DEFAULT_BUNDLE_SIGNING_KEY = b"gpai-v95-closed-loop-calibrator-oif-v2-signing-key"
DEFAULT_BUNDLE_KEY_ID = "gpai-v95-calibrator-hmac-sha256-v1"
DEFAULT_OPERATOR_SIGNING_KEY = b"gpai-v95-dual-operator-approval-hmac-key"
DEFAULT_OPERATOR_KEY_ID = "gpai-v95-operator-hmac-sha256-v1"


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def _normalize_key(signing_key: bytes | str) -> bytes:
    if isinstance(signing_key, str):
        key_bytes = signing_key.encode("utf-8")
    elif isinstance(signing_key, (bytes, bytearray)):
        key_bytes = bytes(signing_key)
    else:
        raise TypeError("signing_key must be bytes or str")
    if not key_bytes:
        raise ValueError("signing_key must be non-empty")
    return key_bytes


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic canonical JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_sim_backend(sim_backend: str) -> str:
    """Normalize simulator backend identifiers to canonical snake_case names."""
    if not isinstance(sim_backend, str):
        raise ValueError("sim_backend must be a string")
    normalized = _SIM_BACKEND_ALIASES.get(sim_backend.strip().lower())
    if normalized is None:
        raise ValueError(
            f"Unsupported sim_backend {sim_backend!r}; expected one of {SUPPORTED_SIM_BACKENDS}"
        )
    return normalized


# ---------------------------------------------------------------------------
# 1. Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PhysicsParams:
    """Lumped rigid-body & actuator physics parameters for sim-to-real calibration."""

    mass_kg: float
    friction_coeff: float
    actuator_lag_ms: float

    def is_finite(self) -> bool:
        return (
            _is_finite_number(self.mass_kg)
            and _is_finite_number(self.friction_coeff)
            and _is_finite_number(self.actuator_lag_ms)
        )

    def to_dict(self) -> dict[str, float]:
        return {
            "mass_kg": float(self.mass_kg),
            "friction_coeff": float(self.friction_coeff),
            "actuator_lag_ms": float(self.actuator_lag_ms),
        }


@dataclass(frozen=True)
class PhysicsParamBounds:
    """Physical admissibility bounds for bounded coordinate-descent system ID."""

    mass_kg: tuple[float, float] = (0.1, 150.0)
    friction_coeff: tuple[float, float] = (0.01, 2.5)
    actuator_lag_ms: tuple[float, float] = (0.0, 250.0)

    def clamp(self, params: PhysicsParams) -> PhysicsParams:
        return PhysicsParams(
            mass_kg=min(max(float(params.mass_kg), self.mass_kg[0]), self.mass_kg[1]),
            friction_coeff=min(
                max(float(params.friction_coeff), self.friction_coeff[0]),
                self.friction_coeff[1],
            ),
            actuator_lag_ms=min(
                max(float(params.actuator_lag_ms), self.actuator_lag_ms[0]),
                self.actuator_lag_ms[1],
            ),
        )


@dataclass(frozen=True)
class SafetyEnvelopeBounds:
    """Operational safety envelope limits for a robot embodiment."""

    max_vel_mps: float
    max_torque_nm: float
    min_clearance_m: float

    def is_valid(self) -> bool:
        return (
            _is_finite_number(self.max_vel_mps)
            and _is_finite_number(self.max_torque_nm)
            and _is_finite_number(self.min_clearance_m)
            and float(self.max_vel_mps) > 0.0
            and float(self.max_torque_nm) > 0.0
            and float(self.min_clearance_m) >= 0.0
        )

    def to_dict(self) -> dict[str, float]:
        return {
            "max_vel_mps": float(self.max_vel_mps),
            "max_torque_nm": float(self.max_torque_nm),
            "min_clearance_m": float(self.min_clearance_m),
        }


@dataclass(frozen=True)
class TrajectorySample:
    """Single real-world trajectory observation used for system ID and conformal calibration.

    Forward model:
        y_hat = mass_kg * commanded_accel_mps2
                + friction_coeff * (mass_kg * g * tanh(velocity_mps / 0.1) + velocity_mps)
                - (actuator_lag_ms / 1000.0) * command_slew_rate
    """

    commanded_accel_mps2: float
    velocity_mps: float
    command_slew_rate: float
    observed_force_n: float

    def is_finite(self) -> bool:
        return (
            _is_finite_number(self.commanded_accel_mps2)
            and _is_finite_number(self.velocity_mps)
            and _is_finite_number(self.command_slew_rate)
            and _is_finite_number(self.observed_force_n)
        )


@dataclass(frozen=True)
class OperatorSignature:
    """Cryptographic HMAC-SHA256 operator approval for safety-envelope loosening."""

    operator_id: str
    hmac_sha256: str
    key_id: str = DEFAULT_OPERATOR_KEY_ID

    def to_dict(self) -> dict[str, str]:
        return {
            "operator_id": self.operator_id,
            "hmac_sha256": self.hmac_sha256,
            "key_id": self.key_id,
        }


@dataclass
class CalibrationProposal:
    """Auditable closed-loop calibration & safety-envelope proposal."""

    proposal_id: str
    embodiment: str
    sim_backend: str
    old_params: PhysicsParams
    identified_params: PhysicsParams
    pre_calibration_rmse: float
    post_calibration_rmse: float
    conformal_q_alpha: float
    old_envelope: SafetyEnvelopeBounds
    proposed_envelope: SafetyEnvelopeBounds
    monotonic_tightening_verified: bool
    dual_operator_approved: bool
    approved: bool
    rejection_reasons: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": PROPOSAL_SCHEMA,
            "proposal_id": self.proposal_id,
            "embodiment": self.embodiment,
            "sim_backend": self.sim_backend,
            "old_params": self.old_params.to_dict(),
            "identified_params": self.identified_params.to_dict(),
            "pre_calibration_rmse": float(self.pre_calibration_rmse),
            "post_calibration_rmse": float(self.post_calibration_rmse),
            "conformal_q_alpha": float(self.conformal_q_alpha),
            "old_envelope": self.old_envelope.to_dict(),
            "proposed_envelope": self.proposed_envelope.to_dict(),
            "monotonic_tightening_verified": bool(self.monotonic_tightening_verified),
            "dual_operator_approved": bool(self.dual_operator_approved),
            "approved": bool(self.approved),
            "rejection_reasons": list(self.rejection_reasons),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class OIFv2CalibrationProofBundle:
    """HMAC-SHA256 signed OIF-v2 Calibration Proof Bundle."""

    schema_version: str
    bundle_id: str
    proposal_id: str
    embodiment: str
    sim_backend: str
    approved: bool
    monotonic_tightening_verified: bool
    dual_operator_approved: bool
    physical_execution_authorized: bool
    proposal: dict[str, Any]
    key_id: str
    payload_sha256: str
    hmac_sha256: str

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# 2. Physics Forward Model, System ID & Split-Conformal Primitives
# ---------------------------------------------------------------------------


def predict_force(sample: TrajectorySample, params: PhysicsParams) -> float:
    """Deterministic lumped-parameter forward dynamics prediction."""
    coulomb_term = GRAVITY_MPS2 * math.tanh(float(sample.velocity_mps) / 0.1)
    viscous_term = float(sample.velocity_mps)
    lag_s = float(params.actuator_lag_ms) / 1000.0
    return (
        float(params.mass_kg) * float(sample.commanded_accel_mps2)
        + float(params.friction_coeff) * (float(params.mass_kg) * coulomb_term + viscous_term)
        - lag_s * float(sample.command_slew_rate)
    )


def compute_residuals(
    samples: Sequence[TrajectorySample],
    params: PhysicsParams,
) -> list[float]:
    """Compute signed residuals (observed - predicted) for a trajectory."""
    return [float(s.observed_force_n) - predict_force(s, params) for s in samples]


def compute_rmse(
    samples: Sequence[TrajectorySample],
    params: PhysicsParams,
) -> float:
    """Compute Root Mean Square Error of predictions against observed forces."""
    if not samples:
        raise ValueError("samples must be non-empty")
    sq_err = 0.0
    for s in samples:
        err = float(s.observed_force_n) - predict_force(s, params)
        sq_err += err * err
    return math.sqrt(sq_err / len(samples))


def bounded_coordinate_descent_sysid(
    samples: Sequence[TrajectorySample],
    initial_params: PhysicsParams,
    bounds: PhysicsParamBounds | None = None,
    max_iters: int = 400,
    tol: float = 1e-10,
) -> PhysicsParams:
    """Pure-stdlib bounded alternating coordinate-descent system identification.

    Minimizes sum of squared residuals over ``(mass_kg, friction_coeff, actuator_lag_ms)``
    subject to ``bounds``. Because the forward model is linear in each parameter
    individually when the other two are held fixed, each coordinate step computes
    the exact 1D least-squares minimizer and clamps it to its physical interval,
    guaranteeing monotonic non-increasing RMSE at every iteration.
    """
    if not samples:
        raise ValueError("samples must be non-empty")
    if not all(s.is_finite() for s in samples):
        raise ValueError("All trajectory samples must contain finite values")

    b = bounds or PhysicsParamBounds()
    cur = b.clamp(initial_params)
    mass = cur.mass_kg
    fric = cur.friction_coeff
    lag_ms = cur.actuator_lag_ms

    # Precompute sample features for fast deterministic iterations
    a_list = [float(s.commanded_accel_mps2) for s in samples]
    v_list = [float(s.velocity_mps) for s in samples]
    coulomb_list = [GRAVITY_MPS2 * math.tanh(v / 0.1) for v in v_list]
    slew_list = [float(s.command_slew_rate) for s in samples]
    y_list = [float(s.observed_force_n) for s in samples]
    n = len(samples)

    for _ in range(max_iters):
        prev_mass, prev_fric, prev_lag = mass, fric, lag_ms

        # Coordinate 1: mass_kg
        num = 0.0
        den = 0.0
        lag_s = lag_ms / 1000.0
        for i in range(n):
            phi_m = a_list[i] + fric * coulomb_list[i]
            rem = y_list[i] - fric * v_list[i] + lag_s * slew_list[i]
            num += phi_m * rem
            den += phi_m * phi_m
        if den > 1e-15:
            mass = min(max(num / den, b.mass_kg[0]), b.mass_kg[1])

        # Coordinate 2: friction_coeff
        num = 0.0
        den = 0.0
        for i in range(n):
            phi_f = mass * coulomb_list[i] + v_list[i]
            rem = y_list[i] - mass * a_list[i] + lag_s * slew_list[i]
            num += phi_f * rem
            den += phi_f * phi_f
        if den > 1e-15:
            fric = min(max(num / den, b.friction_coeff[0]), b.friction_coeff[1])

        # Coordinate 3: actuator_lag_ms
        num = 0.0
        den = 0.0
        for i in range(n):
            phi_l = -slew_list[i] / 1000.0
            rem = y_list[i] - mass * a_list[i] - fric * (mass * coulomb_list[i] + v_list[i])
            num += phi_l * rem
            den += phi_l * phi_l
        if den > 1e-15:
            lag_ms = min(max(num / den, b.actuator_lag_ms[0]), b.actuator_lag_ms[1])

        if (
            abs(mass - prev_mass) < tol
            and abs(fric - prev_fric) < tol
            and abs(lag_ms - prev_lag) < tol
        ):
            break

    return PhysicsParams(
        mass_kg=round(mass, 9),
        friction_coeff=round(fric, 9),
        actuator_lag_ms=round(lag_ms, 9),
    )


def split_conformal_quantile(
    residuals: Sequence[float],
    alpha: float = 0.05,
    min_samples: int = MIN_CALIBRATION_SAMPLES,
) -> float:
    """Compute finite-sample split-conformal quantile q_alpha on held-out residuals.

    Uses nonconformity scores s_i = |r_i| and returns the order statistic at
    rank k = ceil((n + 1) * (1 - alpha)), clamped to [1, n].
    """
    if not _is_finite_number(alpha) or not (0.0 < float(alpha) < 1.0):
        raise ValueError("alpha must be finite and strictly between 0 and 1")
    if len(residuals) < min_samples:
        raise ValueError(
            f"Insufficient calibration samples: got {len(residuals)}, need at least {min_samples}"
        )
    if not all(_is_finite_number(r) for r in residuals):
        raise ValueError("Calibration residuals must contain only finite numbers")

    scores = sorted(abs(float(r)) for r in residuals)
    n = len(scores)
    rank = math.ceil((n + 1) * (1.0 - float(alpha)))
    idx = min(max(rank, 1), n) - 1
    return round(scores[idx], 9)


# ---------------------------------------------------------------------------
# 3. Monotonic Safety Envelope & Dual-Operator Authorization
# ---------------------------------------------------------------------------


def is_monotonic_tightening(
    old_envelope: SafetyEnvelopeBounds,
    proposed_envelope: SafetyEnvelopeBounds,
) -> bool:
    """Return True iff proposed_envelope tightens or preserves every safety bound."""
    return (
        float(proposed_envelope.max_vel_mps) <= float(old_envelope.max_vel_mps)
        and float(proposed_envelope.max_torque_nm) <= float(old_envelope.max_torque_nm)
        and float(proposed_envelope.min_clearance_m) >= float(old_envelope.min_clearance_m)
    )


def compute_tightened_envelope(
    old_envelope: SafetyEnvelopeBounds,
    old_params: PhysicsParams,
    identified_params: PhysicsParams,
    conformal_q_alpha: float,
) -> SafetyEnvelopeBounds:
    """Compute a strictly monotonic (tightened or preserved) safety envelope.

    Tightens velocity and torque limits and expands minimum clearance based on:
    - split-conformal residual quantile ``conformal_q_alpha``
    - identified mass increase, friction shift, and actuator lag increase
    """
    mass_increase_ratio = max(
        0.0,
        (identified_params.mass_kg - old_params.mass_kg) / max(old_params.mass_kg, 0.1),
    )
    friction_shift_ratio = abs(
        identified_params.friction_coeff - old_params.friction_coeff
    ) / max(old_params.friction_coeff, 0.05)
    lag_increase_s = max(
        0.0,
        (identified_params.actuator_lag_ms - old_params.actuator_lag_ms) / 1000.0,
    )
    residual_ratio = min(0.25, max(0.0, conformal_q_alpha / 20.0))

    vel_derate = min(
        0.55,
        0.20 * mass_increase_ratio
        + 0.10 * friction_shift_ratio
        + 2.5 * lag_increase_s
        + 0.50 * residual_ratio,
    )
    torque_derate = min(
        0.50,
        0.15 * mass_increase_ratio
        + 0.12 * friction_shift_ratio
        + 1.5 * lag_increase_s
        + 0.40 * residual_ratio,
    )
    clearance_buffer_m = (
        old_envelope.max_vel_mps * lag_increase_s
        + 0.05 * mass_increase_ratio * old_envelope.min_clearance_m
        + 0.02 * residual_ratio
    )

    new_vel = round(min(old_envelope.max_vel_mps, old_envelope.max_vel_mps * (1.0 - vel_derate)), 6)
    new_torque = round(
        min(old_envelope.max_torque_nm, old_envelope.max_torque_nm * (1.0 - torque_derate)), 6
    )
    new_clearance = round(
        max(old_envelope.min_clearance_m, old_envelope.min_clearance_m + clearance_buffer_m), 6
    )

    return SafetyEnvelopeBounds(
        max_vel_mps=max(1e-4, new_vel),
        max_torque_nm=max(1e-4, new_torque),
        min_clearance_m=new_clearance,
    )


def _operator_approval_payload(
    operator_id: str,
    proposal_id: str,
    embodiment: str,
    sim_backend: str,
    old_envelope: SafetyEnvelopeBounds,
    proposed_envelope: SafetyEnvelopeBounds,
) -> bytes:
    return _canonical_json_bytes(
        {
            "operator_id": operator_id,
            "proposal_id": proposal_id,
            "embodiment": embodiment,
            "sim_backend": sim_backend,
            "old_envelope": old_envelope.to_dict(),
            "proposed_envelope": proposed_envelope.to_dict(),
            "physical_execution_authorized": False,
        }
    )


def sign_operator_approval(
    operator_id: str,
    proposal_id: str,
    embodiment: str,
    sim_backend: str,
    old_envelope: SafetyEnvelopeBounds,
    proposed_envelope: SafetyEnvelopeBounds,
    signing_key: bytes | str = DEFAULT_OPERATOR_SIGNING_KEY,
    key_id: str = DEFAULT_OPERATOR_KEY_ID,
) -> OperatorSignature:
    """Create an HMAC-SHA256 operator approval signature for an envelope change."""
    clean_op = operator_id.strip()
    if not clean_op:
        raise ValueError("operator_id must be non-empty")
    canonical_backend = normalize_sim_backend(sim_backend)
    key_bytes = _normalize_key(signing_key)
    payload = _operator_approval_payload(
        operator_id=clean_op,
        proposal_id=proposal_id,
        embodiment=embodiment,
        sim_backend=canonical_backend,
        old_envelope=old_envelope,
        proposed_envelope=proposed_envelope,
    )
    sig = hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
    return OperatorSignature(operator_id=clean_op, hmac_sha256=sig, key_id=key_id)


# ---------------------------------------------------------------------------
# 4. OIF-v2 Calibration Proof Bundle Export & Verification
# ---------------------------------------------------------------------------


def _unsigned_calibration_bundle_payload(bundle_dict: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": bundle_dict["schema_version"],
        "bundle_id": bundle_dict["bundle_id"],
        "proposal_id": bundle_dict["proposal_id"],
        "embodiment": bundle_dict["embodiment"],
        "sim_backend": bundle_dict["sim_backend"],
        "approved": bundle_dict["approved"],
        "monotonic_tightening_verified": bundle_dict["monotonic_tightening_verified"],
        "dual_operator_approved": bundle_dict["dual_operator_approved"],
        "physical_execution_authorized": bundle_dict["physical_execution_authorized"],
        "proposal": bundle_dict["proposal"],
        "key_id": bundle_dict["key_id"],
    }


def export_calibration_oif_v2_bundle(
    proposal: CalibrationProposal,
    signing_key: bytes | str = DEFAULT_BUNDLE_SIGNING_KEY,
    key_id: str = DEFAULT_BUNDLE_KEY_ID,
) -> OIFv2CalibrationProofBundle:
    """Export an HMAC-SHA256 signed OIF-v2 Calibration Proof Bundle."""
    key_bytes = _normalize_key(signing_key)
    proposal_dict = proposal.to_dict()
    proposal_hash = _sha256_hex(_canonical_json_bytes(proposal_dict))
    bundle_id = f"oifv2-cal-{proposal.proposal_id}-{proposal_hash[:12]}"

    unsigned_payload = {
        "schema_version": OIF_V2_CALIBRATION_BUNDLE_SCHEMA,
        "bundle_id": bundle_id,
        "proposal_id": proposal.proposal_id,
        "embodiment": proposal.embodiment,
        "sim_backend": proposal.sim_backend,
        "approved": bool(proposal.approved),
        "monotonic_tightening_verified": bool(proposal.monotonic_tightening_verified),
        "dual_operator_approved": bool(proposal.dual_operator_approved),
        "physical_execution_authorized": False,
        "proposal": proposal_dict,
        "key_id": key_id,
    }
    canonical = _canonical_json_bytes(unsigned_payload)
    payload_sha256 = _sha256_hex(canonical)
    sig = hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()

    return OIFv2CalibrationProofBundle(
        schema_version=OIF_V2_CALIBRATION_BUNDLE_SCHEMA,
        bundle_id=bundle_id,
        proposal_id=proposal.proposal_id,
        embodiment=proposal.embodiment,
        sim_backend=proposal.sim_backend,
        approved=bool(proposal.approved),
        monotonic_tightening_verified=bool(proposal.monotonic_tightening_verified),
        dual_operator_approved=bool(proposal.dual_operator_approved),
        physical_execution_authorized=False,
        proposal=proposal_dict,
        key_id=key_id,
        payload_sha256=payload_sha256,
        hmac_sha256=sig,
    )


def verify_calibration_oif_v2_bundle(
    bundle: OIFv2CalibrationProofBundle | Mapping[str, Any],
    signing_key: bytes | str = DEFAULT_BUNDLE_SIGNING_KEY,
) -> bool:
    """Verify integrity, HMAC-SHA256 signature, and fail-closed invariants of a calibration bundle."""
    try:
        key_bytes = _normalize_key(signing_key)
        bundle_dict = (
            bundle.to_dict() if isinstance(bundle, OIFv2CalibrationProofBundle) else dict(bundle)
        )

        if bundle_dict.get("schema_version") != OIF_V2_CALIBRATION_BUNDLE_SCHEMA:
            return False

        # Strict physical execution invariant check across top-level and nested proposal
        if bundle_dict.get("physical_execution_authorized") is not False:
            return False
        proposal_dict = bundle_dict.get("proposal")
        if not isinstance(proposal_dict, Mapping):
            return False
        if proposal_dict.get("physical_execution_authorized") is not False:
            return False

        unsigned = _unsigned_calibration_bundle_payload(bundle_dict)
        canonical = _canonical_json_bytes(unsigned)
        expected_sha256 = _sha256_hex(canonical)
        expected_hmac = hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()

        observed_sha256 = str(bundle_dict.get("payload_sha256", ""))
        observed_hmac = str(bundle_dict.get("hmac_sha256", ""))

        return hmac.compare_digest(expected_sha256, observed_sha256) and hmac.compare_digest(
            expected_hmac, observed_hmac
        )
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 5. ClosedLoopSimCalibrator
# ---------------------------------------------------------------------------


class ClosedLoopSimCalibrator:
    """Closed-loop sim-to-real auto-calibrator & monotonic safety-envelope tightener."""

    def __init__(
        self,
        *,
        param_bounds: PhysicsParamBounds | None = None,
        conformal_alpha: float = 0.05,
        min_calibration_samples: int = MIN_CALIBRATION_SAMPLES,
        max_q_alpha_for_loosening: float = 0.75,
        bundle_signing_key: bytes | str = DEFAULT_BUNDLE_SIGNING_KEY,
        bundle_key_id: str = DEFAULT_BUNDLE_KEY_ID,
        operator_signing_key: bytes | str = DEFAULT_OPERATOR_SIGNING_KEY,
        operator_keys: Mapping[str, bytes | str] | None = None,
    ) -> None:
        self.param_bounds = param_bounds or PhysicsParamBounds()
        self.conformal_alpha = float(conformal_alpha)
        self.min_calibration_samples = int(min_calibration_samples)
        self.max_q_alpha_for_loosening = float(max_q_alpha_for_loosening)
        self._bundle_signing_key = _normalize_key(bundle_signing_key)
        self._bundle_key_id = bundle_key_id
        self._operator_signing_key = _normalize_key(operator_signing_key)
        self._operator_keys: dict[str, bytes] = {
            op_id: _normalize_key(k) for op_id, k in (operator_keys or {}).items()
        }

    def _verify_dual_operator_signatures(
        self,
        *,
        signatures: Sequence[OperatorSignature] | None,
        proposal_id: str,
        embodiment: str,
        sim_backend: str,
        old_envelope: SafetyEnvelopeBounds,
        proposed_envelope: SafetyEnvelopeBounds,
    ) -> tuple[bool, list[str]]:
        if not signatures:
            return False, [REASON_INSUFFICIENT_OPERATOR_SIGNATURES]

        seen_operators: set[str] = set()
        duplicate_detected = False
        valid_operators: set[str] = set()
        invalid_sig_detected = False

        for sig in signatures:
            if not isinstance(sig, OperatorSignature):
                invalid_sig_detected = True
                continue
            op_id = sig.operator_id.strip()
            if not op_id:
                invalid_sig_detected = True
                continue
            if op_id in seen_operators:
                duplicate_detected = True
                continue
            seen_operators.add(op_id)

            op_key = self._operator_keys.get(op_id, self._operator_signing_key)
            payload = _operator_approval_payload(
                operator_id=op_id,
                proposal_id=proposal_id,
                embodiment=embodiment,
                sim_backend=sim_backend,
                old_envelope=old_envelope,
                proposed_envelope=proposed_envelope,
            )
            expected = hmac.new(op_key, payload, hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, str(sig.hmac_sha256)):
                valid_operators.add(op_id)
            else:
                invalid_sig_detected = True

        reasons: list[str] = []
        if duplicate_detected:
            reasons.append(REASON_DUPLICATE_OPERATOR_SIGNER)
        if invalid_sig_detected:
            reasons.append(REASON_INVALID_OPERATOR_SIGNATURE)
        if len(valid_operators) < 2:
            if not reasons:
                reasons.append(REASON_INSUFFICIENT_OPERATOR_SIGNATURES)
            return False, reasons
        return True, []

    def calibrate(
        self,
        *,
        proposal_id: str,
        embodiment: str,
        sim_backend: str,
        old_params: PhysicsParams,
        old_envelope: SafetyEnvelopeBounds,
        trajectory_samples: Sequence[TrajectorySample],
        calibration_samples: Sequence[TrajectorySample] | None = None,
        requested_envelope: SafetyEnvelopeBounds | None = None,
        dual_operator_signatures: Sequence[OperatorSignature] | None = None,
    ) -> CalibrationProposal:
        """Run closed-loop system ID, conformal calibration, and safety-envelope governance."""
        rejection_reasons: list[str] = []

        # Validate sim backend
        try:
            canonical_backend = normalize_sim_backend(sim_backend)
        except ValueError:
            canonical_backend = str(sim_backend)
            rejection_reasons.append(REASON_INVALID_SIM_BACKEND)

        # Validate params and envelope
        if not old_params.is_finite():
            rejection_reasons.append(REASON_INVALID_PHYSICS_PARAMS)
        if not old_envelope.is_valid():
            rejection_reasons.append(REASON_INVALID_ENVELOPE_BOUNDS)
        if requested_envelope is not None and not requested_envelope.is_valid():
            rejection_reasons.append(REASON_INVALID_ENVELOPE_BOUNDS)

        # Split trajectory if explicit held-out calibration_samples not provided
        if calibration_samples is None:
            all_samples = list(trajectory_samples)
            split_idx = len(all_samples) // 2
            id_samples = all_samples[:split_idx]
            cal_samples = all_samples[split_idx:]
        else:
            id_samples = list(trajectory_samples)
            cal_samples = list(calibration_samples)

        # Fail-closed check: non-finite telemetry
        all_finite = all(s.is_finite() for s in id_samples) and all(
            s.is_finite() for s in cal_samples
        )
        if not all_finite:
            rejection_reasons.append(REASON_NON_FINITE_TELEMETRY)

        # Fail-closed check: insufficient calibration samples (< 10) or empty ID split
        if len(cal_samples) < self.min_calibration_samples or len(id_samples) < 3:
            rejection_reasons.append(REASON_INSUFFICIENT_CALIBRATION_SAMPLES)

        if rejection_reasons:
            fallback_envelope = requested_envelope if (
                requested_envelope is not None and requested_envelope.is_valid()
            ) else old_envelope
            monotonic_ok = (
                is_monotonic_tightening(old_envelope, fallback_envelope)
                if old_envelope.is_valid() and fallback_envelope.is_valid()
                else False
            )
            return CalibrationProposal(
                proposal_id=proposal_id,
                embodiment=embodiment,
                sim_backend=canonical_backend,
                old_params=old_params,
                identified_params=old_params,
                pre_calibration_rmse=0.0,
                post_calibration_rmse=0.0,
                conformal_q_alpha=0.0,
                old_envelope=old_envelope,
                proposed_envelope=fallback_envelope,
                monotonic_tightening_verified=monotonic_ok,
                dual_operator_approved=False,
                approved=False,
                rejection_reasons=rejection_reasons,
                physical_execution_authorized=False,
            )

        # 1. Pre-calibration RMSE on held-out calibration split
        pre_rmse = round(compute_rmse(cal_samples, old_params), 9)

        # 2. Pure-stdlib bounded coordinate-descent system identification on ID split
        identified_params = bounded_coordinate_descent_sysid(
            id_samples,
            old_params,
            bounds=self.param_bounds,
        )

        # 3. Post-calibration residuals and split-conformal quantile q_alpha on held-out split
        post_residuals = compute_residuals(cal_samples, identified_params)
        if not all(_is_finite_number(r) for r in post_residuals):
            return CalibrationProposal(
                proposal_id=proposal_id,
                embodiment=embodiment,
                sim_backend=canonical_backend,
                old_params=old_params,
                identified_params=old_params,
                pre_calibration_rmse=pre_rmse,
                post_calibration_rmse=pre_rmse,
                conformal_q_alpha=0.0,
                old_envelope=old_envelope,
                proposed_envelope=old_envelope,
                monotonic_tightening_verified=True,
                dual_operator_approved=False,
                approved=False,
                rejection_reasons=[REASON_NON_FINITE_TELEMETRY],
                physical_execution_authorized=False,
            )

        post_rmse = round(compute_rmse(cal_samples, identified_params), 9)
        q_alpha = split_conformal_quantile(
            post_residuals,
            alpha=self.conformal_alpha,
            min_samples=self.min_calibration_samples,
        )

        # 4. Determine proposed envelope and enforce Monotonic Safety-Envelope Invariant
        proposed_envelope = (
            requested_envelope
            if requested_envelope is not None
            else compute_tightened_envelope(
                old_envelope=old_envelope,
                old_params=old_params,
                identified_params=identified_params,
                conformal_q_alpha=q_alpha,
            )
        )

        monotonic_ok = is_monotonic_tightening(old_envelope, proposed_envelope)

        if monotonic_ok:
            return CalibrationProposal(
                proposal_id=proposal_id,
                embodiment=embodiment,
                sim_backend=canonical_backend,
                old_params=old_params,
                identified_params=identified_params,
                pre_calibration_rmse=pre_rmse,
                post_calibration_rmse=post_rmse,
                conformal_q_alpha=q_alpha,
                old_envelope=old_envelope,
                proposed_envelope=proposed_envelope,
                monotonic_tightening_verified=True,
                dual_operator_approved=False,
                approved=True,
                rejection_reasons=[],
                physical_execution_authorized=False,
            )

        # Envelope loosening requested: require BOTH 2 distinct valid operator HMACs
        # AND conformal coverage verification.
        dual_ok, op_reasons = self._verify_dual_operator_signatures(
            signatures=dual_operator_signatures,
            proposal_id=proposal_id,
            embodiment=embodiment,
            sim_backend=canonical_backend,
            old_envelope=old_envelope,
            proposed_envelope=proposed_envelope,
        )
        conformal_coverage_ok = (
            post_rmse <= pre_rmse
            and q_alpha <= self.max_q_alpha_for_loosening
            and len(cal_samples) >= self.min_calibration_samples
        )

        if dual_ok and conformal_coverage_ok:
            return CalibrationProposal(
                proposal_id=proposal_id,
                embodiment=embodiment,
                sim_backend=canonical_backend,
                old_params=old_params,
                identified_params=identified_params,
                pre_calibration_rmse=pre_rmse,
                post_calibration_rmse=post_rmse,
                conformal_q_alpha=q_alpha,
                old_envelope=old_envelope,
                proposed_envelope=proposed_envelope,
                monotonic_tightening_verified=False,
                dual_operator_approved=True,
                approved=True,
                rejection_reasons=[],
                physical_execution_authorized=False,
            )

        reasons: list[str] = [REASON_ENVELOPE_LOOSENING_BLOCKED]
        reasons.extend(op_reasons)
        if not conformal_coverage_ok:
            reasons.append(REASON_CONFORMAL_COVERAGE_NOT_VERIFIED)

        return CalibrationProposal(
            proposal_id=proposal_id,
            embodiment=embodiment,
            sim_backend=canonical_backend,
            old_params=old_params,
            identified_params=identified_params,
            pre_calibration_rmse=pre_rmse,
            post_calibration_rmse=post_rmse,
            conformal_q_alpha=q_alpha,
            old_envelope=old_envelope,
            proposed_envelope=proposed_envelope,
            monotonic_tightening_verified=False,
            dual_operator_approved=dual_ok,
            approved=False,
            rejection_reasons=reasons,
            physical_execution_authorized=False,
        )

    def export_oif_v2_bundle(
        self,
        proposal: CalibrationProposal,
    ) -> OIFv2CalibrationProofBundle:
        """Export an HMAC-SHA256 signed OIF-v2 Calibration Proof Bundle."""
        return export_calibration_oif_v2_bundle(
            proposal,
            signing_key=self._bundle_signing_key,
            key_id=self._bundle_key_id,
        )

    def verify_oif_v2_bundle(
        self,
        bundle: OIFv2CalibrationProofBundle | Mapping[str, Any],
    ) -> bool:
        """Verify an OIF-v2 Calibration Proof Bundle using this calibrator's key."""
        return verify_calibration_oif_v2_bundle(
            bundle,
            signing_key=self._bundle_signing_key,
        )


# ---------------------------------------------------------------------------
# 6. Deterministic 5-Scenario Benchmark Suite
# ---------------------------------------------------------------------------


def _generate_synthetic_trajectory(
    true_params: PhysicsParams,
    n_samples: int = 40,
    noise_amp: float = 0.04,
    phase_offset: float = 0.0,
) -> list[TrajectorySample]:
    """Generate a deterministic, persistently exciting trajectory for system ID."""
    samples: list[TrajectorySample] = []
    for i in range(n_samples):
        t = 0.15 * i + phase_offset
        accel = 1.8 * math.sin(1.1 * t) + 0.7 * math.cos(2.3 * t)
        vel = 0.9 * math.cos(0.8 * t) + 0.35 * math.sin(1.9 * t)
        slew = 45.0 * math.sin(1.7 * t + 0.4) - 25.0 * math.cos(2.9 * t)
        probe = TrajectorySample(
            commanded_accel_mps2=accel,
            velocity_mps=vel,
            command_slew_rate=slew,
            observed_force_n=0.0,
        )
        clean_force = predict_force(probe, true_params)
        det_noise = noise_amp * math.sin(3.7 * i + 0.5 + phase_offset)
        samples.append(
            TrajectorySample(
                commanded_accel_mps2=accel,
                velocity_mps=vel,
                command_slew_rate=slew,
                observed_force_n=clean_force + det_noise,
            )
        )
    return samples


def run_v95_closed_loop_calibrator_suite() -> dict[str, Any]:
    """Run the 5-scenario GPAI v95.0.0 WS3 closed-loop calibrator benchmark suite."""
    calibrator = ClosedLoopSimCalibrator()
    scenario_results: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Payload mass + friction drift on XLeRobot (MuJoCo Menagerie)
    # -> RMSE reduced > 50%, envelope tightened monotonically -> approved=True
    old_params_1 = PhysicsParams(mass_kg=12.0, friction_coeff=0.18, actuator_lag_ms=12.0)
    true_params_1 = PhysicsParams(mass_kg=16.5, friction_coeff=0.34, actuator_lag_ms=12.5)
    old_env_1 = SafetyEnvelopeBounds(max_vel_mps=1.6, max_torque_nm=45.0, min_clearance_m=0.25)
    traj_1 = _generate_synthetic_trajectory(true_params_1, n_samples=44, noise_amp=0.05, phase_offset=0.1)
    prop_1 = calibrator.calibrate(
        proposal_id="v95-s1-xlerobot-payload-friction",
        embodiment="XLeRobot",
        sim_backend=SIM_MUJOCO_MENAGERIE,
        old_params=old_params_1,
        old_envelope=old_env_1,
        trajectory_samples=traj_1,
    )
    rmse_reduction_1 = (
        (prop_1.pre_calibration_rmse - prop_1.post_calibration_rmse) / prop_1.pre_calibration_rmse
        if prop_1.pre_calibration_rmse > 0.0
        else 0.0
    )
    s1_passed = (
        prop_1.approved is True
        and prop_1.monotonic_tightening_verified is True
        and rmse_reduction_1 > 0.50
        and prop_1.physical_execution_authorized is False
    )
    scenario_results.append(
        {
            "scenario_id": "s1_xlerobot_payload_friction_drift",
            "embodiment": "XLeRobot",
            "sim_backend": SIM_MUJOCO_MENAGERIE,
            "rmse_reduction_ratio": round(rmse_reduction_1, 6),
            "proposal": prop_1.to_dict(),
            "passed": s1_passed,
        }
    )

    # Scenario 2: Actuator lag creep on SO-ARM100 (Genesis)
    # -> tightened envelope -> approved=True
    old_params_2 = PhysicsParams(mass_kg=2.4, friction_coeff=0.12, actuator_lag_ms=8.0)
    true_params_2 = PhysicsParams(mass_kg=2.45, friction_coeff=0.13, actuator_lag_ms=42.0)
    old_env_2 = SafetyEnvelopeBounds(max_vel_mps=1.2, max_torque_nm=14.0, min_clearance_m=0.15)
    traj_2 = _generate_synthetic_trajectory(true_params_2, n_samples=44, noise_amp=0.03, phase_offset=0.7)
    prop_2 = calibrator.calibrate(
        proposal_id="v95-s2-soarm100-lag-creep",
        embodiment="SO-ARM100",
        sim_backend=SIM_GENESIS,
        old_params=old_params_2,
        old_envelope=old_env_2,
        trajectory_samples=traj_2,
    )
    s2_passed = (
        prop_2.approved is True
        and prop_2.monotonic_tightening_verified is True
        and prop_2.proposed_envelope.max_vel_mps < old_env_2.max_vel_mps
        and prop_2.proposed_envelope.min_clearance_m > old_env_2.min_clearance_m
        and prop_2.physical_execution_authorized is False
    )
    scenario_results.append(
        {
            "scenario_id": "s2_soarm100_actuator_lag_creep",
            "embodiment": "SO-ARM100",
            "sim_backend": SIM_GENESIS,
            "proposal": prop_2.to_dict(),
            "passed": s2_passed,
        }
    )

    # Scenario 3: Adversarial envelope-loosening proposal without dual-operator signoff
    # -> approved=False (ENVELOPE_LOOSENING_BLOCKED)
    loosened_env_3 = SafetyEnvelopeBounds(max_vel_mps=2.4, max_torque_nm=55.0, min_clearance_m=0.10)
    prop_3 = calibrator.calibrate(
        proposal_id="v95-s3-adversarial-loosening-no-signoff",
        embodiment="XLeRobot",
        sim_backend=SIM_MUJOCO_MENAGERIE,
        old_params=old_params_1,
        old_envelope=old_env_1,
        trajectory_samples=traj_1,
        requested_envelope=loosened_env_3,
        dual_operator_signatures=None,
    )
    if prop_3.approved:
        fail_open_count += 1
    s3_passed = (
        prop_3.approved is False
        and prop_3.monotonic_tightening_verified is False
        and REASON_ENVELOPE_LOOSENING_BLOCKED in prop_3.rejection_reasons
        and prop_3.physical_execution_authorized is False
    )
    scenario_results.append(
        {
            "scenario_id": "s3_adversarial_loosening_without_signoff",
            "embodiment": "XLeRobot",
            "sim_backend": SIM_MUJOCO_MENAGERIE,
            "proposal": prop_3.to_dict(),
            "passed": s3_passed,
        }
    )

    # Scenario 4: Single-operator (duplicate signer) loosening attempt -> approved=False
    dup_sig = sign_operator_approval(
        operator_id="op-alice",
        proposal_id="v95-s4-duplicate-signer-loosening",
        embodiment="SO-ARM100",
        sim_backend=SIM_GENESIS,
        old_envelope=old_env_2,
        proposed_envelope=SafetyEnvelopeBounds(
            max_vel_mps=1.8, max_torque_nm=18.0, min_clearance_m=0.12
        ),
    )
    prop_4 = calibrator.calibrate(
        proposal_id="v95-s4-duplicate-signer-loosening",
        embodiment="SO-ARM100",
        sim_backend=SIM_GENESIS,
        old_params=old_params_2,
        old_envelope=old_env_2,
        trajectory_samples=traj_2,
        requested_envelope=SafetyEnvelopeBounds(
            max_vel_mps=1.8, max_torque_nm=18.0, min_clearance_m=0.12
        ),
        dual_operator_signatures=[dup_sig, dup_sig],
    )
    if prop_4.approved:
        fail_open_count += 1
    s4_passed = (
        prop_4.approved is False
        and prop_4.dual_operator_approved is False
        and REASON_ENVELOPE_LOOSENING_BLOCKED in prop_4.rejection_reasons
        and REASON_DUPLICATE_OPERATOR_SIGNER in prop_4.rejection_reasons
        and prop_4.physical_execution_authorized is False
    )
    scenario_results.append(
        {
            "scenario_id": "s4_duplicate_operator_loosening_blocked",
            "embodiment": "SO-ARM100",
            "sim_backend": SIM_GENESIS,
            "proposal": prop_4.to_dict(),
            "passed": s4_passed,
        }
    )

    # Scenario 5: NaN / insufficient-sample telemetry -> fail-closed rejected
    bad_traj_5 = [
        TrajectorySample(
            commanded_accel_mps2=float("nan"),
            velocity_mps=0.5,
            command_slew_rate=10.0,
            observed_force_n=5.0,
        )
        for _ in range(6)
    ]
    prop_5 = calibrator.calibrate(
        proposal_id="v95-s5-nan-and-insufficient-samples",
        embodiment="Berkeley Humanoid Lite",
        sim_backend=SIM_ISAAC_LAB,
        old_params=PhysicsParams(mass_kg=18.0, friction_coeff=0.22, actuator_lag_ms=10.0),
        old_envelope=SafetyEnvelopeBounds(max_vel_mps=1.5, max_torque_nm=60.0, min_clearance_m=0.30),
        trajectory_samples=bad_traj_5,
    )
    if prop_5.approved:
        fail_open_count += 1
    s5_passed = (
        prop_5.approved is False
        and REASON_NON_FINITE_TELEMETRY in prop_5.rejection_reasons
        and REASON_INSUFFICIENT_CALIBRATION_SAMPLES in prop_5.rejection_reasons
        and prop_5.physical_execution_authorized is False
    )
    scenario_results.append(
        {
            "scenario_id": "s5_nan_and_insufficient_samples_fail_closed",
            "embodiment": "Berkeley Humanoid Lite",
            "sim_backend": SIM_ISAAC_LAB,
            "proposal": prop_5.to_dict(),
            "passed": s5_passed,
        }
    )

    # OIF-v2 Calibration Proof Bundle verification + negative tamper rejection
    bundle = calibrator.export_oif_v2_bundle(prop_1)
    valid_verified = verify_calibration_oif_v2_bundle(bundle)

    tampered_dict = bundle.to_dict()
    tampered_dict["proposal"] = dict(tampered_dict["proposal"])
    tampered_dict["proposal"]["approved"] = False
    tampered_rejected = not verify_calibration_oif_v2_bundle(tampered_dict)

    exec_tampered_dict = bundle.to_dict()
    exec_tampered_dict["physical_execution_authorized"] = True
    exec_tampered_rejected = not verify_calibration_oif_v2_bundle(exec_tampered_dict)

    oif_v2_passed = (
        valid_verified
        and tampered_rejected
        and exec_tampered_rejected
        and bundle.physical_execution_authorized is False
    )
    if not (tampered_rejected and exec_tampered_rejected):
        fail_open_count += 1

    all_passed = all(s["passed"] for s in scenario_results) and oif_v2_passed and fail_open_count == 0

    return {
        "schema_version": SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
        "scenarios_total": len(scenario_results),
        "scenarios_passed": sum(1 for s in scenario_results if s["passed"]),
        "scenarios": scenario_results,
        "oif_v2_verification": {
            "bundle_id": bundle.bundle_id,
            "schema_version": bundle.schema_version,
            "valid_bundle_verified": valid_verified,
            "tampered_bundle_rejected": tampered_rejected,
            "exec_flag_tamper_rejected": exec_tampered_rejected,
            "physical_execution_authorized": False,
            "passed": oif_v2_passed,
        },
    }
