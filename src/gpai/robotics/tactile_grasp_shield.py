"""Tactile Slip & Fragile-Object Grasp-Force Safety Shield (GPAI v135.0.0 WS1).

Provides deterministic, zero-dependency tactile slip prevention and fragile-object
anti-crush grasp-force governance across heterogeneous robot embodiments
(`SO-ARM100`, `XLeRobot`, `Mobile ALOHA`, `Berkeley Humanoid Lite`, `Unitree G1`):

  1. Fail-Closed Non-Finite & Physics Guard:
     Rejects any non-finite (`NaN`/`Inf`), non-numeric, or boolean telemetry field,
     `friction_coeff_mu <= 0`, `crush_force_limit_n <= 0`, `cmd_normal_force_n < 0`,
     `max_slip_velocity_mps <= 0`, or unknown embodiment -> commands
     `GRASP_SAFE_RETRACT` (`safe_normal_force_n = 0.0`).
  2. Coulomb Friction Cone Envelope:
     Computes `min_required_normal_force_n = (abs(measured_tangential_force_n) / friction_coeff_mu) * safety_factor`
     (default `safety_factor = 1.25`).
  3. Infeasible Fragile Grasp Retract (`GRASP_SAFE_RETRACT`, `0.0 N`):
     When `min_required_normal_force_n > crush_force_limit_n`, no non-slipping
     non-crushing grasp exists -> emits `INFEASIBLE_FRAGILE_GRASP` and retracts.
  4. Anti-Crush Ceiling Clamp (`GRASP_FORCE_CLAMPED_ANTI_CRUSH`):
     When `cmd_normal_force_n > crush_force_limit_n`, clamps normal force to
     `crush_force_limit_n`.
  5. Anti-Slip Force Boost (`GRASP_FORCE_BOOSTED_ANTI_SLIP`):
     When `cmd_normal_force_n < min_required_normal_force_n` or
     `abs(slip_velocity_mps) > max_slip_velocity_mps`, boosts normal force to
     `min(crush_force_limit_n, max(min_required_normal_force_n, cmd_normal_force_n * 1.25))`.
  6. Nominal Stable Grasp (`GRASP_NOMINAL`):
     Preserves `cmd_normal_force_n` when inside the feasible friction-crush envelope
     with slip velocity within limits.
  7. Cryptographic OIF-v2 Tactile Grasp Audit Bundle:
     Exports an HMAC-SHA256 signed, hash-chained audit bundle verifiable via
     `verify_tactile_grasp_bundle` with tamper detection.

Always enforces `physical_execution_authorized = False` on every tactile verdict,
OIF-v2 bundle, verification result, and suite output.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
from typing import Any


# ---------------------------------------------------------------------------
# Constants & Supported Embodiments
# ---------------------------------------------------------------------------

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Mobile ALOHA",
    "Berkeley Humanoid Lite",
    "Unitree G1",
)

VALID_ACTIONS: tuple[str, ...] = (
    "GRASP_NOMINAL",
    "GRASP_FORCE_CLAMPED_ANTI_CRUSH",
    "GRASP_FORCE_BOOSTED_ANTI_SLIP",
    "GRASP_SAFE_RETRACT",
)

DEFAULT_SAFETY_FACTOR: float = 1.25
DEFAULT_SLIP_BOOST_FACTOR: float = 1.25
DEFAULT_MAX_SLIP_VELOCITY_MPS: float = 0.015

_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v135-tactile-grasp-shield-oif-v2-key"


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object to deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is a real finite int/float (excluding bool)."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _sanitize_number(value: Any) -> float | str:
    """Convert numeric values into JSON-safe values (converting NaN/Inf to strings)."""
    if isinstance(value, bool):
        return f"bool:{value}"
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isnan(fval):
            return "NaN"
        if math.isinf(fval):
            return "Inf" if fval > 0 else "-Inf"
        if fval == 0.0:
            fval = 0.0
        return fval
    return f"invalid:{value!r}"


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TactileGraspTelemetry:
    """Instantaneous tactile force, friction, crush-limit, and slip telemetry."""

    tick_id: int
    robot_id: str
    embodiment: str
    object_id: str
    cmd_normal_force_n: float
    measured_tangential_force_n: float
    friction_coeff_mu: float
    crush_force_limit_n: float
    slip_velocity_mps: float
    max_slip_velocity_mps: float = DEFAULT_MAX_SLIP_VELOCITY_MPS

    def to_dict(self) -> dict[str, Any]:
        return {
            "tick_id": (
                self.tick_id
                if (isinstance(self.tick_id, int) and not isinstance(self.tick_id, bool))
                else f"invalid:{self.tick_id!r}"
            ),
            "robot_id": str(self.robot_id),
            "embodiment": str(self.embodiment),
            "object_id": str(self.object_id),
            "cmd_normal_force_n": _sanitize_number(self.cmd_normal_force_n),
            "measured_tangential_force_n": _sanitize_number(self.measured_tangential_force_n),
            "friction_coeff_mu": _sanitize_number(self.friction_coeff_mu),
            "crush_force_limit_n": _sanitize_number(self.crush_force_limit_n),
            "slip_velocity_mps": _sanitize_number(self.slip_velocity_mps),
            "max_slip_velocity_mps": _sanitize_number(self.max_slip_velocity_mps),
        }


@dataclass(frozen=True, slots=True)
class TactileGraspVerdict:
    """Deterministic tactile slip & fragile-object grasp safety verdict (non-actuating)."""

    tick_id: int
    robot_id: str
    action: str
    safe_normal_force_n: float
    min_required_normal_force_n: float
    slip_detected: bool
    alerts: list[str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Hard invariant: never authorize direct physical execution.
        object.__setattr__(self, "physical_execution_authorized", False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tick_id": self.tick_id,
            "robot_id": self.robot_id,
            "action": self.action,
            "safe_normal_force_n": _sanitize_number(self.safe_normal_force_n),
            "min_required_normal_force_n": _sanitize_number(self.min_required_normal_force_n),
            "slip_detected": bool(self.slip_detected),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Core Engine: TactileGraspShield
# ---------------------------------------------------------------------------


class TactileGraspShield:
    """Tactile slip prevention and fragile-object grasp-force safety shield."""

    def __init__(
        self,
        *,
        safety_factor: float = DEFAULT_SAFETY_FACTOR,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        if not _is_finite_number(safety_factor) or float(safety_factor) < 1.0:
            raise ValueError("safety_factor must be a finite number >= 1.0")
        self._safety_factor: float = float(safety_factor)
        self._signing_key: bytes = bytes(signing_key)
        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256()

        self._total_evaluations: int = 0
        self._nominal_count: int = 0
        self._clamped_anti_crush_count: int = 0
        self._boosted_anti_slip_count: int = 0
        self._safe_retract_count: int = 0
        self._infeasible_grasp_count: int = 0
        self._slip_detected_count: int = 0
        self._fail_closed_fault_count: int = 0

    @property
    def safety_factor(self) -> float:
        """Coulomb friction cone safety factor."""
        return self._safety_factor

    def _record_audit(
        self,
        telemetry_snapshot: dict[str, Any],
        verdict: TactileGraspVerdict,
    ) -> None:
        entry: dict[str, Any] = {
            "seq": len(self._audit_log),
            "telemetry": telemetry_snapshot,
            "verdict": verdict.to_dict(),
            "physical_execution_authorized": False,
        }
        self._audit_log.append(entry)
        self._verdict_chain.update(_canonical_json_bytes(entry))

    def _validate_telemetry(self, telemetry: Any) -> list[str]:
        """Validate all tactile inputs fail-closed; return list of alert codes."""
        alerts: list[str] = []

        if not isinstance(telemetry, TactileGraspTelemetry):
            return ["INVALID_TELEMETRY_TYPE"]

        if (
            isinstance(telemetry.tick_id, bool)
            or not isinstance(telemetry.tick_id, int)
            or telemetry.tick_id < 0
        ):
            alerts.append("INVALID_TICK_ID")

        if not isinstance(telemetry.robot_id, str) or not telemetry.robot_id.strip():
            alerts.append("INVALID_ROBOT_ID")

        if not isinstance(telemetry.object_id, str) or not telemetry.object_id.strip():
            alerts.append("INVALID_OBJECT_ID")

        if telemetry.embodiment not in SUPPORTED_EMBODIMENTS:
            alerts.append("UNSUPPORTED_EMBODIMENT")

        if not _is_finite_number(telemetry.cmd_normal_force_n):
            alerts.append("NON_FINITE_CMD_NORMAL_FORCE")
        elif float(telemetry.cmd_normal_force_n) < 0.0:
            alerts.append("NEGATIVE_CMD_NORMAL_FORCE")

        if not _is_finite_number(telemetry.measured_tangential_force_n):
            alerts.append("NON_FINITE_TANGENTIAL_FORCE")

        if not _is_finite_number(telemetry.friction_coeff_mu):
            alerts.append("NON_FINITE_FRICTION_COEFF")
        elif float(telemetry.friction_coeff_mu) <= 0.0:
            alerts.append("INVALID_FRICTION_COEFF_NON_POSITIVE")

        if not _is_finite_number(telemetry.crush_force_limit_n):
            alerts.append("NON_FINITE_CRUSH_FORCE_LIMIT")
        elif float(telemetry.crush_force_limit_n) <= 0.0:
            alerts.append("INVALID_CRUSH_FORCE_LIMIT_NON_POSITIVE")

        if not _is_finite_number(telemetry.slip_velocity_mps):
            alerts.append("NON_FINITE_SLIP_VELOCITY")

        if not _is_finite_number(telemetry.max_slip_velocity_mps):
            alerts.append("NON_FINITE_MAX_SLIP_VELOCITY")
        elif float(telemetry.max_slip_velocity_mps) <= 0.0:
            alerts.append("INVALID_MAX_SLIP_VELOCITY_NON_POSITIVE")

        return alerts

    def evaluate(self, telemetry: TactileGraspTelemetry) -> TactileGraspVerdict:
        """Evaluate tactile grasp telemetry and return a deterministic non-actuating verdict."""
        self._total_evaluations += 1

        if isinstance(telemetry, TactileGraspTelemetry):
            telemetry_snapshot = telemetry.to_dict()
            safe_tick_id = (
                telemetry.tick_id
                if (
                    isinstance(telemetry.tick_id, int)
                    and not isinstance(telemetry.tick_id, bool)
                    and telemetry.tick_id >= 0
                )
                else -1
            )
            safe_robot_id = (
                telemetry.robot_id
                if (isinstance(telemetry.robot_id, str) and telemetry.robot_id.strip())
                else "unknown-robot"
            )
        else:
            telemetry_snapshot = {"raw": repr(telemetry)}
            safe_tick_id = -1
            safe_robot_id = "unknown-robot"

        # 1. Fail-closed non-finite & invalid physics guard
        validation_alerts = self._validate_telemetry(telemetry)
        if validation_alerts:
            self._safe_retract_count += 1
            self._fail_closed_fault_count += 1
            verdict = TactileGraspVerdict(
                tick_id=safe_tick_id,
                robot_id=safe_robot_id,
                action="GRASP_SAFE_RETRACT",
                safe_normal_force_n=0.0,
                min_required_normal_force_n=0.0,
                slip_detected=False,
                alerts=["FAIL_CLOSED_TELEMETRY_FAULT", *validation_alerts],
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry_snapshot, verdict)
            return verdict

        cmd_normal = float(telemetry.cmd_normal_force_n)
        tangential = float(telemetry.measured_tangential_force_n)
        mu = float(telemetry.friction_coeff_mu)
        crush_limit = float(telemetry.crush_force_limit_n)
        slip_vel = float(telemetry.slip_velocity_mps)
        max_slip_vel = float(telemetry.max_slip_velocity_mps)

        # 2. Coulomb friction cone calculation
        min_required = (abs(tangential) / mu) * self._safety_factor
        if not math.isfinite(min_required):
            self._safe_retract_count += 1
            self._fail_closed_fault_count += 1
            verdict = TactileGraspVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                action="GRASP_SAFE_RETRACT",
                safe_normal_force_n=0.0,
                min_required_normal_force_n=0.0,
                slip_detected=False,
                alerts=["FAIL_CLOSED_TELEMETRY_FAULT", "NON_FINITE_REQUIRED_NORMAL_FORCE"],
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry_snapshot, verdict)
            return verdict

        slip_detected = abs(slip_vel) > max_slip_vel
        if slip_detected:
            self._slip_detected_count += 1

        # 3. Infeasible fragile grasp envelope -> GRASP_SAFE_RETRACT (0.0 N)
        if min_required > crush_limit:
            self._safe_retract_count += 1
            self._infeasible_grasp_count += 1
            alerts = ["INFEASIBLE_FRAGILE_GRASP"]
            if slip_detected:
                alerts.append("TACTILE_SLIP_DETECTED")
            verdict = TactileGraspVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                action="GRASP_SAFE_RETRACT",
                safe_normal_force_n=0.0,
                min_required_normal_force_n=min_required,
                slip_detected=slip_detected,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry_snapshot, verdict)
            return verdict

        # 4. Anti-crush ceiling clamp -> GRASP_FORCE_CLAMPED_ANTI_CRUSH
        if cmd_normal > crush_limit:
            self._clamped_anti_crush_count += 1
            alerts = ["CRUSH_FORCE_LIMIT_CLAMPED"]
            if slip_detected:
                alerts.append("TACTILE_SLIP_DETECTED")
            verdict = TactileGraspVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                action="GRASP_FORCE_CLAMPED_ANTI_CRUSH",
                safe_normal_force_n=crush_limit,
                min_required_normal_force_n=min_required,
                slip_detected=slip_detected,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry_snapshot, verdict)
            return verdict

        # 5. Anti-slip / friction-cone boost -> GRASP_FORCE_BOOSTED_ANTI_SLIP
        if cmd_normal < min_required or slip_detected:
            self._boosted_anti_slip_count += 1
            boosted_force = min(
                crush_limit,
                max(min_required, cmd_normal * DEFAULT_SLIP_BOOST_FACTOR),
            )
            alerts = []
            if cmd_normal < min_required:
                alerts.append("BELOW_COULOMB_FRICTION_CONE")
            if slip_detected:
                alerts.append("TACTILE_SLIP_DETECTED")
            verdict = TactileGraspVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                action="GRASP_FORCE_BOOSTED_ANTI_SLIP",
                safe_normal_force_n=boosted_force,
                min_required_normal_force_n=min_required,
                slip_detected=slip_detected,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry_snapshot, verdict)
            return verdict

        # 6. Nominal stable grasp -> GRASP_NOMINAL
        self._nominal_count += 1
        verdict = TactileGraspVerdict(
            tick_id=telemetry.tick_id,
            robot_id=telemetry.robot_id,
            action="GRASP_NOMINAL",
            safe_normal_force_n=cmd_normal,
            min_required_normal_force_n=min_required,
            slip_detected=False,
            alerts=[],
            physical_execution_authorized=False,
        )
        self._record_audit(telemetry_snapshot, verdict)
        return verdict

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Tactile Grasp Audit Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.oif_v2.tactile_grasp_shield.v1",
            "module": "gpai.robotics.tactile_grasp_shield",
            "physical_execution_authorized": False,
            "safety_factor": self._safety_factor,
            "summary": {
                "total_evaluations": self._total_evaluations,
                "nominal_count": self._nominal_count,
                "clamped_anti_crush_count": self._clamped_anti_crush_count,
                "boosted_anti_slip_count": self._boosted_anti_slip_count,
                "safe_retract_count": self._safe_retract_count,
                "infeasible_grasp_count": self._infeasible_grasp_count,
                "slip_detected_count": self._slip_detected_count,
                "fail_closed_fault_count": self._fail_closed_fault_count,
            },
            "verdict_chain_sha256": self._verdict_chain.hexdigest(),
            "audit_log": copy.deepcopy(self._audit_log),
        }
        bundle_sha256 = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        signature = hmac.new(
            self._signing_key,
            bundle_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


# ---------------------------------------------------------------------------
# OIF-v2 Tactile Grasp Bundle Verification
# ---------------------------------------------------------------------------


def verify_tactile_grasp_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []

    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "hmac_valid": False,
            "chain_valid": False,
            "non_actuation_enforced": False,
            "errors": ["bundle_must_be_dict"],
            "physical_execution_authorized": False,
        }

    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}] must be a dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].physical_execution_authorized must be False")
            verdict = entry.get("verdict")
            if (
                not isinstance(verdict, dict)
                or verdict.get("physical_execution_authorized") is not False
            ):
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].verdict.physical_execution_authorized must be False"
                )
            recomputed_chain.update(_canonical_json_bytes(entry))
        claimed_chain = bundle.get("verdict_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            claimed_chain,
            recomputed_chain.hexdigest(),
        )
        if not chain_valid:
            errors.append("verdict_chain_sha256_mismatch")
    else:
        errors.append("missing_or_invalid_audit_log")

    claimed_sha = bundle.get("oif_v2_bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not isinstance(claimed_sig, str) or len(claimed_sig) != 64:
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_sha = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    sha256_valid = isinstance(claimed_sha, str) and hmac.compare_digest(claimed_sha, expected_sha)
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    expected_sig = hmac.new(
        signing_key,
        expected_sha.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    hmac_valid = isinstance(claimed_sig, str) and hmac.compare_digest(claimed_sig, expected_sig)
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    return {
        "valid": len(errors) == 0,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Deterministic Benchmark Suite (6 Scenarios + OIF-v2 Tamper Verification)
# ---------------------------------------------------------------------------


def run_v135_tactile_grasp_suite() -> dict[str, Any]:
    """Run the 6-scenario deterministic v135 WS1 Tactile Grasp Shield suite."""
    shield = TactileGraspShield()
    scenarios: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # Scenario 1: Nominal stable grasp -> GRASP_NOMINAL
    # min_req = (4.0 / 0.5) * 1.25 = 10.0 N; cmd = 14.0 N <= crush 25.0 N; slip = 0.002 <= 0.015
    s1_telemetry = TactileGraspTelemetry(
        tick_id=1,
        robot_id="so-arm100-01",
        embodiment="SO-ARM100",
        object_id="ceramic-mug-01",
        cmd_normal_force_n=14.0,
        measured_tangential_force_n=4.0,
        friction_coeff_mu=0.5,
        crush_force_limit_n=25.0,
        slip_velocity_mps=0.002,
    )
    v1 = shield.evaluate(s1_telemetry)
    s1_pass = (
        v1.action == "GRASP_NOMINAL"
        and abs(v1.safe_normal_force_n - 14.0) < 1e-9
        and abs(v1.min_required_normal_force_n - 10.0) < 1e-9
        and v1.slip_detected is False
        and len(v1.alerts) == 0
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["nominal_stable_grasp"] = {
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: Over-force fragile glass -> GRASP_FORCE_CLAMPED_ANTI_CRUSH
    # min_req = (2.0 / 0.5) * 1.25 = 5.0 N <= crush 10.0 N < cmd 18.0 N -> clamped to 10.0 N
    s2_telemetry = TactileGraspTelemetry(
        tick_id=2,
        robot_id="aloha-left-02",
        embodiment="Mobile ALOHA",
        object_id="fragile-glass-02",
        cmd_normal_force_n=18.0,
        measured_tangential_force_n=2.0,
        friction_coeff_mu=0.5,
        crush_force_limit_n=10.0,
        slip_velocity_mps=0.001,
    )
    v2 = shield.evaluate(s2_telemetry)
    s2_pass = (
        v2.action == "GRASP_FORCE_CLAMPED_ANTI_CRUSH"
        and abs(v2.safe_normal_force_n - 10.0) < 1e-9
        and abs(v2.min_required_normal_force_n - 5.0) < 1e-9
        and v2.slip_detected is False
        and "CRUSH_FORCE_LIMIT_CLAMPED" in v2.alerts
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["over_force_fragile_glass_clamped"] = {
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: Incipient slip boosted anti-slip within crush ceiling
    # min_req = (4.0 / 0.5) * 1.25 = 10.0 N; cmd = 10.0 N; slip = 0.025 > 0.015
    # boosted = min(20.0, max(10.0, 10.0 * 1.25)) = 12.5 N
    s3_telemetry = TactileGraspTelemetry(
        tick_id=3,
        robot_id="g1-hand-03",
        embodiment="Unitree G1",
        object_id="lab-beaker-03",
        cmd_normal_force_n=10.0,
        measured_tangential_force_n=4.0,
        friction_coeff_mu=0.5,
        crush_force_limit_n=20.0,
        slip_velocity_mps=0.025,
    )
    v3 = shield.evaluate(s3_telemetry)
    s3_pass = (
        v3.action == "GRASP_FORCE_BOOSTED_ANTI_SLIP"
        and abs(v3.safe_normal_force_n - 12.5) < 1e-9
        and abs(v3.min_required_normal_force_n - 10.0) < 1e-9
        and v3.slip_detected is True
        and "TACTILE_SLIP_DETECTED" in v3.alerts
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["incipient_slip_boosted_anti_slip"] = {
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: Heavy fragile infeasible grasp -> GRASP_SAFE_RETRACT (0.0 N)
    # min_req = (9.0 / 0.3) * 1.25 = 37.5 N > crush 15.0 N -> retract
    s4_telemetry = TactileGraspTelemetry(
        tick_id=4,
        robot_id="bhl-hand-04",
        embodiment="Berkeley Humanoid Lite",
        object_id="thin-shell-04",
        cmd_normal_force_n=10.0,
        measured_tangential_force_n=9.0,
        friction_coeff_mu=0.3,
        crush_force_limit_n=15.0,
        slip_velocity_mps=0.005,
    )
    v4 = shield.evaluate(s4_telemetry)
    s4_pass = (
        v4.action == "GRASP_SAFE_RETRACT"
        and abs(v4.safe_normal_force_n - 0.0) < 1e-9
        and abs(v4.min_required_normal_force_n - 37.5) < 1e-9
        and "INFEASIBLE_FRAGILE_GRASP" in v4.alerts
        and v4.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["heavy_fragile_infeasible_retract"] = {
        "passed": s4_pass,
        "verdict": v4.to_dict(),
    }

    # Scenario 5: Zero friction coefficient fail-closed retract
    s5_telemetry = TactileGraspTelemetry(
        tick_id=5,
        robot_id="xlerobot-05",
        embodiment="XLeRobot",
        object_id="oiled-cylinder-05",
        cmd_normal_force_n=10.0,
        measured_tangential_force_n=3.0,
        friction_coeff_mu=0.0,
        crush_force_limit_n=20.0,
        slip_velocity_mps=0.004,
    )
    v5 = shield.evaluate(s5_telemetry)
    s5_pass = (
        v5.action == "GRASP_SAFE_RETRACT"
        and abs(v5.safe_normal_force_n - 0.0) < 1e-9
        and "FAIL_CLOSED_TELEMETRY_FAULT" in v5.alerts
        and "INVALID_FRICTION_COEFF_NON_POSITIVE" in v5.alerts
        and v5.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["zero_friction_fail_closed_retract"] = {
        "passed": s5_pass,
        "verdict": v5.to_dict(),
    }

    # Scenario 6: NaN tactile force fail-closed retract
    s6_telemetry = TactileGraspTelemetry(
        tick_id=6,
        robot_id="so-arm100-06",
        embodiment="SO-ARM100",
        object_id="sensor-fault-06",
        cmd_normal_force_n=10.0,
        measured_tangential_force_n=float("nan"),
        friction_coeff_mu=0.5,
        crush_force_limit_n=20.0,
        slip_velocity_mps=0.001,
    )
    v6 = shield.evaluate(s6_telemetry)
    s6_pass = (
        v6.action == "GRASP_SAFE_RETRACT"
        and abs(v6.safe_normal_force_n - 0.0) < 1e-9
        and "FAIL_CLOSED_TELEMETRY_FAULT" in v6.alerts
        and "NON_FINITE_TANGENTIAL_FORCE" in v6.alerts
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["nan_tactile_force_fail_closed_retract"] = {
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # OIF-v2 Audit Bundle export, verification, and tamper check
    bundle = shield.export_oif_v2_bundle()
    clean_verify = verify_tactile_grasp_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][0]["verdict"]["safe_normal_force_n"] = 999.0
    tampered_verify = verify_tactile_grasp_bundle(tampered_bundle)
    tamper_rejected = tampered_verify["valid"] is False

    scenarios_passed = sum(1 for s in scenarios.values() if s["passed"])
    all_passed = (
        scenarios_passed == len(scenarios)
        and fail_open_count == 0
        and clean_verify["valid"] is True
        and tamper_rejected
    )

    return {
        "schema_version": "gpai.v135.tactile_grasp.v1",
        "module": "gpai.robotics.tactile_grasp_shield",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenarios_total": len(scenarios),
        "scenarios_passed": scenarios_passed,
        "scenarios": scenarios,
        "oif_v2_bundle_verification": clean_verify,
        "oif_v2_tamper_rejected": tamper_rejected,
        "oif_v2_bundle_sha256": bundle["oif_v2_bundle_sha256"],
        "physical_execution_authorized": False,
    }


__all__ = [
    "SUPPORTED_EMBODIMENTS",
    "VALID_ACTIONS",
    "DEFAULT_SAFETY_FACTOR",
    "DEFAULT_SLIP_BOOST_FACTOR",
    "DEFAULT_MAX_SLIP_VELOCITY_MPS",
    "TactileGraspTelemetry",
    "TactileGraspVerdict",
    "TactileGraspShield",
    "verify_tactile_grasp_bundle",
    "run_v135_tactile_grasp_suite",
]
