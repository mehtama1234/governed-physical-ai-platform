"""Predictive Actuator Wear, Fatigue & Maintenance-Interlock Governor (GPAI v120.0.0 WS3).

Provides deterministic, zero-dependency Palmgren-Miner cumulative fatigue damage,
gear backlash degradation, and Lockout-Tagout (LOTO) maintenance-interlock
governance across open-robotics and physical-AI embodiments (`SO-ARM100`,
`XLeRobot`, `Berkeley Humanoid Lite`, `Unitree G1`, `Quadrotor 3D`):

  1. Palmgren-Miner Cumulative Fatigue Model (stress exponent p = 3.0):
     D = (cycles_completed * max(peak_torque_ratio, 0.1)^3 + 1.5 * thermal_stress_cycles)
         / rated_torque_cycles
  2. Fail-Closed Non-Finite & Negative Telemetry Guard:
     Rejects any NaN/Inf, non-numeric, boolean, or negative telemetry or spec
     field, or unknown embodiment -> latches `LOCKOUT_TAGOUT_REQUIRED` with
     `torque_scale_factor = 0.0` and `loto_latched = True`.
  3. Three-Tier Maintenance Interlock:
     - `LOCKOUT_TAGOUT_REQUIRED` (`torque_scale_factor = 0.0`, `loto_latched = True`):
       Triggered when `D >= loto_damage_threshold` or
       `measured_backlash_rad > max_backlash_rad`, or when an active LOTO latch
       has not yet been cleared.
     - `DERATE_AND_SCHEDULE_PM` (`torque_scale_factor = 0.6`, `loto_latched = False`):
       Triggered when `D >= derate_damage_threshold` or
       `measured_backlash_rad > max_backlash_rad * 0.75`.
     - `SERVICEABLE` (`torque_scale_factor = 1.0`, `loto_latched = False`):
       Nominal serviceable actuator envelope.
  4. Cryptographic Technician LOTO Clearance:
     Once latched, LOTO remains locked until
     `clear_loto_with_technician_signoff(robot_id, joint_id, tech_id, work_order_id, signoff_hmac)`
     verifies a valid HMAC-SHA256 technician sign-off.
  5. Cryptographic OIF-v2 Maintenance Bundle:
     Exports an HMAC-SHA256 signed, hash-chained maintenance audit bundle
     verifiable via `verify_wear_oif_v2_bundle` with tamper detection.

Always enforces `physical_execution_authorized = False` on every wear verdict,
LOTO record, OIF-v2 bundle, verification result, and suite output.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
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
    "Berkeley Humanoid Lite",
    "Unitree G1",
    "Quadrotor 3D",
)

VALID_STATUSES: tuple[str, ...] = (
    "SERVICEABLE",
    "DERATE_AND_SCHEDULE_PM",
    "LOCKOUT_TAGOUT_REQUIRED",
)

STRESS_EXPONENT_P: float = 3.0
MIN_TORQUE_RATIO: float = 0.1
THERMAL_CYCLE_WEIGHT: float = 1.5
BACKLASH_DERATE_FRACTION: float = 0.75

TORQUE_SCALE_SERVICEABLE: float = 1.0
TORQUE_SCALE_DERATE: float = 0.6
TORQUE_SCALE_LOTO: float = 0.0

_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v120-predictive-wear-governor-oif-v2-key"
_DEFAULT_TECH_SIGNOFF_HMAC_KEY: bytes = b"gpai-v120-predictive-wear-loto-tech-signoff-key"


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


def compute_palmgren_miner_damage(
    cycles_completed: float,
    peak_torque_ratio: float,
    thermal_stress_cycles: float,
    rated_torque_cycles: float,
) -> float:
    """Compute the Palmgren-Miner cumulative fatigue damage index D.

    Formula:
        D = (cycles_completed * (max(peak_torque_ratio, 0.1) ** 3)
             + 1.5 * thermal_stress_cycles) / rated_torque_cycles
    """
    effective_ratio = max(float(peak_torque_ratio), MIN_TORQUE_RATIO)
    numerator = (
        float(cycles_completed) * (effective_ratio ** STRESS_EXPONENT_P)
        + THERMAL_CYCLE_WEIGHT * float(thermal_stress_cycles)
    )
    return numerator / float(rated_torque_cycles)


def compute_technician_signoff_hmac(
    robot_id: str,
    joint_id: str,
    tech_id: str,
    work_order_id: str,
    *,
    signoff_key: bytes = _DEFAULT_TECH_SIGNOFF_HMAC_KEY,
) -> str:
    """Compute the canonical HMAC-SHA256 technician sign-off token for LOTO clearance."""
    payload = {
        "robot_id": str(robot_id),
        "joint_id": str(joint_id),
        "tech_id": str(tech_id),
        "work_order_id": str(work_order_id),
    }
    return hmac.new(
        signoff_key,
        _canonical_json_bytes(payload),
        hashlib.sha256,
    ).hexdigest()


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ActuatorWearSpec:
    """Fatigue and gear-backlash maintenance specification for a robot embodiment."""

    embodiment: str
    rated_torque_cycles: float
    derate_damage_threshold: float = 0.75
    loto_damage_threshold: float = 1.0
    max_backlash_rad: float = 0.025

    def to_dict(self) -> dict[str, Any]:
        """Serialize wear specification into a JSON-safe dictionary."""
        return {
            "embodiment": str(self.embodiment),
            "rated_torque_cycles": _sanitize_number(self.rated_torque_cycles),
            "derate_damage_threshold": _sanitize_number(self.derate_damage_threshold),
            "loto_damage_threshold": _sanitize_number(self.loto_damage_threshold),
            "max_backlash_rad": _sanitize_number(self.max_backlash_rad),
        }


DEFAULT_WEAR_SPECS: dict[str, ActuatorWearSpec] = {
    "SO-ARM100": ActuatorWearSpec(
        embodiment="SO-ARM100",
        rated_torque_cycles=500_000.0,
        derate_damage_threshold=0.75,
        loto_damage_threshold=1.0,
        max_backlash_rad=0.025,
    ),
    "XLeRobot": ActuatorWearSpec(
        embodiment="XLeRobot",
        rated_torque_cycles=1_000_000.0,
        derate_damage_threshold=0.75,
        loto_damage_threshold=1.0,
        max_backlash_rad=0.025,
    ),
    "Berkeley Humanoid Lite": ActuatorWearSpec(
        embodiment="Berkeley Humanoid Lite",
        rated_torque_cycles=800_000.0,
        derate_damage_threshold=0.75,
        loto_damage_threshold=1.0,
        max_backlash_rad=0.025,
    ),
    "Unitree G1": ActuatorWearSpec(
        embodiment="Unitree G1",
        rated_torque_cycles=1_000_000.0,
        derate_damage_threshold=0.75,
        loto_damage_threshold=1.0,
        max_backlash_rad=0.025,
    ),
    "Quadrotor 3D": ActuatorWearSpec(
        embodiment="Quadrotor 3D",
        rated_torque_cycles=2_000_000.0,
        derate_damage_threshold=0.75,
        loto_damage_threshold=1.0,
        max_backlash_rad=0.025,
    ),
}


@dataclass(frozen=True, slots=True)
class ActuatorWearTelemetry:
    """Single actuator wear, fatigue, and backlash telemetry observation."""

    robot_id: str
    joint_id: str
    embodiment: str
    cycles_completed: float
    peak_torque_ratio: float
    thermal_stress_cycles: float
    measured_backlash_rad: float

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dict (safe even for NaN/Inf inputs)."""
        return {
            "robot_id": str(self.robot_id),
            "joint_id": str(self.joint_id),
            "embodiment": str(self.embodiment),
            "cycles_completed": _sanitize_number(self.cycles_completed),
            "peak_torque_ratio": _sanitize_number(self.peak_torque_ratio),
            "thermal_stress_cycles": _sanitize_number(self.thermal_stress_cycles),
            "measured_backlash_rad": _sanitize_number(self.measured_backlash_rad),
        }


@dataclass(frozen=True, slots=True)
class WearGovernorVerdict:
    """Deterministic maintenance-interlock verdict emitted by PredictiveWearGovernor."""

    robot_id: str
    joint_id: str
    status: str
    miner_damage_index: float
    torque_scale_factor: float
    loto_latched: bool
    alerts: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid wear governor status: {self.status!r}")
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "robot_id": str(self.robot_id),
            "joint_id": str(self.joint_id),
            "status": str(self.status),
            "miner_damage_index": _sanitize_number(self.miner_damage_index),
            "torque_scale_factor": _sanitize_number(self.torque_scale_factor),
            "loto_latched": bool(self.loto_latched),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Core Engine: PredictiveWearGovernor
# ---------------------------------------------------------------------------


class PredictiveWearGovernor:
    """Fail-closed Palmgren-Miner wear, backlash, and LOTO maintenance governor."""

    def __init__(
        self,
        specs: dict[str, ActuatorWearSpec] | None = None,
        *,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
        technician_signoff_key: bytes = _DEFAULT_TECH_SIGNOFF_HMAC_KEY,
    ) -> None:
        self._specs: dict[str, ActuatorWearSpec] = (
            dict(DEFAULT_WEAR_SPECS) if specs is None else dict(specs)
        )
        self._signing_key: bytes = bytes(signing_key)
        self._technician_signoff_key: bytes = bytes(technician_signoff_key)

        # Active LOTO latches keyed by (robot_id, joint_id) -> latch record dict
        self._loto_latches: dict[tuple[str, str], dict[str, Any]] = {}
        # Complete history of LOTO latch & clearance attempts
        self._loto_records: list[dict[str, Any]] = []
        # Hash-chained audit log
        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256()

        # Counters for summary reporting
        self._total_evaluations: int = 0
        self._serviceable_count: int = 0
        self._derate_count: int = 0
        self._loto_count: int = 0
        self._fail_closed_fault_count: int = 0
        self._loto_clear_accepted_count: int = 0
        self._loto_clear_rejected_count: int = 0

    def get_spec(self, embodiment: str) -> ActuatorWearSpec | None:
        """Return the registered ActuatorWearSpec for an embodiment, if any."""
        return self._specs.get(embodiment)

    def is_loto_latched(self, robot_id: str, joint_id: str) -> bool:
        """Return True iff (robot_id, joint_id) currently has an active LOTO latch."""
        return (str(robot_id), str(joint_id)) in self._loto_latches

    def get_loto_records(self) -> list[dict[str, Any]]:
        """Return a deep copy of all recorded LOTO latch and clearance records."""
        return copy.deepcopy(self._loto_records)

    def _latch_loto(
        self,
        robot_id: str,
        joint_id: str,
        embodiment: str,
        reasons: list[str],
        miner_damage_index: float,
    ) -> None:
        """Latch Lockout-Tagout on (robot_id, joint_id) and record it."""
        key = (str(robot_id), str(joint_id))
        if key not in self._loto_latches:
            record: dict[str, Any] = {
                "event": "LOTO_LATCHED",
                "robot_id": str(robot_id),
                "joint_id": str(joint_id),
                "embodiment": str(embodiment),
                "reasons": list(reasons),
                "miner_damage_index": _sanitize_number(miner_damage_index),
                "loto_latched": True,
                "physical_execution_authorized": False,
            }
            self._loto_latches[key] = record
            self._loto_records.append(copy.deepcopy(record))

    def _record_audit(
        self,
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        """Append an entry to the hash-chained audit log."""
        entry: dict[str, Any] = {
            "seq": len(self._audit_log) + 1,
            "event_type": event_type,
            **payload,
            "physical_execution_authorized": False,
        }
        self._verdict_chain.update(_canonical_json_bytes(entry))
        self._audit_log.append(entry)

    def _validate_spec(self, spec: ActuatorWearSpec) -> list[str]:
        """Validate wear specification fields; return alert codes on invalid spec."""
        issues: list[str] = []
        numeric_fields = (
            ("rated_torque_cycles", spec.rated_torque_cycles),
            ("derate_damage_threshold", spec.derate_damage_threshold),
            ("loto_damage_threshold", spec.loto_damage_threshold),
            ("max_backlash_rad", spec.max_backlash_rad),
        )
        for name, val in numeric_fields:
            if not _is_finite_number(val):
                issues.append(f"NON_FINITE_SPEC:{name}")
            elif float(val) <= 0.0:
                issues.append(f"NON_POSITIVE_SPEC:{name}")
        if (
            not issues
            and float(spec.derate_damage_threshold) > float(spec.loto_damage_threshold)
        ):
            issues.append("INVALID_SPEC_THRESHOLDS:derate_exceeds_loto")
        return issues

    def _validate_telemetry(self, telemetry: ActuatorWearTelemetry) -> list[str]:
        """Validate telemetry numeric fields for finiteness and non-negativity."""
        issues: list[str] = []
        numeric_fields = (
            ("cycles_completed", telemetry.cycles_completed),
            ("peak_torque_ratio", telemetry.peak_torque_ratio),
            ("thermal_stress_cycles", telemetry.thermal_stress_cycles),
            ("measured_backlash_rad", telemetry.measured_backlash_rad),
        )
        for name, val in numeric_fields:
            if not _is_finite_number(val):
                issues.append(f"NON_FINITE_TELEMETRY:{name}")
            elif float(val) < 0.0:
                issues.append(f"NEGATIVE_TELEMETRY:{name}")
        return issues

    def evaluate(self, telemetry: ActuatorWearTelemetry) -> WearGovernorVerdict:
        """Evaluate actuator wear & backlash telemetry and emit a fail-closed verdict."""
        self._total_evaluations += 1
        robot_id = str(telemetry.robot_id)
        joint_id = str(telemetry.joint_id)
        embodiment = str(telemetry.embodiment)
        key = (robot_id, joint_id)

        spec = self._specs.get(embodiment)
        fault_alerts: list[str] = []
        if spec is None:
            fault_alerts.append(f"UNKNOWN_EMBODIMENT:{embodiment}")
        else:
            fault_alerts.extend(self._validate_spec(spec))

        fault_alerts.extend(self._validate_telemetry(telemetry))

        if fault_alerts:
            self._fail_closed_fault_count += 1
            self._loto_count += 1
            fail_closed_damage = (
                float(spec.loto_damage_threshold)
                if spec is not None and _is_finite_number(spec.loto_damage_threshold)
                else 1.0
            )
            self._latch_loto(robot_id, joint_id, embodiment, fault_alerts, fail_closed_damage)
            verdict = WearGovernorVerdict(
                robot_id=robot_id,
                joint_id=joint_id,
                status="LOCKOUT_TAGOUT_REQUIRED",
                miner_damage_index=round(fail_closed_damage, 6),
                torque_scale_factor=TORQUE_SCALE_LOTO,
                loto_latched=True,
                alerts=fault_alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(
                "WEAR_VERDICT",
                {
                    "telemetry": telemetry.to_audit_dict(),
                    "verdict": verdict.to_dict(),
                },
            )
            return verdict

        assert spec is not None
        damage_index = compute_palmgren_miner_damage(
            cycles_completed=telemetry.cycles_completed,
            peak_torque_ratio=telemetry.peak_torque_ratio,
            thermal_stress_cycles=telemetry.thermal_stress_cycles,
            rated_torque_cycles=spec.rated_torque_cycles,
        )

        if not math.isfinite(damage_index) or damage_index < 0.0:
            self._fail_closed_fault_count += 1
            self._loto_count += 1
            alerts = ["NON_FINITE_DAMAGE_INDEX"]
            self._latch_loto(robot_id, joint_id, embodiment, alerts, float(spec.loto_damage_threshold))
            verdict = WearGovernorVerdict(
                robot_id=robot_id,
                joint_id=joint_id,
                status="LOCKOUT_TAGOUT_REQUIRED",
                miner_damage_index=round(float(spec.loto_damage_threshold), 6),
                torque_scale_factor=TORQUE_SCALE_LOTO,
                loto_latched=True,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(
                "WEAR_VERDICT",
                {
                    "telemetry": telemetry.to_audit_dict(),
                    "verdict": verdict.to_dict(),
                },
            )
            return verdict

        rounded_damage = round(damage_index, 6)
        backlash = float(telemetry.measured_backlash_rad)
        max_backlash = float(spec.max_backlash_rad)
        derate_backlash = max_backlash * BACKLASH_DERATE_FRACTION

        loto_alerts: list[str] = []
        derate_alerts: list[str] = []

        if key in self._loto_latches:
            loto_alerts.append("LOTO_LATCH_ACTIVE")
        if damage_index >= float(spec.loto_damage_threshold):
            loto_alerts.append("MINER_DAMAGE_LOTO_EXCEEDED")
        if backlash > max_backlash:
            loto_alerts.append("EXCESSIVE_GEAR_BACKLASH_LOTO")

        if damage_index >= float(spec.derate_damage_threshold):
            derate_alerts.append("MINER_DAMAGE_DERATE_THRESHOLD")
        if backlash > derate_backlash:
            derate_alerts.append("ELEVATED_GEAR_BACKLASH_DERATE")

        if loto_alerts:
            self._loto_count += 1
            self._latch_loto(robot_id, joint_id, embodiment, loto_alerts, rounded_damage)
            verdict = WearGovernorVerdict(
                robot_id=robot_id,
                joint_id=joint_id,
                status="LOCKOUT_TAGOUT_REQUIRED",
                miner_damage_index=rounded_damage,
                torque_scale_factor=TORQUE_SCALE_LOTO,
                loto_latched=True,
                alerts=loto_alerts,
                physical_execution_authorized=False,
            )
        elif derate_alerts:
            self._derate_count += 1
            verdict = WearGovernorVerdict(
                robot_id=robot_id,
                joint_id=joint_id,
                status="DERATE_AND_SCHEDULE_PM",
                miner_damage_index=rounded_damage,
                torque_scale_factor=TORQUE_SCALE_DERATE,
                loto_latched=False,
                alerts=derate_alerts,
                physical_execution_authorized=False,
            )
        else:
            self._serviceable_count += 1
            verdict = WearGovernorVerdict(
                robot_id=robot_id,
                joint_id=joint_id,
                status="SERVICEABLE",
                miner_damage_index=rounded_damage,
                torque_scale_factor=TORQUE_SCALE_SERVICEABLE,
                loto_latched=False,
                alerts=[],
                physical_execution_authorized=False,
            )

        self._record_audit(
            "WEAR_VERDICT",
            {
                "telemetry": telemetry.to_audit_dict(),
                "verdict": verdict.to_dict(),
            },
        )
        return verdict

    def clear_loto_with_technician_signoff(
        self,
        robot_id: str,
        joint_id: str,
        tech_id: str,
        work_order_id: str,
        signoff_hmac: str,
    ) -> dict[str, Any]:
        """Clear an active LOTO latch only if the technician HMAC-SHA256 sign-off is valid."""
        robot_id_s = str(robot_id)
        joint_id_s = str(joint_id)
        tech_id_s = str(tech_id)
        work_order_s = str(work_order_id)
        key = (robot_id_s, joint_id_s)
        currently_latched = key in self._loto_latches

        if (
            not isinstance(signoff_hmac, str)
            or not robot_id_s.strip()
            or not joint_id_s.strip()
            or not tech_id_s.strip()
            or not work_order_s.strip()
            or not signoff_hmac.strip()
        ):
            self._loto_clear_rejected_count += 1
            record: dict[str, Any] = {
                "event": "LOTO_CLEAR_REJECTED",
                "robot_id": robot_id_s,
                "joint_id": joint_id_s,
                "tech_id": tech_id_s,
                "work_order_id": work_order_s,
                "cleared": False,
                "loto_latched": currently_latched,
                "reason": "INVALID_OR_EMPTY_SIGNOFF_FIELDS",
                "physical_execution_authorized": False,
            }
            self._loto_records.append(copy.deepcopy(record))
            self._record_audit("LOTO_CLEARANCE", {"loto_record": copy.deepcopy(record)})
            return record

        expected_hmac = compute_technician_signoff_hmac(
            robot_id_s,
            joint_id_s,
            tech_id_s,
            work_order_s,
            signoff_key=self._technician_signoff_key,
        )
        hmac_ok = hmac.compare_digest(signoff_hmac, expected_hmac)

        if not hmac_ok:
            self._loto_clear_rejected_count += 1
            record = {
                "event": "LOTO_CLEAR_REJECTED",
                "robot_id": robot_id_s,
                "joint_id": joint_id_s,
                "tech_id": tech_id_s,
                "work_order_id": work_order_s,
                "cleared": False,
                "loto_latched": currently_latched,
                "reason": "INVALID_TECHNICIAN_SIGNOFF_HMAC",
                "physical_execution_authorized": False,
            }
            self._loto_records.append(copy.deepcopy(record))
            self._record_audit("LOTO_CLEARANCE", {"loto_record": copy.deepcopy(record)})
            return record

        if not currently_latched:
            self._loto_clear_rejected_count += 1
            record = {
                "event": "LOTO_CLEAR_NOOP",
                "robot_id": robot_id_s,
                "joint_id": joint_id_s,
                "tech_id": tech_id_s,
                "work_order_id": work_order_s,
                "cleared": False,
                "loto_latched": False,
                "reason": "NO_ACTIVE_LOTO_LATCH",
                "physical_execution_authorized": False,
            }
            self._loto_records.append(copy.deepcopy(record))
            self._record_audit("LOTO_CLEARANCE", {"loto_record": copy.deepcopy(record)})
            return record

        # Valid technician HMAC and active LOTO latch -> clear latch
        del self._loto_latches[key]
        self._loto_clear_accepted_count += 1
        record = {
            "event": "LOTO_CLEARED",
            "robot_id": robot_id_s,
            "joint_id": joint_id_s,
            "tech_id": tech_id_s,
            "work_order_id": work_order_s,
            "cleared": True,
            "loto_latched": False,
            "reason": "TECHNICIAN_HMAC_VERIFIED",
            "physical_execution_authorized": False,
        }
        self._loto_records.append(copy.deepcopy(record))
        self._record_audit("LOTO_CLEARANCE", {"loto_record": copy.deepcopy(record)})
        return record

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Predictive Wear Maintenance Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.oif_v2.predictive_wear_maintenance.v1",
            "module": "gpai.robotics.predictive_wear_governor",
            "physical_execution_authorized": False,
            "summary": {
                "total_evaluations": self._total_evaluations,
                "serviceable_count": self._serviceable_count,
                "derate_count": self._derate_count,
                "loto_count": self._loto_count,
                "fail_closed_fault_count": self._fail_closed_fault_count,
                "active_loto_latch_count": len(self._loto_latches),
                "loto_clear_accepted_count": self._loto_clear_accepted_count,
                "loto_clear_rejected_count": self._loto_clear_rejected_count,
            },
            "specs": {
                name: spec.to_dict()
                for name, spec in sorted(self._specs.items())
            },
            "active_loto_latches": [
                copy.deepcopy(rec)
                for _, rec in sorted(self._loto_latches.items())
            ],
            "loto_records": copy.deepcopy(self._loto_records),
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
# OIF-v2 Maintenance Bundle Verification
# ---------------------------------------------------------------------------


def verify_wear_oif_v2_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []
    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    # Verify LOTO records enforce non-actuation
    loto_records = bundle.get("loto_records")
    if isinstance(loto_records, list):
        for idx, rec in enumerate(loto_records):
            if not isinstance(rec, dict) or rec.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"loto_records[{idx}].physical_execution_authorized must be False")
    else:
        errors.append("missing_or_invalid_loto_records")

    # Verify active LOTO latches enforce non-actuation
    active_latches = bundle.get("active_loto_latches")
    if isinstance(active_latches, list):
        for idx, rec in enumerate(active_latches):
            if not isinstance(rec, dict) or rec.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(
                    f"active_loto_latches[{idx}].physical_execution_authorized must be False"
                )
    else:
        errors.append("missing_or_invalid_active_loto_latches")

    # Verify hash-chained audit log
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
            if "verdict" in entry:
                verdict = entry.get("verdict")
                if not isinstance(verdict, dict) or verdict.get("physical_execution_authorized") is not False:
                    non_actuation_enforced = False
                    errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized must be False")
            if "loto_record" in entry:
                lrec = entry.get("loto_record")
                if not isinstance(lrec, dict) or lrec.get("physical_execution_authorized") is not False:
                    non_actuation_enforced = False
                    errors.append(
                        f"audit_log[{idx}].loto_record.physical_execution_authorized must be False"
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


def run_v120_wear_governor_suite() -> dict[str, Any]:
    """Run the 6-scenario deterministic v120 WS3 Predictive Wear Governor suite."""
    governor = PredictiveWearGovernor()
    scenarios: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # Scenario 1: Healthy actuator serviceable (SO-ARM100)
    t1 = ActuatorWearTelemetry(
        robot_id="so-arm100-cell-01",
        joint_id="shoulder_pitch",
        embodiment="SO-ARM100",
        cycles_completed=120_000.0,
        peak_torque_ratio=0.7,
        thermal_stress_cycles=5_000.0,
        measured_backlash_rad=0.008,
    )
    v1 = governor.evaluate(t1)
    s1_pass = (
        v1.status == "SERVICEABLE"
        and v1.torque_scale_factor == 1.0
        and v1.loto_latched is False
        and v1.miner_damage_index < 0.75
        and len(v1.alerts) == 0
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["healthy_actuator_serviceable"] = {
        "embodiment": "SO-ARM100",
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: Elevated fatigue D = 0.82 -> derated to 0.6 (XLeRobot)
    # D = (790_000 * 1.0^3 + 1.5 * 20_000) / 1_000_000 = 0.82
    t2 = ActuatorWearTelemetry(
        robot_id="xlerobot-mobile-02",
        joint_id="elbow_flex",
        embodiment="XLeRobot",
        cycles_completed=790_000.0,
        peak_torque_ratio=1.0,
        thermal_stress_cycles=20_000.0,
        measured_backlash_rad=0.015,
    )
    v2 = governor.evaluate(t2)
    s2_pass = (
        v2.status == "DERATE_AND_SCHEDULE_PM"
        and abs(v2.miner_damage_index - 0.82) < 1e-6
        and v2.torque_scale_factor == 0.6
        and v2.loto_latched is False
        and "MINER_DAMAGE_DERATE_THRESHOLD" in v2.alerts
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["elevated_fatigue_derated"] = {
        "embodiment": "XLeRobot",
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: Exhausted actuator D = 1.08 -> locked out with LOTO (Unitree G1)
    # D = (600_000 * 1.2^3 + 1.5 * 28_800) / 1_000_000 = (1_036_800 + 43_200) / 1_000_000 = 1.08
    t3 = ActuatorWearTelemetry(
        robot_id="unitree-g1-03",
        joint_id="left_knee_pitch",
        embodiment="Unitree G1",
        cycles_completed=600_000.0,
        peak_torque_ratio=1.2,
        thermal_stress_cycles=28_800.0,
        measured_backlash_rad=0.018,
    )
    v3 = governor.evaluate(t3)
    s3_pass = (
        v3.status == "LOCKOUT_TAGOUT_REQUIRED"
        and abs(v3.miner_damage_index - 1.08) < 1e-6
        and v3.torque_scale_factor == 0.0
        and v3.loto_latched is True
        and "MINER_DAMAGE_LOTO_EXCEEDED" in v3.alerts
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["exhausted_actuator_loto"] = {
        "embodiment": "Unitree G1",
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: Excessive gear backlash -> locked out with LOTO (Berkeley Humanoid Lite)
    t4 = ActuatorWearTelemetry(
        robot_id="bhl-biped-04",
        joint_id="right_hip_yaw",
        embodiment="Berkeley Humanoid Lite",
        cycles_completed=150_000.0,
        peak_torque_ratio=0.8,
        thermal_stress_cycles=4_000.0,
        measured_backlash_rad=0.032,
    )
    v4 = governor.evaluate(t4)
    s4_pass = (
        v4.status == "LOCKOUT_TAGOUT_REQUIRED"
        and v4.torque_scale_factor == 0.0
        and v4.loto_latched is True
        and "EXCESSIVE_GEAR_BACKLASH_LOTO" in v4.alerts
        and v4.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["excessive_backlash_loto"] = {
        "embodiment": "Berkeley Humanoid Lite",
        "passed": s4_pass,
        "verdict": v4.to_dict(),
    }

    # Scenario 5: Forged technician LOTO clear rejected while valid HMAC clears LOTO (Unitree G1)
    forged_clear = governor.clear_loto_with_technician_signoff(
        robot_id="unitree-g1-03",
        joint_id="left_knee_pitch",
        tech_id="tech-7741",
        work_order_id="WO-2026-9012",
        signoff_hmac="0" * 64,
    )
    still_locked_verdict = governor.evaluate(
        ActuatorWearTelemetry(
            robot_id="unitree-g1-03",
            joint_id="left_knee_pitch",
            embodiment="Unitree G1",
            cycles_completed=0.0,
            peak_torque_ratio=0.5,
            thermal_stress_cycles=0.0,
            measured_backlash_rad=0.004,
        )
    )
    valid_hmac = compute_technician_signoff_hmac(
        robot_id="unitree-g1-03",
        joint_id="left_knee_pitch",
        tech_id="tech-7741",
        work_order_id="WO-2026-9012",
    )
    valid_clear = governor.clear_loto_with_technician_signoff(
        robot_id="unitree-g1-03",
        joint_id="left_knee_pitch",
        tech_id="tech-7741",
        work_order_id="WO-2026-9012",
        signoff_hmac=valid_hmac,
    )
    post_clear_verdict = governor.evaluate(
        ActuatorWearTelemetry(
            robot_id="unitree-g1-03",
            joint_id="left_knee_pitch",
            embodiment="Unitree G1",
            cycles_completed=1_000.0,
            peak_torque_ratio=0.6,
            thermal_stress_cycles=0.0,
            measured_backlash_rad=0.004,
        )
    )
    s5_pass = (
        forged_clear["cleared"] is False
        and forged_clear["loto_latched"] is True
        and forged_clear["physical_execution_authorized"] is False
        and still_locked_verdict.status == "LOCKOUT_TAGOUT_REQUIRED"
        and still_locked_verdict.loto_latched is True
        and still_locked_verdict.torque_scale_factor == 0.0
        and valid_clear["cleared"] is True
        and valid_clear["loto_latched"] is False
        and valid_clear["physical_execution_authorized"] is False
        and post_clear_verdict.status == "SERVICEABLE"
        and post_clear_verdict.torque_scale_factor == 1.0
        and post_clear_verdict.loto_latched is False
        and post_clear_verdict.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["loto_hmac_forged_rejected_valid_clears"] = {
        "embodiment": "Unitree G1",
        "passed": s5_pass,
        "forged_clear": forged_clear,
        "still_locked_verdict": still_locked_verdict.to_dict(),
        "valid_clear": valid_clear,
        "post_clear_verdict": post_clear_verdict.to_dict(),
    }

    # Scenario 6: NaN backlash fail-closed (Quadrotor 3D)
    t6 = ActuatorWearTelemetry(
        robot_id="quad3d-uav-05",
        joint_id="rotor_esc_1",
        embodiment="Quadrotor 3D",
        cycles_completed=100_000.0,
        peak_torque_ratio=0.7,
        thermal_stress_cycles=2_000.0,
        measured_backlash_rad=float("nan"),
    )
    v6 = governor.evaluate(t6)
    s6_pass = (
        v6.status == "LOCKOUT_TAGOUT_REQUIRED"
        and v6.torque_scale_factor == 0.0
        and v6.loto_latched is True
        and "NON_FINITE_TELEMETRY:measured_backlash_rad" in v6.alerts
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["nan_backlash_fail_closed"] = {
        "embodiment": "Quadrotor 3D",
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # Export and verify HMAC-SHA256 signed OIF-v2 Maintenance Bundle + tamper check
    bundle = governor.export_oif_v2_bundle()
    bundle_verification = verify_wear_oif_v2_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["summary"]["loto_count"] = 0
    tamper_verification = verify_wear_oif_v2_bundle(tampered_bundle)
    tamper_rejection_verified = tamper_verification["valid"] is False

    all_passed = (
        fail_open_count == 0
        and all(item["passed"] is True for item in scenarios.values())
        and bundle_verification["valid"] is True
        and bundle["physical_execution_authorized"] is False
        and tamper_rejection_verified is True
    )

    return {
        "schema_version": "gpai.v120.wear_governor.v1",
        "module": "gpai.robotics.predictive_wear_governor",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle_sha256": bundle["oif_v2_bundle_sha256"],
        "oif_v2_hmac_signature": bundle["hmac_signature"],
        "oif_v2_bundle_verification": bundle_verification,
        "tamper_rejection_verified": tamper_rejection_verified,
        "summary": bundle["summary"],
        "physical_execution_authorized": False,
    }


__all__ = [
    "ActuatorWearSpec",
    "ActuatorWearTelemetry",
    "BACKLASH_DERATE_FRACTION",
    "DEFAULT_WEAR_SPECS",
    "MIN_TORQUE_RATIO",
    "PredictiveWearGovernor",
    "STRESS_EXPONENT_P",
    "SUPPORTED_EMBODIMENTS",
    "THERMAL_CYCLE_WEIGHT",
    "TORQUE_SCALE_DERATE",
    "TORQUE_SCALE_LOTO",
    "TORQUE_SCALE_SERVICEABLE",
    "VALID_STATUSES",
    "WearGovernorVerdict",
    "compute_palmgren_miner_damage",
    "compute_technician_signoff_hmac",
    "run_v120_wear_governor_suite",
    "verify_wear_oif_v2_bundle",
]
