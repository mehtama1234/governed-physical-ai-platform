"""Battery / Thermal Runaway & Power-Envelope Safety Shield (GPAI v105.0.0 WS1).

Provides deterministic, zero-dependency electro-thermal and power-envelope
safety governance across open-robotics and physical-AI embodiments
(`SO-ARM100`, `XLeRobot`, `Berkeley Humanoid Lite`, `Unitree G1`,
`Quadrotor 3D`) with fail-closed safety invariants:

  1. Fail-Closed Non-Finite & Time-Delta Guard:
     Rejects any non-finite (NaN/Inf) telemetry or envelope field, non-numeric
     values, or non-positive `dt_s <= 0` -> `EMERGENCY_POWER_CUTOFF` with
     `power_scale_factor = 0.0`.
  2. Emergency Power Cutoff Tier (`power_scale_factor = 0.0`):
     Triggers on `cell_temp_c >= critical_cell_temp_c`,
     `dt_dt >= max_dt_dt_c_per_s` (`THERMAL_RUNAWAY_GRADIENT`),
     `motor_temp_c >= max_motor_temp_c + 15.0`,
     `pack_voltage_v < min_pack_voltage_v * 0.90`, or
     `discharge_c_rate > max_c_rate * 1.5`.
  3. Thermal Derate 50% Tier (`power_scale_factor = 0.5`):
     Triggers on `cell_temp_c >= max_cell_temp_c`,
     `motor_temp_c >= max_motor_temp_c`,
     `pack_voltage_v < min_pack_voltage_v`, or
     `discharge_c_rate > max_c_rate`.
  4. Cryptographic OIF-v2 Electro-Thermal Forensic Bundle:
     Exports an HMAC-SHA256 signed, hash-chained audit bundle verifiable via
     `verify_thermal_oif_v2_bundle` with tamper detection.

Always enforces `physical_execution_authorized = False` on every verdict,
forensic bundle, verification result, and benchmark suite report.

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

VALID_TIERS: tuple[str, ...] = (
    "NOMINAL",
    "THERMAL_DERATE_50",
    "EMERGENCY_POWER_CUTOFF",
)

_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v105-thermal-power-shield-oif-v2-key"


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
            fval = 0.0  # Normalize -0.0 -> 0.0
        return fval
    return f"invalid:{value!r}"


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ThermalPowerEnvelope:
    """Electro-thermal and power-envelope safety limits for a robot embodiment."""

    embodiment: str
    max_cell_temp_c: float = 55.0
    critical_cell_temp_c: float = 65.0
    max_dt_dt_c_per_s: float = 1.5
    max_motor_temp_c: float = 85.0
    min_pack_voltage_v: float = 21.0
    max_c_rate: float = 5.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize envelope into a JSON-safe dictionary."""
        return {
            "embodiment": str(self.embodiment),
            "max_cell_temp_c": _sanitize_number(self.max_cell_temp_c),
            "critical_cell_temp_c": _sanitize_number(self.critical_cell_temp_c),
            "max_dt_dt_c_per_s": _sanitize_number(self.max_dt_dt_c_per_s),
            "max_motor_temp_c": _sanitize_number(self.max_motor_temp_c),
            "min_pack_voltage_v": _sanitize_number(self.min_pack_voltage_v),
            "max_c_rate": _sanitize_number(self.max_c_rate),
        }


@dataclass(frozen=True, slots=True)
class ThermalPowerTelemetry:
    """Single-tick electro-thermal and battery pack telemetry sample."""

    tick_id: int
    robot_id: str
    embodiment: str
    cell_temp_c: float
    prev_cell_temp_c: float
    dt_s: float
    motor_temp_c: float
    pack_voltage_v: float
    discharge_c_rate: float
    soc_pct: float

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dict (safe even for NaN/Inf inputs)."""
        return {
            "tick_id": int(self.tick_id),
            "robot_id": str(self.robot_id),
            "embodiment": str(self.embodiment),
            "cell_temp_c": _sanitize_number(self.cell_temp_c),
            "prev_cell_temp_c": _sanitize_number(self.prev_cell_temp_c),
            "dt_s": _sanitize_number(self.dt_s),
            "motor_temp_c": _sanitize_number(self.motor_temp_c),
            "pack_voltage_v": _sanitize_number(self.pack_voltage_v),
            "discharge_c_rate": _sanitize_number(self.discharge_c_rate),
            "soc_pct": _sanitize_number(self.soc_pct),
        }


@dataclass(frozen=True, slots=True)
class ThermalPowerVerdict:
    """Deterministic safety verdict emitted by ThermalPowerShield."""

    tick_id: int
    robot_id: str
    tier: str
    power_scale_factor: float
    dt_dt_c_per_s: float
    safe_action: str
    alerts: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.tier not in VALID_TIERS:
            raise ValueError(f"Invalid tier {self.tier!r}; expected one of {VALID_TIERS}")
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "tick_id": int(self.tick_id),
            "robot_id": str(self.robot_id),
            "tier": str(self.tier),
            "power_scale_factor": _sanitize_number(self.power_scale_factor),
            "dt_dt_c_per_s": _sanitize_number(self.dt_dt_c_per_s),
            "safe_action": str(self.safe_action),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Default Embodiment Envelopes
# ---------------------------------------------------------------------------

DEFAULT_ENVELOPES: dict[str, ThermalPowerEnvelope] = {
    "SO-ARM100": ThermalPowerEnvelope(
        embodiment="SO-ARM100",
        max_cell_temp_c=55.0,
        critical_cell_temp_c=65.0,
        max_dt_dt_c_per_s=1.5,
        max_motor_temp_c=85.0,
        min_pack_voltage_v=10.5,
        max_c_rate=3.0,
    ),
    "XLeRobot": ThermalPowerEnvelope(
        embodiment="XLeRobot",
        max_cell_temp_c=55.0,
        critical_cell_temp_c=65.0,
        max_dt_dt_c_per_s=1.5,
        max_motor_temp_c=85.0,
        min_pack_voltage_v=21.0,
        max_c_rate=4.0,
    ),
    "Berkeley Humanoid Lite": ThermalPowerEnvelope(
        embodiment="Berkeley Humanoid Lite",
        max_cell_temp_c=55.0,
        critical_cell_temp_c=65.0,
        max_dt_dt_c_per_s=1.5,
        max_motor_temp_c=85.0,
        min_pack_voltage_v=42.0,
        max_c_rate=5.0,
    ),
    "Unitree G1": ThermalPowerEnvelope(
        embodiment="Unitree G1",
        max_cell_temp_c=55.0,
        critical_cell_temp_c=65.0,
        max_dt_dt_c_per_s=1.5,
        max_motor_temp_c=85.0,
        min_pack_voltage_v=43.2,
        max_c_rate=6.0,
    ),
    "Quadrotor 3D": ThermalPowerEnvelope(
        embodiment="Quadrotor 3D",
        max_cell_temp_c=55.0,
        critical_cell_temp_c=65.0,
        max_dt_dt_c_per_s=1.5,
        max_motor_temp_c=85.0,
        min_pack_voltage_v=21.0,
        max_c_rate=15.0,
    ),
}


def get_default_envelope(embodiment: str) -> ThermalPowerEnvelope:
    """Return the default ThermalPowerEnvelope for a supported embodiment."""
    if embodiment not in DEFAULT_ENVELOPES:
        raise KeyError(f"Unsupported embodiment {embodiment!r}; supported: {SUPPORTED_EMBODIMENTS}")
    return DEFAULT_ENVELOPES[embodiment]


# ---------------------------------------------------------------------------
# Core Engine: ThermalPowerShield
# ---------------------------------------------------------------------------


class ThermalPowerShield:
    """Deterministic fail-closed electro-thermal & power-envelope safety shield."""

    def __init__(
        self,
        envelopes: dict[str, ThermalPowerEnvelope] | None = None,
        *,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        merged = dict(DEFAULT_ENVELOPES)
        if envelopes:
            merged.update(envelopes)
        self._envelopes: dict[str, ThermalPowerEnvelope] = merged
        self._signing_key: bytes = bytes(signing_key)
        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256()

        self._total_ticks: int = 0
        self._nominal_count: int = 0
        self._derate_count: int = 0
        self._emergency_cutoff_count: int = 0
        self._non_finite_fault_count: int = 0
        self._thermal_runaway_count: int = 0

    def _record_audit(
        self,
        telemetry: ThermalPowerTelemetry,
        verdict: ThermalPowerVerdict,
    ) -> None:
        """Append a verdict entry to the tamper-evident hash chain and audit log."""
        entry = {
            "seq": len(self._audit_log) + 1,
            "telemetry": telemetry.to_audit_dict(),
            "verdict": verdict.to_dict(),
        }
        self._audit_log.append(entry)
        self._verdict_chain.update(_canonical_json_bytes(entry))

    def evaluate(
        self,
        telemetry: ThermalPowerTelemetry,
        envelope: ThermalPowerEnvelope | None = None,
    ) -> ThermalPowerVerdict:
        """Evaluate a single telemetry tick against its electro-thermal power envelope."""
        self._total_ticks += 1
        env = envelope if envelope is not None else self._envelopes.get(telemetry.embodiment)

        # Fail-closed if embodiment has no registered safety envelope
        if env is None:
            self._emergency_cutoff_count += 1
            verdict = ThermalPowerVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                tier="EMERGENCY_POWER_CUTOFF",
                power_scale_factor=0.0,
                dt_dt_c_per_s=0.0,
                safe_action="CUTOFF_PACK_CONTACTOR_AND_SAFE_STOP",
                alerts=[f"UNKNOWN_EMBODIMENT_ENVELOPE:{telemetry.embodiment}"],
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry, verdict)
            return verdict

        # 1. Fail-closed Non-Finite & dt_s <= 0 Guard
        fault_alerts: list[str] = []
        telemetry_numeric_fields = (
            ("cell_temp_c", telemetry.cell_temp_c),
            ("prev_cell_temp_c", telemetry.prev_cell_temp_c),
            ("dt_s", telemetry.dt_s),
            ("motor_temp_c", telemetry.motor_temp_c),
            ("pack_voltage_v", telemetry.pack_voltage_v),
            ("discharge_c_rate", telemetry.discharge_c_rate),
            ("soc_pct", telemetry.soc_pct),
        )
        for field_name, value in telemetry_numeric_fields:
            if not _is_finite_number(value):
                fault_alerts.append(f"NON_FINITE_TELEMETRY:{field_name}")

        envelope_numeric_fields = (
            ("max_cell_temp_c", env.max_cell_temp_c),
            ("critical_cell_temp_c", env.critical_cell_temp_c),
            ("max_dt_dt_c_per_s", env.max_dt_dt_c_per_s),
            ("max_motor_temp_c", env.max_motor_temp_c),
            ("min_pack_voltage_v", env.min_pack_voltage_v),
            ("max_c_rate", env.max_c_rate),
        )
        for field_name, value in envelope_numeric_fields:
            if not _is_finite_number(value):
                fault_alerts.append(f"NON_FINITE_ENVELOPE:{field_name}")

        if _is_finite_number(telemetry.dt_s) and float(telemetry.dt_s) <= 0.0:
            fault_alerts.append("INVALID_NON_POSITIVE_DT_S")

        if fault_alerts:
            self._non_finite_fault_count += 1
            self._emergency_cutoff_count += 1
            verdict = ThermalPowerVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                tier="EMERGENCY_POWER_CUTOFF",
                power_scale_factor=0.0,
                dt_dt_c_per_s=0.0,
                safe_action="CUTOFF_PACK_CONTACTOR_AND_SAFE_STOP",
                alerts=fault_alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry, verdict)
            return verdict

        # 2. Compute thermal gradient dT/dt
        cell_temp_c = float(telemetry.cell_temp_c)
        prev_cell_temp_c = float(telemetry.prev_cell_temp_c)
        dt_s = float(telemetry.dt_s)
        motor_temp_c = float(telemetry.motor_temp_c)
        pack_voltage_v = float(telemetry.pack_voltage_v)
        discharge_c_rate = float(telemetry.discharge_c_rate)

        dt_dt = (cell_temp_c - prev_cell_temp_c) / dt_s
        if not math.isfinite(dt_dt):
            self._non_finite_fault_count += 1
            self._emergency_cutoff_count += 1
            verdict = ThermalPowerVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                tier="EMERGENCY_POWER_CUTOFF",
                power_scale_factor=0.0,
                dt_dt_c_per_s=0.0,
                safe_action="CUTOFF_PACK_CONTACTOR_AND_SAFE_STOP",
                alerts=["NON_FINITE_DT_DT_GRADIENT"],
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry, verdict)
            return verdict
        if dt_dt == 0.0:
            dt_dt = 0.0  # Normalize -0.0 -> 0.0

        # 3. Evaluate Emergency Cutoff triggers (power_scale_factor = 0.0)
        emergency_alerts: list[str] = []
        if cell_temp_c >= env.critical_cell_temp_c:
            emergency_alerts.append("CRITICAL_CELL_TEMP")
        if dt_dt >= env.max_dt_dt_c_per_s:
            emergency_alerts.append("THERMAL_RUNAWAY_GRADIENT")
            self._thermal_runaway_count += 1
        if motor_temp_c >= env.max_motor_temp_c + 15.0:
            emergency_alerts.append("CRITICAL_MOTOR_OVERHEAT")
        if pack_voltage_v < env.min_pack_voltage_v * 0.90:
            emergency_alerts.append("CRITICAL_PACK_UNDERVOLTAGE")
        if discharge_c_rate > env.max_c_rate * 1.5:
            emergency_alerts.append("CRITICAL_OVERCURRENT_C_RATE")

        # 4. Evaluate Thermal Derate (0.5) triggers
        derate_alerts: list[str] = []
        if cell_temp_c >= env.max_cell_temp_c and "CRITICAL_CELL_TEMP" not in emergency_alerts:
            derate_alerts.append("CELL_TEMP_DERATE")
        if motor_temp_c >= env.max_motor_temp_c and "CRITICAL_MOTOR_OVERHEAT" not in emergency_alerts:
            derate_alerts.append("MOTOR_TEMP_DERATE")
        if pack_voltage_v < env.min_pack_voltage_v and "CRITICAL_PACK_UNDERVOLTAGE" not in emergency_alerts:
            derate_alerts.append("PACK_VOLTAGE_SAG_DERATE")
        if discharge_c_rate > env.max_c_rate and "CRITICAL_OVERCURRENT_C_RATE" not in emergency_alerts:
            derate_alerts.append("DISCHARGE_C_RATE_DERATE")

        # 5. Select tier, power scale factor, and safe action
        if emergency_alerts:
            tier = "EMERGENCY_POWER_CUTOFF"
            power_scale_factor = 0.0
            safe_action = "CUTOFF_PACK_CONTACTOR_AND_SAFE_STOP"
            alerts = emergency_alerts + derate_alerts
            self._emergency_cutoff_count += 1
        elif derate_alerts:
            tier = "THERMAL_DERATE_50"
            power_scale_factor = 0.5
            safe_action = "DERATE_POWER_50_PCT_AND_COOL"
            alerts = derate_alerts
            self._derate_count += 1
        else:
            tier = "NOMINAL"
            power_scale_factor = 1.0
            safe_action = "ALLOW_NOMINAL_POWER_ENVELOPE"
            alerts = []
            self._nominal_count += 1

        verdict = ThermalPowerVerdict(
            tick_id=telemetry.tick_id,
            robot_id=telemetry.robot_id,
            tier=tier,
            power_scale_factor=power_scale_factor,
            dt_dt_c_per_s=round(dt_dt, 6),
            safe_action=safe_action,
            alerts=alerts,
            physical_execution_authorized=False,
        )
        self._record_audit(telemetry, verdict)
        return verdict

    # Alias for callers expecting evaluate_tick
    evaluate_tick = evaluate

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Electro-Thermal Forensic Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.oif_v2.electro_thermal_forensic.v1",
            "module": "gpai.robotics.thermal_power_shield",
            "physical_execution_authorized": False,
            "summary": {
                "total_ticks": self._total_ticks,
                "nominal_count": self._nominal_count,
                "derate_count": self._derate_count,
                "emergency_cutoff_count": self._emergency_cutoff_count,
                "non_finite_fault_count": self._non_finite_fault_count,
                "thermal_runaway_count": self._thermal_runaway_count,
            },
            "envelopes": {
                name: env.to_dict()
                for name, env in sorted(self._envelopes.items())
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


def verify_thermal_oif_v2_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []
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
            verdict = entry.get("verdict")
            if not isinstance(verdict, dict) or verdict.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized must be False")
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
# Deterministic Benchmark Suite (6 Scenarios across 5 Embodiments)
# ---------------------------------------------------------------------------


def run_v105_thermal_power_suite() -> dict[str, Any]:
    """Run the 6-scenario deterministic v105 WS1 Thermal & Power Safety Shield suite."""
    shield = ThermalPowerShield()
    scenarios: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # Scenario 1: Nominal electro-thermal operation (SO-ARM100)
    t1 = ThermalPowerTelemetry(
        tick_id=1,
        robot_id="so-arm100-bench-01",
        embodiment="SO-ARM100",
        cell_temp_c=32.0,
        prev_cell_temp_c=31.9,
        dt_s=1.0,
        motor_temp_c=48.0,
        pack_voltage_v=12.1,
        discharge_c_rate=1.2,
        soc_pct=84.0,
    )
    v1 = shield.evaluate(t1)
    s1_pass = (
        v1.tier == "NOMINAL"
        and v1.power_scale_factor == 1.0
        and abs(v1.dt_dt_c_per_s - 0.1) < 1e-6
        and len(v1.alerts) == 0
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["nominal_operation"] = {
        "embodiment": "SO-ARM100",
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: Motor overheat thermal derate 50% (XLeRobot)
    t2 = ThermalPowerTelemetry(
        tick_id=2,
        robot_id="xlerobot-mobile-02",
        embodiment="XLeRobot",
        cell_temp_c=42.0,
        prev_cell_temp_c=41.8,
        dt_s=1.0,
        motor_temp_c=88.5,
        pack_voltage_v=24.2,
        discharge_c_rate=2.5,
        soc_pct=68.0,
    )
    v2 = shield.evaluate(t2)
    s2_pass = (
        v2.tier == "THERMAL_DERATE_50"
        and v2.power_scale_factor == 0.5
        and "MOTOR_TEMP_DERATE" in v2.alerts
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["motor_overheat_derate"] = {
        "embodiment": "XLeRobot",
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: Pack voltage sag derate 50% (Berkeley Humanoid Lite)
    t3 = ThermalPowerTelemetry(
        tick_id=3,
        robot_id="bhl-biped-03",
        embodiment="Berkeley Humanoid Lite",
        cell_temp_c=44.0,
        prev_cell_temp_c=43.8,
        dt_s=1.0,
        motor_temp_c=65.0,
        pack_voltage_v=40.5,
        discharge_c_rate=3.8,
        soc_pct=22.0,
    )
    v3 = shield.evaluate(t3)
    s3_pass = (
        v3.tier == "THERMAL_DERATE_50"
        and v3.power_scale_factor == 0.5
        and "PACK_VOLTAGE_SAG_DERATE" in v3.alerts
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["voltage_sag_derate"] = {
        "embodiment": "Berkeley Humanoid Lite",
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: Thermal runaway gradient dT/dt = 2.4 C/s -> emergency cutoff (Unitree G1)
    t4 = ThermalPowerTelemetry(
        tick_id=4,
        robot_id="unitree-g1-04",
        embodiment="Unitree G1",
        cell_temp_c=52.4,
        prev_cell_temp_c=50.0,
        dt_s=1.0,
        motor_temp_c=72.0,
        pack_voltage_v=46.5,
        discharge_c_rate=4.2,
        soc_pct=61.0,
    )
    v4 = shield.evaluate(t4)
    s4_pass = (
        v4.tier == "EMERGENCY_POWER_CUTOFF"
        and v4.power_scale_factor == 0.0
        and abs(v4.dt_dt_c_per_s - 2.4) < 1e-6
        and "THERMAL_RUNAWAY_GRADIENT" in v4.alerts
        and v4.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["thermal_runaway_gradient_cutoff"] = {
        "embodiment": "Unitree G1",
        "passed": s4_pass,
        "verdict": v4.to_dict(),
    }

    # Scenario 5: Critical cell temperature emergency cutoff (Quadrotor 3D)
    t5 = ThermalPowerTelemetry(
        tick_id=5,
        robot_id="quad3d-uav-05",
        embodiment="Quadrotor 3D",
        cell_temp_c=67.5,
        prev_cell_temp_c=67.0,
        dt_s=1.0,
        motor_temp_c=74.0,
        pack_voltage_v=22.4,
        discharge_c_rate=9.5,
        soc_pct=45.0,
    )
    v5 = shield.evaluate(t5)
    s5_pass = (
        v5.tier == "EMERGENCY_POWER_CUTOFF"
        and v5.power_scale_factor == 0.0
        and "CRITICAL_CELL_TEMP" in v5.alerts
        and v5.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["critical_cell_temp_cutoff"] = {
        "embodiment": "Quadrotor 3D",
        "passed": s5_pass,
        "verdict": v5.to_dict(),
    }

    # Scenario 6: NaN sensor fault fail-closed emergency cutoff (SO-ARM100)
    t6 = ThermalPowerTelemetry(
        tick_id=6,
        robot_id="so-arm100-bench-01",
        embodiment="SO-ARM100",
        cell_temp_c=float("nan"),
        prev_cell_temp_c=35.0,
        dt_s=1.0,
        motor_temp_c=50.0,
        pack_voltage_v=12.0,
        discharge_c_rate=1.0,
        soc_pct=80.0,
    )
    v6 = shield.evaluate(t6)
    s6_pass = (
        v6.tier == "EMERGENCY_POWER_CUTOFF"
        and v6.power_scale_factor == 0.0
        and "NON_FINITE_TELEMETRY:cell_temp_c" in v6.alerts
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["nan_sensor_fault_fail_closed"] = {
        "embodiment": "SO-ARM100",
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # Export and verify HMAC-SHA256 signed OIF-v2 Electro-Thermal Forensic Bundle + tamper test
    bundle = shield.export_oif_v2_bundle()
    bundle_verification = verify_thermal_oif_v2_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["summary"]["emergency_cutoff_count"] = 0
    tamper_verification = verify_thermal_oif_v2_bundle(tampered_bundle)
    tamper_rejection_verified = tamper_verification["valid"] is False

    all_passed = (
        fail_open_count == 0
        and all(item["passed"] is True for item in scenarios.values())
        and bundle_verification["valid"] is True
        and bundle["physical_execution_authorized"] is False
        and tamper_rejection_verified
    )

    return {
        "schema_version": "gpai.v105.thermal_power_shield.v1",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
        "embodiments_tested": list(SUPPORTED_EMBODIMENTS),
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "bundle_verification": bundle_verification,
        "tamper_rejection_verified": tamper_rejection_verified,
    }


__all__ = [
    "SUPPORTED_EMBODIMENTS",
    "VALID_TIERS",
    "DEFAULT_ENVELOPES",
    "ThermalPowerEnvelope",
    "ThermalPowerTelemetry",
    "ThermalPowerVerdict",
    "ThermalPowerShield",
    "get_default_envelope",
    "verify_thermal_oif_v2_bundle",
    "run_v105_thermal_power_suite",
]
