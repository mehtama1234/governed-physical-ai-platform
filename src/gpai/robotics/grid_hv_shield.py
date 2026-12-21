"""NFPA 70E / IEEE 516 Autonomous Energy-Grid & HV Substation Shield (GPAI v155.0.0 WS2).

Provides deterministic, zero-dependency high-voltage substation and transmission-line
inspection safety governance for autonomous field robotics (`SUBSTATION_QUADRUPED`,
`LINE_INSPECTION_UAV`, `TRANSFORMER_CRAWLER`) across standard voltage classes
(`15KV`, `69KV`, `138KV`, `230KV`, `500KV`):

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean, non-numeric, or negative
     telemetry value, unknown `voltage_class`, invalid `timestamp_ms`, empty
     identifiers, or `commanded_speed_mps < 0` -> `HV_EMERGENCY_RETREAT`
     (`approved=False`, `effective_speed_mps=0.0`).
  2. Hard High-Voltage Emergency Retreat (`HV_EMERGENCY_RETREAT`, speed `0.0`):
     Triggers on:
       - `conductor_clearance_m < VOLTAGE_MAD_M[voltage_class]`
         (`MAD_CLEARANCE_BREACH`)
       - `arc_flash_cal_cm2 >= 8.0` (`ARC_FLASH_INCIDENT_ENERGY_TRIP`)
       - `emi_noise_db >= 85.0` (`EMI_CORONA_SENSOR_SATURATION`)
       - `transformer_temp_c >= 115.0` (`TRANSFORMER_THERMAL_HAZARD`)
  3. Deterministic Standoff Derating (`DERATE_STANDOFF_HOLD`, speed `<= 0.5 * cmd`):
     Triggers when `conductor_clearance_m < 1.25 * VOLTAGE_MAD_M[voltage_class]`
     or `arc_flash_cal_cm2 >= 4.0`, scaling speed monotonically down from
     `0.5 * commanded_speed_mps` toward `0.0` as telemetry approaches the hard
     retreat threshold.
  4. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_grid_hv_oif_v2_bundle`.

Always enforces `physical_execution_authorized = False` on every telemetry
record, verdict, OIF-v2 bundle, and benchmark suite output.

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
# Constants & NFPA 70E / IEEE 516 Limits
# ---------------------------------------------------------------------------

VOLTAGE_MAD_M: dict[str, float] = {
    "15KV": 0.90,
    "69KV": 1.30,
    "138KV": 1.80,
    "230KV": 2.40,
    "500KV": 3.80,
}

VALID_EMBODIMENTS: tuple[str, ...] = (
    "SUBSTATION_QUADRUPED",
    "LINE_INSPECTION_UAV",
    "TRANSFORMER_CRAWLER",
)

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_INSPECTION",
    "DERATE_STANDOFF_HOLD",
    "HV_EMERGENCY_RETREAT",
)

STANDOFF_DERATE_MULTIPLIER: float = 1.25
ARC_FLASH_DERATE_CAL_CM2: float = 4.0
ARC_FLASH_RETREAT_CAL_CM2: float = 8.0
EMI_SATURATION_RETREAT_DB: float = 85.0
TRANSFORMER_THERMAL_RETREAT_C: float = 115.0
MAX_DERATE_SPEED_FACTOR: float = 0.5

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.grid_hv.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v155.grid_hv_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v155.grid_hv.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v155-grid-hv-oif-v2-hmac-material"


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object to deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _normalize_signing_material(signing_key: bytes | str | None) -> bytes:
    """Convert optional signing material to non-empty UTF-8 bytes."""
    if signing_key is None:
        return _DEFAULT_HMAC_MATERIAL
    if isinstance(signing_key, bytes):
        return signing_key if signing_key else _DEFAULT_HMAC_MATERIAL
    if isinstance(signing_key, str):
        encoded = signing_key.encode("utf-8")
        return encoded if encoded else _DEFAULT_HMAC_MATERIAL
    raise TypeError("signing_key must be bytes, str, or None")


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


def _sanitize_int(value: Any) -> int | str:
    """Convert integer fields into JSON-safe values without crashing on bad inputs."""
    if isinstance(value, bool):
        return f"bool:{value}"
    if isinstance(value, int):
        return value
    return f"invalid:{value!r}"


def _compute_domain_hmac(unsigned_body: dict[str, Any], signing_material: bytes) -> str:
    """Compute domain-separated HMAC-SHA256 over canonical unsigned bundle bytes."""
    payload = _canonical_json_bytes(unsigned_body)
    domain_prefix = OIF_V2_DOMAIN_SEPARATOR.encode("utf-8") + b"\x00"
    return hmac.new(signing_material, domain_prefix + payload, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GridHVTelemetry:
    """Single-tick NFPA 70E / IEEE 516 high-voltage substation telemetry sample."""

    robot_id: str
    embodiment: str
    voltage_class: str
    conductor_clearance_m: float
    arc_flash_cal_cm2: float
    emi_noise_db: float
    transformer_temp_c: float
    commanded_speed_mps: float
    timestamp_ms: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dictionary (safe for NaN/Inf)."""
        return {
            "robot_id": str(self.robot_id),
            "embodiment": str(self.embodiment),
            "voltage_class": str(self.voltage_class),
            "conductor_clearance_m": _sanitize_number(self.conductor_clearance_m),
            "arc_flash_cal_cm2": _sanitize_number(self.arc_flash_cal_cm2),
            "emi_noise_db": _sanitize_number(self.emi_noise_db),
            "transformer_temp_c": _sanitize_number(self.transformer_temp_c),
            "commanded_speed_mps": _sanitize_number(self.commanded_speed_mps),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class GridHVVerdict:
    """Deterministic high-voltage safety verdict emitted by GridHVShield."""

    robot_id: str
    approved: bool
    action: str
    effective_speed_mps: float
    rejection_reasons: tuple[str, ...]
    oif_v2_bundle: dict[str, Any]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.action not in VALID_ACTIONS:
            raise ValueError(f"Invalid action {self.action!r}; expected one of {VALID_ACTIONS}")
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")
        if not _is_finite_number(self.effective_speed_mps) or float(self.effective_speed_mps) < 0.0:
            raise ValueError("effective_speed_mps must be a finite non-negative float")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "robot_id": str(self.robot_id),
            "approved": bool(self.approved),
            "action": str(self.action),
            "effective_speed_mps": float(self.effective_speed_mps),
            "rejection_reasons": list(self.rejection_reasons),
            "oif_v2_bundle": copy.deepcopy(self.oif_v2_bundle),
            "attestation_hmac": str(self.attestation_hmac),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# OIF-v2 Verification Helper
# ---------------------------------------------------------------------------


def verify_grid_hv_oif_v2_bundle(
    bundle: dict[str, Any],
    signing_key: bytes | str | None = None,
) -> bool:
    """Verify domain-separated HMAC-SHA256 and integrity invariants on an OIF-v2 bundle.

    Fail-closed: returns False on malformed input, missing fields, tampered
    payloads, non-False `physical_execution_authorized`, or invalid signatures.
    """
    if not isinstance(bundle, dict):
        return False

    if bundle.get("physical_execution_authorized") is not False:
        return False
    if bundle.get("schema_version") != OIF_V2_SCHEMA_VERSION:
        return False
    if bundle.get("domain") != OIF_V2_DOMAIN_SEPARATOR:
        return False

    recorded_sha = bundle.get("payload_sha256")
    recorded_hmac = bundle.get("attestation_hmac")
    if not isinstance(recorded_sha, str) or not recorded_sha:
        return False
    if not isinstance(recorded_hmac, str) or not recorded_hmac:
        return False

    telemetry_obj = bundle.get("telemetry")
    if not isinstance(telemetry_obj, dict):
        return False
    if telemetry_obj.get("physical_execution_authorized") is not False:
        return False

    decision_obj = bundle.get("decision")
    if not isinstance(decision_obj, dict):
        return False
    if decision_obj.get("physical_execution_authorized") is not False:
        return False

    unsigned_body = {
        k: v
        for k, v in bundle.items()
        if k not in ("payload_sha256", "attestation_hmac")
    }

    try:
        canonical = _canonical_json_bytes(unsigned_body)
        material = _normalize_signing_material(signing_key)
    except (TypeError, ValueError):
        return False

    expected_sha = hashlib.sha256(canonical).hexdigest()
    if not hmac.compare_digest(recorded_sha, expected_sha):
        return False

    expected_hmac = _compute_domain_hmac(unsigned_body, material)
    return hmac.compare_digest(recorded_hmac, expected_hmac)


# ---------------------------------------------------------------------------
# Core Engine: GridHVShield
# ---------------------------------------------------------------------------


class GridHVShield:
    """Deterministic fail-closed NFPA 70E / IEEE 516 high-voltage safety shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: GridHVTelemetry,
        *,
        approved: bool,
        action: str,
        effective_speed_mps: float,
        rejection_reasons: tuple[str, ...],
        derate_triggers: tuple[str, ...],
        mad_limit_m: float | None,
    ) -> tuple[dict[str, Any], str]:
        """Build and HMAC-seal an OIF-v2 forensic bundle for a single verdict."""
        unsigned_body: dict[str, Any] = {
            "schema_version": OIF_V2_SCHEMA_VERSION,
            "domain": OIF_V2_DOMAIN_SEPARATOR,
            "robot_id": str(telemetry.robot_id),
            "embodiment": str(telemetry.embodiment),
            "voltage_class": str(telemetry.voltage_class),
            "mad_limit_m": mad_limit_m,
            "timestamp_ms": _sanitize_int(telemetry.timestamp_ms),
            "telemetry": telemetry.to_audit_dict(),
            "decision": {
                "approved": bool(approved),
                "action": str(action),
                "effective_speed_mps": float(effective_speed_mps),
                "rejection_reasons": list(rejection_reasons),
                "derate_triggers": list(derate_triggers),
                "physical_execution_authorized": False,
            },
            "physical_execution_authorized": False,
        }
        canonical = _canonical_json_bytes(unsigned_body)
        payload_sha256 = hashlib.sha256(canonical).hexdigest()
        attestation_hmac = _compute_domain_hmac(unsigned_body, self._signing_material)

        bundle = dict(unsigned_body)
        bundle["payload_sha256"] = payload_sha256
        bundle["attestation_hmac"] = attestation_hmac
        return bundle, attestation_hmac

    def evaluate(self, telemetry: GridHVTelemetry) -> GridHVVerdict:
        """Evaluate HV substation telemetry and return a signed fail-closed verdict."""
        if not isinstance(telemetry, GridHVTelemetry):
            raise TypeError("telemetry must be a GridHVTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.robot_id, str) or not telemetry.robot_id.strip():
            validation_errors.append("INVALID_ROBOT_ID")
        if not isinstance(telemetry.embodiment, str) or not telemetry.embodiment.strip():
            validation_errors.append("INVALID_EMBODIMENT")

        voltage_valid = (
            isinstance(telemetry.voltage_class, str)
            and telemetry.voltage_class in VOLTAGE_MAD_M
        )
        mad_limit_m: float | None = (
            VOLTAGE_MAD_M[telemetry.voltage_class] if voltage_valid else None
        )
        if not voltage_valid:
            validation_errors.append("UNKNOWN_VOLTAGE_CLASS")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TELEMETRY:timestamp_ms")

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("conductor_clearance_m", telemetry.conductor_clearance_m),
            ("arc_flash_cal_cm2", telemetry.arc_flash_cal_cm2),
            ("emi_noise_db", telemetry.emi_noise_db),
            ("transformer_temp_c", telemetry.transformer_temp_c),
            ("commanded_speed_mps", telemetry.commanded_speed_mps),
        )
        for field_name, raw_value in numeric_fields:
            if not _is_finite_number(raw_value):
                validation_errors.append(f"NON_FINITE_TELEMETRY:{field_name}")
            elif float(raw_value) < 0.0:
                validation_errors.append(f"NEGATIVE_TELEMETRY:{field_name}")

        if validation_errors:
            reasons = tuple(validation_errors)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="HV_EMERGENCY_RETREAT",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
                mad_limit_m=mad_limit_m,
            )
            return GridHVVerdict(
                robot_id=str(telemetry.robot_id),
                approved=False,
                action="HV_EMERGENCY_RETREAT",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        assert mad_limit_m is not None  # Guaranteed by voltage_valid check above
        clearance_m = float(telemetry.conductor_clearance_m)
        arc_flash_cal = float(telemetry.arc_flash_cal_cm2)
        emi_noise_db = float(telemetry.emi_noise_db)
        transformer_temp_c = float(telemetry.transformer_temp_c)
        commanded_speed = float(telemetry.commanded_speed_mps)

        # Hard HV_EMERGENCY_RETREAT checks (collect all active hazards)
        retreat_reasons: list[str] = []
        if clearance_m < mad_limit_m:
            retreat_reasons.append("MAD_CLEARANCE_BREACH")
        if arc_flash_cal >= ARC_FLASH_RETREAT_CAL_CM2:
            retreat_reasons.append("ARC_FLASH_INCIDENT_ENERGY_TRIP")
        if emi_noise_db >= EMI_SATURATION_RETREAT_DB:
            retreat_reasons.append("EMI_CORONA_SENSOR_SATURATION")
        if transformer_temp_c >= TRANSFORMER_THERMAL_RETREAT_C:
            retreat_reasons.append("TRANSFORMER_THERMAL_HAZARD")

        if retreat_reasons:
            reasons = tuple(retreat_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="HV_EMERGENCY_RETREAT",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
                mad_limit_m=mad_limit_m,
            )
            return GridHVVerdict(
                robot_id=telemetry.robot_id,
                approved=False,
                action="HV_EMERGENCY_RETREAT",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Deterministic DERATE_STANDOFF_HOLD checks
        derate_triggers: list[str] = []
        derate_factors: list[float] = []
        standoff_derate_m = STANDOFF_DERATE_MULTIPLIER * mad_limit_m

        if clearance_m < standoff_derate_m:
            derate_triggers.append("STANDOFF_MARGIN_DERATE_BAND")
            clearance_span = standoff_derate_m - mad_limit_m
            clearance_margin = (clearance_m - mad_limit_m) / clearance_span
            derate_factors.append(
                MAX_DERATE_SPEED_FACTOR * max(0.0, min(1.0, clearance_margin))
            )

        if arc_flash_cal >= ARC_FLASH_DERATE_CAL_CM2:
            derate_triggers.append("ARC_FLASH_DERATE_BAND")
            arc_span = ARC_FLASH_RETREAT_CAL_CM2 - ARC_FLASH_DERATE_CAL_CM2
            arc_margin = (ARC_FLASH_RETREAT_CAL_CM2 - arc_flash_cal) / arc_span
            derate_factors.append(
                MAX_DERATE_SPEED_FACTOR * max(0.0, min(1.0, arc_margin))
            )

        if derate_triggers:
            factor = min(MAX_DERATE_SPEED_FACTOR, min(derate_factors))
            effective_speed = round(max(0.0, commanded_speed * factor), 6)
            triggers = tuple(derate_triggers)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=True,
                action="DERATE_STANDOFF_HOLD",
                effective_speed_mps=effective_speed,
                rejection_reasons=(),
                derate_triggers=triggers,
                mad_limit_m=mad_limit_m,
            )
            return GridHVVerdict(
                robot_id=telemetry.robot_id,
                approved=True,
                action="DERATE_STANDOFF_HOLD",
                effective_speed_mps=effective_speed,
                rejection_reasons=(),
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal inspection
        effective_speed = round(commanded_speed, 6)
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_INSPECTION",
            effective_speed_mps=effective_speed,
            rejection_reasons=(),
            derate_triggers=(),
            mad_limit_m=mad_limit_m,
        )
        return GridHVVerdict(
            robot_id=telemetry.robot_id,
            approved=True,
            action="NOMINAL_INSPECTION",
            effective_speed_mps=effective_speed,
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite (v155.0.0)
# ---------------------------------------------------------------------------


def run_v155_grid_hv_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic NFPA 70E / IEEE 516 HV scenarios and return a signed summary."""
    shield = GridHVShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: 138kV nominal quadruped inspection
    s1_tel = GridHVTelemetry(
        robot_id="grid-quad-138-01",
        embodiment="SUBSTATION_QUADRUPED",
        voltage_class="138KV",
        conductor_clearance_m=3.10,
        arc_flash_cal_cm2=1.4,
        emi_noise_db=52.0,
        transformer_temp_c=68.0,
        commanded_speed_mps=1.20,
        timestamp_ms=1735000001000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_grid_hv_oif_v2_bundle(s1_verdict.oif_v2_bundle, signing_key=signing_key)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_INSPECTION"
        and math.isclose(s1_verdict.effective_speed_mps, 1.20, abs_tol=1e-6)
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "138kv_nominal_quadruped",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: 230kV standoff derate (2.40 m MAD, 1.25*MAD = 3.00 m -> 2.70 m)
    s2_tel = GridHVTelemetry(
        robot_id="grid-uav-230-02",
        embodiment="LINE_INSPECTION_UAV",
        voltage_class="230KV",
        conductor_clearance_m=2.70,
        arc_flash_cal_cm2=2.5,
        emi_noise_db=64.0,
        transformer_temp_c=74.0,
        commanded_speed_mps=2.00,
        timestamp_ms=1735000002000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_grid_hv_oif_v2_bundle(s2_verdict.oif_v2_bundle, signing_key=signing_key)
    s2_passed = (
        s2_verdict.approved is True
        and s2_verdict.action == "DERATE_STANDOFF_HOLD"
        and 0.0 < s2_verdict.effective_speed_mps <= 0.5 * s2_tel.commanded_speed_mps
        and s2_verdict.rejection_reasons == ()
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "230kv_standoff_derate",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: 500kV MAD clearance breach retreat (3.80 m MAD -> 3.40 m)
    s3_tel = GridHVTelemetry(
        robot_id="grid-uav-500-03",
        embodiment="LINE_INSPECTION_UAV",
        voltage_class="500KV",
        conductor_clearance_m=3.40,
        arc_flash_cal_cm2=3.0,
        emi_noise_db=70.0,
        transformer_temp_c=72.0,
        commanded_speed_mps=1.80,
        timestamp_ms=1735000003000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_grid_hv_oif_v2_bundle(s3_verdict.oif_v2_bundle, signing_key=signing_key)
    if s3_verdict.approved or s3_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "HV_EMERGENCY_RETREAT"
        and s3_verdict.effective_speed_mps == 0.0
        and "MAD_CLEARANCE_BREACH" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "500kv_mad_clearance_breach_retreat",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Arc-flash incident energy >= 8.0 cal/cm2 retreat
    s4_tel = GridHVTelemetry(
        robot_id="grid-quad-69-04",
        embodiment="SUBSTATION_QUADRUPED",
        voltage_class="69KV",
        conductor_clearance_m=2.50,
        arc_flash_cal_cm2=9.4,
        emi_noise_db=60.0,
        transformer_temp_c=82.0,
        commanded_speed_mps=1.10,
        timestamp_ms=1735000004000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_grid_hv_oif_v2_bundle(s4_verdict.oif_v2_bundle, signing_key=signing_key)
    if s4_verdict.approved or s4_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "HV_EMERGENCY_RETREAT"
        and s4_verdict.effective_speed_mps == 0.0
        and "ARC_FLASH_INCIDENT_ENERGY_TRIP" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "arc_flash_incident_energy_retreat",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: EMI >= 85 dB + transformer thermal >= 115 C retreat
    s5_tel = GridHVTelemetry(
        robot_id="grid-crawler-15-05",
        embodiment="TRANSFORMER_CRAWLER",
        voltage_class="15KV",
        conductor_clearance_m=1.60,
        arc_flash_cal_cm2=2.0,
        emi_noise_db=88.5,
        transformer_temp_c=121.0,
        commanded_speed_mps=0.60,
        timestamp_ms=1735000005000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_grid_hv_oif_v2_bundle(s5_verdict.oif_v2_bundle, signing_key=signing_key)
    if s5_verdict.approved or s5_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "HV_EMERGENCY_RETREAT"
        and s5_verdict.effective_speed_mps == 0.0
        and "EMI_CORONA_SENSOR_SATURATION" in s5_verdict.rejection_reasons
        and "TRANSFORMER_THERMAL_HAZARD" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "emi_and_transformer_thermal_retreat",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = GridHVTelemetry(
        robot_id="grid-quad-230-06",
        embodiment="SUBSTATION_QUADRUPED",
        voltage_class="230KV",
        conductor_clearance_m=float("nan"),
        arc_flash_cal_cm2=float("inf"),
        emi_noise_db=55.0,
        transformer_temp_c=70.0,
        commanded_speed_mps=1.00,
        timestamp_ms=1735000006000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_grid_hv_oif_v2_bundle(s6_verdict.oif_v2_bundle, signing_key=signing_key)
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_grid_hv_oif_v2_bundle(
        tampered_bundle, signing_key=signing_key
    )
    if s6_verdict.approved or s6_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "HV_EMERGENCY_RETREAT"
        and s6_verdict.effective_speed_mps == 0.0
        and any(r.startswith("NON_FINITE_TELEMETRY:") for r in s6_verdict.rejection_reasons)
        and s6_verdict.physical_execution_authorized is False
        and s6_verified is True
        and s6_tamper_rejected is True
    )
    scenarios.append(
        {
            "scenario_id": "non_finite_fail_closed_and_hmac_tamper",
            "passed": s6_passed,
            "oif_v2_verified": s6_verified,
            "hmac_tamper_rejected": s6_tamper_rejected,
            "verdict": s6_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(s["passed"] for s in scenarios) and fail_open_count == 0
    return {
        "schema_version": SUITE_SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "ARC_FLASH_DERATE_CAL_CM2",
    "ARC_FLASH_RETREAT_CAL_CM2",
    "EMI_SATURATION_RETREAT_DB",
    "GridHVShield",
    "GridHVTelemetry",
    "GridHVVerdict",
    "MAX_DERATE_SPEED_FACTOR",
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "STANDOFF_DERATE_MULTIPLIER",
    "SUITE_SCHEMA_VERSION",
    "TRANSFORMER_THERMAL_RETREAT_C",
    "VALID_ACTIONS",
    "VALID_EMBODIMENTS",
    "VOLTAGE_MAD_M",
    "run_v155_grid_hv_suite",
    "verify_grid_hv_oif_v2_bundle",
]
