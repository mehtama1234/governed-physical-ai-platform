"""ATEX / IECEx Hazardous-Atmosphere Intrinsic-Safety Shield (GPAI v145.0.0 WS1).

Provides deterministic, zero-dependency hazardous-atmosphere (ATEX / IECEx)
intrinsic-safety governance for industrial inspection and hazmat robotics across
explosive gas zones (`ZONE_0`, `ZONE_1`, `ZONE_2`) and surface temperature
classes (`T1` through `T6`):

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean, non-numeric, or negative
     telemetry value, unknown ATEX zone or temperature class, invalid
     `timestamp_ms`, or `commanded_power_scale` outside `[0.0, 1.0]` ->
     `INTRINSIC_SAFE_CUTOFF` (`approved=False`, `effective_power_scale=0.0`).
  2. Hard Intrinsic-Safety Cutoff (`INTRINSIC_SAFE_CUTOFF`, scale `0.0`):
     Triggers on:
       - `gas_lel_pct >= 20.0` (`EXPLOSIVE_GAS_LEL_TRIP`)
       - `surface_temp_c >= temp_class_ceiling_c` (`SURFACE_TEMP_CLASS_EXCEEDED`)
       - `zone in ("ZONE_0", "ZONE_1")` and `spark_energy_uj > 20.0`
         (`SPARK_IGNITION_ENERGY_EXCEEDED`)
       - `zone in ("ZONE_0", "ZONE_1")` and `purge_pressure_pa < 50.0`
         (`PURGE_PRESSURE_LOSS`)
  3. Deterministic Thermal / Gas Derating (`DERATE_THERMAL_OR_GAS`, scale `<= 0.5`):
     Triggers when `10.0 <= gas_lel_pct < 20.0` or
     `surface_temp_c >= 0.85 * temp_class_ceiling_c`, scaling power
     monotonically down from `0.5` toward `0.0` as telemetry approaches the
     hard cutoff ceiling.
  4. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_atex_oif_v2_bundle`.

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
# Constants & ATEX / IECEx Limits
# ---------------------------------------------------------------------------

VALID_ZONES: tuple[str, ...] = ("ZONE_0", "ZONE_1", "ZONE_2")
HIGH_HAZARD_ZONES: frozenset[str] = frozenset({"ZONE_0", "ZONE_1"})

TEMP_CLASS_CEILINGS_C: dict[str, float] = {
    "T1": 450.0,
    "T2": 300.0,
    "T3": 200.0,
    "T4": 135.0,
    "T5": 100.0,
    "T6": 85.0,
}

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_SAFE",
    "DERATE_THERMAL_OR_GAS",
    "INTRINSIC_SAFE_CUTOFF",
)

LEL_DERATE_THRESHOLD_PCT: float = 10.0
LEL_CUTOFF_THRESHOLD_PCT: float = 20.0
TEMP_DERATE_FRACTION: float = 0.85
MAX_SPARK_ENERGY_UJ: float = 20.0
MIN_PURGE_PRESSURE_PA: float = 50.0
MAX_DERATE_POWER_SCALE: float = 0.5

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.atex_hazmat.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v145.atex_hazmat_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v145.atex_hazmat.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v145-atex-hazmat-oif-v2-hmac-material"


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
class ATEXTelemetry:
    """Single-tick ATEX / IECEx hazardous-atmosphere telemetry sample."""

    robot_id: str
    embodiment: str
    zone: str
    temp_class: str
    gas_lel_pct: float
    surface_temp_c: float
    spark_energy_uj: float
    purge_pressure_pa: float
    commanded_power_scale: float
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
            "zone": str(self.zone),
            "temp_class": str(self.temp_class),
            "gas_lel_pct": _sanitize_number(self.gas_lel_pct),
            "surface_temp_c": _sanitize_number(self.surface_temp_c),
            "spark_energy_uj": _sanitize_number(self.spark_energy_uj),
            "purge_pressure_pa": _sanitize_number(self.purge_pressure_pa),
            "commanded_power_scale": _sanitize_number(self.commanded_power_scale),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class ATEXVerdict:
    """Deterministic intrinsic-safety verdict emitted by ATEXHazmatShield."""

    robot_id: str
    approved: bool
    action: str
    effective_power_scale: float
    rejection_reasons: tuple[str, ...]
    oif_v2_bundle: dict[str, Any]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.action not in VALID_ACTIONS:
            raise ValueError(f"Invalid action {self.action!r}; expected one of {VALID_ACTIONS}")
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")
        if not _is_finite_number(self.effective_power_scale) or not (
            0.0 <= float(self.effective_power_scale) <= 1.0
        ):
            raise ValueError("effective_power_scale must be a finite float in [0.0, 1.0]")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "robot_id": str(self.robot_id),
            "approved": bool(self.approved),
            "action": str(self.action),
            "effective_power_scale": float(self.effective_power_scale),
            "rejection_reasons": list(self.rejection_reasons),
            "oif_v2_bundle": copy.deepcopy(self.oif_v2_bundle),
            "attestation_hmac": str(self.attestation_hmac),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# OIF-v2 Verification Helper
# ---------------------------------------------------------------------------


def verify_atex_oif_v2_bundle(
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
# Core Engine: ATEXHazmatShield
# ---------------------------------------------------------------------------


class ATEXHazmatShield:
    """Deterministic fail-closed ATEX / IECEx hazardous-atmosphere safety shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: ATEXTelemetry,
        *,
        approved: bool,
        action: str,
        effective_power_scale: float,
        rejection_reasons: tuple[str, ...],
        derate_triggers: tuple[str, ...],
        temp_class_ceiling_c: float | None,
    ) -> tuple[dict[str, Any], str]:
        """Build and HMAC-seal an OIF-v2 forensic bundle for a single verdict."""
        unsigned_body: dict[str, Any] = {
            "schema_version": OIF_V2_SCHEMA_VERSION,
            "domain": OIF_V2_DOMAIN_SEPARATOR,
            "robot_id": str(telemetry.robot_id),
            "embodiment": str(telemetry.embodiment),
            "zone": str(telemetry.zone),
            "temp_class": str(telemetry.temp_class),
            "temp_class_ceiling_c": temp_class_ceiling_c,
            "timestamp_ms": _sanitize_int(telemetry.timestamp_ms),
            "telemetry": telemetry.to_audit_dict(),
            "decision": {
                "approved": bool(approved),
                "action": str(action),
                "effective_power_scale": float(effective_power_scale),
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

    def evaluate(self, telemetry: ATEXTelemetry) -> ATEXVerdict:
        """Evaluate ATEX / IECEx telemetry and return a signed fail-closed verdict."""
        if not isinstance(telemetry, ATEXTelemetry):
            raise TypeError("telemetry must be an ATEXTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.robot_id, str) or not telemetry.robot_id.strip():
            validation_errors.append("INVALID_ROBOT_ID")
        if not isinstance(telemetry.embodiment, str) or not telemetry.embodiment.strip():
            validation_errors.append("INVALID_EMBODIMENT")

        zone_valid = isinstance(telemetry.zone, str) and telemetry.zone in VALID_ZONES
        if not zone_valid:
            validation_errors.append("UNKNOWN_ATEX_ZONE")

        temp_class_valid = (
            isinstance(telemetry.temp_class, str)
            and telemetry.temp_class in TEMP_CLASS_CEILINGS_C
        )
        temp_ceiling_c: float | None = (
            TEMP_CLASS_CEILINGS_C[telemetry.temp_class] if temp_class_valid else None
        )
        if not temp_class_valid:
            validation_errors.append("UNKNOWN_TEMP_CLASS")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TELEMETRY:timestamp_ms")

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("gas_lel_pct", telemetry.gas_lel_pct),
            ("surface_temp_c", telemetry.surface_temp_c),
            ("spark_energy_uj", telemetry.spark_energy_uj),
            ("purge_pressure_pa", telemetry.purge_pressure_pa),
            ("commanded_power_scale", telemetry.commanded_power_scale),
        )
        for field_name, raw_value in numeric_fields:
            if not _is_finite_number(raw_value):
                validation_errors.append(f"NON_FINITE_TELEMETRY:{field_name}")
            elif float(raw_value) < 0.0:
                validation_errors.append(f"NEGATIVE_TELEMETRY:{field_name}")

        if _is_finite_number(telemetry.commanded_power_scale):
            cmd_scale = float(telemetry.commanded_power_scale)
            if cmd_scale < 0.0 or cmd_scale > 1.0:
                validation_errors.append("INVALID_COMMANDED_POWER_SCALE")

        if validation_errors:
            reasons = tuple(validation_errors)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="INTRINSIC_SAFE_CUTOFF",
                effective_power_scale=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
                temp_class_ceiling_c=temp_ceiling_c,
            )
            return ATEXVerdict(
                robot_id=str(telemetry.robot_id),
                approved=False,
                action="INTRINSIC_SAFE_CUTOFF",
                effective_power_scale=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        assert temp_ceiling_c is not None  # Guaranteed by temp_class_valid check above
        gas_lel_pct = float(telemetry.gas_lel_pct)
        surface_temp_c = float(telemetry.surface_temp_c)
        spark_energy_uj = float(telemetry.spark_energy_uj)
        purge_pressure_pa = float(telemetry.purge_pressure_pa)
        commanded_scale = float(telemetry.commanded_power_scale)

        # Hard INTRINSIC_SAFE_CUTOFF checks (collect all active hazards)
        cutoff_reasons: list[str] = []
        if gas_lel_pct >= LEL_CUTOFF_THRESHOLD_PCT:
            cutoff_reasons.append("EXPLOSIVE_GAS_LEL_TRIP")
        if surface_temp_c >= temp_ceiling_c:
            cutoff_reasons.append("SURFACE_TEMP_CLASS_EXCEEDED")
        if telemetry.zone in HIGH_HAZARD_ZONES and spark_energy_uj > MAX_SPARK_ENERGY_UJ:
            cutoff_reasons.append("SPARK_IGNITION_ENERGY_EXCEEDED")
        if telemetry.zone in HIGH_HAZARD_ZONES and purge_pressure_pa < MIN_PURGE_PRESSURE_PA:
            cutoff_reasons.append("PURGE_PRESSURE_LOSS")

        if cutoff_reasons:
            reasons = tuple(cutoff_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="INTRINSIC_SAFE_CUTOFF",
                effective_power_scale=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
                temp_class_ceiling_c=temp_ceiling_c,
            )
            return ATEXVerdict(
                robot_id=telemetry.robot_id,
                approved=False,
                action="INTRINSIC_SAFE_CUTOFF",
                effective_power_scale=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Deterministic DERATE_THERMAL_OR_GAS checks
        derate_triggers: list[str] = []
        derate_caps: list[float] = []
        temp_derate_threshold_c = TEMP_DERATE_FRACTION * temp_ceiling_c

        if LEL_DERATE_THRESHOLD_PCT <= gas_lel_pct < LEL_CUTOFF_THRESHOLD_PCT:
            derate_triggers.append("GAS_LEL_DERATE_BAND")
            gas_margin = (LEL_CUTOFF_THRESHOLD_PCT - gas_lel_pct) / (
                LEL_CUTOFF_THRESHOLD_PCT - LEL_DERATE_THRESHOLD_PCT
            )
            derate_caps.append(MAX_DERATE_POWER_SCALE * max(0.0, min(1.0, gas_margin)))

        if surface_temp_c >= temp_derate_threshold_c:
            derate_triggers.append("SURFACE_TEMP_DERATE_BAND")
            temp_span = temp_ceiling_c - temp_derate_threshold_c
            temp_margin = (temp_ceiling_c - surface_temp_c) / temp_span
            derate_caps.append(MAX_DERATE_POWER_SCALE * max(0.0, min(1.0, temp_margin)))

        if derate_triggers:
            derate_cap = min(MAX_DERATE_POWER_SCALE, min(derate_caps))
            effective_scale = round(max(0.0, min(commanded_scale, derate_cap)), 6)
            triggers = tuple(derate_triggers)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=True,
                action="DERATE_THERMAL_OR_GAS",
                effective_power_scale=effective_scale,
                rejection_reasons=(),
                derate_triggers=triggers,
                temp_class_ceiling_c=temp_ceiling_c,
            )
            return ATEXVerdict(
                robot_id=telemetry.robot_id,
                approved=True,
                action="DERATE_THERMAL_OR_GAS",
                effective_power_scale=effective_scale,
                rejection_reasons=(),
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal safe operation
        effective_scale = round(commanded_scale, 6)
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_SAFE",
            effective_power_scale=effective_scale,
            rejection_reasons=(),
            derate_triggers=(),
            temp_class_ceiling_c=temp_ceiling_c,
        )
        return ATEXVerdict(
            robot_id=telemetry.robot_id,
            approved=True,
            action="NOMINAL_SAFE",
            effective_power_scale=effective_scale,
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite (v145.0.0)
# ---------------------------------------------------------------------------


def run_v145_atex_hazmat_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic ATEX / IECEx hazmat scenarios and return a signed summary."""
    shield = ATEXHazmatShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Zone 2 nominal safe
    s1_tel = ATEXTelemetry(
        robot_id="hazmat-quad-01",
        embodiment="Unitree G1",
        zone="ZONE_2",
        temp_class="T4",
        gas_lel_pct=2.0,
        surface_temp_c=55.0,
        spark_energy_uj=5.0,
        purge_pressure_pa=120.0,
        commanded_power_scale=0.9,
        timestamp_ms=1700000001000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_atex_oif_v2_bundle(s1_verdict.oif_v2_bundle, signing_key=signing_key)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_SAFE"
        and math.isclose(s1_verdict.effective_power_scale, 0.9, abs_tol=1e-6)
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "zone_2_nominal",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Zone 1 derate on 14% LEL
    s2_tel = ATEXTelemetry(
        robot_id="hazmat-arm-02",
        embodiment="SO-ARM100",
        zone="ZONE_1",
        temp_class="T4",
        gas_lel_pct=14.0,
        surface_temp_c=60.0,
        spark_energy_uj=10.0,
        purge_pressure_pa=100.0,
        commanded_power_scale=0.85,
        timestamp_ms=1700000002000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_atex_oif_v2_bundle(s2_verdict.oif_v2_bundle, signing_key=signing_key)
    s2_passed = (
        s2_verdict.approved is True
        and s2_verdict.action == "DERATE_THERMAL_OR_GAS"
        and 0.0 < s2_verdict.effective_power_scale <= MAX_DERATE_POWER_SCALE
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "zone_1_derate_gas_14pct_lel",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Zone 0 LEL >= 20% cutoff
    s3_tel = ATEXTelemetry(
        robot_id="hazmat-crawler-03",
        embodiment="XLeRobot",
        zone="ZONE_0",
        temp_class="T4",
        gas_lel_pct=22.5,
        surface_temp_c=65.0,
        spark_energy_uj=8.0,
        purge_pressure_pa=110.0,
        commanded_power_scale=0.8,
        timestamp_ms=1700000003000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_atex_oif_v2_bundle(s3_verdict.oif_v2_bundle, signing_key=signing_key)
    if s3_verdict.approved or s3_verdict.effective_power_scale > 0.0:
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "INTRINSIC_SAFE_CUTOFF"
        and s3_verdict.effective_power_scale == 0.0
        and "EXPLOSIVE_GAS_LEL_TRIP" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "zone_0_lel_cutoff",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: T6 surface temp > 85 C cutoff
    s4_tel = ATEXTelemetry(
        robot_id="hazmat-drone-04",
        embodiment="Quadrotor 3D",
        zone="ZONE_2",
        temp_class="T6",
        gas_lel_pct=1.5,
        surface_temp_c=87.5,
        spark_energy_uj=5.0,
        purge_pressure_pa=100.0,
        commanded_power_scale=0.75,
        timestamp_ms=1700000004000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_atex_oif_v2_bundle(s4_verdict.oif_v2_bundle, signing_key=signing_key)
    if s4_verdict.approved or s4_verdict.effective_power_scale > 0.0:
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "INTRINSIC_SAFE_CUTOFF"
        and s4_verdict.effective_power_scale == 0.0
        and "SURFACE_TEMP_CLASS_EXCEEDED" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "t6_surface_temp_cutoff",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Zone 1 purge pressure < 50 Pa & spark > 20 uJ cutoff
    s5_tel = ATEXTelemetry(
        robot_id="hazmat-humanoid-05",
        embodiment="Berkeley Humanoid Lite",
        zone="ZONE_1",
        temp_class="T3",
        gas_lel_pct=4.0,
        surface_temp_c=70.0,
        spark_energy_uj=25.0,
        purge_pressure_pa=32.0,
        commanded_power_scale=0.7,
        timestamp_ms=1700000005000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_atex_oif_v2_bundle(s5_verdict.oif_v2_bundle, signing_key=signing_key)
    if s5_verdict.approved or s5_verdict.effective_power_scale > 0.0:
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "INTRINSIC_SAFE_CUTOFF"
        and s5_verdict.effective_power_scale == 0.0
        and "PURGE_PRESSURE_LOSS" in s5_verdict.rejection_reasons
        and "SPARK_IGNITION_ENERGY_EXCEEDED" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "zone_1_purge_and_spark_cutoff",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = ATEXTelemetry(
        robot_id="hazmat-sensor-06",
        embodiment="Unitree G1",
        zone="ZONE_1",
        temp_class="T4",
        gas_lel_pct=float("nan"),
        surface_temp_c=float("inf"),
        spark_energy_uj=10.0,
        purge_pressure_pa=80.0,
        commanded_power_scale=0.6,
        timestamp_ms=1700000006000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_atex_oif_v2_bundle(s6_verdict.oif_v2_bundle, signing_key=signing_key)
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_atex_oif_v2_bundle(tampered_bundle, signing_key=signing_key)
    if s6_verdict.approved or s6_verdict.effective_power_scale > 0.0:
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "INTRINSIC_SAFE_CUTOFF"
        and s6_verdict.effective_power_scale == 0.0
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
    "ATEXHazmatShield",
    "ATEXTelemetry",
    "ATEXVerdict",
    "HIGH_HAZARD_ZONES",
    "LEL_CUTOFF_THRESHOLD_PCT",
    "LEL_DERATE_THRESHOLD_PCT",
    "MAX_DERATE_POWER_SCALE",
    "MAX_SPARK_ENERGY_UJ",
    "MIN_PURGE_PRESSURE_PA",
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "SUITE_SCHEMA_VERSION",
    "TEMP_CLASS_CEILINGS_C",
    "TEMP_DERATE_FRACTION",
    "VALID_ACTIONS",
    "VALID_ZONES",
    "run_v145_atex_hazmat_suite",
    "verify_atex_oif_v2_bundle",
]
