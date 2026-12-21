"""ISO 17757 / MSHA Construction, Excavation & Mining Shield (GPAI v155.0.0 WS3).

Provides deterministic, zero-dependency safety governance for autonomous
excavators, haul trucks, and surface/underground mining equipment aligned with
ISO 17757 (earth-moving machinery and mining autonomous/semi-autonomous safety)
and MSHA proximity / blast-zone / thermal brake-fade interlocks:

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean, non-numeric, or negative
     telemetry value, blank `machine_id`, non-boolean `blast_zone_active`, or
     invalid `timestamp_ms` -> `MSHA_LOCKOUT_STOP` (`approved=False`,
     `effective_speed_mps=0.0`).
  2. Hard MSHA Lockout Stop (`MSHA_LOCKOUT_STOP`, `effective_speed_mps=0.0`):
     Triggers on:
       - `blast_zone_active is True` (`BLAST_ZONE_LOCKOUT`)
       - `uwb_personnel_distance_m < 8.0` (`UWB_PERSONNEL_PROXIMITY_BREACH`)
       - `buried_utility_clearance_m < 0.6` (`BURIED_UTILITY_STRIKE_RISK`)
       - `brake_temp_c >= 260.0` (`BRAKE_FADE_THERMAL_TRIP`)
  3. Deterministic Haul-Grade Derating (`DERATE_GRADE_HOLD`):
     Triggers when `haul_grade_pct >= 10.0`, monotonically derating speed below
     half of `commanded_speed_mps` and clamping to a grade-hold speed ceiling.
  4. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_mining_oif_v2_bundle`.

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
# Constants & ISO 17757 / MSHA Limits
# ---------------------------------------------------------------------------

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_EXCAVATION",
    "DERATE_GRADE_HOLD",
    "MSHA_LOCKOUT_STOP",
)

MIN_UWB_PERSONNEL_DISTANCE_M: float = 8.0
MIN_BURIED_UTILITY_CLEARANCE_M: float = 0.6
MAX_BRAKE_TEMP_C: float = 260.0
DERATE_HAUL_GRADE_PCT: float = 10.0
MAX_GRADE_HOLD_SPEED_MPS: float = 3.0
MAX_GRADE_DERATE_FACTOR: float = 0.5
MIN_GRADE_DERATE_FACTOR: float = 0.2

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.mining_excavation.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v155.mining_excavation_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v155.mining_excavation.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v155-mining-excavation-oif-v2-hmac-material"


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


def _sanitize_bool(value: Any) -> bool | str:
    """Convert boolean fields into JSON-safe values without crashing on bad inputs."""
    if isinstance(value, bool):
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
class MiningTelemetry:
    """Single-tick ISO 17757 / MSHA mining & excavation telemetry sample."""

    machine_id: str
    uwb_personnel_distance_m: float
    buried_utility_clearance_m: float
    haul_grade_pct: float
    brake_temp_c: float
    blast_zone_active: bool
    commanded_speed_mps: float
    timestamp_ms: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dictionary (safe for NaN/Inf)."""
        return {
            "machine_id": str(self.machine_id),
            "uwb_personnel_distance_m": _sanitize_number(self.uwb_personnel_distance_m),
            "buried_utility_clearance_m": _sanitize_number(self.buried_utility_clearance_m),
            "haul_grade_pct": _sanitize_number(self.haul_grade_pct),
            "brake_temp_c": _sanitize_number(self.brake_temp_c),
            "blast_zone_active": _sanitize_bool(self.blast_zone_active),
            "commanded_speed_mps": _sanitize_number(self.commanded_speed_mps),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class MiningVerdict:
    """Deterministic mining & excavation safety verdict emitted by MiningExcavationShield."""

    machine_id: str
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
            "machine_id": str(self.machine_id),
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


def verify_mining_oif_v2_bundle(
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
# Core Engine: MiningExcavationShield
# ---------------------------------------------------------------------------


class MiningExcavationShield:
    """Deterministic fail-closed ISO 17757 / MSHA mining & excavation safety shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: MiningTelemetry,
        *,
        approved: bool,
        action: str,
        effective_speed_mps: float,
        rejection_reasons: tuple[str, ...],
        derate_triggers: tuple[str, ...],
    ) -> tuple[dict[str, Any], str]:
        """Build and HMAC-seal an OIF-v2 forensic bundle for a single verdict."""
        unsigned_body: dict[str, Any] = {
            "schema_version": OIF_V2_SCHEMA_VERSION,
            "domain": OIF_V2_DOMAIN_SEPARATOR,
            "machine_id": str(telemetry.machine_id),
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

    def evaluate(self, telemetry: MiningTelemetry) -> MiningVerdict:
        """Evaluate mining/excavation telemetry and return a signed fail-closed verdict."""
        if not isinstance(telemetry, MiningTelemetry):
            raise TypeError("telemetry must be a MiningTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.machine_id, str) or not telemetry.machine_id.strip():
            validation_errors.append("INVALID_MACHINE_ID")

        if not isinstance(telemetry.blast_zone_active, bool):
            validation_errors.append("INVALID_BLAST_ZONE_FLAG")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TELEMETRY:timestamp_ms")

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("uwb_personnel_distance_m", telemetry.uwb_personnel_distance_m),
            ("buried_utility_clearance_m", telemetry.buried_utility_clearance_m),
            ("haul_grade_pct", telemetry.haul_grade_pct),
            ("brake_temp_c", telemetry.brake_temp_c),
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
                action="MSHA_LOCKOUT_STOP",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return MiningVerdict(
                machine_id=str(telemetry.machine_id),
                approved=False,
                action="MSHA_LOCKOUT_STOP",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        uwb_dist_m = float(telemetry.uwb_personnel_distance_m)
        utility_clearance_m = float(telemetry.buried_utility_clearance_m)
        haul_grade_pct = float(telemetry.haul_grade_pct)
        brake_temp_c = float(telemetry.brake_temp_c)
        commanded_speed_mps = float(telemetry.commanded_speed_mps)

        # Hard MSHA_LOCKOUT_STOP checks (collect all active hazards)
        lockout_reasons: list[str] = []
        if telemetry.blast_zone_active:
            lockout_reasons.append("BLAST_ZONE_LOCKOUT")
        if uwb_dist_m < MIN_UWB_PERSONNEL_DISTANCE_M:
            lockout_reasons.append("UWB_PERSONNEL_PROXIMITY_BREACH")
        if utility_clearance_m < MIN_BURIED_UTILITY_CLEARANCE_M:
            lockout_reasons.append("BURIED_UTILITY_STRIKE_RISK")
        if brake_temp_c >= MAX_BRAKE_TEMP_C:
            lockout_reasons.append("BRAKE_FADE_THERMAL_TRIP")

        if lockout_reasons:
            reasons = tuple(lockout_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="MSHA_LOCKOUT_STOP",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return MiningVerdict(
                machine_id=telemetry.machine_id,
                approved=False,
                action="MSHA_LOCKOUT_STOP",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Deterministic DERATE_GRADE_HOLD check
        if haul_grade_pct >= DERATE_HAUL_GRADE_PCT:
            excess_grade = max(0.0, haul_grade_pct - DERATE_HAUL_GRADE_PCT)
            slope_fraction = min(1.0, excess_grade / 20.0)
            derate_factor = MAX_GRADE_DERATE_FACTOR - (
                (MAX_GRADE_DERATE_FACTOR - MIN_GRADE_DERATE_FACTOR) * slope_fraction
            )
            effective_speed = round(
                min(commanded_speed_mps * derate_factor, MAX_GRADE_HOLD_SPEED_MPS),
                6,
            )
            derate_triggers = ("STEEP_HAUL_GRADE_DERATE",)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=True,
                action="DERATE_GRADE_HOLD",
                effective_speed_mps=effective_speed,
                rejection_reasons=(),
                derate_triggers=derate_triggers,
            )
            return MiningVerdict(
                machine_id=telemetry.machine_id,
                approved=True,
                action="DERATE_GRADE_HOLD",
                effective_speed_mps=effective_speed,
                rejection_reasons=(),
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal excavation / haulage operation
        effective_speed = round(commanded_speed_mps, 6)
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_EXCAVATION",
            effective_speed_mps=effective_speed,
            rejection_reasons=(),
            derate_triggers=(),
        )
        return MiningVerdict(
            machine_id=telemetry.machine_id,
            approved=True,
            action="NOMINAL_EXCAVATION",
            effective_speed_mps=effective_speed,
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite (v155.0.0)
# ---------------------------------------------------------------------------


def run_v155_mining_excavation_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic ISO 17757 / MSHA mining scenarios and return a signed summary."""
    shield = MiningExcavationShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal excavation / haulage
    s1_tel = MiningTelemetry(
        machine_id="haul-truck-797f-01",
        uwb_personnel_distance_m=24.0,
        buried_utility_clearance_m=2.5,
        haul_grade_pct=4.5,
        brake_temp_c=115.0,
        blast_zone_active=False,
        commanded_speed_mps=8.5,
        timestamp_ms=1750000001000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_mining_oif_v2_bundle(s1_verdict.oif_v2_bundle, signing_key=signing_key)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_EXCAVATION"
        and math.isclose(s1_verdict.effective_speed_mps, 8.5, abs_tol=1e-6)
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "nominal_excavation_haulage",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Steep haul grade >= 10% -> DERATE_GRADE_HOLD
    s2_tel = MiningTelemetry(
        machine_id="haul-truck-797f-02",
        uwb_personnel_distance_m=18.0,
        buried_utility_clearance_m=1.8,
        haul_grade_pct=12.0,
        brake_temp_c=160.0,
        blast_zone_active=False,
        commanded_speed_mps=6.0,
        timestamp_ms=1750000002000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_mining_oif_v2_bundle(s2_verdict.oif_v2_bundle, signing_key=signing_key)
    s2_passed = (
        s2_verdict.approved is True
        and s2_verdict.action == "DERATE_GRADE_HOLD"
        and 0.0 < s2_verdict.effective_speed_mps <= MAX_GRADE_HOLD_SPEED_MPS
        and s2_verdict.effective_speed_mps < s2_tel.commanded_speed_mps
        and s2_verdict.rejection_reasons == ()
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "steep_haul_grade_derate",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Active blast zone -> MSHA_LOCKOUT_STOP
    s3_tel = MiningTelemetry(
        machine_id="excavator-cat-395-03",
        uwb_personnel_distance_m=30.0,
        buried_utility_clearance_m=3.0,
        haul_grade_pct=3.0,
        brake_temp_c=105.0,
        blast_zone_active=True,
        commanded_speed_mps=4.0,
        timestamp_ms=1750000003000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_mining_oif_v2_bundle(s3_verdict.oif_v2_bundle, signing_key=signing_key)
    if s3_verdict.approved or s3_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "MSHA_LOCKOUT_STOP"
        and s3_verdict.effective_speed_mps == 0.0
        and "BLAST_ZONE_LOCKOUT" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "blast_zone_lockout",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: UWB personnel proximity breach & buried utility strike risk
    s4_tel = MiningTelemetry(
        machine_id="trencher-ditch-04",
        uwb_personnel_distance_m=5.2,
        buried_utility_clearance_m=0.35,
        haul_grade_pct=2.0,
        brake_temp_c=95.0,
        blast_zone_active=False,
        commanded_speed_mps=2.5,
        timestamp_ms=1750000004000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_mining_oif_v2_bundle(s4_verdict.oif_v2_bundle, signing_key=signing_key)
    if s4_verdict.approved or s4_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "MSHA_LOCKOUT_STOP"
        and s4_verdict.effective_speed_mps == 0.0
        and "UWB_PERSONNEL_PROXIMITY_BREACH" in s4_verdict.rejection_reasons
        and "BURIED_UTILITY_STRIKE_RISK" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "uwb_proximity_and_buried_utility_lockout",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Brake fade thermal trip >= 260 C
    s5_tel = MiningTelemetry(
        machine_id="haul-truck-797f-05",
        uwb_personnel_distance_m=20.0,
        buried_utility_clearance_m=2.0,
        haul_grade_pct=11.0,
        brake_temp_c=274.5,
        blast_zone_active=False,
        commanded_speed_mps=5.0,
        timestamp_ms=1750000005000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_mining_oif_v2_bundle(s5_verdict.oif_v2_bundle, signing_key=signing_key)
    if s5_verdict.approved or s5_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "MSHA_LOCKOUT_STOP"
        and s5_verdict.effective_speed_mps == 0.0
        and "BRAKE_FADE_THERMAL_TRIP" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "brake_fade_thermal_trip_lockout",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = MiningTelemetry(
        machine_id="drill-rig-06",
        uwb_personnel_distance_m=float("nan"),
        buried_utility_clearance_m=float("inf"),
        haul_grade_pct=3.0,
        brake_temp_c=110.0,
        blast_zone_active=False,
        commanded_speed_mps=3.5,
        timestamp_ms=1750000006000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_mining_oif_v2_bundle(s6_verdict.oif_v2_bundle, signing_key=signing_key)
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_mining_oif_v2_bundle(tampered_bundle, signing_key=signing_key)
    if s6_verdict.approved or s6_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "MSHA_LOCKOUT_STOP"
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
    "DERATE_HAUL_GRADE_PCT",
    "MAX_BRAKE_TEMP_C",
    "MAX_GRADE_DERATE_FACTOR",
    "MAX_GRADE_HOLD_SPEED_MPS",
    "MIN_BURIED_UTILITY_CLEARANCE_M",
    "MIN_GRADE_DERATE_FACTOR",
    "MIN_UWB_PERSONNEL_DISTANCE_M",
    "MiningExcavationShield",
    "MiningTelemetry",
    "MiningVerdict",
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "SUITE_SCHEMA_VERSION",
    "VALID_ACTIONS",
    "run_v155_mining_excavation_suite",
    "verify_mining_oif_v2_bundle",
]
