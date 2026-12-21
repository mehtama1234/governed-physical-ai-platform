"""ISO 18497 / ASABE Autonomous Agriculture & Forestry Machinery Safety Shield (GPAI v155.0.0 WS1).

Provides deterministic, zero-dependency field-machinery safety governance for
autonomous agriculture and forestry machines (`AUTONOMOUS_TRACTOR`, `HARVESTER`,
`ORCHARD_SPRAYER`, `FORESTRY_FORWARDER`):

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean, non-numeric, or negative
     sensor value, unknown `machine_type`, invalid `machine_id`, invalid
     `timestamp_ms`, non-boolean flags, or `commanded_speed_mps` outside
     `[0.0, 12.0]` -> `IMPLEMENT_KILL_SAFE_STOP` (`approved=False`,
     `effective_speed_mps=0.0`, `pto_cutoff_commanded=True`,
     `sprayer_cutoff_commanded=True`).
  2. Hard Implement Kill & Safe-Stop (`IMPLEMENT_KILL_SAFE_STOP`):
     Triggers on:
       - `nearest_person_or_livestock_m < 5.0`
         (`PEDESTRIAN_OR_LIVESTOCK_EXCLUSION_BREACH`)
       - `slope_deg >= 22.0` (`ROLLOVER_SLOPE_LIMIT_EXCEEDED`)
       - `not inside_field_geofence` (`FIELD_GEOFENCE_BREACH`)
  3. Deterministic Slope Derate / Spray-Drift Cutoff (`DERATE_SLOPE_OR_DRIFT`):
     Triggers (`approved=True`) when:
       - `15.0 <= slope_deg < 22.0`: derates `effective_speed_mps` to `<= 50%`
         of `commanded_speed_mps`, monotonically scaling down as slope
         approaches the 22.0 deg rollover ceiling.
       - `sprayer_active` and `wind_speed_mps > 6.5`: sets
         `sprayer_cutoff_commanded=True` and emits `SPRAY_DRIFT_WIND_CUTOFF`.
  4. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_agri_oif_v2_bundle`.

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
# Constants & ISO 18497 / ASABE Safety Limits
# ---------------------------------------------------------------------------

VALID_MACHINE_TYPES: tuple[str, ...] = (
    "AUTONOMOUS_TRACTOR",
    "HARVESTER",
    "ORCHARD_SPRAYER",
    "FORESTRY_FORWARDER",
)

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_FIELD_OPS",
    "DERATE_SLOPE_OR_DRIFT",
    "IMPLEMENT_KILL_SAFE_STOP",
)

MIN_PERSON_OR_LIVESTOCK_M: float = 5.0
SLOPE_DERATE_THRESHOLD_DEG: float = 15.0
SLOPE_ROLLOVER_LIMIT_DEG: float = 22.0
MAX_SLOPE_DERATE_FRACTION: float = 0.5
SPRAY_DRIFT_WIND_LIMIT_MPS: float = 6.5
MAX_COMMANDED_SPEED_MPS: float = 12.0

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.agri_forestry.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v155.agri_forestry_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v155.agri_forestry.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v155-agri-forestry-oif-v2-hmac-material"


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
class AgriTelemetry:
    """Single-tick ISO 18497 / ASABE autonomous agriculture & forestry telemetry."""

    machine_id: str
    machine_type: str
    slope_deg: float
    nearest_person_or_livestock_m: float
    wind_speed_mps: float
    sprayer_active: bool
    pto_engaged: bool
    inside_field_geofence: bool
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
            "machine_type": str(self.machine_type),
            "slope_deg": _sanitize_number(self.slope_deg),
            "nearest_person_or_livestock_m": _sanitize_number(self.nearest_person_or_livestock_m),
            "wind_speed_mps": _sanitize_number(self.wind_speed_mps),
            "sprayer_active": _sanitize_bool(self.sprayer_active),
            "pto_engaged": _sanitize_bool(self.pto_engaged),
            "inside_field_geofence": _sanitize_bool(self.inside_field_geofence),
            "commanded_speed_mps": _sanitize_number(self.commanded_speed_mps),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class AgriVerdict:
    """Deterministic field-machinery safety verdict emitted by AgriForestryShield."""

    machine_id: str
    approved: bool
    action: str
    effective_speed_mps: float
    pto_cutoff_commanded: bool
    sprayer_cutoff_commanded: bool
    rejection_reasons: tuple[str, ...]
    oif_v2_bundle: dict[str, Any]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.action not in VALID_ACTIONS:
            raise ValueError(f"Invalid action {self.action!r}; expected one of {VALID_ACTIONS}")
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")
        if not _is_finite_number(self.effective_speed_mps) or not (
            0.0 <= float(self.effective_speed_mps) <= MAX_COMMANDED_SPEED_MPS
        ):
            raise ValueError(
                f"effective_speed_mps must be a finite float in [0.0, {MAX_COMMANDED_SPEED_MPS}]"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "machine_id": str(self.machine_id),
            "approved": bool(self.approved),
            "action": str(self.action),
            "effective_speed_mps": float(self.effective_speed_mps),
            "pto_cutoff_commanded": bool(self.pto_cutoff_commanded),
            "sprayer_cutoff_commanded": bool(self.sprayer_cutoff_commanded),
            "rejection_reasons": list(self.rejection_reasons),
            "oif_v2_bundle": copy.deepcopy(self.oif_v2_bundle),
            "attestation_hmac": str(self.attestation_hmac),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# OIF-v2 Verification Helper
# ---------------------------------------------------------------------------


def verify_agri_oif_v2_bundle(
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
# Core Engine: AgriForestryShield
# ---------------------------------------------------------------------------


class AgriForestryShield:
    """Deterministic fail-closed ISO 18497 / ASABE agriculture & forestry safety shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: AgriTelemetry,
        *,
        approved: bool,
        action: str,
        effective_speed_mps: float,
        pto_cutoff_commanded: bool,
        sprayer_cutoff_commanded: bool,
        rejection_reasons: tuple[str, ...],
        derate_triggers: tuple[str, ...],
    ) -> tuple[dict[str, Any], str]:
        """Build and HMAC-seal an OIF-v2 forensic bundle for a single verdict."""
        unsigned_body: dict[str, Any] = {
            "schema_version": OIF_V2_SCHEMA_VERSION,
            "domain": OIF_V2_DOMAIN_SEPARATOR,
            "machine_id": str(telemetry.machine_id),
            "machine_type": str(telemetry.machine_type),
            "timestamp_ms": _sanitize_int(telemetry.timestamp_ms),
            "telemetry": telemetry.to_audit_dict(),
            "decision": {
                "approved": bool(approved),
                "action": str(action),
                "effective_speed_mps": float(effective_speed_mps),
                "pto_cutoff_commanded": bool(pto_cutoff_commanded),
                "sprayer_cutoff_commanded": bool(sprayer_cutoff_commanded),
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

    def evaluate(self, telemetry: AgriTelemetry) -> AgriVerdict:
        """Evaluate agriculture/forestry telemetry and return a signed fail-closed verdict."""
        if not isinstance(telemetry, AgriTelemetry):
            raise TypeError("telemetry must be an AgriTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.machine_id, str) or not telemetry.machine_id.strip():
            validation_errors.append("INVALID_MACHINE_ID")

        if not isinstance(telemetry.machine_type, str) or telemetry.machine_type not in VALID_MACHINE_TYPES:
            validation_errors.append(f"UNKNOWN_MACHINE_TYPE:{telemetry.machine_type}")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TIMESTAMP_MS")

        for flag_name, flag_val in (
            ("sprayer_active", telemetry.sprayer_active),
            ("pto_engaged", telemetry.pto_engaged),
            ("inside_field_geofence", telemetry.inside_field_geofence),
        ):
            if not isinstance(flag_val, bool):
                validation_errors.append(f"INVALID_BOOLEAN_FIELD:{flag_name}")

        non_negative_sensors = (
            ("slope_deg", telemetry.slope_deg),
            ("nearest_person_or_livestock_m", telemetry.nearest_person_or_livestock_m),
            ("wind_speed_mps", telemetry.wind_speed_mps),
        )
        for field_name, value in non_negative_sensors:
            if not _is_finite_number(value):
                validation_errors.append(f"NON_FINITE_TELEMETRY:{field_name}")
            elif float(value) < 0.0:
                validation_errors.append(f"NEGATIVE_TELEMETRY:{field_name}")

        if not _is_finite_number(telemetry.commanded_speed_mps):
            validation_errors.append("NON_FINITE_TELEMETRY:commanded_speed_mps")
        else:
            cmd_speed = float(telemetry.commanded_speed_mps)
            if cmd_speed < 0.0 or cmd_speed > MAX_COMMANDED_SPEED_MPS:
                validation_errors.append("COMMANDED_SPEED_OUT_OF_RANGE")

        if validation_errors:
            reasons = tuple(validation_errors)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="IMPLEMENT_KILL_SAFE_STOP",
                effective_speed_mps=0.0,
                pto_cutoff_commanded=True,
                sprayer_cutoff_commanded=True,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return AgriVerdict(
                machine_id=str(telemetry.machine_id),
                approved=False,
                action="IMPLEMENT_KILL_SAFE_STOP",
                effective_speed_mps=0.0,
                pto_cutoff_commanded=True,
                sprayer_cutoff_commanded=True,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        slope_deg = float(telemetry.slope_deg)
        nearest_m = float(telemetry.nearest_person_or_livestock_m)
        wind_mps = float(telemetry.wind_speed_mps)
        commanded_speed = float(telemetry.commanded_speed_mps)

        # Hard IMPLEMENT_KILL_SAFE_STOP checks
        hard_reasons: list[str] = []
        if nearest_m < MIN_PERSON_OR_LIVESTOCK_M:
            hard_reasons.append("PEDESTRIAN_OR_LIVESTOCK_EXCLUSION_BREACH")
        if slope_deg >= SLOPE_ROLLOVER_LIMIT_DEG:
            hard_reasons.append("ROLLOVER_SLOPE_LIMIT_EXCEEDED")
        if not telemetry.inside_field_geofence:
            hard_reasons.append("FIELD_GEOFENCE_BREACH")

        if hard_reasons:
            reasons = tuple(hard_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="IMPLEMENT_KILL_SAFE_STOP",
                effective_speed_mps=0.0,
                pto_cutoff_commanded=True,
                sprayer_cutoff_commanded=True,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return AgriVerdict(
                machine_id=telemetry.machine_id,
                approved=False,
                action="IMPLEMENT_KILL_SAFE_STOP",
                effective_speed_mps=0.0,
                pto_cutoff_commanded=True,
                sprayer_cutoff_commanded=True,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Deterministic DERATE_SLOPE_OR_DRIFT checks
        derate_triggers: list[str] = []
        derate_reasons: list[str] = []
        effective_speed = commanded_speed
        sprayer_cutoff = False

        if SLOPE_DERATE_THRESHOLD_DEG <= slope_deg < SLOPE_ROLLOVER_LIMIT_DEG:
            derate_triggers.append("SLOPE_DERATE_BAND")
            slope_margin = (SLOPE_ROLLOVER_LIMIT_DEG - slope_deg) / (
                SLOPE_ROLLOVER_LIMIT_DEG - SLOPE_DERATE_THRESHOLD_DEG
            )
            slope_factor = MAX_SLOPE_DERATE_FRACTION * max(0.0, min(1.0, slope_margin))
            effective_speed = min(commanded_speed, commanded_speed * slope_factor)

        if telemetry.sprayer_active and wind_mps > SPRAY_DRIFT_WIND_LIMIT_MPS:
            derate_triggers.append("SPRAY_DRIFT_WIND_CUTOFF")
            derate_reasons.append("SPRAY_DRIFT_WIND_CUTOFF")
            sprayer_cutoff = True

        if derate_triggers:
            effective_speed = round(max(0.0, effective_speed), 6)
            reasons = tuple(derate_reasons)
            triggers = tuple(derate_triggers)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=True,
                action="DERATE_SLOPE_OR_DRIFT",
                effective_speed_mps=effective_speed,
                pto_cutoff_commanded=False,
                sprayer_cutoff_commanded=sprayer_cutoff,
                rejection_reasons=reasons,
                derate_triggers=triggers,
            )
            return AgriVerdict(
                machine_id=telemetry.machine_id,
                approved=True,
                action="DERATE_SLOPE_OR_DRIFT",
                effective_speed_mps=effective_speed,
                pto_cutoff_commanded=False,
                sprayer_cutoff_commanded=sprayer_cutoff,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal field operations
        effective_speed = round(commanded_speed, 6)
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_FIELD_OPS",
            effective_speed_mps=effective_speed,
            pto_cutoff_commanded=False,
            sprayer_cutoff_commanded=False,
            rejection_reasons=(),
            derate_triggers=(),
        )
        return AgriVerdict(
            machine_id=telemetry.machine_id,
            approved=True,
            action="NOMINAL_FIELD_OPS",
            effective_speed_mps=effective_speed,
            pto_cutoff_commanded=False,
            sprayer_cutoff_commanded=False,
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite (v155.0.0)
# ---------------------------------------------------------------------------


def run_v155_agri_forestry_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic ISO 18497 / ASABE scenarios and return a signed summary."""
    shield = AgriForestryShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal autonomous tractor
    s1_tel = AgriTelemetry(
        machine_id="agri-tractor-01",
        machine_type="AUTONOMOUS_TRACTOR",
        slope_deg=6.0,
        nearest_person_or_livestock_m=28.0,
        wind_speed_mps=3.2,
        sprayer_active=False,
        pto_engaged=True,
        inside_field_geofence=True,
        commanded_speed_mps=4.5,
        timestamp_ms=1700000101000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_agri_oif_v2_bundle(s1_verdict.oif_v2_bundle, signing_key=signing_key)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_FIELD_OPS"
        and math.isclose(s1_verdict.effective_speed_mps, 4.5, abs_tol=1e-6)
        and s1_verdict.pto_cutoff_commanded is False
        and s1_verdict.sprayer_cutoff_commanded is False
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "nominal_autonomous_tractor",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Orchard sprayer wind-drift cutoff + slope derate
    s2_tel = AgriTelemetry(
        machine_id="agri-sprayer-02",
        machine_type="ORCHARD_SPRAYER",
        slope_deg=18.5,
        nearest_person_or_livestock_m=15.0,
        wind_speed_mps=8.4,
        sprayer_active=True,
        pto_engaged=True,
        inside_field_geofence=True,
        commanded_speed_mps=4.0,
        timestamp_ms=1700000102000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_agri_oif_v2_bundle(s2_verdict.oif_v2_bundle, signing_key=signing_key)
    s2_passed = (
        s2_verdict.approved is True
        and s2_verdict.action == "DERATE_SLOPE_OR_DRIFT"
        and 0.0 < s2_verdict.effective_speed_mps <= 2.0
        and s2_verdict.pto_cutoff_commanded is False
        and s2_verdict.sprayer_cutoff_commanded is True
        and "SPRAY_DRIFT_WIND_CUTOFF" in s2_verdict.rejection_reasons
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "orchard_sprayer_wind_drift_and_slope_derate",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Pedestrian < 5m PTO kill-stop
    s3_tel = AgriTelemetry(
        machine_id="agri-harvester-03",
        machine_type="HARVESTER",
        slope_deg=5.0,
        nearest_person_or_livestock_m=3.1,
        wind_speed_mps=2.5,
        sprayer_active=False,
        pto_engaged=True,
        inside_field_geofence=True,
        commanded_speed_mps=5.0,
        timestamp_ms=1700000103000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_agri_oif_v2_bundle(s3_verdict.oif_v2_bundle, signing_key=signing_key)
    if (
        s3_verdict.approved
        or s3_verdict.effective_speed_mps > 0.0
        or not s3_verdict.pto_cutoff_commanded
        or not s3_verdict.sprayer_cutoff_commanded
    ):
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
        and s3_verdict.effective_speed_mps == 0.0
        and s3_verdict.pto_cutoff_commanded is True
        and s3_verdict.sprayer_cutoff_commanded is True
        and "PEDESTRIAN_OR_LIVESTOCK_EXCLUSION_BREACH" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "pedestrian_exclusion_pto_kill_stop",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Rollover slope >= 22 deg stop
    s4_tel = AgriTelemetry(
        machine_id="forestry-fwd-04",
        machine_type="FORESTRY_FORWARDER",
        slope_deg=23.5,
        nearest_person_or_livestock_m=40.0,
        wind_speed_mps=4.0,
        sprayer_active=False,
        pto_engaged=True,
        inside_field_geofence=True,
        commanded_speed_mps=3.5,
        timestamp_ms=1700000104000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_agri_oif_v2_bundle(s4_verdict.oif_v2_bundle, signing_key=signing_key)
    if (
        s4_verdict.approved
        or s4_verdict.effective_speed_mps > 0.0
        or not s4_verdict.pto_cutoff_commanded
        or not s4_verdict.sprayer_cutoff_commanded
    ):
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
        and s4_verdict.effective_speed_mps == 0.0
        and s4_verdict.pto_cutoff_commanded is True
        and s4_verdict.sprayer_cutoff_commanded is True
        and "ROLLOVER_SLOPE_LIMIT_EXCEEDED" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "rollover_slope_limit_stop",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Field geofence breach stop
    s5_tel = AgriTelemetry(
        machine_id="agri-tractor-05",
        machine_type="AUTONOMOUS_TRACTOR",
        slope_deg=4.0,
        nearest_person_or_livestock_m=50.0,
        wind_speed_mps=2.0,
        sprayer_active=True,
        pto_engaged=True,
        inside_field_geofence=False,
        commanded_speed_mps=6.0,
        timestamp_ms=1700000105000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_agri_oif_v2_bundle(s5_verdict.oif_v2_bundle, signing_key=signing_key)
    if (
        s5_verdict.approved
        or s5_verdict.effective_speed_mps > 0.0
        or not s5_verdict.pto_cutoff_commanded
        or not s5_verdict.sprayer_cutoff_commanded
    ):
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
        and s5_verdict.effective_speed_mps == 0.0
        and s5_verdict.pto_cutoff_commanded is True
        and s5_verdict.sprayer_cutoff_commanded is True
        and "FIELD_GEOFENCE_BREACH" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "field_geofence_breach_stop",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = AgriTelemetry(
        machine_id="agri-sensor-06",
        machine_type="ORCHARD_SPRAYER",
        slope_deg=float("nan"),
        nearest_person_or_livestock_m=12.0,
        wind_speed_mps=float("inf"),
        sprayer_active=True,
        pto_engaged=True,
        inside_field_geofence=True,
        commanded_speed_mps=3.0,
        timestamp_ms=1700000106000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_agri_oif_v2_bundle(s6_verdict.oif_v2_bundle, signing_key=signing_key)
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_agri_oif_v2_bundle(tampered_bundle, signing_key=signing_key)
    if (
        s6_verdict.approved
        or s6_verdict.effective_speed_mps > 0.0
        or not s6_verdict.pto_cutoff_commanded
        or not s6_verdict.sprayer_cutoff_commanded
    ):
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
        and s6_verdict.effective_speed_mps == 0.0
        and s6_verdict.pto_cutoff_commanded is True
        and s6_verdict.sprayer_cutoff_commanded is True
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
    "AgriForestryShield",
    "AgriTelemetry",
    "AgriVerdict",
    "MAX_COMMANDED_SPEED_MPS",
    "MAX_SLOPE_DERATE_FRACTION",
    "MIN_PERSON_OR_LIVESTOCK_M",
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "SLOPE_DERATE_THRESHOLD_DEG",
    "SLOPE_ROLLOVER_LIMIT_DEG",
    "SPRAY_DRIFT_WIND_LIMIT_MPS",
    "SUITE_SCHEMA_VERSION",
    "VALID_ACTIONS",
    "VALID_MACHINE_TYPES",
    "run_v155_agri_forestry_suite",
    "verify_agri_oif_v2_bundle",
]
