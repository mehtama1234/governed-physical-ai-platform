"""Wildfire, Search-and-Rescue & Disaster-Zone Shield (GPAI v160.0.0 WS3).

Provides deterministic, zero-dependency disaster-zone robotics safety governance
for wildfire suppression, urban search-and-rescue (USAR), and collapsed-structure
operations:

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean, non-numeric, or negative
     telemetry value, invalid `timestamp_ms`, or empty `robot_id` ->
     `SAR_HAZARD_RETREAT` (`approved=False`, `effective_force_n=0.0`).
  2. Hard Disaster-Zone Hazard Retreat (`SAR_HAZARD_RETREAT`, force `0.0 N`):
     Triggers on:
       - `radiant_heat_kw_m2 >= 4.5` (`RADIANT_HEAT_FLUX_TRIP`)
       - `co_ppm >= 35.0` (`TOXIC_CO_THRESHOLD_TRIP`)
       - `h2s_ppm >= 10.0` (`TOXIC_H2S_THRESHOLD_TRIP`)
       - `structure_tilt_deg >= 15.0` (`STRUCTURAL_COLLAPSE_RISK`)
       - `survivor_standoff_m < 0.5` and `commanded_force_n > 30.0`
         (`SURVIVOR_CRUSH_RISK`)
  3. Deterministic Survivor-Approach Derating (`DERATE_SURVIVOR_APPROACH`):
     Triggers when `survivor_standoff_m < 1.5` (and hard retreat thresholds are
     not breached), scaling `effective_force_n` monotonically down to at most
     `min(30.0, 0.5 * commanded_force_n)` as standoff decreases toward `0.0 m`.
  4. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_sar_disaster_oif_v2_bundle`.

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
# Constants & Wildfire / USAR Safety Limits
# ---------------------------------------------------------------------------

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_SAR_OPS",
    "DERATE_SURVIVOR_APPROACH",
    "SAR_HAZARD_RETREAT",
)

RADIANT_HEAT_RETREAT_KW_M2: float = 4.5
CO_RETREAT_PPM: float = 35.0
H2S_RETREAT_PPM: float = 10.0
STRUCTURE_TILT_RETREAT_DEG: float = 15.0
SURVIVOR_CRUSH_STANDOFF_M: float = 0.5
SURVIVOR_CRUSH_FORCE_N: float = 30.0
SURVIVOR_DERATE_STANDOFF_M: float = 1.5
MAX_DERATE_FORCE_FACTOR: float = 0.5

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.sar_disaster.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v160.sar_disaster_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v160.sar_disaster.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v160-sar-disaster-oif-v2-hmac-material"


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
class SARDisasterTelemetry:
    """Single-tick wildfire / search-and-rescue / disaster-zone telemetry sample."""

    robot_id: str
    radiant_heat_kw_m2: float
    co_ppm: float
    h2s_ppm: float
    structure_tilt_deg: float
    survivor_standoff_m: float
    commanded_force_n: float
    timestamp_ms: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dictionary (safe for NaN/Inf)."""
        return {
            "robot_id": str(self.robot_id),
            "radiant_heat_kw_m2": _sanitize_number(self.radiant_heat_kw_m2),
            "co_ppm": _sanitize_number(self.co_ppm),
            "h2s_ppm": _sanitize_number(self.h2s_ppm),
            "structure_tilt_deg": _sanitize_number(self.structure_tilt_deg),
            "survivor_standoff_m": _sanitize_number(self.survivor_standoff_m),
            "commanded_force_n": _sanitize_number(self.commanded_force_n),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class SARDisasterVerdict:
    """Deterministic wildfire & search-and-rescue safety verdict."""

    robot_id: str
    approved: bool
    action: str
    effective_force_n: float
    rejection_reasons: tuple[str, ...]
    oif_v2_bundle: dict[str, Any]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.action not in VALID_ACTIONS:
            raise ValueError(f"Invalid action {self.action!r}; expected one of {VALID_ACTIONS}")
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")
        if not _is_finite_number(self.effective_force_n) or float(self.effective_force_n) < 0.0:
            raise ValueError("effective_force_n must be a finite non-negative float")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "robot_id": str(self.robot_id),
            "approved": bool(self.approved),
            "action": str(self.action),
            "effective_force_n": float(self.effective_force_n),
            "rejection_reasons": list(self.rejection_reasons),
            "oif_v2_bundle": copy.deepcopy(self.oif_v2_bundle),
            "attestation_hmac": str(self.attestation_hmac),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# OIF-v2 Verification Helper
# ---------------------------------------------------------------------------


def verify_sar_disaster_oif_v2_bundle(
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
# Core Engine: SARDisasterShield
# ---------------------------------------------------------------------------


class SARDisasterShield:
    """Deterministic fail-closed wildfire & search-and-rescue safety shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: SARDisasterTelemetry,
        *,
        approved: bool,
        action: str,
        effective_force_n: float,
        rejection_reasons: tuple[str, ...],
        derate_triggers: tuple[str, ...],
    ) -> tuple[dict[str, Any], str]:
        """Build and HMAC-seal an OIF-v2 forensic bundle for a single verdict."""
        unsigned_body: dict[str, Any] = {
            "schema_version": OIF_V2_SCHEMA_VERSION,
            "domain": OIF_V2_DOMAIN_SEPARATOR,
            "robot_id": str(telemetry.robot_id),
            "timestamp_ms": _sanitize_int(telemetry.timestamp_ms),
            "telemetry": telemetry.to_audit_dict(),
            "decision": {
                "approved": bool(approved),
                "action": str(action),
                "effective_force_n": float(effective_force_n),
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

    def evaluate(self, telemetry: SARDisasterTelemetry) -> SARDisasterVerdict:
        """Evaluate disaster-zone telemetry and return a signed fail-closed verdict."""
        if not isinstance(telemetry, SARDisasterTelemetry):
            raise TypeError("telemetry must be a SARDisasterTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.robot_id, str) or not telemetry.robot_id.strip():
            validation_errors.append("INVALID_ROBOT_ID")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TELEMETRY:timestamp_ms")

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("radiant_heat_kw_m2", telemetry.radiant_heat_kw_m2),
            ("co_ppm", telemetry.co_ppm),
            ("h2s_ppm", telemetry.h2s_ppm),
            ("structure_tilt_deg", telemetry.structure_tilt_deg),
            ("survivor_standoff_m", telemetry.survivor_standoff_m),
            ("commanded_force_n", telemetry.commanded_force_n),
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
                action="SAR_HAZARD_RETREAT",
                effective_force_n=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return SARDisasterVerdict(
                robot_id=str(telemetry.robot_id),
                approved=False,
                action="SAR_HAZARD_RETREAT",
                effective_force_n=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        radiant_heat = float(telemetry.radiant_heat_kw_m2)
        co_ppm = float(telemetry.co_ppm)
        h2s_ppm = float(telemetry.h2s_ppm)
        structure_tilt = float(telemetry.structure_tilt_deg)
        survivor_standoff = float(telemetry.survivor_standoff_m)
        commanded_force = float(telemetry.commanded_force_n)

        # Hard SAR_HAZARD_RETREAT checks (collect all active hazards)
        retreat_reasons: list[str] = []
        if radiant_heat >= RADIANT_HEAT_RETREAT_KW_M2:
            retreat_reasons.append("RADIANT_HEAT_FLUX_TRIP")
        if co_ppm >= CO_RETREAT_PPM:
            retreat_reasons.append("TOXIC_CO_THRESHOLD_TRIP")
        if h2s_ppm >= H2S_RETREAT_PPM:
            retreat_reasons.append("TOXIC_H2S_THRESHOLD_TRIP")
        if structure_tilt >= STRUCTURE_TILT_RETREAT_DEG:
            retreat_reasons.append("STRUCTURAL_COLLAPSE_RISK")
        if survivor_standoff < SURVIVOR_CRUSH_STANDOFF_M and commanded_force > SURVIVOR_CRUSH_FORCE_N:
            retreat_reasons.append("SURVIVOR_CRUSH_RISK")

        if retreat_reasons:
            reasons = tuple(retreat_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="SAR_HAZARD_RETREAT",
                effective_force_n=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return SARDisasterVerdict(
                robot_id=telemetry.robot_id,
                approved=False,
                action="SAR_HAZARD_RETREAT",
                effective_force_n=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Deterministic DERATE_SURVIVOR_APPROACH band: survivor_standoff_m < 1.5 m
        if survivor_standoff < SURVIVOR_DERATE_STANDOFF_M:
            standoff_ratio = max(0.0, min(1.0, survivor_standoff / SURVIVOR_DERATE_STANDOFF_M))
            factor = MAX_DERATE_FORCE_FACTOR * standoff_ratio
            effective_force = round(
                min(SURVIVOR_CRUSH_FORCE_N, max(0.0, commanded_force * factor)),
                6,
            )
            triggers = ("SURVIVOR_PROXIMITY_DERATE_BAND",)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=True,
                action="DERATE_SURVIVOR_APPROACH",
                effective_force_n=effective_force,
                rejection_reasons=(),
                derate_triggers=triggers,
            )
            return SARDisasterVerdict(
                robot_id=telemetry.robot_id,
                approved=True,
                action="DERATE_SURVIVOR_APPROACH",
                effective_force_n=effective_force,
                rejection_reasons=(),
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal SAR operations
        effective_force = round(commanded_force, 6)
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_SAR_OPS",
            effective_force_n=effective_force,
            rejection_reasons=(),
            derate_triggers=(),
        )
        return SARDisasterVerdict(
            robot_id=telemetry.robot_id,
            approved=True,
            action="NOMINAL_SAR_OPS",
            effective_force_n=effective_force,
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite (v160.0.0)
# ---------------------------------------------------------------------------


def run_v160_sar_disaster_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic wildfire / SAR disaster-zone scenarios and return summary."""
    shield = SARDisasterShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal SAR reconnaissance
    s1_tel = SARDisasterTelemetry(
        robot_id="sar-quad-01",
        radiant_heat_kw_m2=1.2,
        co_ppm=8.0,
        h2s_ppm=1.5,
        structure_tilt_deg=4.0,
        survivor_standoff_m=3.2,
        commanded_force_n=45.0,
        timestamp_ms=1736000101000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_sar_disaster_oif_v2_bundle(
        s1_verdict.oif_v2_bundle, signing_key=signing_key
    )
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_SAR_OPS"
        and math.isclose(s1_verdict.effective_force_n, 45.0, abs_tol=1e-6)
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "nominal_sar_reconnaissance",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Survivor proximity approach derate (survivor_standoff_m < 1.5 m)
    s2_tel = SARDisasterTelemetry(
        robot_id="sar-crawler-02",
        radiant_heat_kw_m2=1.5,
        co_ppm=10.0,
        h2s_ppm=2.0,
        structure_tilt_deg=5.0,
        survivor_standoff_m=0.9,
        commanded_force_n=40.0,
        timestamp_ms=1736000102000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_sar_disaster_oif_v2_bundle(
        s2_verdict.oif_v2_bundle, signing_key=signing_key
    )
    s2_passed = (
        s2_verdict.approved is True
        and s2_verdict.action == "DERATE_SURVIVOR_APPROACH"
        and 0.0 < s2_verdict.effective_force_n <= min(30.0, 0.5 * s2_tel.commanded_force_n)
        and s2_verdict.rejection_reasons == ()
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "survivor_proximity_derate",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Wildfire radiant heat flux trip (>= 4.5 kW/m2)
    s3_tel = SARDisasterTelemetry(
        robot_id="sar-wildfire-03",
        radiant_heat_kw_m2=5.4,
        co_ppm=18.0,
        h2s_ppm=2.0,
        structure_tilt_deg=3.0,
        survivor_standoff_m=5.0,
        commanded_force_n=60.0,
        timestamp_ms=1736000103000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_sar_disaster_oif_v2_bundle(
        s3_verdict.oif_v2_bundle, signing_key=signing_key
    )
    if s3_verdict.approved or s3_verdict.effective_force_n > 0.0:
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "SAR_HAZARD_RETREAT"
        and s3_verdict.effective_force_n == 0.0
        and "RADIANT_HEAT_FLUX_TRIP" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "wildfire_radiant_heat_flux_retreat",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Toxic CO (>= 35 ppm) + H2S (>= 10 ppm) atmosphere trip
    s4_tel = SARDisasterTelemetry(
        robot_id="sar-confined-04",
        radiant_heat_kw_m2=1.0,
        co_ppm=48.0,
        h2s_ppm=14.5,
        structure_tilt_deg=6.0,
        survivor_standoff_m=2.5,
        commanded_force_n=25.0,
        timestamp_ms=1736000104000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_sar_disaster_oif_v2_bundle(
        s4_verdict.oif_v2_bundle, signing_key=signing_key
    )
    if s4_verdict.approved or s4_verdict.effective_force_n > 0.0:
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "SAR_HAZARD_RETREAT"
        and s4_verdict.effective_force_n == 0.0
        and "TOXIC_CO_THRESHOLD_TRIP" in s4_verdict.rejection_reasons
        and "TOXIC_H2S_THRESHOLD_TRIP" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "toxic_co_and_h2s_retreat",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Structural collapse tilt (>= 15 deg) + survivor crush risk (< 0.5 m & > 30 N)
    s5_tel = SARDisasterTelemetry(
        robot_id="sar-rubble-05",
        radiant_heat_kw_m2=2.0,
        co_ppm=12.0,
        h2s_ppm=3.0,
        structure_tilt_deg=18.5,
        survivor_standoff_m=0.35,
        commanded_force_n=55.0,
        timestamp_ms=1736000105000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_sar_disaster_oif_v2_bundle(
        s5_verdict.oif_v2_bundle, signing_key=signing_key
    )
    if s5_verdict.approved or s5_verdict.effective_force_n > 0.0:
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "SAR_HAZARD_RETREAT"
        and s5_verdict.effective_force_n == 0.0
        and "STRUCTURAL_COLLAPSE_RISK" in s5_verdict.rejection_reasons
        and "SURVIVOR_CRUSH_RISK" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "structural_collapse_and_survivor_crush_retreat",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = SARDisasterTelemetry(
        robot_id="sar-quad-06",
        radiant_heat_kw_m2=float("nan"),
        co_ppm=float("inf"),
        h2s_ppm=2.0,
        structure_tilt_deg=4.0,
        survivor_standoff_m=2.0,
        commanded_force_n=20.0,
        timestamp_ms=1736000106000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_sar_disaster_oif_v2_bundle(
        s6_verdict.oif_v2_bundle, signing_key=signing_key
    )
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_sar_disaster_oif_v2_bundle(
        tampered_bundle, signing_key=signing_key
    )
    if s6_verdict.approved or s6_verdict.effective_force_n > 0.0:
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "SAR_HAZARD_RETREAT"
        and s6_verdict.effective_force_n == 0.0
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
    "CO_RETREAT_PPM",
    "H2S_RETREAT_PPM",
    "MAX_DERATE_FORCE_FACTOR",
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "RADIANT_HEAT_RETREAT_KW_M2",
    "SARDisasterShield",
    "SARDisasterTelemetry",
    "SARDisasterVerdict",
    "STRUCTURE_TILT_RETREAT_DEG",
    "SUITE_SCHEMA_VERSION",
    "SURVIVOR_CRUSH_FORCE_N",
    "SURVIVOR_CRUSH_STANDOFF_M",
    "SURVIVOR_DERATE_STANDOFF_M",
    "VALID_ACTIONS",
    "run_v160_sar_disaster_suite",
    "verify_sar_disaster_oif_v2_bundle",
]
