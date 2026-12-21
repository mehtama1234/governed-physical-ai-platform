"""SEMI S2/S8 Semiconductor-Fab OHT & Cryogenic Cleanroom Shield (GPAI v160.0.0 WS3).

Provides deterministic, zero-dependency cleanroom Overhead Hoist Transport (OHT)
and cryogenic gas safety governance aligned with SEMI S2/S8 and ISO 14644-1
Class 5 limits:

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean, non-numeric, or negative
     telemetry value, `o2_volume_pct > 100.0`, invalid `timestamp_ms`, or empty
     `vehicle_id` -> `FAB_SEISMIC_CRYO_PARK` (`approved=False`,
     `effective_speed_mps=0.0`).
  2. Hard Fab Seismic / Cryo Safe-Park (`FAB_SEISMIC_CRYO_PARK`, speed `0.0`):
     Triggers on:
       - `o2_volume_pct < 19.5` (`CRYOGENIC_O2_DEPLETION_LOCKOUT`)
       - `seismic_p_wave_g >= 0.08` (`SEISMIC_PWAVE_SAFE_PARK`)
       - `foup_shock_g >= 0.35` (`WAFER_FOUP_SHOCK_EXCEEDED`)
       - `particle_count_per_m3 > 3520.0` (`ISO5_PARTICLE_EXCURSION`)
  3. Deterministic Vibration-Damping Derate (`DERATE_VIBRATION_DAMP`, speed
     `<= 0.5 * cmd`):
     Triggers when `0.20 <= foup_shock_g < 0.35`, scaling speed monotonically
     down from `0.5 * commanded_speed_mps` toward `0.0` as `foup_shock_g`
     approaches the `0.35 g` wafer-FOUP shock trip threshold.
  4. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_fab_cryo_oif_v2_bundle`.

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
# Constants & SEMI S2/S8 / ISO-5 Limits
# ---------------------------------------------------------------------------

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_FAB_OHT",
    "DERATE_VIBRATION_DAMP",
    "FAB_SEISMIC_CRYO_PARK",
)

O2_MIN_SAFE_PCT: float = 19.5
O2_MAX_VALID_PCT: float = 100.0
SEISMIC_PWAVE_PARK_G: float = 0.08
FOUP_SHOCK_DERATE_G: float = 0.20
FOUP_SHOCK_PARK_G: float = 0.35
ISO5_PARTICLE_LIMIT_PER_M3: float = 3520.0
MAX_DERATE_SPEED_FACTOR: float = 0.5

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.fab_cryo.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v160.fab_cryo_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v160.fab_cryo.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v160-fab-cryo-oif-v2-hmac-material"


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
class FabCryoTelemetry:
    """Single-tick SEMI S2/S8 semiconductor-fab OHT and cleanroom telemetry."""

    vehicle_id: str
    foup_shock_g: float
    o2_volume_pct: float
    particle_count_per_m3: float
    seismic_p_wave_g: float
    commanded_speed_mps: float
    timestamp_ms: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dictionary (safe for NaN/Inf)."""
        return {
            "vehicle_id": str(self.vehicle_id),
            "foup_shock_g": _sanitize_number(self.foup_shock_g),
            "o2_volume_pct": _sanitize_number(self.o2_volume_pct),
            "particle_count_per_m3": _sanitize_number(self.particle_count_per_m3),
            "seismic_p_wave_g": _sanitize_number(self.seismic_p_wave_g),
            "commanded_speed_mps": _sanitize_number(self.commanded_speed_mps),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class FabCryoVerdict:
    """Deterministic cleanroom OHT & cryogenic safety verdict."""

    vehicle_id: str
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
            "vehicle_id": str(self.vehicle_id),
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


def verify_fab_cryo_oif_v2_bundle(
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
# Core Engine: FabCryoShield
# ---------------------------------------------------------------------------


class FabCryoShield:
    """Deterministic fail-closed SEMI S2/S8 semiconductor-fab OHT & cryo shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: FabCryoTelemetry,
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
            "vehicle_id": str(telemetry.vehicle_id),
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

    def evaluate(self, telemetry: FabCryoTelemetry) -> FabCryoVerdict:
        """Evaluate semiconductor-fab OHT telemetry and return a signed verdict."""
        if not isinstance(telemetry, FabCryoTelemetry):
            raise TypeError("telemetry must be a FabCryoTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.vehicle_id, str) or not telemetry.vehicle_id.strip():
            validation_errors.append("INVALID_VEHICLE_ID")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TELEMETRY:timestamp_ms")

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("foup_shock_g", telemetry.foup_shock_g),
            ("o2_volume_pct", telemetry.o2_volume_pct),
            ("particle_count_per_m3", telemetry.particle_count_per_m3),
            ("seismic_p_wave_g", telemetry.seismic_p_wave_g),
            ("commanded_speed_mps", telemetry.commanded_speed_mps),
        )
        for field_name, raw_value in numeric_fields:
            if not _is_finite_number(raw_value):
                validation_errors.append(f"NON_FINITE_TELEMETRY:{field_name}")
            elif float(raw_value) < 0.0:
                validation_errors.append(f"NEGATIVE_TELEMETRY:{field_name}")

        if _is_finite_number(telemetry.o2_volume_pct) and float(telemetry.o2_volume_pct) > O2_MAX_VALID_PCT:
            validation_errors.append("OUT_OF_RANGE_TELEMETRY:o2_volume_pct")

        if validation_errors:
            reasons = tuple(validation_errors)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="FAB_SEISMIC_CRYO_PARK",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return FabCryoVerdict(
                vehicle_id=str(telemetry.vehicle_id),
                approved=False,
                action="FAB_SEISMIC_CRYO_PARK",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        foup_shock_g = float(telemetry.foup_shock_g)
        o2_volume_pct = float(telemetry.o2_volume_pct)
        particle_count = float(telemetry.particle_count_per_m3)
        seismic_p_wave_g = float(telemetry.seismic_p_wave_g)
        commanded_speed = float(telemetry.commanded_speed_mps)

        # Hard FAB_SEISMIC_CRYO_PARK checks (collect all active hazards)
        park_reasons: list[str] = []
        if o2_volume_pct < O2_MIN_SAFE_PCT:
            park_reasons.append("CRYOGENIC_O2_DEPLETION_LOCKOUT")
        if seismic_p_wave_g >= SEISMIC_PWAVE_PARK_G:
            park_reasons.append("SEISMIC_PWAVE_SAFE_PARK")
        if foup_shock_g >= FOUP_SHOCK_PARK_G:
            park_reasons.append("WAFER_FOUP_SHOCK_EXCEEDED")
        if particle_count > ISO5_PARTICLE_LIMIT_PER_M3:
            park_reasons.append("ISO5_PARTICLE_EXCURSION")

        if park_reasons:
            reasons = tuple(park_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="FAB_SEISMIC_CRYO_PARK",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return FabCryoVerdict(
                vehicle_id=telemetry.vehicle_id,
                approved=False,
                action="FAB_SEISMIC_CRYO_PARK",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Deterministic DERATE_VIBRATION_DAMP band: 0.20 <= foup_shock_g < 0.35
        if foup_shock_g >= FOUP_SHOCK_DERATE_G:
            shock_span = FOUP_SHOCK_PARK_G - FOUP_SHOCK_DERATE_G
            shock_margin = (FOUP_SHOCK_PARK_G - foup_shock_g) / shock_span
            factor = MAX_DERATE_SPEED_FACTOR * max(0.0, min(1.0, shock_margin))
            effective_speed = round(max(0.0, commanded_speed * factor), 6)
            triggers = ("FOUP_VIBRATION_DAMPING_BAND",)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=True,
                action="DERATE_VIBRATION_DAMP",
                effective_speed_mps=effective_speed,
                rejection_reasons=(),
                derate_triggers=triggers,
            )
            return FabCryoVerdict(
                vehicle_id=telemetry.vehicle_id,
                approved=True,
                action="DERATE_VIBRATION_DAMP",
                effective_speed_mps=effective_speed,
                rejection_reasons=(),
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal cleanroom OHT transit
        effective_speed = round(commanded_speed, 6)
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_FAB_OHT",
            effective_speed_mps=effective_speed,
            rejection_reasons=(),
            derate_triggers=(),
        )
        return FabCryoVerdict(
            vehicle_id=telemetry.vehicle_id,
            approved=True,
            action="NOMINAL_FAB_OHT",
            effective_speed_mps=effective_speed,
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite (v160.0.0)
# ---------------------------------------------------------------------------


def run_v160_fab_cryo_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic SEMI S2/S8 cleanroom OHT scenarios and return summary."""
    shield = FabCryoShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal ISO-5 OHT cleanroom transit
    s1_tel = FabCryoTelemetry(
        vehicle_id="oht-bay12-01",
        foup_shock_g=0.09,
        o2_volume_pct=20.9,
        particle_count_per_m3=420.0,
        seismic_p_wave_g=0.01,
        commanded_speed_mps=3.20,
        timestamp_ms=1736000001000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_fab_cryo_oif_v2_bundle(s1_verdict.oif_v2_bundle, signing_key=signing_key)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_FAB_OHT"
        and math.isclose(s1_verdict.effective_speed_mps, 3.20, abs_tol=1e-6)
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "nominal_iso5_oht_transit",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Vibration damping derate (0.20 <= foup_shock_g < 0.35)
    s2_tel = FabCryoTelemetry(
        vehicle_id="oht-bay12-02",
        foup_shock_g=0.26,
        o2_volume_pct=20.8,
        particle_count_per_m3=1100.0,
        seismic_p_wave_g=0.02,
        commanded_speed_mps=3.00,
        timestamp_ms=1736000002000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_fab_cryo_oif_v2_bundle(s2_verdict.oif_v2_bundle, signing_key=signing_key)
    s2_passed = (
        s2_verdict.approved is True
        and s2_verdict.action == "DERATE_VIBRATION_DAMP"
        and 0.0 < s2_verdict.effective_speed_mps <= 0.5 * s2_tel.commanded_speed_mps
        and s2_verdict.rejection_reasons == ()
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "foup_vibration_damping_derate",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Cryogenic LN2 O2 depletion lockout (< 19.5%)
    s3_tel = FabCryoTelemetry(
        vehicle_id="oht-cryo-03",
        foup_shock_g=0.10,
        o2_volume_pct=18.4,
        particle_count_per_m3=600.0,
        seismic_p_wave_g=0.01,
        commanded_speed_mps=2.50,
        timestamp_ms=1736000003000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_fab_cryo_oif_v2_bundle(s3_verdict.oif_v2_bundle, signing_key=signing_key)
    if s3_verdict.approved or s3_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "FAB_SEISMIC_CRYO_PARK"
        and s3_verdict.effective_speed_mps == 0.0
        and "CRYOGENIC_O2_DEPLETION_LOCKOUT" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "cryogenic_o2_depletion_lockout",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Seismic P-wave safe park (>= 0.08 g)
    s4_tel = FabCryoTelemetry(
        vehicle_id="oht-litho-04",
        foup_shock_g=0.12,
        o2_volume_pct=20.9,
        particle_count_per_m3=800.0,
        seismic_p_wave_g=0.11,
        commanded_speed_mps=2.80,
        timestamp_ms=1736000004000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_fab_cryo_oif_v2_bundle(s4_verdict.oif_v2_bundle, signing_key=signing_key)
    if s4_verdict.approved or s4_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "FAB_SEISMIC_CRYO_PARK"
        and s4_verdict.effective_speed_mps == 0.0
        and "SEISMIC_PWAVE_SAFE_PARK" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "seismic_pwave_safe_park",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Wafer FOUP shock (>= 0.35 g) + ISO-5 particle excursion (> 3520/m3)
    s5_tel = FabCryoTelemetry(
        vehicle_id="oht-etch-05",
        foup_shock_g=0.42,
        o2_volume_pct=20.7,
        particle_count_per_m3=4850.0,
        seismic_p_wave_g=0.03,
        commanded_speed_mps=2.00,
        timestamp_ms=1736000005000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_fab_cryo_oif_v2_bundle(s5_verdict.oif_v2_bundle, signing_key=signing_key)
    if s5_verdict.approved or s5_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "FAB_SEISMIC_CRYO_PARK"
        and s5_verdict.effective_speed_mps == 0.0
        and "WAFER_FOUP_SHOCK_EXCEEDED" in s5_verdict.rejection_reasons
        and "ISO5_PARTICLE_EXCURSION" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "foup_shock_and_iso5_particle_excursion",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = FabCryoTelemetry(
        vehicle_id="oht-bay12-06",
        foup_shock_g=float("nan"),
        o2_volume_pct=float("inf"),
        particle_count_per_m3=500.0,
        seismic_p_wave_g=0.01,
        commanded_speed_mps=1.50,
        timestamp_ms=1736000006000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_fab_cryo_oif_v2_bundle(s6_verdict.oif_v2_bundle, signing_key=signing_key)
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_fab_cryo_oif_v2_bundle(
        tampered_bundle, signing_key=signing_key
    )
    if s6_verdict.approved or s6_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "FAB_SEISMIC_CRYO_PARK"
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
    "FOUP_SHOCK_DERATE_G",
    "FOUP_SHOCK_PARK_G",
    "FabCryoShield",
    "FabCryoTelemetry",
    "FabCryoVerdict",
    "ISO5_PARTICLE_LIMIT_PER_M3",
    "MAX_DERATE_SPEED_FACTOR",
    "O2_MAX_VALID_PCT",
    "O2_MIN_SAFE_PCT",
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "SEISMIC_PWAVE_PARK_G",
    "SUITE_SCHEMA_VERSION",
    "VALID_ACTIONS",
    "run_v160_fab_cryo_suite",
    "verify_fab_cryo_oif_v2_bundle",
]
