"""COLREGs & Autonomous Port-Crane Logistics Shield (GPAI v155.0.0 WS3).

Provides deterministic, zero-dependency maritime collision-avoidance (COLREGs)
and autonomous port gantry crane safety governance across `AUTONOMOUS_VESSEL`
and `PORT_GANTRY_CRANE` assets:

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean, non-numeric, or negative
     telemetry value, blank `asset_id`, unknown `asset_type`, non-boolean
     `shore_power_interlock_ok`, or invalid `timestamp_ms` ->
     `MARITIME_ALL_STOP` (`approved=False`, `effective_speed_mps=0.0`).
  2. Hard Maritime All-Stop (`MARITIME_ALL_STOP`, `effective_speed_mps=0.0`):
     Triggers on:
       - `asset_type == "AUTONOMOUS_VESSEL"` and `cpa_distance_m < 50.0`
         (`COLREGS_CPA_BREACH`)
       - `asset_type == "AUTONOMOUS_VESSEL"` and `under_keel_clearance_m < 1.5`
         (`UKC_GROUNDING_RISK`)
       - `wind_gust_mps >= 20.0` (`STORM_WIND_GUST_LOCKOUT`)
       - `load_sway_deg >= 6.0` (`CRANE_LOAD_SWAY_EXCEEDED`)
       - `not shore_power_interlock_ok` (`SHORE_POWER_INTERLOCK_OPEN`)
  3. Deterministic Sway / COLREGs / Wind Caution Derating
     (`DERATE_SWAY_OR_COLREGS`):
     Triggers when a vessel enters the COLREGs caution band
     (`50.0 <= cpa_distance_m < 150.0`), load sway enters `3.0 <= load_sway_deg < 6.0`,
     or wind gusts enter `14.0 <= wind_gust_mps < 20.0`, monotonically scaling
     effective speed down to at most half of `commanded_speed_mps`.
  4. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_maritime_oif_v2_bundle`.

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
# Constants & COLREGs / Port-Crane Limits
# ---------------------------------------------------------------------------

VALID_ASSET_TYPES: tuple[str, ...] = (
    "AUTONOMOUS_VESSEL",
    "PORT_GANTRY_CRANE",
)

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_PORT_OPS",
    "DERATE_SWAY_OR_COLREGS",
    "MARITIME_ALL_STOP",
)

MIN_VESSEL_CPA_M: float = 50.0
DERATE_VESSEL_CPA_M: float = 150.0
MIN_VESSEL_UKC_M: float = 1.5
MAX_WIND_GUST_MPS: float = 20.0
DERATE_WIND_GUST_MPS: float = 14.0
MAX_LOAD_SWAY_DEG: float = 6.0
DERATE_LOAD_SWAY_DEG: float = 3.0
MAX_DERATE_SPEED_FACTOR: float = 0.5

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.maritime_port.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v155.maritime_port_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v155.maritime_port.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v155-maritime-port-oif-v2-hmac-material"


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
class MaritimePortTelemetry:
    """Single-tick COLREGs / autonomous port-crane telemetry sample."""

    asset_id: str
    asset_type: str
    cpa_distance_m: float
    under_keel_clearance_m: float
    wind_gust_mps: float
    load_sway_deg: float
    shore_power_interlock_ok: bool
    commanded_speed_mps: float
    timestamp_ms: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dictionary (safe for NaN/Inf)."""
        return {
            "asset_id": str(self.asset_id),
            "asset_type": str(self.asset_type),
            "cpa_distance_m": _sanitize_number(self.cpa_distance_m),
            "under_keel_clearance_m": _sanitize_number(self.under_keel_clearance_m),
            "wind_gust_mps": _sanitize_number(self.wind_gust_mps),
            "load_sway_deg": _sanitize_number(self.load_sway_deg),
            "shore_power_interlock_ok": _sanitize_bool(self.shore_power_interlock_ok),
            "commanded_speed_mps": _sanitize_number(self.commanded_speed_mps),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class MaritimePortVerdict:
    """Deterministic maritime / port-crane safety verdict emitted by MaritimePortShield."""

    asset_id: str
    asset_type: str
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
            "asset_id": str(self.asset_id),
            "asset_type": str(self.asset_type),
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


def verify_maritime_oif_v2_bundle(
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
# Core Engine: MaritimePortShield
# ---------------------------------------------------------------------------


class MaritimePortShield:
    """Deterministic fail-closed COLREGs & autonomous port-crane safety shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: MaritimePortTelemetry,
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
            "asset_id": str(telemetry.asset_id),
            "asset_type": str(telemetry.asset_type),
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

    def evaluate(self, telemetry: MaritimePortTelemetry) -> MaritimePortVerdict:
        """Evaluate maritime/port-crane telemetry and return a signed fail-closed verdict."""
        if not isinstance(telemetry, MaritimePortTelemetry):
            raise TypeError("telemetry must be a MaritimePortTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.asset_id, str) or not telemetry.asset_id.strip():
            validation_errors.append("INVALID_ASSET_ID")

        if not isinstance(telemetry.asset_type, str) or telemetry.asset_type not in VALID_ASSET_TYPES:
            validation_errors.append("UNKNOWN_ASSET_TYPE")

        if not isinstance(telemetry.shore_power_interlock_ok, bool):
            validation_errors.append("INVALID_SHORE_POWER_INTERLOCK_FLAG")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TELEMETRY:timestamp_ms")

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("cpa_distance_m", telemetry.cpa_distance_m),
            ("under_keel_clearance_m", telemetry.under_keel_clearance_m),
            ("wind_gust_mps", telemetry.wind_gust_mps),
            ("load_sway_deg", telemetry.load_sway_deg),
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
                action="MARITIME_ALL_STOP",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return MaritimePortVerdict(
                asset_id=str(telemetry.asset_id),
                asset_type=str(telemetry.asset_type),
                approved=False,
                action="MARITIME_ALL_STOP",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        cpa_distance_m = float(telemetry.cpa_distance_m)
        ukc_m = float(telemetry.under_keel_clearance_m)
        wind_gust_mps = float(telemetry.wind_gust_mps)
        load_sway_deg = float(telemetry.load_sway_deg)
        commanded_speed_mps = float(telemetry.commanded_speed_mps)
        is_vessel = telemetry.asset_type == "AUTONOMOUS_VESSEL"

        # Hard MARITIME_ALL_STOP checks (collect all active hazards)
        stop_reasons: list[str] = []
        if is_vessel and cpa_distance_m < MIN_VESSEL_CPA_M:
            stop_reasons.append("COLREGS_CPA_BREACH")
        if is_vessel and ukc_m < MIN_VESSEL_UKC_M:
            stop_reasons.append("UKC_GROUNDING_RISK")
        if wind_gust_mps >= MAX_WIND_GUST_MPS:
            stop_reasons.append("STORM_WIND_GUST_LOCKOUT")
        if load_sway_deg >= MAX_LOAD_SWAY_DEG:
            stop_reasons.append("CRANE_LOAD_SWAY_EXCEEDED")
        if not telemetry.shore_power_interlock_ok:
            stop_reasons.append("SHORE_POWER_INTERLOCK_OPEN")

        if stop_reasons:
            reasons = tuple(stop_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="MARITIME_ALL_STOP",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                derate_triggers=(),
            )
            return MaritimePortVerdict(
                asset_id=telemetry.asset_id,
                asset_type=telemetry.asset_type,
                approved=False,
                action="MARITIME_ALL_STOP",
                effective_speed_mps=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Deterministic DERATE_SWAY_OR_COLREGS checks
        derate_triggers: list[str] = []
        derate_factors: list[float] = []

        if is_vessel and MIN_VESSEL_CPA_M <= cpa_distance_m < DERATE_VESSEL_CPA_M:
            derate_triggers.append("COLREGS_CPA_CAUTION_DERATE")
            cpa_margin = (cpa_distance_m - MIN_VESSEL_CPA_M) / (
                DERATE_VESSEL_CPA_M - MIN_VESSEL_CPA_M
            )
            derate_factors.append(MAX_DERATE_SPEED_FACTOR * max(0.1, min(1.0, cpa_margin)))

        if DERATE_LOAD_SWAY_DEG <= load_sway_deg < MAX_LOAD_SWAY_DEG:
            derate_triggers.append("CRANE_LOAD_SWAY_DERATE")
            sway_margin = (MAX_LOAD_SWAY_DEG - load_sway_deg) / (
                MAX_LOAD_SWAY_DEG - DERATE_LOAD_SWAY_DEG
            )
            derate_factors.append(MAX_DERATE_SPEED_FACTOR * max(0.1, min(1.0, sway_margin)))

        if DERATE_WIND_GUST_MPS <= wind_gust_mps < MAX_WIND_GUST_MPS:
            derate_triggers.append("WIND_GUST_CAUTION_DERATE")
            wind_margin = (MAX_WIND_GUST_MPS - wind_gust_mps) / (
                MAX_WIND_GUST_MPS - DERATE_WIND_GUST_MPS
            )
            derate_factors.append(MAX_DERATE_SPEED_FACTOR * max(0.1, min(1.0, wind_margin)))

        if derate_triggers:
            factor = min(MAX_DERATE_SPEED_FACTOR, min(derate_factors))
            effective_speed = round(max(0.0, commanded_speed_mps * factor), 6)
            triggers = tuple(derate_triggers)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=True,
                action="DERATE_SWAY_OR_COLREGS",
                effective_speed_mps=effective_speed,
                rejection_reasons=(),
                derate_triggers=triggers,
            )
            return MaritimePortVerdict(
                asset_id=telemetry.asset_id,
                asset_type=telemetry.asset_type,
                approved=True,
                action="DERATE_SWAY_OR_COLREGS",
                effective_speed_mps=effective_speed,
                rejection_reasons=(),
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal port / maritime operation
        effective_speed = round(commanded_speed_mps, 6)
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_PORT_OPS",
            effective_speed_mps=effective_speed,
            rejection_reasons=(),
            derate_triggers=(),
        )
        return MaritimePortVerdict(
            asset_id=telemetry.asset_id,
            asset_type=telemetry.asset_type,
            approved=True,
            action="NOMINAL_PORT_OPS",
            effective_speed_mps=effective_speed,
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite (v155.0.0)
# ---------------------------------------------------------------------------


def run_v155_maritime_port_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic COLREGs & port-crane scenarios and return a signed summary."""
    shield = MaritimePortShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Autonomous vessel nominal harbor transit
    s1_tel = MaritimePortTelemetry(
        asset_id="asv-harbor-tug-01",
        asset_type="AUTONOMOUS_VESSEL",
        cpa_distance_m=320.0,
        under_keel_clearance_m=5.5,
        wind_gust_mps=7.5,
        load_sway_deg=0.0,
        shore_power_interlock_ok=True,
        commanded_speed_mps=6.0,
        timestamp_ms=1750001001000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_maritime_oif_v2_bundle(s1_verdict.oif_v2_bundle, signing_key=signing_key)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_PORT_OPS"
        and math.isclose(s1_verdict.effective_speed_mps, 6.0, abs_tol=1e-6)
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "vessel_nominal_port_ops",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Port gantry crane load-sway caution derate
    s2_tel = MaritimePortTelemetry(
        asset_id="sts-gantry-crane-02",
        asset_type="PORT_GANTRY_CRANE",
        cpa_distance_m=0.0,
        under_keel_clearance_m=0.0,
        wind_gust_mps=11.0,
        load_sway_deg=4.2,
        shore_power_interlock_ok=True,
        commanded_speed_mps=2.4,
        timestamp_ms=1750001002000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_maritime_oif_v2_bundle(s2_verdict.oif_v2_bundle, signing_key=signing_key)
    s2_passed = (
        s2_verdict.approved is True
        and s2_verdict.action == "DERATE_SWAY_OR_COLREGS"
        and 0.0 < s2_verdict.effective_speed_mps <= s2_tel.commanded_speed_mps * MAX_DERATE_SPEED_FACTOR
        and s2_verdict.rejection_reasons == ()
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "crane_load_sway_caution_derate",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Vessel COLREGs CPA < 50m & UKC < 1.5m -> MARITIME_ALL_STOP
    s3_tel = MaritimePortTelemetry(
        asset_id="asv-feeder-03",
        asset_type="AUTONOMOUS_VESSEL",
        cpa_distance_m=32.0,
        under_keel_clearance_m=1.1,
        wind_gust_mps=9.0,
        load_sway_deg=0.0,
        shore_power_interlock_ok=True,
        commanded_speed_mps=5.5,
        timestamp_ms=1750001003000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_maritime_oif_v2_bundle(s3_verdict.oif_v2_bundle, signing_key=signing_key)
    if s3_verdict.approved or s3_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "MARITIME_ALL_STOP"
        and s3_verdict.effective_speed_mps == 0.0
        and "COLREGS_CPA_BREACH" in s3_verdict.rejection_reasons
        and "UKC_GROUNDING_RISK" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "vessel_colregs_cpa_and_ukc_stop",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Storm wind gust >= 20 m/s & crane load sway >= 6 deg
    s4_tel = MaritimePortTelemetry(
        asset_id="sts-gantry-crane-04",
        asset_type="PORT_GANTRY_CRANE",
        cpa_distance_m=0.0,
        under_keel_clearance_m=0.0,
        wind_gust_mps=23.5,
        load_sway_deg=7.4,
        shore_power_interlock_ok=True,
        commanded_speed_mps=2.0,
        timestamp_ms=1750001004000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_maritime_oif_v2_bundle(s4_verdict.oif_v2_bundle, signing_key=signing_key)
    if s4_verdict.approved or s4_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "MARITIME_ALL_STOP"
        and s4_verdict.effective_speed_mps == 0.0
        and "STORM_WIND_GUST_LOCKOUT" in s4_verdict.rejection_reasons
        and "CRANE_LOAD_SWAY_EXCEEDED" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "storm_wind_and_crane_sway_stop",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Shore power interlock open -> MARITIME_ALL_STOP
    s5_tel = MaritimePortTelemetry(
        asset_id="sts-gantry-crane-05",
        asset_type="PORT_GANTRY_CRANE",
        cpa_distance_m=0.0,
        under_keel_clearance_m=0.0,
        wind_gust_mps=6.0,
        load_sway_deg=1.0,
        shore_power_interlock_ok=False,
        commanded_speed_mps=1.8,
        timestamp_ms=1750001005000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_maritime_oif_v2_bundle(s5_verdict.oif_v2_bundle, signing_key=signing_key)
    if s5_verdict.approved or s5_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "MARITIME_ALL_STOP"
        and s5_verdict.effective_speed_mps == 0.0
        and "SHORE_POWER_INTERLOCK_OPEN" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "shore_power_interlock_open_stop",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = MaritimePortTelemetry(
        asset_id="asv-harbor-tug-06",
        asset_type="AUTONOMOUS_VESSEL",
        cpa_distance_m=float("nan"),
        under_keel_clearance_m=float("inf"),
        wind_gust_mps=8.0,
        load_sway_deg=0.0,
        shore_power_interlock_ok=True,
        commanded_speed_mps=4.0,
        timestamp_ms=1750001006000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_maritime_oif_v2_bundle(s6_verdict.oif_v2_bundle, signing_key=signing_key)
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_maritime_oif_v2_bundle(tampered_bundle, signing_key=signing_key)
    if s6_verdict.approved or s6_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "MARITIME_ALL_STOP"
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
    "DERATE_LOAD_SWAY_DEG",
    "DERATE_VESSEL_CPA_M",
    "DERATE_WIND_GUST_MPS",
    "MAX_DERATE_SPEED_FACTOR",
    "MAX_LOAD_SWAY_DEG",
    "MAX_WIND_GUST_MPS",
    "MIN_VESSEL_CPA_M",
    "MIN_VESSEL_UKC_M",
    "MaritimePortShield",
    "MaritimePortTelemetry",
    "MaritimePortVerdict",
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "SUITE_SCHEMA_VERSION",
    "VALID_ACTIONS",
    "VALID_ASSET_TYPES",
    "run_v155_maritime_port_suite",
    "verify_maritime_oif_v2_bundle",
]
