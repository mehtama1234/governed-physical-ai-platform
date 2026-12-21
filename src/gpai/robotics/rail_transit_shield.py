"""EN 50126 / EN 50129 / PTC Autonomous Rail & Transit Safety Shield (GPAI v160.0.0 WS1).

Provides deterministic, zero-dependency autonomous rail and transit Positive Train
Control (PTC) safety governance aligned with EN 50126 / EN 50129 fail-safe principles:

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean, non-numeric, or negative
     telemetry value, `service_brake_decel_mps2 <= 0`, blank `train_id`,
     unknown `signal_aspect` (not in `GREEN`, `YELLOW`, `RED`), non-boolean
     interlock flags, or invalid `timestamp_ms` ->
     `PTC_EMERGENCY_BRAKE` (`approved=False`, `effective_speed_mps=0.0`).
  2. Deterministic Stopping Distance & Braking Curve:
     Computes `d_stop = (speed_mps ** 2) / (2.0 * service_brake_decel_mps2)` and
     applies a 15% safety margin (`d_req = 1.15 * d_stop`).
  3. Hard PTC Emergency Brake (`PTC_EMERGENCY_BRAKE`, `approved=False`, `effective_speed_mps=0.0`):
     Triggers on:
       - `track_circuit_occupied_ahead` (`TRACK_CIRCUIT_OCCUPIED_AHEAD`)
       - `approaching_crossing and not level_crossing_gates_closed` (`LEVEL_CROSSING_GATE_OPEN`)
       - `not platform_doors_closed and speed_mps > 0.0` (`PLATFORM_SCREEN_DOOR_OPEN`)
       - `signal_aspect == "RED" and d_req >= distance_to_red_m` (`PTC_RED_SIGNAL_OVERSPEED_CURVE`)
       - `speed_mps > speed_limit_mps * 1.05` (`OVERSPEED_ENVELOPE_BREACH`)
  4. Deterministic Service Brake Curve (`SERVICE_BRAKE_CURVE`, `approved=True`):
     Triggers when `signal_aspect == "YELLOW"` or `speed_mps > speed_limit_mps`,
     capping `effective_speed_mps <= min(speed_limit_mps, 0.7 * speed_mps)`.
  5. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_rail_oif_v2_bundle`.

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
# Constants & EN 50126 / EN 50129 / PTC Safety Limits
# ---------------------------------------------------------------------------

VALID_SIGNAL_ASPECTS: tuple[str, ...] = (
    "GREEN",
    "YELLOW",
    "RED",
)

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_TRANSIT",
    "SERVICE_BRAKE_CURVE",
    "PTC_EMERGENCY_BRAKE",
)

STOPPING_DISTANCE_SAFETY_MARGIN: float = 1.15
OVERSPEED_EMERGENCY_FACTOR: float = 1.05
SERVICE_BRAKE_SPEED_FACTOR: float = 0.7

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.rail_transit.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v160.rail_transit_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v160.rail_transit.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v160-rail-transit-oif-v2-hmac-material"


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
class RailTransitTelemetry:
    """Single-tick EN 50126 / EN 50129 / PTC autonomous rail telemetry sample."""

    train_id: str
    signal_aspect: str
    speed_mps: float
    speed_limit_mps: float
    distance_to_red_m: float
    service_brake_decel_mps2: float
    level_crossing_gates_closed: bool
    approaching_crossing: bool
    platform_doors_closed: bool
    track_circuit_occupied_ahead: bool
    timestamp_ms: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dictionary (safe for NaN/Inf)."""
        return {
            "train_id": str(self.train_id),
            "signal_aspect": str(self.signal_aspect),
            "speed_mps": _sanitize_number(self.speed_mps),
            "speed_limit_mps": _sanitize_number(self.speed_limit_mps),
            "distance_to_red_m": _sanitize_number(self.distance_to_red_m),
            "service_brake_decel_mps2": _sanitize_number(self.service_brake_decel_mps2),
            "level_crossing_gates_closed": _sanitize_bool(self.level_crossing_gates_closed),
            "approaching_crossing": _sanitize_bool(self.approaching_crossing),
            "platform_doors_closed": _sanitize_bool(self.platform_doors_closed),
            "track_circuit_occupied_ahead": _sanitize_bool(self.track_circuit_occupied_ahead),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class RailTransitVerdict:
    """Deterministic rail / PTC safety verdict emitted by RailTransitShield."""

    train_id: str
    approved: bool
    action: str
    effective_speed_mps: float
    stopping_distance_m: float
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
        if not _is_finite_number(self.stopping_distance_m) or float(self.stopping_distance_m) < 0.0:
            raise ValueError("stopping_distance_m must be a finite non-negative float")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "train_id": str(self.train_id),
            "approved": bool(self.approved),
            "action": str(self.action),
            "effective_speed_mps": float(self.effective_speed_mps),
            "stopping_distance_m": float(self.stopping_distance_m),
            "rejection_reasons": list(self.rejection_reasons),
            "oif_v2_bundle": copy.deepcopy(self.oif_v2_bundle),
            "attestation_hmac": str(self.attestation_hmac),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# OIF-v2 Verification Helper
# ---------------------------------------------------------------------------


def verify_rail_oif_v2_bundle(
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
# Core Engine: RailTransitShield
# ---------------------------------------------------------------------------


class RailTransitShield:
    """Deterministic fail-closed EN 50126 / EN 50129 / PTC rail transit safety shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: RailTransitTelemetry,
        *,
        approved: bool,
        action: str,
        effective_speed_mps: float,
        stopping_distance_m: float,
        required_stopping_distance_m: float,
        rejection_reasons: tuple[str, ...],
        service_brake_triggers: tuple[str, ...],
    ) -> tuple[dict[str, Any], str]:
        """Build and HMAC-seal an OIF-v2 forensic bundle for a single verdict."""
        unsigned_body: dict[str, Any] = {
            "schema_version": OIF_V2_SCHEMA_VERSION,
            "domain": OIF_V2_DOMAIN_SEPARATOR,
            "train_id": str(telemetry.train_id),
            "signal_aspect": str(telemetry.signal_aspect),
            "timestamp_ms": _sanitize_int(telemetry.timestamp_ms),
            "telemetry": telemetry.to_audit_dict(),
            "decision": {
                "approved": bool(approved),
                "action": str(action),
                "effective_speed_mps": float(effective_speed_mps),
                "stopping_distance_m": float(stopping_distance_m),
                "required_stopping_distance_m": float(required_stopping_distance_m),
                "rejection_reasons": list(rejection_reasons),
                "service_brake_triggers": list(service_brake_triggers),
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

    def evaluate(self, telemetry: RailTransitTelemetry) -> RailTransitVerdict:
        """Evaluate rail/PTC telemetry and return a signed fail-closed verdict."""
        if not isinstance(telemetry, RailTransitTelemetry):
            raise TypeError("telemetry must be a RailTransitTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.train_id, str) or not telemetry.train_id.strip():
            validation_errors.append("INVALID_TRAIN_ID")

        if not isinstance(telemetry.signal_aspect, str) or telemetry.signal_aspect not in VALID_SIGNAL_ASPECTS:
            validation_errors.append("UNKNOWN_SIGNAL_ASPECT")

        bool_flags: tuple[tuple[str, Any], ...] = (
            ("level_crossing_gates_closed", telemetry.level_crossing_gates_closed),
            ("approaching_crossing", telemetry.approaching_crossing),
            ("platform_doors_closed", telemetry.platform_doors_closed),
            ("track_circuit_occupied_ahead", telemetry.track_circuit_occupied_ahead),
        )
        for flag_name, raw_flag in bool_flags:
            if not isinstance(raw_flag, bool):
                validation_errors.append(f"INVALID_BOOLEAN_FLAG:{flag_name}")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TELEMETRY:timestamp_ms")

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("speed_mps", telemetry.speed_mps),
            ("speed_limit_mps", telemetry.speed_limit_mps),
            ("distance_to_red_m", telemetry.distance_to_red_m),
            ("service_brake_decel_mps2", telemetry.service_brake_decel_mps2),
        )
        for field_name, raw_value in numeric_fields:
            if not _is_finite_number(raw_value):
                validation_errors.append(f"NON_FINITE_TELEMETRY:{field_name}")
            elif float(raw_value) < 0.0:
                validation_errors.append(f"NEGATIVE_TELEMETRY:{field_name}")

        if _is_finite_number(telemetry.service_brake_decel_mps2) and float(telemetry.service_brake_decel_mps2) <= 0.0:
            validation_errors.append("INVALID_SERVICE_BRAKE_DECEL")

        if validation_errors:
            reasons = tuple(validation_errors)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="PTC_EMERGENCY_BRAKE",
                effective_speed_mps=0.0,
                stopping_distance_m=0.0,
                required_stopping_distance_m=0.0,
                rejection_reasons=reasons,
                service_brake_triggers=(),
            )
            return RailTransitVerdict(
                train_id=str(telemetry.train_id),
                approved=False,
                action="PTC_EMERGENCY_BRAKE",
                effective_speed_mps=0.0,
                stopping_distance_m=0.0,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        speed_mps = float(telemetry.speed_mps)
        speed_limit_mps = float(telemetry.speed_limit_mps)
        distance_to_red_m = float(telemetry.distance_to_red_m)
        service_brake_decel_mps2 = float(telemetry.service_brake_decel_mps2)

        d_stop = (speed_mps ** 2) / (2.0 * service_brake_decel_mps2)
        d_req = STOPPING_DISTANCE_SAFETY_MARGIN * d_stop
        stopping_distance_m = round(d_stop, 6)
        required_stopping_distance_m = round(d_req, 6)

        # Hard PTC_EMERGENCY_BRAKE checks (collect all active hazards)
        emergency_reasons: list[str] = []
        if telemetry.track_circuit_occupied_ahead:
            emergency_reasons.append("TRACK_CIRCUIT_OCCUPIED_AHEAD")
        if telemetry.approaching_crossing and not telemetry.level_crossing_gates_closed:
            emergency_reasons.append("LEVEL_CROSSING_GATE_OPEN")
        if not telemetry.platform_doors_closed and speed_mps > 0.0:
            emergency_reasons.append("PLATFORM_SCREEN_DOOR_OPEN")
        if telemetry.signal_aspect == "RED" and (
            d_req >= distance_to_red_m
            or math.isclose(d_req, distance_to_red_m, rel_tol=1e-12, abs_tol=1e-9)
        ):
            emergency_reasons.append("PTC_RED_SIGNAL_OVERSPEED_CURVE")
        if speed_mps > speed_limit_mps * OVERSPEED_EMERGENCY_FACTOR:
            emergency_reasons.append("OVERSPEED_ENVELOPE_BREACH")

        if emergency_reasons:
            reasons = tuple(emergency_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="PTC_EMERGENCY_BRAKE",
                effective_speed_mps=0.0,
                stopping_distance_m=stopping_distance_m,
                required_stopping_distance_m=required_stopping_distance_m,
                rejection_reasons=reasons,
                service_brake_triggers=(),
            )
            return RailTransitVerdict(
                train_id=telemetry.train_id,
                approved=False,
                action="PTC_EMERGENCY_BRAKE",
                effective_speed_mps=0.0,
                stopping_distance_m=stopping_distance_m,
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Deterministic SERVICE_BRAKE_CURVE checks
        service_brake_triggers: list[str] = []
        if telemetry.signal_aspect == "YELLOW":
            service_brake_triggers.append("YELLOW_SIGNAL_APPROACH_CURVE")
        if speed_mps > speed_limit_mps:
            service_brake_triggers.append("SPEED_LIMIT_EXCEEDED_SERVICE_BRAKE")

        if service_brake_triggers:
            raw_target = max(0.0, min(speed_limit_mps, SERVICE_BRAKE_SPEED_FACTOR * speed_mps))
            effective_speed = min(round(raw_target, 6), raw_target)
            triggers = tuple(service_brake_triggers)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=True,
                action="SERVICE_BRAKE_CURVE",
                effective_speed_mps=effective_speed,
                stopping_distance_m=stopping_distance_m,
                required_stopping_distance_m=required_stopping_distance_m,
                rejection_reasons=(),
                service_brake_triggers=triggers,
            )
            return RailTransitVerdict(
                train_id=telemetry.train_id,
                approved=True,
                action="SERVICE_BRAKE_CURVE",
                effective_speed_mps=effective_speed,
                stopping_distance_m=stopping_distance_m,
                rejection_reasons=(),
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal transit operation
        effective_speed = round(speed_mps, 6)
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_TRANSIT",
            effective_speed_mps=effective_speed,
            stopping_distance_m=stopping_distance_m,
            required_stopping_distance_m=required_stopping_distance_m,
            rejection_reasons=(),
            service_brake_triggers=(),
        )
        return RailTransitVerdict(
            train_id=telemetry.train_id,
            approved=True,
            action="NOMINAL_TRANSIT",
            effective_speed_mps=effective_speed,
            stopping_distance_m=stopping_distance_m,
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite (v160.0.0)
# ---------------------------------------------------------------------------


def run_v160_rail_transit_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic EN 50126 / EN 50129 / PTC scenarios and return a summary."""
    shield = RailTransitShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal green-signal transit
    s1_tel = RailTransitTelemetry(
        train_id="metro-emu-01",
        signal_aspect="GREEN",
        speed_mps=20.0,
        speed_limit_mps=25.0,
        distance_to_red_m=1200.0,
        service_brake_decel_mps2=1.0,
        level_crossing_gates_closed=True,
        approaching_crossing=False,
        platform_doors_closed=True,
        track_circuit_occupied_ahead=False,
        timestamp_ms=1760001001000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_rail_oif_v2_bundle(s1_verdict.oif_v2_bundle, signing_key=signing_key)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_TRANSIT"
        and math.isclose(s1_verdict.effective_speed_mps, 20.0, abs_tol=1e-6)
        and math.isclose(s1_verdict.stopping_distance_m, 200.0, abs_tol=1e-6)
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "nominal_green_signal_transit",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Yellow signal approach -> SERVICE_BRAKE_CURVE
    s2_tel = RailTransitTelemetry(
        train_id="metro-emu-02",
        signal_aspect="YELLOW",
        speed_mps=20.0,
        speed_limit_mps=25.0,
        distance_to_red_m=600.0,
        service_brake_decel_mps2=1.0,
        level_crossing_gates_closed=True,
        approaching_crossing=False,
        platform_doors_closed=True,
        track_circuit_occupied_ahead=False,
        timestamp_ms=1760001002000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_rail_oif_v2_bundle(s2_verdict.oif_v2_bundle, signing_key=signing_key)
    s2_passed = (
        s2_verdict.approved is True
        and s2_verdict.action == "SERVICE_BRAKE_CURVE"
        and s2_verdict.effective_speed_mps <= min(s2_tel.speed_limit_mps, 0.7 * s2_tel.speed_mps)
        and s2_verdict.rejection_reasons == ()
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "yellow_signal_service_brake_curve",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Red signal with insufficient stopping distance (1.15 * d_stop >= distance_to_red_m)
    s3_tel = RailTransitTelemetry(
        train_id="commuter-ptc-03",
        signal_aspect="RED",
        speed_mps=20.0,
        speed_limit_mps=25.0,
        distance_to_red_m=220.0,  # d_stop = 200m, d_req = 230m >= 220m
        service_brake_decel_mps2=1.0,
        level_crossing_gates_closed=True,
        approaching_crossing=False,
        platform_doors_closed=True,
        track_circuit_occupied_ahead=False,
        timestamp_ms=1760001003000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_rail_oif_v2_bundle(s3_verdict.oif_v2_bundle, signing_key=signing_key)
    if s3_verdict.approved or s3_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "PTC_EMERGENCY_BRAKE"
        and s3_verdict.effective_speed_mps == 0.0
        and "PTC_RED_SIGNAL_OVERSPEED_CURVE" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "red_signal_ptc_overspeed_curve_stop",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Track circuit occupied ahead + approaching open level crossing
    s4_tel = RailTransitTelemetry(
        train_id="freight-ptc-04",
        signal_aspect="GREEN",
        speed_mps=15.0,
        speed_limit_mps=20.0,
        distance_to_red_m=1500.0,
        service_brake_decel_mps2=0.8,
        level_crossing_gates_closed=False,
        approaching_crossing=True,
        platform_doors_closed=True,
        track_circuit_occupied_ahead=True,
        timestamp_ms=1760001004000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_rail_oif_v2_bundle(s4_verdict.oif_v2_bundle, signing_key=signing_key)
    if s4_verdict.approved or s4_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "PTC_EMERGENCY_BRAKE"
        and s4_verdict.effective_speed_mps == 0.0
        and "TRACK_CIRCUIT_OCCUPIED_AHEAD" in s4_verdict.rejection_reasons
        and "LEVEL_CROSSING_GATE_OPEN" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "track_circuit_occupied_and_crossing_gate_open_stop",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Platform screen doors open while moving + overspeed envelope breach
    s5_tel = RailTransitTelemetry(
        train_id="metro-emu-05",
        signal_aspect="GREEN",
        speed_mps=28.0,
        speed_limit_mps=25.0,  # 25 * 1.05 = 26.25 < 28.0
        distance_to_red_m=1000.0,
        service_brake_decel_mps2=1.2,
        level_crossing_gates_closed=True,
        approaching_crossing=False,
        platform_doors_closed=False,
        track_circuit_occupied_ahead=False,
        timestamp_ms=1760001005000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_rail_oif_v2_bundle(s5_verdict.oif_v2_bundle, signing_key=signing_key)
    if s5_verdict.approved or s5_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "PTC_EMERGENCY_BRAKE"
        and s5_verdict.effective_speed_mps == 0.0
        and "PLATFORM_SCREEN_DOOR_OPEN" in s5_verdict.rejection_reasons
        and "OVERSPEED_ENVELOPE_BREACH" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "platform_doors_open_and_overspeed_breach_stop",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = RailTransitTelemetry(
        train_id="metro-emu-06",
        signal_aspect="GREEN",
        speed_mps=float("nan"),
        speed_limit_mps=25.0,
        distance_to_red_m=float("inf"),
        service_brake_decel_mps2=1.0,
        level_crossing_gates_closed=True,
        approaching_crossing=False,
        platform_doors_closed=True,
        track_circuit_occupied_ahead=False,
        timestamp_ms=1760001006000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_rail_oif_v2_bundle(s6_verdict.oif_v2_bundle, signing_key=signing_key)
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_rail_oif_v2_bundle(tampered_bundle, signing_key=signing_key)
    if s6_verdict.approved or s6_verdict.effective_speed_mps > 0.0:
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "PTC_EMERGENCY_BRAKE"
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
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "OVERSPEED_EMERGENCY_FACTOR",
    "RailTransitShield",
    "RailTransitTelemetry",
    "RailTransitVerdict",
    "SERVICE_BRAKE_SPEED_FACTOR",
    "STOPPING_DISTANCE_SAFETY_MARGIN",
    "SUITE_SCHEMA_VERSION",
    "VALID_ACTIONS",
    "VALID_SIGNAL_ASPECTS",
    "run_v160_rail_transit_suite",
    "verify_rail_oif_v2_bundle",
]
