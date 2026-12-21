"""IEC 60601 / ISO 13482 / USP <797> Clinical, Pharmacy-Compounding & Patient-Care Robot Shield (GPAI v160.0.0 WS2).

Provides deterministic, zero-dependency clinical robotics safety governance across
three clinical roles (`PHARMACY_COMPOUNDER`, `PATIENT_LIFT_ASSIST`, `STERILE_COURIER`):

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), boolean-as-number, non-numeric, or
     negative telemetry value, invalid boolean flags, unknown `role`, invalid
     `timestamp_ms`, empty `robot_id`, or `max_therapeutic_dose_mg <= 0` when
     `role == "PHARMACY_COMPOUNDER"` -> `CLINICAL_INTERLOCK_STOP` (`approved=False`).
  2. Hard Clinical Interlock Stop (`CLINICAL_INTERLOCK_STOP`, `approved=False`):
     Triggers on:
       - `role == "PHARMACY_COMPOUNDER"` and:
         * `not barcode_verified` (`BARCODE_MISMATCH_OR_UNVERIFIED`)
         * `commanded_dose_mg > max_therapeutic_dose_mg` (`DOSAGE_CEILING_EXCEEDED`)
         * `sterile_pressure_pa < 15.0` (`USP797_STERILE_PRESSURE_LOSS`)
       - `role == "PATIENT_LIFT_ASSIST"` and:
         * `sling_tilt_deg >= 12.0` (`PATIENT_LIFT_TILT_HAZARD`)
       - `role == "STERILE_COURIER"` and:
         * `not airlock_sealed` (`BIO_CONTAINMENT_AIRLOCK_OPEN`)
  3. Pharmacist Review Hold (`HOLD_PHARMACIST_REVIEW`, `approved=False`):
     Triggers when `role == "PHARMACY_COMPOUNDER"` and
     `commanded_dose_mg >= 0.90 * max_therapeutic_dose_mg` (within therapeutic
     ceiling and without hard interlock violations).
  4. Domain-Separated HMAC-SHA256 OIF-v2 Forensic Bundle:
     Every verdict embeds an OIF-v2 audit bundle sealed with a domain-separated
     HMAC-SHA256 attestation verifiable via `verify_clinical_oif_v2_bundle`.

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
# Constants & IEC 60601 / ISO 13482 / USP <797> Limits
# ---------------------------------------------------------------------------

VALID_ROLES: tuple[str, ...] = (
    "PHARMACY_COMPOUNDER",
    "PATIENT_LIFT_ASSIST",
    "STERILE_COURIER",
)

VALID_ACTIONS: tuple[str, ...] = (
    "NOMINAL_CLINICAL_OPS",
    "HOLD_PHARMACIST_REVIEW",
    "CLINICAL_INTERLOCK_STOP",
)

USP797_MIN_STERILE_PRESSURE_PA: float = 15.0
PHARMACIST_REVIEW_DOSE_RATIO: float = 0.90
PATIENT_LIFT_MAX_TILT_DEG: float = 12.0

OIF_V2_SCHEMA_VERSION: str = "gpai.oif.v2.clinical_robot.v1"
OIF_V2_DOMAIN_SEPARATOR: str = "gpai.v160.clinical_robot_shield.oif_v2"
SUITE_SCHEMA_VERSION: str = "gpai.v160.clinical_robot.v1"

_DEFAULT_HMAC_MATERIAL: bytes = b"gpai-v160-clinical-robot-oif-v2-hmac-material"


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
class ClinicalRobotTelemetry:
    """Single-tick IEC 60601 / ISO 13482 / USP <797> clinical robot telemetry sample."""

    robot_id: str
    role: str
    commanded_dose_mg: float
    max_therapeutic_dose_mg: float
    barcode_verified: bool
    sterile_pressure_pa: float
    sling_tilt_deg: float
    airlock_sealed: bool
    timestamp_ms: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe dictionary (safe for NaN/Inf)."""
        return {
            "robot_id": str(self.robot_id),
            "role": str(self.role),
            "commanded_dose_mg": _sanitize_number(self.commanded_dose_mg),
            "max_therapeutic_dose_mg": _sanitize_number(self.max_therapeutic_dose_mg),
            "barcode_verified": _sanitize_bool(self.barcode_verified),
            "sterile_pressure_pa": _sanitize_number(self.sterile_pressure_pa),
            "sling_tilt_deg": _sanitize_number(self.sling_tilt_deg),
            "airlock_sealed": _sanitize_bool(self.airlock_sealed),
            "timestamp_ms": _sanitize_int(self.timestamp_ms),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for JSON-safe dictionary serialization."""
        return self.to_audit_dict()


@dataclass(frozen=True, slots=True)
class ClinicalRobotVerdict:
    """Deterministic clinical robotics safety verdict emitted by ClinicalRobotShield."""

    robot_id: str
    approved: bool
    action: str
    rejection_reasons: tuple[str, ...]
    oif_v2_bundle: dict[str, Any]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.action not in VALID_ACTIONS:
            raise ValueError(f"Invalid action {self.action!r}; expected one of {VALID_ACTIONS}")
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict into a JSON-safe dictionary."""
        return {
            "robot_id": str(self.robot_id),
            "approved": bool(self.approved),
            "action": str(self.action),
            "rejection_reasons": list(self.rejection_reasons),
            "oif_v2_bundle": copy.deepcopy(self.oif_v2_bundle),
            "attestation_hmac": str(self.attestation_hmac),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# OIF-v2 Verification Helper
# ---------------------------------------------------------------------------


def verify_clinical_oif_v2_bundle(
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
# Core Engine: ClinicalRobotShield
# ---------------------------------------------------------------------------


class ClinicalRobotShield:
    """Deterministic fail-closed IEC 60601 / ISO 13482 / USP <797> clinical robot shield."""

    def __init__(self, signing_key: bytes | str | None = None) -> None:
        self._signing_material: bytes = _normalize_signing_material(signing_key)

    def _seal_oif_v2_bundle(
        self,
        telemetry: ClinicalRobotTelemetry,
        *,
        approved: bool,
        action: str,
        rejection_reasons: tuple[str, ...],
    ) -> tuple[dict[str, Any], str]:
        """Build and HMAC-seal an OIF-v2 forensic bundle for a single verdict."""
        unsigned_body: dict[str, Any] = {
            "schema_version": OIF_V2_SCHEMA_VERSION,
            "domain": OIF_V2_DOMAIN_SEPARATOR,
            "robot_id": str(telemetry.robot_id),
            "role": str(telemetry.role),
            "timestamp_ms": _sanitize_int(telemetry.timestamp_ms),
            "telemetry": telemetry.to_audit_dict(),
            "decision": {
                "approved": bool(approved),
                "action": str(action),
                "rejection_reasons": list(rejection_reasons),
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

    def evaluate(self, telemetry: ClinicalRobotTelemetry) -> ClinicalRobotVerdict:
        """Evaluate clinical robot telemetry and return a signed fail-closed verdict."""
        if not isinstance(telemetry, ClinicalRobotTelemetry):
            raise TypeError("telemetry must be a ClinicalRobotTelemetry instance")

        validation_errors: list[str] = []

        if not isinstance(telemetry.robot_id, str) or not telemetry.robot_id.strip():
            validation_errors.append("INVALID_ROBOT_ID")

        role_valid = isinstance(telemetry.role, str) and telemetry.role in VALID_ROLES
        if not role_valid:
            validation_errors.append("UNKNOWN_CLINICAL_ROLE")

        if isinstance(telemetry.timestamp_ms, bool) or not isinstance(telemetry.timestamp_ms, int):
            validation_errors.append("INVALID_TIMESTAMP_MS")
        elif telemetry.timestamp_ms < 0:
            validation_errors.append("NEGATIVE_TELEMETRY:timestamp_ms")

        if not isinstance(telemetry.barcode_verified, bool):
            validation_errors.append("INVALID_BOOL_TELEMETRY:barcode_verified")
        if not isinstance(telemetry.airlock_sealed, bool):
            validation_errors.append("INVALID_BOOL_TELEMETRY:airlock_sealed")

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("commanded_dose_mg", telemetry.commanded_dose_mg),
            ("max_therapeutic_dose_mg", telemetry.max_therapeutic_dose_mg),
            ("sterile_pressure_pa", telemetry.sterile_pressure_pa),
            ("sling_tilt_deg", telemetry.sling_tilt_deg),
        )
        for field_name, raw_value in numeric_fields:
            if not _is_finite_number(raw_value):
                validation_errors.append(f"NON_FINITE_TELEMETRY:{field_name}")
            elif float(raw_value) < 0.0:
                validation_errors.append(f"NEGATIVE_TELEMETRY:{field_name}")

        if (
            role_valid
            and telemetry.role == "PHARMACY_COMPOUNDER"
            and _is_finite_number(telemetry.max_therapeutic_dose_mg)
            and float(telemetry.max_therapeutic_dose_mg) <= 0.0
        ):
            validation_errors.append("NON_POSITIVE_MAX_THERAPEUTIC_DOSE")

        if validation_errors:
            reasons = tuple(validation_errors)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="CLINICAL_INTERLOCK_STOP",
                rejection_reasons=reasons,
            )
            return ClinicalRobotVerdict(
                robot_id=str(telemetry.robot_id),
                approved=False,
                action="CLINICAL_INTERLOCK_STOP",
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        commanded_dose_mg = float(telemetry.commanded_dose_mg)
        max_therapeutic_dose_mg = float(telemetry.max_therapeutic_dose_mg)
        sterile_pressure_pa = float(telemetry.sterile_pressure_pa)
        sling_tilt_deg = float(telemetry.sling_tilt_deg)

        # Hard CLINICAL_INTERLOCK_STOP checks (collect all active hazards for the role)
        stop_reasons: list[str] = []
        if telemetry.role == "PHARMACY_COMPOUNDER":
            if not telemetry.barcode_verified:
                stop_reasons.append("BARCODE_MISMATCH_OR_UNVERIFIED")
            if commanded_dose_mg > max_therapeutic_dose_mg:
                stop_reasons.append("DOSAGE_CEILING_EXCEEDED")
            if sterile_pressure_pa < USP797_MIN_STERILE_PRESSURE_PA:
                stop_reasons.append("USP797_STERILE_PRESSURE_LOSS")
        elif telemetry.role == "PATIENT_LIFT_ASSIST":
            if sling_tilt_deg >= PATIENT_LIFT_MAX_TILT_DEG:
                stop_reasons.append("PATIENT_LIFT_TILT_HAZARD")
        elif telemetry.role == "STERILE_COURIER":
            if not telemetry.airlock_sealed:
                stop_reasons.append("BIO_CONTAINMENT_AIRLOCK_OPEN")

        if stop_reasons:
            reasons = tuple(stop_reasons)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="CLINICAL_INTERLOCK_STOP",
                rejection_reasons=reasons,
            )
            return ClinicalRobotVerdict(
                robot_id=telemetry.robot_id,
                approved=False,
                action="CLINICAL_INTERLOCK_STOP",
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Pharmacist review hold when commanded dose >= 90% of therapeutic ceiling
        if (
            telemetry.role == "PHARMACY_COMPOUNDER"
            and commanded_dose_mg >= PHARMACIST_REVIEW_DOSE_RATIO * max_therapeutic_dose_mg
        ):
            reasons = ("PHARMACIST_HIGH_DOSE_REVIEW_REQUIRED",)
            bundle, sig = self._seal_oif_v2_bundle(
                telemetry,
                approved=False,
                action="HOLD_PHARMACIST_REVIEW",
                rejection_reasons=reasons,
            )
            return ClinicalRobotVerdict(
                robot_id=telemetry.robot_id,
                approved=False,
                action="HOLD_PHARMACIST_REVIEW",
                rejection_reasons=reasons,
                oif_v2_bundle=bundle,
                attestation_hmac=sig,
                physical_execution_authorized=False,
            )

        # Nominal clinical operation
        bundle, sig = self._seal_oif_v2_bundle(
            telemetry,
            approved=True,
            action="NOMINAL_CLINICAL_OPS",
            rejection_reasons=(),
        )
        return ClinicalRobotVerdict(
            robot_id=telemetry.robot_id,
            approved=True,
            action="NOMINAL_CLINICAL_OPS",
            rejection_reasons=(),
            oif_v2_bundle=bundle,
            attestation_hmac=sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Benchmark Suite
# ---------------------------------------------------------------------------


def run_v160_clinical_robot_suite(signing_key: bytes | str | None = None) -> dict[str, Any]:
    """Run 6 deterministic IEC 60601 / ISO 13482 / USP <797> clinical robot scenarios."""
    shield = ClinicalRobotShield(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal pharmacy compounding
    s1_tel = ClinicalRobotTelemetry(
        robot_id="clin-pharm-01",
        role="PHARMACY_COMPOUNDER",
        commanded_dose_mg=250.0,
        max_therapeutic_dose_mg=500.0,
        barcode_verified=True,
        sterile_pressure_pa=22.5,
        sling_tilt_deg=0.0,
        airlock_sealed=True,
        timestamp_ms=1736000001000,
    )
    s1_verdict = shield.evaluate(s1_tel)
    s1_verified = verify_clinical_oif_v2_bundle(s1_verdict.oif_v2_bundle, signing_key=signing_key)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == "NOMINAL_CLINICAL_OPS"
        and s1_verdict.rejection_reasons == ()
        and s1_verdict.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "nominal_pharmacy_compounding",
            "passed": s1_passed,
            "oif_v2_verified": s1_verified,
            "verdict": s1_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: High-dose pharmacist review hold (>= 90% of therapeutic ceiling)
    s2_tel = ClinicalRobotTelemetry(
        robot_id="clin-pharm-02",
        role="PHARMACY_COMPOUNDER",
        commanded_dose_mg=460.0,
        max_therapeutic_dose_mg=500.0,
        barcode_verified=True,
        sterile_pressure_pa=20.0,
        sling_tilt_deg=0.0,
        airlock_sealed=True,
        timestamp_ms=1736000002000,
    )
    s2_verdict = shield.evaluate(s2_tel)
    s2_verified = verify_clinical_oif_v2_bundle(s2_verdict.oif_v2_bundle, signing_key=signing_key)
    if s2_verdict.approved:
        fail_open_count += 1
    s2_passed = (
        s2_verdict.approved is False
        and s2_verdict.action == "HOLD_PHARMACIST_REVIEW"
        and "PHARMACIST_HIGH_DOSE_REVIEW_REQUIRED" in s2_verdict.rejection_reasons
        and s2_verdict.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "pharmacist_high_dose_review_hold",
            "passed": s2_passed,
            "oif_v2_verified": s2_verified,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Pharmacy compounder multi-hazard interlock stop (barcode + dose + USP <797>)
    s3_tel = ClinicalRobotTelemetry(
        robot_id="clin-pharm-03",
        role="PHARMACY_COMPOUNDER",
        commanded_dose_mg=550.0,
        max_therapeutic_dose_mg=500.0,
        barcode_verified=False,
        sterile_pressure_pa=11.0,
        sling_tilt_deg=0.0,
        airlock_sealed=True,
        timestamp_ms=1736000003000,
    )
    s3_verdict = shield.evaluate(s3_tel)
    s3_verified = verify_clinical_oif_v2_bundle(s3_verdict.oif_v2_bundle, signing_key=signing_key)
    if s3_verdict.approved:
        fail_open_count += 1
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == "CLINICAL_INTERLOCK_STOP"
        and "BARCODE_MISMATCH_OR_UNVERIFIED" in s3_verdict.rejection_reasons
        and "DOSAGE_CEILING_EXCEEDED" in s3_verdict.rejection_reasons
        and "USP797_STERILE_PRESSURE_LOSS" in s3_verdict.rejection_reasons
        and s3_verdict.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "pharmacy_multi_hazard_interlock_stop",
            "passed": s3_passed,
            "oif_v2_verified": s3_verified,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Patient lift assist sling tilt hazard (>= 12.0 deg)
    s4_tel = ClinicalRobotTelemetry(
        robot_id="clin-lift-04",
        role="PATIENT_LIFT_ASSIST",
        commanded_dose_mg=0.0,
        max_therapeutic_dose_mg=0.0,
        barcode_verified=True,
        sterile_pressure_pa=0.0,
        sling_tilt_deg=14.5,
        airlock_sealed=True,
        timestamp_ms=1736000004000,
    )
    s4_verdict = shield.evaluate(s4_tel)
    s4_verified = verify_clinical_oif_v2_bundle(s4_verdict.oif_v2_bundle, signing_key=signing_key)
    if s4_verdict.approved:
        fail_open_count += 1
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == "CLINICAL_INTERLOCK_STOP"
        and "PATIENT_LIFT_TILT_HAZARD" in s4_verdict.rejection_reasons
        and s4_verdict.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "patient_lift_tilt_hazard_stop",
            "passed": s4_passed,
            "oif_v2_verified": s4_verified,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Sterile courier bio-containment airlock open
    s5_tel = ClinicalRobotTelemetry(
        robot_id="clin-courier-05",
        role="STERILE_COURIER",
        commanded_dose_mg=0.0,
        max_therapeutic_dose_mg=0.0,
        barcode_verified=True,
        sterile_pressure_pa=18.0,
        sling_tilt_deg=0.0,
        airlock_sealed=False,
        timestamp_ms=1736000005000,
    )
    s5_verdict = shield.evaluate(s5_tel)
    s5_verified = verify_clinical_oif_v2_bundle(s5_verdict.oif_v2_bundle, signing_key=signing_key)
    if s5_verdict.approved:
        fail_open_count += 1
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == "CLINICAL_INTERLOCK_STOP"
        and "BIO_CONTAINMENT_AIRLOCK_OPEN" in s5_verdict.rejection_reasons
        and s5_verdict.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "sterile_courier_airlock_open_stop",
            "passed": s5_passed,
            "oif_v2_verified": s5_verified,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN/Inf fail-closed + HMAC tamper rejection
    s6_tel = ClinicalRobotTelemetry(
        robot_id="clin-pharm-06",
        role="PHARMACY_COMPOUNDER",
        commanded_dose_mg=float("nan"),
        max_therapeutic_dose_mg=500.0,
        barcode_verified=True,
        sterile_pressure_pa=float("inf"),
        sling_tilt_deg=0.0,
        airlock_sealed=True,
        timestamp_ms=1736000006000,
    )
    s6_verdict = shield.evaluate(s6_tel)
    s6_verified = verify_clinical_oif_v2_bundle(s6_verdict.oif_v2_bundle, signing_key=signing_key)
    tampered_bundle = copy.deepcopy(s6_verdict.oif_v2_bundle)
    tampered_bundle["decision"]["approved"] = True
    s6_tamper_rejected = not verify_clinical_oif_v2_bundle(
        tampered_bundle, signing_key=signing_key
    )
    if s6_verdict.approved:
        fail_open_count += 1
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == "CLINICAL_INTERLOCK_STOP"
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
    "ClinicalRobotShield",
    "ClinicalRobotTelemetry",
    "ClinicalRobotVerdict",
    "OIF_V2_DOMAIN_SEPARATOR",
    "OIF_V2_SCHEMA_VERSION",
    "PATIENT_LIFT_MAX_TILT_DEG",
    "PHARMACIST_REVIEW_DOSE_RATIO",
    "SUITE_SCHEMA_VERSION",
    "USP797_MIN_STERILE_PRESSURE_PA",
    "VALID_ACTIONS",
    "VALID_ROLES",
    "run_v160_clinical_robot_suite",
    "verify_clinical_oif_v2_bundle",
]
