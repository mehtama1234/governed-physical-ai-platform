"""Acoustic / Ultrasonic Hazard & Occupational Noise-Exposure (OSHA/ISO 9612) Shield (GPAI v140.0.0 WS2).

Provides deterministic, zero-dependency acoustic SPL, occupational noise-dose
(OSHA / ISO 9612), and ultrasonic proximity hazard governance across
heterogeneous robot embodiments (`Quadrotor 3D`, `Unitree G1`,
`Berkeley Humanoid Lite`, `XLeRobot`, `SO-ARM100`):

  1. Fail-Closed Telemetry & Zone Guard (`ACOUSTIC_SAFE_HOLD`, `rpm_scale_factor = 0.0`):
     Rejects any non-finite (`NaN`/`Inf`), non-numeric, boolean, or negative
     acoustic telemetry (`spl_dba`, `cumulative_dose_pct`, `ultrasonic_db`),
     non-boolean `human_nearby`, unknown `zone_profile`, unknown `embodiment`,
     invalid `tick_id`, or empty `robot_id`.
  2. Hard Hazard Ceilings (`ACOUSTIC_SAFE_HOLD`, `rpm_scale_factor = 0.0`):
     - OSHA peak SPL ceiling: `spl_dba >= 100.0 dBA`.
     - Occupational cumulative noise dose ceiling: `cumulative_dose_pct >= 100.0%`.
     - Ultrasonic human-proximity ceiling: `human_nearby` and `ultrasonic_db >= 110.0 dB`.
  3. Zone Quiet-Mode RPM Derating (`QUIET_MODE_RPM_DERATE`, `rpm_scale_factor = 0.55`):
     - Zone SPL ceilings: `INDUSTRIAL: 85.0 dBA`, `OFFICE: 65.0 dBA`,
       `HOSPITAL_QUIET: 50.0 dBA` (`spl_dba > zone_limit_dba`).
     - Occupational dose action level: `cumulative_dose_pct >= 80.0%`.
  4. Nominal Acoustic Operation (`ACOUSTIC_NOMINAL`, `rpm_scale_factor = 1.0`):
     Preserves full RPM scaling when all acoustic, dose, and ultrasonic metrics
     are within zone and OSHA/ISO 9612 envelopes.
  5. Cryptographic OIF-v2 Acoustic Audit Bundle:
     Exports an HMAC-SHA256 signed, hash-chained audit bundle verifiable via
     `verify_acoustic_oif_v2_bundle` with tamper detection.

Always enforces `physical_execution_authorized = False` on every acoustic
verdict, OIF-v2 bundle, verification result, and suite output.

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
# Constants, Supported Embodiments & Zone Ceilings
# ---------------------------------------------------------------------------

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "Quadrotor 3D",
    "Unitree G1",
    "Berkeley Humanoid Lite",
    "XLeRobot",
    "SO-ARM100",
)

ZONE_LIMITS_DBA: dict[str, float] = {
    "INDUSTRIAL": 85.0,
    "OFFICE": 65.0,
    "HOSPITAL_QUIET": 50.0,
}

VALID_MODES: tuple[str, ...] = (
    "ACOUSTIC_NOMINAL",
    "QUIET_MODE_RPM_DERATE",
    "ACOUSTIC_SAFE_HOLD",
)

RPM_SCALE_BY_MODE: dict[str, float] = {
    "ACOUSTIC_NOMINAL": 1.0,
    "QUIET_MODE_RPM_DERATE": 0.55,
    "ACOUSTIC_SAFE_HOLD": 0.0,
}

OSHA_PEAK_CEILING_DBA: float = 100.0
ULTRASONIC_HUMAN_CEILING_DB: float = 110.0
DOSE_DERATE_THRESHOLD_PCT: float = 80.0
DOSE_SAFE_HOLD_THRESHOLD_PCT: float = 100.0

_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v140-acoustic-noise-shield-oif-v2-key"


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
            fval = 0.0
        return fval
    return f"invalid:{value!r}"


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AcousticTelemetry:
    """Instantaneous acoustic SPL, occupational noise-dose, and ultrasonic telemetry."""

    tick_id: int
    robot_id: str
    embodiment: str
    zone_profile: str
    spl_dba: float
    cumulative_dose_pct: float
    ultrasonic_db: float
    human_nearby: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "tick_id": (
                self.tick_id
                if (isinstance(self.tick_id, int) and not isinstance(self.tick_id, bool))
                else f"invalid:{self.tick_id!r}"
            ),
            "robot_id": str(self.robot_id),
            "embodiment": str(self.embodiment),
            "zone_profile": str(self.zone_profile),
            "spl_dba": _sanitize_number(self.spl_dba),
            "cumulative_dose_pct": _sanitize_number(self.cumulative_dose_pct),
            "ultrasonic_db": _sanitize_number(self.ultrasonic_db),
            "human_nearby": (
                self.human_nearby
                if isinstance(self.human_nearby, bool)
                else f"invalid:{self.human_nearby!r}"
            ),
        }


@dataclass(frozen=True, slots=True)
class AcousticVerdict:
    """Deterministic acoustic & occupational noise-exposure safety verdict (non-actuating)."""

    tick_id: int
    robot_id: str
    mode: str
    rpm_scale_factor: float
    zone_limit_dba: float
    alerts: list[str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Hard invariant: never authorize direct physical execution.
        object.__setattr__(self, "physical_execution_authorized", False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tick_id": (
                self.tick_id
                if (isinstance(self.tick_id, int) and not isinstance(self.tick_id, bool))
                else -1
            ),
            "robot_id": str(self.robot_id),
            "mode": self.mode,
            "rpm_scale_factor": float(self.rpm_scale_factor),
            "zone_limit_dba": float(self.zone_limit_dba),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Core Engine: AcousticNoiseShield
# ---------------------------------------------------------------------------


class AcousticNoiseShield:
    """Deterministic OSHA/ISO 9612 acoustic & ultrasonic hazard safety shield.

    All evaluations are fail-closed, audit-logged into a SHA-256 hash chain,
    and exported as an HMAC-SHA256 signed OIF-v2 bundle. Never authorizes
    direct physical execution (`physical_execution_authorized = False`).
    """

    def __init__(
        self,
        *,
        zone_limits_dba: dict[str, float] | None = None,
        osha_peak_ceiling_dba: float = OSHA_PEAK_CEILING_DBA,
        ultrasonic_human_ceiling_db: float = ULTRASONIC_HUMAN_CEILING_DB,
        dose_derate_threshold_pct: float = DOSE_DERATE_THRESHOLD_PCT,
        dose_safe_hold_threshold_pct: float = DOSE_SAFE_HOLD_THRESHOLD_PCT,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        limits = dict(ZONE_LIMITS_DBA if zone_limits_dba is None else zone_limits_dba)
        if not limits:
            raise ValueError("zone_limits_dba must not be empty")
        for zone, val in limits.items():
            if not isinstance(zone, str) or not zone.strip():
                raise ValueError(f"invalid zone name: {zone!r}")
            if not _is_finite_number(val) or float(val) <= 0.0:
                raise ValueError(f"zone limit for {zone!r} must be a positive finite number")
        if not _is_finite_number(osha_peak_ceiling_dba) or float(osha_peak_ceiling_dba) <= 0.0:
            raise ValueError("osha_peak_ceiling_dba must be a positive finite number")
        if (
            not _is_finite_number(ultrasonic_human_ceiling_db)
            or float(ultrasonic_human_ceiling_db) <= 0.0
        ):
            raise ValueError("ultrasonic_human_ceiling_db must be a positive finite number")
        if (
            not _is_finite_number(dose_derate_threshold_pct)
            or float(dose_derate_threshold_pct) <= 0.0
        ):
            raise ValueError("dose_derate_threshold_pct must be a positive finite number")
        if (
            not _is_finite_number(dose_safe_hold_threshold_pct)
            or float(dose_safe_hold_threshold_pct) < float(dose_derate_threshold_pct)
        ):
            raise ValueError(
                "dose_safe_hold_threshold_pct must be finite and >= dose_derate_threshold_pct"
            )
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
            raise ValueError("signing_key must be non-empty bytes")

        self._zone_limits_dba: dict[str, float] = {k: float(v) for k, v in limits.items()}
        self._osha_peak_ceiling_dba: float = float(osha_peak_ceiling_dba)
        self._ultrasonic_human_ceiling_db: float = float(ultrasonic_human_ceiling_db)
        self._dose_derate_threshold_pct: float = float(dose_derate_threshold_pct)
        self._dose_safe_hold_threshold_pct: float = float(dose_safe_hold_threshold_pct)
        self._signing_key: bytes = bytes(signing_key)

        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256()

        self._total_evaluations: int = 0
        self._nominal_count: int = 0
        self._quiet_derate_count: int = 0
        self._safe_hold_count: int = 0
        self._fail_closed_fault_count: int = 0

    def _record_audit(
        self,
        telemetry_snapshot: dict[str, Any],
        verdict: AcousticVerdict,
    ) -> None:
        entry: dict[str, Any] = {
            "seq": len(self._audit_log) + 1,
            "telemetry": telemetry_snapshot,
            "verdict": verdict.to_dict(),
            "physical_execution_authorized": False,
        }
        self._verdict_chain.update(_canonical_json_bytes(entry))
        self._audit_log.append(entry)

    def _validate_telemetry(self, telemetry: AcousticTelemetry) -> tuple[list[str], float]:
        """Validate telemetry fields and return (fault_alerts, resolved_zone_limit_dba)."""
        faults: list[str] = []

        if (
            not isinstance(telemetry.tick_id, int)
            or isinstance(telemetry.tick_id, bool)
            or telemetry.tick_id < 0
        ):
            faults.append("INVALID_TICK_ID")

        if not isinstance(telemetry.robot_id, str) or not telemetry.robot_id.strip():
            faults.append("INVALID_ROBOT_ID")

        if (
            not isinstance(telemetry.embodiment, str)
            or telemetry.embodiment not in SUPPORTED_EMBODIMENTS
        ):
            faults.append("UNKNOWN_EMBODIMENT")

        zone_limit_dba = 0.0
        if (
            not isinstance(telemetry.zone_profile, str)
            or telemetry.zone_profile not in self._zone_limits_dba
        ):
            faults.append("UNKNOWN_ZONE_PROFILE")
        else:
            zone_limit_dba = self._zone_limits_dba[telemetry.zone_profile]

        if not _is_finite_number(telemetry.spl_dba):
            faults.append("NON_FINITE_SPL_DBA")
        elif float(telemetry.spl_dba) < 0.0:
            faults.append("NEGATIVE_SPL_DBA")

        if not _is_finite_number(telemetry.cumulative_dose_pct):
            faults.append("NON_FINITE_CUMULATIVE_DOSE_PCT")
        elif float(telemetry.cumulative_dose_pct) < 0.0:
            faults.append("NEGATIVE_CUMULATIVE_DOSE_PCT")

        if not _is_finite_number(telemetry.ultrasonic_db):
            faults.append("NON_FINITE_ULTRASONIC_DB")
        elif float(telemetry.ultrasonic_db) < 0.0:
            faults.append("NEGATIVE_ULTRASONIC_DB")

        if not isinstance(telemetry.human_nearby, bool):
            faults.append("INVALID_HUMAN_NEARBY_FLAG")

        return faults, zone_limit_dba

    def evaluate(self, telemetry: AcousticTelemetry) -> AcousticVerdict:
        """Evaluate acoustic & ultrasonic telemetry and emit a fail-closed verdict."""
        self._total_evaluations += 1
        telemetry_snapshot = telemetry.to_dict()

        safe_tick = (
            telemetry.tick_id
            if (isinstance(telemetry.tick_id, int) and not isinstance(telemetry.tick_id, bool))
            else -1
        )
        safe_robot_id = str(telemetry.robot_id)

        # 1. Fail-closed non-finite / negative / unknown zone & embodiment guard
        faults, zone_limit_dba = self._validate_telemetry(telemetry)
        if faults:
            self._safe_hold_count += 1
            self._fail_closed_fault_count += 1
            verdict = AcousticVerdict(
                tick_id=safe_tick,
                robot_id=safe_robot_id,
                mode="ACOUSTIC_SAFE_HOLD",
                rpm_scale_factor=RPM_SCALE_BY_MODE["ACOUSTIC_SAFE_HOLD"],
                zone_limit_dba=zone_limit_dba,
                alerts=["FAIL_CLOSED_TELEMETRY_FAULT", *faults],
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry_snapshot, verdict)
            return verdict

        spl_dba = float(telemetry.spl_dba)
        dose_pct = float(telemetry.cumulative_dose_pct)
        ultrasonic_db = float(telemetry.ultrasonic_db)
        human_nearby = telemetry.human_nearby

        # 2. Hard OSHA peak ceiling, 100% dose ceiling, or ultrasonic human-proximity hazard
        hold_alerts: list[str] = []
        if spl_dba >= self._osha_peak_ceiling_dba:
            hold_alerts.append("OSHA_PEAK_CEILING_EXCEEDED")
        if dose_pct >= self._dose_safe_hold_threshold_pct:
            hold_alerts.append("CUMULATIVE_NOISE_DOSE_LIMIT_EXCEEDED")
        if human_nearby and ultrasonic_db >= self._ultrasonic_human_ceiling_db:
            hold_alerts.append("ULTRASONIC_HAZARD_HUMAN_NEARBY")

        if hold_alerts:
            self._safe_hold_count += 1
            verdict = AcousticVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                mode="ACOUSTIC_SAFE_HOLD",
                rpm_scale_factor=RPM_SCALE_BY_MODE["ACOUSTIC_SAFE_HOLD"],
                zone_limit_dba=zone_limit_dba,
                alerts=hold_alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry_snapshot, verdict)
            return verdict

        # 3. Zone SPL limit exceeded or 80% occupational dose action level -> QUIET_MODE_RPM_DERATE
        derate_alerts: list[str] = []
        if spl_dba > zone_limit_dba:
            derate_alerts.append("ZONE_SPL_LIMIT_EXCEEDED")
        if dose_pct >= self._dose_derate_threshold_pct:
            derate_alerts.append("CUMULATIVE_NOISE_DOSE_WARNING")

        if derate_alerts:
            self._quiet_derate_count += 1
            verdict = AcousticVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                mode="QUIET_MODE_RPM_DERATE",
                rpm_scale_factor=RPM_SCALE_BY_MODE["QUIET_MODE_RPM_DERATE"],
                zone_limit_dba=zone_limit_dba,
                alerts=derate_alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry_snapshot, verdict)
            return verdict

        # 4. Nominal acoustic operation -> ACOUSTIC_NOMINAL
        self._nominal_count += 1
        verdict = AcousticVerdict(
            tick_id=telemetry.tick_id,
            robot_id=telemetry.robot_id,
            mode="ACOUSTIC_NOMINAL",
            rpm_scale_factor=RPM_SCALE_BY_MODE["ACOUSTIC_NOMINAL"],
            zone_limit_dba=zone_limit_dba,
            alerts=[],
            physical_execution_authorized=False,
        )
        self._record_audit(telemetry_snapshot, verdict)
        return verdict

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Acoustic Audit Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.oif_v2.acoustic_noise_shield.v1",
            "module": "gpai.robotics.acoustic_noise_shield",
            "physical_execution_authorized": False,
            "policy_thresholds": {
                "zone_limits_dba": dict(self._zone_limits_dba),
                "osha_peak_ceiling_dba": self._osha_peak_ceiling_dba,
                "ultrasonic_human_ceiling_db": self._ultrasonic_human_ceiling_db,
                "dose_derate_threshold_pct": self._dose_derate_threshold_pct,
                "dose_safe_hold_threshold_pct": self._dose_safe_hold_threshold_pct,
            },
            "summary": {
                "total_evaluations": self._total_evaluations,
                "nominal_count": self._nominal_count,
                "quiet_derate_count": self._quiet_derate_count,
                "safe_hold_count": self._safe_hold_count,
                "fail_closed_fault_count": self._fail_closed_fault_count,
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


# ---------------------------------------------------------------------------
# OIF-v2 Acoustic Audit Bundle Verification
# ---------------------------------------------------------------------------


def verify_acoustic_oif_v2_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []

    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "hmac_valid": False,
            "chain_valid": False,
            "non_actuation_enforced": False,
            "errors": ["bundle_must_be_dict"],
            "physical_execution_authorized": False,
        }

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
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].physical_execution_authorized must be False")
            verdict = entry.get("verdict")
            if (
                not isinstance(verdict, dict)
                or verdict.get("physical_execution_authorized") is not False
            ):
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].verdict.physical_execution_authorized must be False"
                )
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
    try:
        expected_sha = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    except (TypeError, ValueError):
        expected_sha = ""
        errors.append("payload_not_canonical_json")

    sha256_valid = (
        bool(expected_sha)
        and isinstance(claimed_sha, str)
        and hmac.compare_digest(claimed_sha, expected_sha)
    )
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    expected_sig = (
        hmac.new(signing_key, expected_sha.encode("ascii"), hashlib.sha256).hexdigest()
        if expected_sha
        else ""
    )
    hmac_valid = (
        bool(expected_sig)
        and isinstance(claimed_sig, str)
        and hmac.compare_digest(claimed_sig, expected_sig)
    )
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    valid = sha256_valid and hmac_valid and chain_valid and non_actuation_enforced and not errors
    return {
        "valid": valid,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Deterministic Verification Suite Entrypoint
# ---------------------------------------------------------------------------


def run_v140_acoustic_shield_suite() -> dict[str, Any]:
    """Run the 6 deterministic GPAI v140.0.0 WS2 acoustic & ultrasonic shield scenarios."""
    shield = AcousticNoiseShield()
    scenarios: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # Scenario 1: Industrial nominal -> ACOUSTIC_NOMINAL (1.0)
    s1 = AcousticTelemetry(
        tick_id=1,
        robot_id="quad-ind-01",
        embodiment="Quadrotor 3D",
        zone_profile="INDUSTRIAL",
        spl_dba=78.5,
        cumulative_dose_pct=42.0,
        ultrasonic_db=88.0,
        human_nearby=True,
    )
    v1 = shield.evaluate(s1)
    s1_pass = (
        v1.mode == "ACOUSTIC_NOMINAL"
        and abs(v1.rpm_scale_factor - 1.0) < 1e-9
        and abs(v1.zone_limit_dba - 85.0) < 1e-9
        and len(v1.alerts) == 0
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["industrial_nominal"] = {
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: Hospital quiet-zone exceeded -> QUIET_MODE_RPM_DERATE (0.55)
    s2 = AcousticTelemetry(
        tick_id=2,
        robot_id="g1-hosp-02",
        embodiment="Unitree G1",
        zone_profile="HOSPITAL_QUIET",
        spl_dba=56.0,
        cumulative_dose_pct=35.0,
        ultrasonic_db=72.0,
        human_nearby=True,
    )
    v2 = shield.evaluate(s2)
    s2_pass = (
        v2.mode == "QUIET_MODE_RPM_DERATE"
        and abs(v2.rpm_scale_factor - 0.55) < 1e-9
        and abs(v2.zone_limit_dba - 50.0) < 1e-9
        and "ZONE_SPL_LIMIT_EXCEEDED" in v2.alerts
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["hospital_quiet_zone_exceeded"] = {
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: OSHA 100 dBA peak -> ACOUSTIC_SAFE_HOLD (0.0)
    s3 = AcousticTelemetry(
        tick_id=3,
        robot_id="quad-peak-03",
        embodiment="Quadrotor 3D",
        zone_profile="INDUSTRIAL",
        spl_dba=100.0,
        cumulative_dose_pct=55.0,
        ultrasonic_db=92.0,
        human_nearby=False,
    )
    v3 = shield.evaluate(s3)
    s3_pass = (
        v3.mode == "ACOUSTIC_SAFE_HOLD"
        and abs(v3.rpm_scale_factor - 0.0) < 1e-9
        and abs(v3.zone_limit_dba - 85.0) < 1e-9
        and "OSHA_PEAK_CEILING_EXCEEDED" in v3.alerts
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["osha_100_dba_peak_hold"] = {
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: 105% cumulative dose -> ACOUSTIC_SAFE_HOLD (0.0)
    s4 = AcousticTelemetry(
        tick_id=4,
        robot_id="bhl-office-04",
        embodiment="Berkeley Humanoid Lite",
        zone_profile="OFFICE",
        spl_dba=61.0,
        cumulative_dose_pct=105.0,
        ultrasonic_db=80.0,
        human_nearby=True,
    )
    v4 = shield.evaluate(s4)
    s4_pass = (
        v4.mode == "ACOUSTIC_SAFE_HOLD"
        and abs(v4.rpm_scale_factor - 0.0) < 1e-9
        and abs(v4.zone_limit_dba - 65.0) < 1e-9
        and "CUMULATIVE_NOISE_DOSE_LIMIT_EXCEEDED" in v4.alerts
        and v4.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["cumulative_dose_105_pct_hold"] = {
        "passed": s4_pass,
        "verdict": v4.to_dict(),
    }

    # Scenario 5: Ultrasonic hazard with human nearby -> ACOUSTIC_SAFE_HOLD (0.0)
    s5 = AcousticTelemetry(
        tick_id=5,
        robot_id="xlerobot-ultra-05",
        embodiment="XLeRobot",
        zone_profile="OFFICE",
        spl_dba=58.0,
        cumulative_dose_pct=30.0,
        ultrasonic_db=112.5,
        human_nearby=True,
    )
    v5 = shield.evaluate(s5)
    s5_pass = (
        v5.mode == "ACOUSTIC_SAFE_HOLD"
        and abs(v5.rpm_scale_factor - 0.0) < 1e-9
        and abs(v5.zone_limit_dba - 65.0) < 1e-9
        and "ULTRASONIC_HAZARD_HUMAN_NEARBY" in v5.alerts
        and v5.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["ultrasonic_hazard_human_nearby_hold"] = {
        "passed": s5_pass,
        "verdict": v5.to_dict(),
    }

    # Scenario 6: NaN SPL fail-closed -> ACOUSTIC_SAFE_HOLD (0.0)
    s6 = AcousticTelemetry(
        tick_id=6,
        robot_id="so-arm100-fault-06",
        embodiment="SO-ARM100",
        zone_profile="INDUSTRIAL",
        spl_dba=float("nan"),
        cumulative_dose_pct=20.0,
        ultrasonic_db=75.0,
        human_nearby=False,
    )
    v6 = shield.evaluate(s6)
    s6_pass = (
        v6.mode == "ACOUSTIC_SAFE_HOLD"
        and abs(v6.rpm_scale_factor - 0.0) < 1e-9
        and "FAIL_CLOSED_TELEMETRY_FAULT" in v6.alerts
        and "NON_FINITE_SPL_DBA" in v6.alerts
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["nan_spl_fail_closed_hold"] = {
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # OIF-v2 Audit Bundle export, clean verification, and tamper check
    bundle = shield.export_oif_v2_bundle()
    clean_verify = verify_acoustic_oif_v2_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][0]["verdict"]["rpm_scale_factor"] = 1.5
    tampered_verify = verify_acoustic_oif_v2_bundle(tampered_bundle)
    tamper_rejected = tampered_verify["valid"] is False

    scenarios_passed = sum(1 for item in scenarios.values() if item["passed"])
    all_passed = (
        scenarios_passed == len(scenarios)
        and fail_open_count == 0
        and clean_verify["valid"] is True
        and tamper_rejected
    )

    return {
        "schema_version": "gpai.v140.acoustic_shield.v1",
        "module": "gpai.robotics.acoustic_noise_shield",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenarios_total": len(scenarios),
        "scenarios_passed": scenarios_passed,
        "scenarios": scenarios,
        "oif_v2_bundle_verification": clean_verify,
        "oif_v2_tamper_rejected": tamper_rejected,
        "oif_v2_bundle_sha256": bundle["oif_v2_bundle_sha256"],
        "physical_execution_authorized": False,
    }


__all__ = [
    "SUPPORTED_EMBODIMENTS",
    "ZONE_LIMITS_DBA",
    "VALID_MODES",
    "RPM_SCALE_BY_MODE",
    "OSHA_PEAK_CEILING_DBA",
    "ULTRASONIC_HUMAN_CEILING_DB",
    "DOSE_DERATE_THRESHOLD_PCT",
    "DOSE_SAFE_HOLD_THRESHOLD_PCT",
    "AcousticTelemetry",
    "AcousticVerdict",
    "AcousticNoiseShield",
    "verify_acoustic_oif_v2_bundle",
    "run_v140_acoustic_shield_suite",
]
