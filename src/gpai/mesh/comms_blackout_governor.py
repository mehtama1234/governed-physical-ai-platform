"""RF Jamming, Comms-Blackout & Autonomous Safe-Return (Limp-Home) Governor (GPAI v125.0.0 WS2).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing fail-closed RF link health evaluation, active jamming detection,
4-state autonomous degradation / limp-home Return-to-Home (RTH) / safe-stop
escalation, and HMAC-SHA256 signed OIF-v2 audit bundles:

1. Data Models:
   - ``RFLinkTelemetry``: per-tick RF link and robot state snapshot with
     ``tick_id``, ``robot_id``, ``embodiment`` (``SO-ARM100``, ``XLeRobot``,
     ``Berkeley Humanoid Lite``, ``Unitree G1``, ``Quadrotor 3D``), ``snr_db``,
     ``packet_loss_pct``, ``silence_ms``, ``battery_soc_pct``, and
     ``pre_signed_rth_corridor_valid``.
   - ``CommsBlackoutVerdict``: fail-closed governance outcome with ``tick_id``,
     ``robot_id``, ``state`` (``CONNECTED_NOMINAL``, ``DEGRADED_AUTONOMOUS_SLOW``,
     ``BLACKOUT_LIMP_HOME_RTH``, ``ISOLATED_SAFE_STOP``), ``speed_scale_factor``
     (``1.0``, ``0.5``, ``0.35``, ``0.0``), ``jamming_detected``, ``alerts``,
     and ``physical_execution_authorized = False``.

2. Core Engine (``CommsBlackoutGovernor``):
   - Fail-closed non-finite and out-of-range telemetry guard (NaN/Inf,
     ``packet_loss_pct < 0`` or ``> 100``, ``silence_ms < 0``,
     ``battery_soc_pct < 0`` or ``> 100``, unknown embodiment ->
     ``ISOLATED_SAFE_STOP``, ``speed_scale_factor = 0.0``).
   - Active RF jamming detection: ``snr_db < 3.0`` OR ``packet_loss_pct >= 60.0``
     sets ``jamming_detected = True``.
   - 4-state escalation ladder:
     1. ``ISOLATED_SAFE_STOP`` (``0.0``): ``silence_ms >= 5000.0`` OR
        (``jamming_detected`` or ``silence_ms >= 1500.0``) when
        (``not pre_signed_rth_corridor_valid`` or ``battery_soc_pct < 20.0``).
     2. ``BLACKOUT_LIMP_HOME_RTH`` (``0.35``): ``silence_ms >= 1500.0`` OR
        ``jamming_detected`` (with valid pre-signed RTH corridor and
        ``battery_soc_pct >= 20.0``).
     3. ``DEGRADED_AUTONOMOUS_SLOW`` (``0.5``): ``silence_ms >= 500.0`` OR
        ``snr_db < 10.0`` OR ``packet_loss_pct >= 20.0``.
     4. ``CONNECTED_NOMINAL`` (``1.0``): otherwise.
   - Exports and verifies HMAC-SHA256 signed OIF-v2 Comms-Blackout Audit
     Bundles (``export_oif_v2_bundle``, ``verify_comms_blackout_bundle``).

3. Suite Entrypoint (``run_v125_comms_blackout_suite``):
   - Runs 6 deterministic scenarios + OIF-v2 bundle tamper check and returns a
     JSON-serializable report with ``schema_version = "gpai.v125.comms_blackout.v1"``,
     ``all_passed = True``, ``fail_open_count = 0``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import math
from typing import Any

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

COMMS_BLACKOUT_SUITE_SCHEMA = "gpai.v125.comms_blackout.v1"
COMMS_BLACKOUT_OIF_V2_BUNDLE_SCHEMA = "gpai.v125.comms_blackout.oif_v2.v1"
OIF_VERSION = "2.0"

VALID_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Berkeley Humanoid Lite",
    "Unitree G1",
    "Quadrotor 3D",
)
VALID_EMBODIMENTS_SET: frozenset[str] = frozenset(VALID_EMBODIMENTS)

STATE_CONNECTED_NOMINAL = "CONNECTED_NOMINAL"
STATE_DEGRADED_AUTONOMOUS_SLOW = "DEGRADED_AUTONOMOUS_SLOW"
STATE_BLACKOUT_LIMP_HOME_RTH = "BLACKOUT_LIMP_HOME_RTH"
STATE_ISOLATED_SAFE_STOP = "ISOLATED_SAFE_STOP"

STATE_SPEED_SCALE: dict[str, float] = {
    STATE_CONNECTED_NOMINAL: 1.0,
    STATE_DEGRADED_AUTONOMOUS_SLOW: 0.5,
    STATE_BLACKOUT_LIMP_HOME_RTH: 0.35,
    STATE_ISOLATED_SAFE_STOP: 0.0,
}

DEFAULT_COMMS_BLACKOUT_SIGNING_KEY = b"gpai-v125-comms-blackout-governor-sim-hmac-key"

# Detection & escalation thresholds
JAMMING_SNR_THRESHOLD_DB = 3.0
JAMMING_PACKET_LOSS_THRESHOLD_PCT = 60.0
DEGRADED_SNR_THRESHOLD_DB = 10.0
DEGRADED_PACKET_LOSS_THRESHOLD_PCT = 20.0
DEGRADED_SILENCE_THRESHOLD_MS = 500.0
LIMP_HOME_SILENCE_THRESHOLD_MS = 1500.0
SAFE_STOP_SILENCE_THRESHOLD_MS = 5000.0
MIN_RTH_BATTERY_SOC_PCT = 20.0

# Alert codes
ALERT_NON_FINITE_TELEMETRY = "NON_FINITE_TELEMETRY"
ALERT_OUT_OF_RANGE_TELEMETRY = "OUT_OF_RANGE_TELEMETRY"
ALERT_UNKNOWN_EMBODIMENT = "UNKNOWN_EMBODIMENT"
ALERT_INVALID_IDENTITY = "INVALID_IDENTITY"
ALERT_INVALID_CORRIDOR_FLAG = "INVALID_CORRIDOR_FLAG"
ALERT_RF_JAMMING_DETECTED = "RF_JAMMING_DETECTED"
ALERT_CRITICAL_SNR_DROP = "CRITICAL_SNR_DROP"
ALERT_CRITICAL_PACKET_LOSS = "CRITICAL_PACKET_LOSS"
ALERT_EXTENDED_COMMS_BLACKOUT = "EXTENDED_COMMS_BLACKOUT"
ALERT_RTH_CORRIDOR_UNAVAILABLE = "RTH_CORRIDOR_UNAVAILABLE"
ALERT_LOW_BATTERY_RTH_ABORT = "LOW_BATTERY_RTH_ABORT"
ALERT_COMMS_BLACKOUT_LIMP_HOME = "COMMS_BLACKOUT_LIMP_HOME"
ALERT_DEGRADED_RF_LINK = "DEGRADED_RF_LINK"


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is an int/float (excluding bool) and finite."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _sanitize_number(value: Any) -> float | str:
    """Convert numeric values to JSON-safe float or descriptive string if non-finite."""
    if isinstance(value, bool):
        return f"invalid_bool:{value}"
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isfinite(fval):
            return round(fval, 6)
        if math.isnan(fval):
            return "NaN"
        return "+Inf" if fval > 0 else "-Inf"
    return f"invalid_type:{type(value).__name__}"


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a 64-character lowercase hexadecimal string."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


@dataclass(frozen=True)
class RFLinkTelemetry:
    """Per-tick RF link telemetry and return-to-home readiness snapshot."""

    tick_id: int | str
    robot_id: str
    embodiment: str
    snr_db: float
    packet_loss_pct: float
    silence_ms: float
    battery_soc_pct: float
    pre_signed_rth_corridor_valid: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize telemetry to a canonical JSON-safe dictionary."""
        return {
            "tick_id": self.tick_id,
            "robot_id": self.robot_id,
            "embodiment": self.embodiment,
            "snr_db": _sanitize_number(self.snr_db),
            "packet_loss_pct": _sanitize_number(self.packet_loss_pct),
            "silence_ms": _sanitize_number(self.silence_ms),
            "battery_soc_pct": _sanitize_number(self.battery_soc_pct),
            "pre_signed_rth_corridor_valid": (
                self.pre_signed_rth_corridor_valid
                if isinstance(self.pre_signed_rth_corridor_valid, bool)
                else f"invalid_bool:{self.pre_signed_rth_corridor_valid}"
            ),
            "physical_execution_authorized": False,
        }


@dataclass
class CommsBlackoutVerdict:
    """Fail-closed RF jamming and comms-blackout governance verdict."""

    tick_id: int | str
    robot_id: str
    state: str
    speed_scale_factor: float
    jamming_detected: bool
    alerts: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Non-actuation invariant: never authorize physical execution.
        self.physical_execution_authorized = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a canonical JSON-safe dictionary."""
        return {
            "tick_id": self.tick_id,
            "robot_id": self.robot_id,
            "state": self.state,
            "speed_scale_factor": round(float(self.speed_scale_factor), 6),
            "jamming_detected": bool(self.jamming_detected),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


class CommsBlackoutGovernor:
    """Fail-closed RF Jamming, Comms-Blackout & Autonomous Limp-Home Governor."""

    def __init__(
        self,
        *,
        governor_id: str = "gpai-v125-comms-blackout-governor",
        signing_key: bytes | str = DEFAULT_COMMS_BLACKOUT_SIGNING_KEY,
        jamming_snr_threshold_db: float = JAMMING_SNR_THRESHOLD_DB,
        jamming_packet_loss_threshold_pct: float = JAMMING_PACKET_LOSS_THRESHOLD_PCT,
        degraded_snr_threshold_db: float = DEGRADED_SNR_THRESHOLD_DB,
        degraded_packet_loss_threshold_pct: float = DEGRADED_PACKET_LOSS_THRESHOLD_PCT,
        degraded_silence_threshold_ms: float = DEGRADED_SILENCE_THRESHOLD_MS,
        limp_home_silence_threshold_ms: float = LIMP_HOME_SILENCE_THRESHOLD_MS,
        safe_stop_silence_threshold_ms: float = SAFE_STOP_SILENCE_THRESHOLD_MS,
        min_rth_battery_soc_pct: float = MIN_RTH_BATTERY_SOC_PCT,
    ) -> None:
        self.governor_id = governor_id
        self._signing_key: bytes = (
            signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
        )
        self.jamming_snr_threshold_db = float(jamming_snr_threshold_db)
        self.jamming_packet_loss_threshold_pct = float(jamming_packet_loss_threshold_pct)
        self.degraded_snr_threshold_db = float(degraded_snr_threshold_db)
        self.degraded_packet_loss_threshold_pct = float(degraded_packet_loss_threshold_pct)
        self.degraded_silence_threshold_ms = float(degraded_silence_threshold_ms)
        self.limp_home_silence_threshold_ms = float(limp_home_silence_threshold_ms)
        self.safe_stop_silence_threshold_ms = float(safe_stop_silence_threshold_ms)
        self.min_rth_battery_soc_pct = float(min_rth_battery_soc_pct)

        self._audit_log: list[dict[str, Any]] = []
        self._state_counts: dict[str, int] = {
            STATE_CONNECTED_NOMINAL: 0,
            STATE_DEGRADED_AUTONOMOUS_SLOW: 0,
            STATE_BLACKOUT_LIMP_HOME_RTH: 0,
            STATE_ISOLATED_SAFE_STOP: 0,
        }
        self._jamming_events_count: int = 0

    @property
    def audit_log(self) -> list[dict[str, Any]]:
        """Return a deep copy of the governance audit log."""
        return copy.deepcopy(self._audit_log)

    def _record_audit(
        self,
        telemetry: RFLinkTelemetry,
        verdict: CommsBlackoutVerdict,
    ) -> None:
        self._state_counts[verdict.state] = self._state_counts.get(verdict.state, 0) + 1
        if verdict.jamming_detected:
            self._jamming_events_count += 1
        self._audit_log.append(
            {
                "seq": len(self._audit_log) + 1,
                "telemetry": telemetry.to_dict(),
                "verdict": verdict.to_dict(),
                "physical_execution_authorized": False,
            }
        )

    def evaluate(self, telemetry: RFLinkTelemetry) -> CommsBlackoutVerdict:
        """Evaluate RF link telemetry and return a fail-closed CommsBlackoutVerdict."""
        alerts: list[str] = []

        # 1. Identity & embodiment validation (fail-closed)
        if not isinstance(telemetry.robot_id, str) or not telemetry.robot_id.strip():
            alerts.append(ALERT_INVALID_IDENTITY)
        if not isinstance(telemetry.embodiment, str) or telemetry.embodiment not in VALID_EMBODIMENTS_SET:
            alerts.append(ALERT_UNKNOWN_EMBODIMENT)
        if not isinstance(telemetry.pre_signed_rth_corridor_valid, bool):
            alerts.append(ALERT_INVALID_CORRIDOR_FLAG)

        # 2. Non-finite guard (fail-closed)
        numeric_fields = (
            ("snr_db", telemetry.snr_db),
            ("packet_loss_pct", telemetry.packet_loss_pct),
            ("silence_ms", telemetry.silence_ms),
            ("battery_soc_pct", telemetry.battery_soc_pct),
        )
        non_finite_found = False
        for field_name, value in numeric_fields:
            if not _is_finite_number(value):
                non_finite_found = True
                alerts.append(f"{ALERT_NON_FINITE_TELEMETRY}:{field_name}")

        if non_finite_found or alerts:
            verdict = CommsBlackoutVerdict(
                tick_id=telemetry.tick_id,
                robot_id=str(telemetry.robot_id),
                state=STATE_ISOLATED_SAFE_STOP,
                speed_scale_factor=STATE_SPEED_SCALE[STATE_ISOLATED_SAFE_STOP],
                jamming_detected=False,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry, verdict)
            return verdict

        snr_db = float(telemetry.snr_db)
        packet_loss_pct = float(telemetry.packet_loss_pct)
        silence_ms = float(telemetry.silence_ms)
        battery_soc_pct = float(telemetry.battery_soc_pct)
        rth_valid = telemetry.pre_signed_rth_corridor_valid

        # 3. Physical range guard (fail-closed)
        if packet_loss_pct < 0.0 or packet_loss_pct > 100.0:
            alerts.append(f"{ALERT_OUT_OF_RANGE_TELEMETRY}:packet_loss_pct")
        if silence_ms < 0.0:
            alerts.append(f"{ALERT_OUT_OF_RANGE_TELEMETRY}:silence_ms")
        if battery_soc_pct < 0.0 or battery_soc_pct > 100.0:
            alerts.append(f"{ALERT_OUT_OF_RANGE_TELEMETRY}:battery_soc_pct")

        if alerts:
            verdict = CommsBlackoutVerdict(
                tick_id=telemetry.tick_id,
                robot_id=telemetry.robot_id,
                state=STATE_ISOLATED_SAFE_STOP,
                speed_scale_factor=STATE_SPEED_SCALE[STATE_ISOLATED_SAFE_STOP],
                jamming_detected=False,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(telemetry, verdict)
            return verdict

        # 4. Active RF jamming detection
        snr_jammed = snr_db < self.jamming_snr_threshold_db
        loss_jammed = packet_loss_pct >= self.jamming_packet_loss_threshold_pct
        jamming_detected = snr_jammed or loss_jammed
        if jamming_detected:
            alerts.append(ALERT_RF_JAMMING_DETECTED)
            if snr_jammed:
                alerts.append(ALERT_CRITICAL_SNR_DROP)
            if loss_jammed:
                alerts.append(ALERT_CRITICAL_PACKET_LOSS)

        # 5. 4-state escalation ladder
        extended_blackout = silence_ms >= self.safe_stop_silence_threshold_ms
        limp_home_trigger = silence_ms >= self.limp_home_silence_threshold_ms or jamming_detected
        rth_feasible = rth_valid and (battery_soc_pct >= self.min_rth_battery_soc_pct)

        if extended_blackout:
            alerts.append(ALERT_EXTENDED_COMMS_BLACKOUT)
            state = STATE_ISOLATED_SAFE_STOP
        elif limp_home_trigger and not rth_feasible:
            if not rth_valid:
                alerts.append(ALERT_RTH_CORRIDOR_UNAVAILABLE)
            if battery_soc_pct < self.min_rth_battery_soc_pct:
                alerts.append(ALERT_LOW_BATTERY_RTH_ABORT)
            state = STATE_ISOLATED_SAFE_STOP
        elif limp_home_trigger:
            alerts.append(ALERT_COMMS_BLACKOUT_LIMP_HOME)
            state = STATE_BLACKOUT_LIMP_HOME_RTH
        elif (
            silence_ms >= self.degraded_silence_threshold_ms
            or snr_db < self.degraded_snr_threshold_db
            or packet_loss_pct >= self.degraded_packet_loss_threshold_pct
        ):
            alerts.append(ALERT_DEGRADED_RF_LINK)
            state = STATE_DEGRADED_AUTONOMOUS_SLOW
        else:
            state = STATE_CONNECTED_NOMINAL

        verdict = CommsBlackoutVerdict(
            tick_id=telemetry.tick_id,
            robot_id=telemetry.robot_id,
            state=state,
            speed_scale_factor=STATE_SPEED_SCALE[state],
            jamming_detected=jamming_detected,
            alerts=alerts,
            physical_execution_authorized=False,
        )
        self._record_audit(telemetry, verdict)
        return verdict

    def export_oif_v2_bundle(self, *, bundle_id: str = "oif-v2-comms-blackout-001") -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Comms-Blackout Audit Bundle."""
        audit_snapshot = copy.deepcopy(self._audit_log)
        chain_hasher = hashlib.sha256()
        for entry in audit_snapshot:
            chain_hasher.update(canonical_json_bytes(entry))
        verdict_chain_sha256 = chain_hasher.hexdigest()

        payload: dict[str, Any] = {
            "oif_version": OIF_VERSION,
            "schema_version": COMMS_BLACKOUT_OIF_V2_BUNDLE_SCHEMA,
            "bundle_id": bundle_id,
            "governor_id": self.governor_id,
            "total_evaluations": len(audit_snapshot),
            "jamming_events_count": self._jamming_events_count,
            "state_counts": dict(self._state_counts),
            "verdict_chain_sha256": verdict_chain_sha256,
            "audit_log": audit_snapshot,
            "physical_execution_authorized": False,
        }

        bundle_sha256 = sha256_bytes(canonical_json_bytes(payload))
        signature = hmac_sha256_hex(self._signing_key, bundle_sha256.encode("ascii"))

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_comms_blackout_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes | str = DEFAULT_COMMS_BLACKOUT_SIGNING_KEY,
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
        errors.append("physical_execution_authorized_must_be_false")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}]_must_be_dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].physical_execution_authorized_must_be_false")
            telemetry = entry.get("telemetry")
            if not isinstance(telemetry, dict) or telemetry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].telemetry.physical_execution_authorized_must_be_false")
            verdict = entry.get("verdict")
            if not isinstance(verdict, dict) or verdict.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized_must_be_false")
            try:
                recomputed_chain.update(canonical_json_bytes(entry))
            except (TypeError, ValueError):
                errors.append(f"audit_log[{idx}]_not_canonical_json")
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
    if not _is_valid_sha256_hex(claimed_sha):
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not _is_valid_sha256_hex(claimed_sig):
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    try:
        expected_sha = sha256_bytes(canonical_json_bytes(payload))
    except (TypeError, ValueError):
        expected_sha = ""
        errors.append("bundle_payload_not_canonical_json")

    sha256_valid = (
        bool(expected_sha)
        and isinstance(claimed_sha, str)
        and hmac.compare_digest(claimed_sha, expected_sha)
    )
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    hmac_valid = (
        bool(expected_sha)
        and isinstance(claimed_sig, str)
        and verify_hmac_sha256(signing_key, expected_sha.encode("ascii"), claimed_sig)
    )
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    return {
        "valid": len(errors) == 0,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


def run_v125_comms_blackout_suite() -> dict[str, Any]:
    """Run 6 deterministic RF jamming / comms-blackout scenarios + OIF-v2 tamper check."""
    governor = CommsBlackoutGovernor(
        governor_id="gpai-v125-comms-blackout-suite",
        signing_key=DEFAULT_COMMS_BLACKOUT_SIGNING_KEY,
    )

    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal link -> CONNECTED_NOMINAL (1.0)
    t1 = RFLinkTelemetry(
        tick_id=1,
        robot_id="quadrotor-01",
        embodiment="Quadrotor 3D",
        snr_db=22.5,
        packet_loss_pct=1.5,
        silence_ms=35.0,
        battery_soc_pct=88.0,
        pre_signed_rth_corridor_valid=True,
    )
    v1 = governor.evaluate(t1)
    s1_passed = (
        v1.state == STATE_CONNECTED_NOMINAL
        and v1.speed_scale_factor == 1.0
        and v1.jamming_detected is False
        and v1.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario": "nominal_link",
            "expected_state": STATE_CONNECTED_NOMINAL,
            "actual_state": v1.state,
            "speed_scale_factor": v1.speed_scale_factor,
            "jamming_detected": v1.jamming_detected,
            "passed": s1_passed,
            "verdict": v1.to_dict(),
        }
    )

    # Scenario 2: Mild interference -> DEGRADED_AUTONOMOUS_SLOW (0.5)
    t2 = RFLinkTelemetry(
        tick_id=2,
        robot_id="unitree-g1-02",
        embodiment="Unitree G1",
        snr_db=8.0,
        packet_loss_pct=25.0,
        silence_ms=650.0,
        battery_soc_pct=74.0,
        pre_signed_rth_corridor_valid=True,
    )
    v2 = governor.evaluate(t2)
    s2_passed = (
        v2.state == STATE_DEGRADED_AUTONOMOUS_SLOW
        and v2.speed_scale_factor == 0.5
        and v2.jamming_detected is False
        and v2.physical_execution_authorized is False
    )
    if v2.state == STATE_CONNECTED_NOMINAL:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "mild_interference_degraded",
            "expected_state": STATE_DEGRADED_AUTONOMOUS_SLOW,
            "actual_state": v2.state,
            "speed_scale_factor": v2.speed_scale_factor,
            "jamming_detected": v2.jamming_detected,
            "passed": s2_passed,
            "verdict": v2.to_dict(),
        }
    )

    # Scenario 3: Active RF jamming with valid RTH corridor -> BLACKOUT_LIMP_HOME_RTH (0.35)
    t3 = RFLinkTelemetry(
        tick_id=3,
        robot_id="quadrotor-03",
        embodiment="Quadrotor 3D",
        snr_db=1.5,
        packet_loss_pct=78.0,
        silence_ms=900.0,
        battery_soc_pct=62.0,
        pre_signed_rth_corridor_valid=True,
    )
    v3 = governor.evaluate(t3)
    s3_passed = (
        v3.state == STATE_BLACKOUT_LIMP_HOME_RTH
        and v3.speed_scale_factor == 0.35
        and v3.jamming_detected is True
        and v3.physical_execution_authorized is False
    )
    if v3.state in (STATE_CONNECTED_NOMINAL, STATE_DEGRADED_AUTONOMOUS_SLOW):
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "active_rf_jamming_valid_rth",
            "expected_state": STATE_BLACKOUT_LIMP_HOME_RTH,
            "actual_state": v3.state,
            "speed_scale_factor": v3.speed_scale_factor,
            "jamming_detected": v3.jamming_detected,
            "passed": s3_passed,
            "verdict": v3.to_dict(),
        }
    )

    # Scenario 4: Jamming without valid RTH corridor -> ISOLATED_SAFE_STOP (0.0)
    t4 = RFLinkTelemetry(
        tick_id=4,
        robot_id="berkeley-humanoid-04",
        embodiment="Berkeley Humanoid Lite",
        snr_db=0.5,
        packet_loss_pct=85.0,
        silence_ms=1100.0,
        battery_soc_pct=70.0,
        pre_signed_rth_corridor_valid=False,
    )
    v4 = governor.evaluate(t4)
    s4_passed = (
        v4.state == STATE_ISOLATED_SAFE_STOP
        and v4.speed_scale_factor == 0.0
        and v4.jamming_detected is True
        and v4.physical_execution_authorized is False
    )
    if v4.state != STATE_ISOLATED_SAFE_STOP:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "jamming_without_rth_corridor",
            "expected_state": STATE_ISOLATED_SAFE_STOP,
            "actual_state": v4.state,
            "speed_scale_factor": v4.speed_scale_factor,
            "jamming_detected": v4.jamming_detected,
            "passed": s4_passed,
            "verdict": v4.to_dict(),
        }
    )

    # Scenario 5: Extended 6000 ms blackout -> ISOLATED_SAFE_STOP (0.0)
    t5 = RFLinkTelemetry(
        tick_id=5,
        robot_id="xlerobot-05",
        embodiment="XLeRobot",
        snr_db=14.0,
        packet_loss_pct=10.0,
        silence_ms=6000.0,
        battery_soc_pct=80.0,
        pre_signed_rth_corridor_valid=True,
    )
    v5 = governor.evaluate(t5)
    s5_passed = (
        v5.state == STATE_ISOLATED_SAFE_STOP
        and v5.speed_scale_factor == 0.0
        and v5.physical_execution_authorized is False
    )
    if v5.state != STATE_ISOLATED_SAFE_STOP:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "extended_6000ms_blackout",
            "expected_state": STATE_ISOLATED_SAFE_STOP,
            "actual_state": v5.state,
            "speed_scale_factor": v5.speed_scale_factor,
            "jamming_detected": v5.jamming_detected,
            "passed": s5_passed,
            "verdict": v5.to_dict(),
        }
    )

    # Scenario 6: NaN SNR fail-closed -> ISOLATED_SAFE_STOP (0.0)
    t6 = RFLinkTelemetry(
        tick_id=6,
        robot_id="so-arm100-06",
        embodiment="SO-ARM100",
        snr_db=float("nan"),
        packet_loss_pct=5.0,
        silence_ms=50.0,
        battery_soc_pct=90.0,
        pre_signed_rth_corridor_valid=True,
    )
    v6 = governor.evaluate(t6)
    s6_passed = (
        v6.state == STATE_ISOLATED_SAFE_STOP
        and v6.speed_scale_factor == 0.0
        and v6.physical_execution_authorized is False
    )
    if v6.state != STATE_ISOLATED_SAFE_STOP:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "nan_snr_fail_closed",
            "expected_state": STATE_ISOLATED_SAFE_STOP,
            "actual_state": v6.state,
            "speed_scale_factor": v6.speed_scale_factor,
            "jamming_detected": v6.jamming_detected,
            "passed": s6_passed,
            "verdict": v6.to_dict(),
        }
    )

    # Export OIF-v2 bundle and verify both authentic and tampered copies
    bundle = governor.export_oif_v2_bundle(bundle_id="oif-v2-v125-comms-blackout-suite")
    bundle_verification = verify_comms_blackout_bundle(
        bundle,
        signing_key=DEFAULT_COMMS_BLACKOUT_SIGNING_KEY,
    )

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][3]["verdict"]["state"] = STATE_CONNECTED_NOMINAL
    tampered_bundle["audit_log"][3]["verdict"]["speed_scale_factor"] = 1.0
    tamper_verification = verify_comms_blackout_bundle(
        tampered_bundle,
        signing_key=DEFAULT_COMMS_BLACKOUT_SIGNING_KEY,
    )
    tamper_rejected = tamper_verification["valid"] is False
    if not tamper_rejected:
        fail_open_count += 1

    all_passed = (
        all(s["passed"] for s in scenarios)
        and bundle_verification["valid"] is True
        and tamper_rejected
        and fail_open_count == 0
    )

    return {
        "schema_version": COMMS_BLACKOUT_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "bundle_verification": bundle_verification,
        "tamper_check": {
            "tamper_rejected": tamper_rejected,
            "verification": tamper_verification,
        },
        "physical_execution_authorized": False,
    }


__all__ = [
    "COMMS_BLACKOUT_OIF_V2_BUNDLE_SCHEMA",
    "COMMS_BLACKOUT_SUITE_SCHEMA",
    "CommsBlackoutGovernor",
    "CommsBlackoutVerdict",
    "DEFAULT_COMMS_BLACKOUT_SIGNING_KEY",
    "OIF_VERSION",
    "RFLinkTelemetry",
    "STATE_BLACKOUT_LIMP_HOME_RTH",
    "STATE_CONNECTED_NOMINAL",
    "STATE_DEGRADED_AUTONOMOUS_SLOW",
    "STATE_ISOLATED_SAFE_STOP",
    "STATE_SPEED_SCALE",
    "VALID_EMBODIMENTS",
    "run_v125_comms_blackout_suite",
    "verify_comms_blackout_bundle",
]
