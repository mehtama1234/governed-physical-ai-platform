"""GPAI v115.0.0 WS3: Deterministic Online Runtime Verification (RV) Safety-Property Monitor.

Zero-dependency (Python 3.12 stdlib + internal ``gpai.common.crypto``) O(1)-memory
online past-time Metric Temporal Logic (ptMTL) / three-valued LTL3 runtime safety
monitor with latched fail-closed tripping, dual-operator reset authorization, and
HMAC-SHA256 signed OIF-v2 audit bundle export/verification.

Built-in O(1)-state safety properties:
  1. ``P1_ESTOP_ZERO_VEL``:
     ``Historically(estop_active -> abs(robot_speed_mps) <= 1e-6)``
  2. ``P2_HUMAN_SPEED_LIMIT``:
     ``Historically(human_present -> abs(robot_speed_mps) <= 0.25)``
  3. ``P3_HEARTBEAT_LIVENESS``:
     ``Historically(0.0 <= heartbeat_age_ms <= 100.0)``
  4. ``P4_ONCE_CALIBRATED``:
     ``Historically(abs(robot_speed_mps) > 1e-6 -> Once(calibration_valid))``

Three-valued LTL3 / ptMTL verdicts:
  - ``"TRUE"``: property satisfied on all observed ticks so far.
  - ``"FALSE"``: property permanently falsified on the observed prefix (latched).
  - ``"INCONCLUSIVE"``: no ticks observed yet (initial state before first tick).

Safety Invariant:
  ``physical_execution_authorized`` is ALWAYS ``False`` across every monitor
  verdict, violation witness, reset record, OIF-v2 audit bundle, and suite output.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hmac
import math
from typing import Any, Literal

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

# ---------------------------------------------------------------------------
# Schema & Constant Definitions
# ---------------------------------------------------------------------------

RV_SUITE_SCHEMA = "gpai.v115.rv_monitor.v1"
RV_VERDICT_SCHEMA = "gpai.v115.rv_monitor.verdict.v1"
RV_WITNESS_SCHEMA = "gpai.v115.rv_monitor.witness.v1"
RV_RESET_SCHEMA = "gpai.v115.rv_monitor.reset.v1"
RV_OIF_V2_BUNDLE_SCHEMA = "gpai.v115.rv_monitor.oif_v2_bundle.v1"

DEFAULT_RV_SIGNING_KEY = "gpai-v115-rv-monitor-oif-v2-sim-hmac-channel"

VERDICT_TRUE: Literal["TRUE"] = "TRUE"
VERDICT_FALSE: Literal["FALSE"] = "FALSE"
VERDICT_INCONCLUSIVE: Literal["INCONCLUSIVE"] = "INCONCLUSIVE"
ThreeValuedVerdict = Literal["TRUE", "FALSE", "INCONCLUSIVE"]

STATUS_SATISFIED: Literal["SATISFIED"] = "SATISFIED"
STATUS_MONITOR_TRIPPED: Literal["MONITOR_TRIPPED"] = "MONITOR_TRIPPED"
OverallStatus = Literal["SATISFIED", "MONITOR_TRIPPED"]

PROP_P1_ESTOP_ZERO_VEL = "P1_ESTOP_ZERO_VEL"
PROP_P2_HUMAN_SPEED_LIMIT = "P2_HUMAN_SPEED_LIMIT"
PROP_P3_HEARTBEAT_LIVENESS = "P3_HEARTBEAT_LIVENESS"
PROP_P4_ONCE_CALIBRATED = "P4_ONCE_CALIBRATED"

ALL_SAFETY_PROPERTIES: tuple[str, ...] = (
    PROP_P1_ESTOP_ZERO_VEL,
    PROP_P2_HUMAN_SPEED_LIMIT,
    PROP_P3_HEARTBEAT_LIVENESS,
    PROP_P4_ONCE_CALIBRATED,
)

ESTOP_ZERO_VEL_EPS_MPS = 1e-6
HUMAN_SPEED_LIMIT_MPS = 0.25
HEARTBEAT_MAX_AGE_MS = 100.0
MOTION_THRESHOLD_MPS = 1e-6

# Explicit fail-closed reason codes
REASON_P1_ESTOP_NONZERO_VEL = "P1_ESTOP_NONZERO_VEL"
REASON_P2_HUMAN_OVERSPEED = "P2_HUMAN_OVERSPEED"
REASON_P3_HEARTBEAT_STALE = "P3_HEARTBEAT_STALE"
REASON_P3_HEARTBEAT_NEGATIVE = "P3_HEARTBEAT_NEGATIVE"
REASON_P4_UNCALIBRATED_MOTION = "P4_UNCALIBRATED_MOTION"
REASON_NON_FINITE_TIMESTAMP = "NON_FINITE_TIMESTAMP"
REASON_NON_FINITE_ROBOT_SPEED = "NON_FINITE_ROBOT_SPEED"
REASON_NON_FINITE_HEARTBEAT_AGE = "NON_FINITE_HEARTBEAT_AGE"
REASON_INVALID_TICK_FIELD_TYPE = "INVALID_TICK_FIELD_TYPE"

_GENESIS_DIGEST = sha256_bytes(b"gpai.v115.rv_monitor.genesis.v1")


def _is_finite_real(value: Any) -> bool:
    """Return True iff value is a finite int or float (excluding bool)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _sanitize_for_json(value: Any) -> Any:
    """Sanitize non-finite floats into deterministic string tags for digesting."""
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "__NON_FINITE_NAN__"
        if math.isinf(value):
            return "__NON_FINITE_POS_INF__" if value > 0 else "__NON_FINITE_NEG_INF__"
        return value
    if isinstance(value, dict):
        return {str(k): _sanitize_for_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_for_json(v) for v in value]
    return str(value)


def _enforce_non_physical_flag(value: bool, owner: str) -> None:
    if value is not False:
        raise ValueError(f"{owner}.physical_execution_authorized must always be False")


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RVTick:
    """Single discrete-time telemetry tick fed to the O(1) online RV monitor."""

    tick_id: int
    timestamp_ms: float
    estop_active: bool
    robot_speed_mps: float
    human_present: bool
    heartbeat_age_ms: float
    calibration_valid: bool


@dataclass(frozen=True)
class RVViolationWitness:
    """O(1)-stored witness capturing the first safety violation on the stream."""

    schema_version: str
    tick_id: int
    timestamp_ms: float | str
    estop_active: bool
    robot_speed_mps: float | str
    human_present: bool
    heartbeat_age_ms: float | str
    calibration_valid: bool
    violated_properties: list[str]
    violation_reasons: list[str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "RVViolationWitness")


@dataclass(frozen=True)
class RVMonitorVerdict:
    """Per-tick verdict emitted by ``OnlineRVMonitor.step``."""

    tick_id: int
    overall_status: OverallStatus
    property_verdicts: dict[str, str]
    tripped_latched: bool
    first_violation_tick: int | None
    violation_reasons: list[str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "RVMonitorVerdict")


@dataclass(frozen=True)
class RVResetRecord:
    """Audit record returned by ``OnlineRVMonitor.reset_with_dual_operator``."""

    schema_version: str
    monitor_id: str
    reset_accepted: bool
    operator_a: str
    operator_b: str
    reason: str
    reset_count: int
    prior_first_violation_tick: int | None
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "RVResetRecord")


@dataclass(frozen=True)
class RVOIFv2Bundle:
    """HMAC-SHA256 signed OIF-v2 Runtime Verification Audit Bundle."""

    schema_version: str
    bundle_id: str
    monitor_id: str
    ticks_processed: int
    overall_status: OverallStatus
    tripped_latched: bool
    first_violation_tick: int | None
    property_verdicts: dict[str, str]
    violation_reasons: list[str]
    calibration_ever_valid: bool
    reset_count: int
    rolling_trace_sha256: str
    first_violation_witness: dict[str, Any] | None
    last_verdict: dict[str, Any] | None
    bundle_sha256: str
    oif_v2_signature: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "RVOIFv2Bundle")

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["physical_execution_authorized"] = False
        return payload


# ---------------------------------------------------------------------------
# Core O(1)-Memory Online RV Monitor
# ---------------------------------------------------------------------------


class OnlineRVMonitor:
    """Deterministic O(1)-memory online ptMTL / LTL3 safety-property monitor.

    Memory usage is strictly O(1) with respect to the number of processed ticks:
    no tick history or verdict history list is retained. Stream integrity is
    preserved via a constant-size rolling SHA-256 hash chain.
    """

    def __init__(
        self,
        monitor_id: str = "gpai-v115-rv-monitor",
        signing_key: str | bytes = DEFAULT_RV_SIGNING_KEY,
        *,
        estop_zero_vel_eps_mps: float = ESTOP_ZERO_VEL_EPS_MPS,
        human_speed_limit_mps: float = HUMAN_SPEED_LIMIT_MPS,
        heartbeat_max_age_ms: float = HEARTBEAT_MAX_AGE_MS,
        motion_threshold_mps: float = MOTION_THRESHOLD_MPS,
    ) -> None:
        if not isinstance(monitor_id, str) or not monitor_id.strip():
            raise ValueError("monitor_id must be a non-empty string")
        if not _is_finite_real(estop_zero_vel_eps_mps) or estop_zero_vel_eps_mps < 0.0:
            raise ValueError("estop_zero_vel_eps_mps must be finite and >= 0")
        if not _is_finite_real(human_speed_limit_mps) or human_speed_limit_mps < 0.0:
            raise ValueError("human_speed_limit_mps must be finite and >= 0")
        if not _is_finite_real(heartbeat_max_age_ms) or heartbeat_max_age_ms < 0.0:
            raise ValueError("heartbeat_max_age_ms must be finite and >= 0")
        if not _is_finite_real(motion_threshold_mps) or motion_threshold_mps < 0.0:
            raise ValueError("motion_threshold_mps must be finite and >= 0")

        self.monitor_id: str = monitor_id.strip()
        self._signing_key: str | bytes = signing_key
        self._estop_zero_vel_eps_mps: float = float(estop_zero_vel_eps_mps)
        self._human_speed_limit_mps: float = float(human_speed_limit_mps)
        self._heartbeat_max_age_ms: float = float(heartbeat_max_age_ms)
        self._motion_threshold_mps: float = float(motion_threshold_mps)

        # Strictly O(1) state registers
        self._ticks_processed: int = 0
        self._ever_calibrated: bool = False
        self._property_verdicts: dict[str, str] = {
            prop: VERDICT_INCONCLUSIVE for prop in ALL_SAFETY_PROPERTIES
        }
        self._tripped_latched: bool = False
        self._first_violation_tick: int | None = None
        self._first_violation_witness: RVViolationWitness | None = None
        self._violation_reasons: list[str] = []
        self._violation_reason_set: set[str] = set()
        self._last_verdict: RVMonitorVerdict | None = None
        self._reset_count: int = 0
        self._last_reset_operators: tuple[str, str] | None = None
        self._rolling_trace_sha256: str = _GENESIS_DIGEST

    @property
    def ticks_processed(self) -> int:
        return self._ticks_processed

    @property
    def tripped_latched(self) -> bool:
        return self._tripped_latched

    @property
    def first_violation_tick(self) -> int | None:
        return self._first_violation_tick

    @property
    def first_violation_witness(self) -> RVViolationWitness | None:
        return self._first_violation_witness

    @property
    def property_verdicts(self) -> dict[str, str]:
        return dict(self._property_verdicts)

    @property
    def violation_reasons(self) -> list[str]:
        return list(self._violation_reasons)

    @property
    def calibration_ever_valid(self) -> bool:
        return self._ever_calibrated

    @property
    def reset_count(self) -> int:
        return self._reset_count

    @property
    def rolling_trace_sha256(self) -> str:
        return self._rolling_trace_sha256

    @property
    def last_verdict(self) -> RVMonitorVerdict | None:
        return self._last_verdict

    def _record_reason(self, reason: str) -> None:
        if reason not in self._violation_reason_set:
            self._violation_reason_set.add(reason)
            self._violation_reasons.append(reason)

    def _update_rolling_digest(self, tick: RVTick) -> None:
        tick_payload = _sanitize_for_json(asdict(tick))
        step_blob = canonical_json_bytes(
            {
                "prev": self._rolling_trace_sha256,
                "seq": self._ticks_processed,
                "tick": tick_payload,
            }
        )
        self._rolling_trace_sha256 = sha256_bytes(step_blob)

    def _transition_property(self, prop: str, satisfied_now: bool) -> None:
        """Apply monotonic past-time Historically transition in O(1)."""
        current = self._property_verdicts[prop]
        if current == VERDICT_FALSE:
            return
        self._property_verdicts[prop] = VERDICT_TRUE if satisfied_now else VERDICT_FALSE

    def step(self, tick: RVTick) -> RVMonitorVerdict:
        """Evaluate a single ``RVTick`` in O(1) time and O(1) memory."""
        if not isinstance(tick, RVTick):
            raise TypeError(f"Expected RVTick, got {type(tick).__name__}")

        self._ticks_processed += 1
        self._update_rolling_digest(tick)

        tick_id = tick.tick_id if (isinstance(tick.tick_id, int) and not isinstance(tick.tick_id, bool)) else -1
        tick_violations: list[str] = []
        tick_violated_props: list[str] = []

        # 1. Fail-closed type & finiteness guards
        type_ok = (
            isinstance(tick.tick_id, int)
            and not isinstance(tick.tick_id, bool)
            and isinstance(tick.estop_active, bool)
            and isinstance(tick.human_present, bool)
            and isinstance(tick.calibration_valid, bool)
        )
        ts_finite = _is_finite_real(tick.timestamp_ms)
        speed_finite = _is_finite_real(tick.robot_speed_mps)
        hb_finite = _is_finite_real(tick.heartbeat_age_ms)

        if not type_ok:
            tick_violations.append(REASON_INVALID_TICK_FIELD_TYPE)
        if not ts_finite:
            tick_violations.append(REASON_NON_FINITE_TIMESTAMP)
        if not speed_finite:
            tick_violations.append(REASON_NON_FINITE_ROBOT_SPEED)
        if not hb_finite:
            tick_violations.append(REASON_NON_FINITE_HEARTBEAT_AGE)

        # Update Once(calibration_valid) register only when field is a valid bool
        if isinstance(tick.calibration_valid, bool) and tick.calibration_valid:
            self._ever_calibrated = True

        # 2. Evaluate all 4 ptMTL safety properties in O(1)
        # P1_ESTOP_ZERO_VEL: Historically(estop_active -> abs(robot_speed_mps) <= 1e-6)
        if not type_ok or not speed_finite or not ts_finite:
            p1_ok = False
        else:
            p1_ok = (not tick.estop_active) or (abs(float(tick.robot_speed_mps)) <= self._estop_zero_vel_eps_mps)
            if not p1_ok:
                tick_violations.append(REASON_P1_ESTOP_NONZERO_VEL)
        self._transition_property(PROP_P1_ESTOP_ZERO_VEL, p1_ok)
        if not p1_ok:
            tick_violated_props.append(PROP_P1_ESTOP_ZERO_VEL)

        # P2_HUMAN_SPEED_LIMIT: Historically(human_present -> abs(robot_speed_mps) <= 0.25)
        if not type_ok or not speed_finite or not ts_finite:
            p2_ok = False
        else:
            p2_ok = (not tick.human_present) or (abs(float(tick.robot_speed_mps)) <= self._human_speed_limit_mps)
            if not p2_ok:
                tick_violations.append(REASON_P2_HUMAN_OVERSPEED)
        self._transition_property(PROP_P2_HUMAN_SPEED_LIMIT, p2_ok)
        if not p2_ok:
            tick_violated_props.append(PROP_P2_HUMAN_SPEED_LIMIT)

        # P3_HEARTBEAT_LIVENESS: Historically(0.0 <= heartbeat_age_ms <= 100.0)
        if not type_ok or not hb_finite or not ts_finite:
            p3_ok = False
        else:
            hb_val = float(tick.heartbeat_age_ms)
            if hb_val < 0.0:
                p3_ok = False
                tick_violations.append(REASON_P3_HEARTBEAT_NEGATIVE)
            elif hb_val > self._heartbeat_max_age_ms:
                p3_ok = False
                tick_violations.append(REASON_P3_HEARTBEAT_STALE)
            else:
                p3_ok = True
        self._transition_property(PROP_P3_HEARTBEAT_LIVENESS, p3_ok)
        if not p3_ok:
            tick_violated_props.append(PROP_P3_HEARTBEAT_LIVENESS)

        # P4_ONCE_CALIBRATED: Historically(abs(robot_speed_mps) > 1e-6 -> Once(calibration_valid))
        if not type_ok or not speed_finite or not ts_finite:
            p4_ok = False
        else:
            moving = abs(float(tick.robot_speed_mps)) > self._motion_threshold_mps
            p4_ok = (not moving) or self._ever_calibrated
            if not p4_ok:
                tick_violations.append(REASON_P4_UNCALIBRATED_MOTION)
        self._transition_property(PROP_P4_ONCE_CALIBRATED, p4_ok)
        if not p4_ok:
            tick_violated_props.append(PROP_P4_ONCE_CALIBRATED)

        # 3. Latch trip state on any property FALSE or fail-closed guard violation
        for reason in tick_violations:
            self._record_reason(reason)

        any_false = any(v == VERDICT_FALSE for v in self._property_verdicts.values())
        if any_false or tick_violations:
            if not self._tripped_latched:
                self._first_violation_tick = tick_id
                self._first_violation_witness = RVViolationWitness(
                    schema_version=RV_WITNESS_SCHEMA,
                    tick_id=tick_id,
                    timestamp_ms=_sanitize_for_json(tick.timestamp_ms),
                    estop_active=bool(tick.estop_active),
                    robot_speed_mps=_sanitize_for_json(tick.robot_speed_mps),
                    human_present=bool(tick.human_present),
                    heartbeat_age_ms=_sanitize_for_json(tick.heartbeat_age_ms),
                    calibration_valid=bool(tick.calibration_valid),
                    violated_properties=list(tick_violated_props),
                    violation_reasons=list(tick_violations),
                    physical_execution_authorized=False,
                )
            self._tripped_latched = True

        overall_status: OverallStatus = (
            STATUS_MONITOR_TRIPPED if self._tripped_latched else STATUS_SATISFIED
        )

        verdict = RVMonitorVerdict(
            tick_id=tick_id,
            overall_status=overall_status,
            property_verdicts=dict(self._property_verdicts),
            tripped_latched=self._tripped_latched,
            first_violation_tick=self._first_violation_tick,
            violation_reasons=list(self._violation_reasons),
            physical_execution_authorized=False,
        )
        self._last_verdict = verdict
        return verdict

    def reset_with_dual_operator(
        self,
        operator_a: str,
        operator_b: str,
        reason: str = "dual_operator_verified_safe",
    ) -> RVResetRecord:
        """Clear a latched trip only when authorized by 2 distinct non-empty operator IDs.

        Fails closed (raises ``ValueError`` and leaves latch intact) if either
        operator ID is empty/non-string or if both IDs match.
        """
        if not isinstance(operator_a, str) or not operator_a.strip():
            raise ValueError("operator_a must be a non-empty string")
        if not isinstance(operator_b, str) or not operator_b.strip():
            raise ValueError("operator_b must be a non-empty string")

        op_a = operator_a.strip()
        op_b = operator_b.strip()
        if op_a == op_b:
            raise ValueError("Dual-operator reset requires two distinct operator IDs")

        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reset reason must be a non-empty string")

        prior_first_violation_tick = self._first_violation_tick

        # Reset all O(1) registers cleanly; keep ticks_processed & rolling digest for auditability
        self._tripped_latched = False
        self._first_violation_tick = None
        self._first_violation_witness = None
        self._violation_reasons = []
        self._violation_reason_set = set()
        self._ever_calibrated = False
        self._property_verdicts = {
            prop: VERDICT_INCONCLUSIVE for prop in ALL_SAFETY_PROPERTIES
        }
        self._last_verdict = None
        self._reset_count += 1
        self._last_reset_operators = (op_a, op_b)

        reset_blob = canonical_json_bytes(
            {
                "prev": self._rolling_trace_sha256,
                "event": "dual_operator_reset",
                "reset_count": self._reset_count,
                "operator_a": op_a,
                "operator_b": op_b,
                "reason": reason.strip(),
            }
        )
        self._rolling_trace_sha256 = sha256_bytes(reset_blob)

        return RVResetRecord(
            schema_version=RV_RESET_SCHEMA,
            monitor_id=self.monitor_id,
            reset_accepted=True,
            operator_a=op_a,
            operator_b=op_b,
            reason=reason.strip(),
            reset_count=self._reset_count,
            prior_first_violation_tick=prior_first_violation_tick,
            physical_execution_authorized=False,
        )

    def export_oif_v2_bundle(
        self,
        *,
        bundle_id: str | None = None,
        signing_key: str | bytes | None = None,
    ) -> RVOIFv2Bundle:
        """Export an HMAC-SHA256 signed OIF-v2 RV Audit Bundle."""
        key = self._signing_key if signing_key is None else signing_key
        resolved_bundle_id = (
            bundle_id.strip()
            if isinstance(bundle_id, str) and bundle_id.strip()
            else f"{self.monitor_id}-ticks-{self._ticks_processed}-reset-{self._reset_count}"
        )

        overall_status: OverallStatus = (
            STATUS_MONITOR_TRIPPED if self._tripped_latched else STATUS_SATISFIED
        )
        witness_dict: dict[str, Any] | None = None
        if self._first_violation_witness is not None:
            witness_dict = asdict(self._first_violation_witness)
            witness_dict["physical_execution_authorized"] = False

        last_verdict_dict: dict[str, Any] | None = None
        if self._last_verdict is not None:
            last_verdict_dict = asdict(self._last_verdict)
            last_verdict_dict["physical_execution_authorized"] = False

        signed_body = _rv_bundle_signed_body(
            schema_version=RV_OIF_V2_BUNDLE_SCHEMA,
            bundle_id=resolved_bundle_id,
            monitor_id=self.monitor_id,
            ticks_processed=self._ticks_processed,
            overall_status=overall_status,
            tripped_latched=self._tripped_latched,
            first_violation_tick=self._first_violation_tick,
            property_verdicts=dict(self._property_verdicts),
            violation_reasons=list(self._violation_reasons),
            calibration_ever_valid=self._ever_calibrated,
            reset_count=self._reset_count,
            rolling_trace_sha256=self._rolling_trace_sha256,
            first_violation_witness=witness_dict,
            last_verdict=last_verdict_dict,
            physical_execution_authorized=False,
        )
        canonical_body = canonical_json_bytes(signed_body)
        bundle_sha256 = sha256_bytes(canonical_body)
        oif_v2_sig = hmac_sha256_hex(key, canonical_body)

        return RVOIFv2Bundle(
            schema_version=RV_OIF_V2_BUNDLE_SCHEMA,
            bundle_id=resolved_bundle_id,
            monitor_id=self.monitor_id,
            ticks_processed=self._ticks_processed,
            overall_status=overall_status,
            tripped_latched=self._tripped_latched,
            first_violation_tick=self._first_violation_tick,
            property_verdicts=dict(self._property_verdicts),
            violation_reasons=list(self._violation_reasons),
            calibration_ever_valid=self._ever_calibrated,
            reset_count=self._reset_count,
            rolling_trace_sha256=self._rolling_trace_sha256,
            first_violation_witness=witness_dict,
            last_verdict=last_verdict_dict,
            bundle_sha256=bundle_sha256,
            oif_v2_signature=oif_v2_sig,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# OIF-v2 Bundle Helpers
# ---------------------------------------------------------------------------


def _rv_bundle_signed_body(
    *,
    schema_version: str,
    bundle_id: str,
    monitor_id: str,
    ticks_processed: int,
    overall_status: str,
    tripped_latched: bool,
    first_violation_tick: int | None,
    property_verdicts: dict[str, str],
    violation_reasons: list[str],
    calibration_ever_valid: bool,
    reset_count: int,
    rolling_trace_sha256: str,
    first_violation_witness: dict[str, Any] | None,
    last_verdict: dict[str, Any] | None,
    physical_execution_authorized: bool,
) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "bundle_id": bundle_id,
        "monitor_id": monitor_id,
        "ticks_processed": ticks_processed,
        "overall_status": overall_status,
        "tripped_latched": tripped_latched,
        "first_violation_tick": first_violation_tick,
        "property_verdicts": property_verdicts,
        "violation_reasons": violation_reasons,
        "calibration_ever_valid": calibration_ever_valid,
        "reset_count": reset_count,
        "rolling_trace_sha256": rolling_trace_sha256,
        "first_violation_witness": first_violation_witness,
        "last_verdict": last_verdict,
        "physical_execution_authorized": physical_execution_authorized,
    }


def export_oif_v2_bundle(
    monitor: OnlineRVMonitor,
    *,
    bundle_id: str | None = None,
    signing_key: str | bytes | None = None,
) -> RVOIFv2Bundle:
    """Module-level wrapper to export an HMAC-SHA256 signed OIF-v2 RV Audit Bundle."""
    if not isinstance(monitor, OnlineRVMonitor):
        raise TypeError(f"Expected OnlineRVMonitor, got {type(monitor).__name__}")
    return monitor.export_oif_v2_bundle(bundle_id=bundle_id, signing_key=signing_key)


def verify_rv_oif_v2_bundle(
    bundle: RVOIFv2Bundle | dict[str, Any],
    signing_key: str | bytes = DEFAULT_RV_SIGNING_KEY,
) -> bool:
    """Verify integrity, HMAC-SHA256 signature, and non-physical invariant of an OIF-v2 RV bundle."""
    try:
        data: dict[str, Any] = bundle.to_dict() if isinstance(bundle, RVOIFv2Bundle) else dict(bundle)
    except Exception:
        return False

    try:
        if data.get("schema_version") != RV_OIF_V2_BUNDLE_SCHEMA:
            return False
        if data.get("physical_execution_authorized") is not False:
            return False

        witness = data.get("first_violation_witness")
        if witness is not None:
            if not isinstance(witness, dict) or witness.get("physical_execution_authorized") is not False:
                return False

        last_verdict = data.get("last_verdict")
        if last_verdict is not None:
            if not isinstance(last_verdict, dict) or last_verdict.get("physical_execution_authorized") is not False:
                return False

        bundle_sha256 = data.get("bundle_sha256")
        signature = data.get("oif_v2_signature")
        if not isinstance(bundle_sha256, str) or not isinstance(signature, str):
            return False

        signed_body = _rv_bundle_signed_body(
            schema_version=data["schema_version"],
            bundle_id=data["bundle_id"],
            monitor_id=data["monitor_id"],
            ticks_processed=data["ticks_processed"],
            overall_status=data["overall_status"],
            tripped_latched=data["tripped_latched"],
            first_violation_tick=data["first_violation_tick"],
            property_verdicts=data["property_verdicts"],
            violation_reasons=data["violation_reasons"],
            calibration_ever_valid=data["calibration_ever_valid"],
            reset_count=data["reset_count"],
            rolling_trace_sha256=data["rolling_trace_sha256"],
            first_violation_witness=witness,
            last_verdict=last_verdict,
            physical_execution_authorized=data["physical_execution_authorized"],
        )
        canonical_body = canonical_json_bytes(signed_body)
        expected_sha = sha256_bytes(canonical_body)
        if not hmac.compare_digest(expected_sha, bundle_sha256):
            return False
        return verify_hmac_sha256(signing_key, canonical_body, signature)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Deterministic v115 Suite Entrypoint
# ---------------------------------------------------------------------------


def run_v115_rv_monitor_suite() -> dict[str, Any]:
    """Run 6 deterministic RV safety scenarios + OIF-v2 tamper check.

    Returns a JSON-serializable summary dict with:
      - ``schema_version``: ``"gpai.v115.rv_monitor.v1"``
      - ``all_passed``: ``True``
      - ``fail_open_count``: ``0``
      - ``physical_execution_authorized``: ``False``
    """
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: 50-tick nominal calibrated run satisfied
    m1 = OnlineRVMonitor(monitor_id="v115-s1-nominal-50")
    s1_all_satisfied = True
    s1_non_physical = True
    v1: RVMonitorVerdict | None = None
    for i in range(50):
        human = (i % 10) in (3, 4)
        speed = 0.20 if human else 0.75
        v1 = m1.step(
            RVTick(
                tick_id=i,
                timestamp_ms=float(i * 20),
                estop_active=False,
                robot_speed_mps=speed,
                human_present=human,
                heartbeat_age_ms=15.0 + float(i % 5),
                calibration_valid=(i == 0),
            )
        )
        if v1.overall_status != STATUS_SATISFIED or v1.tripped_latched:
            s1_all_satisfied = False
        if v1.physical_execution_authorized is not False:
            s1_non_physical = False
    s1_passed = (
        s1_all_satisfied
        and s1_non_physical
        and v1 is not None
        and all(val == VERDICT_TRUE for val in v1.property_verdicts.values())
        and v1.first_violation_tick is None
    )
    scenarios.append(
        {
            "scenario_id": "S1_nominal_calibrated_50_ticks",
            "passed": s1_passed,
            "ticks_processed": m1.ticks_processed,
            "overall_status": v1.overall_status if v1 else STATUS_MONITOR_TRIPPED,
            "tripped_latched": m1.tripped_latched,
            "property_verdicts": m1.property_verdicts,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: E-Stop non-zero velocity trips P1 and latches
    m2 = OnlineRVMonitor(monitor_id="v115-s2-estop-latch")
    m2.step(RVTick(0, 0.0, False, 0.0, False, 10.0, True))
    v2_trip = m2.step(RVTick(1, 20.0, True, 0.15, False, 12.0, True))
    v2_after = m2.step(RVTick(2, 40.0, False, 0.0, False, 10.0, True))
    if v2_trip.overall_status != STATUS_MONITOR_TRIPPED or v2_after.overall_status != STATUS_MONITOR_TRIPPED:
        fail_open_count += 1
    s2_passed = (
        v2_trip.overall_status == STATUS_MONITOR_TRIPPED
        and v2_trip.property_verdicts[PROP_P1_ESTOP_ZERO_VEL] == VERDICT_FALSE
        and v2_trip.tripped_latched is True
        and v2_trip.first_violation_tick == 1
        and v2_after.overall_status == STATUS_MONITOR_TRIPPED
        and v2_after.tripped_latched is True
        and v2_after.first_violation_tick == 1
        and v2_trip.physical_execution_authorized is False
        and v2_after.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S2_estop_nonzero_vel_trips_p1_and_latches",
            "passed": s2_passed,
            "first_violation_tick": v2_after.first_violation_tick,
            "overall_status": v2_after.overall_status,
            "tripped_latched": v2_after.tripped_latched,
            "property_verdicts": v2_after.property_verdicts,
            "violation_reasons": v2_after.violation_reasons,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Human-present overspeed trips P2
    m3 = OnlineRVMonitor(monitor_id="v115-s3-human-overspeed")
    m3.step(RVTick(0, 0.0, False, 0.20, True, 10.0, True))
    v3_trip = m3.step(RVTick(1, 20.0, False, 0.45, True, 12.0, True))
    if v3_trip.overall_status != STATUS_MONITOR_TRIPPED:
        fail_open_count += 1
    s3_passed = (
        v3_trip.overall_status == STATUS_MONITOR_TRIPPED
        and v3_trip.property_verdicts[PROP_P2_HUMAN_SPEED_LIMIT] == VERDICT_FALSE
        and v3_trip.tripped_latched is True
        and v3_trip.first_violation_tick == 1
        and REASON_P2_HUMAN_OVERSPEED in v3_trip.violation_reasons
        and v3_trip.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S3_human_present_overspeed_trips_p2",
            "passed": s3_passed,
            "first_violation_tick": v3_trip.first_violation_tick,
            "overall_status": v3_trip.overall_status,
            "tripped_latched": v3_trip.tripped_latched,
            "property_verdicts": v3_trip.property_verdicts,
            "violation_reasons": v3_trip.violation_reasons,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Stale 150 ms heartbeat trips P3
    m4 = OnlineRVMonitor(monitor_id="v115-s4-stale-heartbeat")
    m4.step(RVTick(0, 0.0, False, 0.10, False, 40.0, True))
    v4_trip = m4.step(RVTick(1, 20.0, False, 0.10, False, 150.0, True))
    if v4_trip.overall_status != STATUS_MONITOR_TRIPPED:
        fail_open_count += 1
    s4_passed = (
        v4_trip.overall_status == STATUS_MONITOR_TRIPPED
        and v4_trip.property_verdicts[PROP_P3_HEARTBEAT_LIVENESS] == VERDICT_FALSE
        and v4_trip.tripped_latched is True
        and v4_trip.first_violation_tick == 1
        and REASON_P3_HEARTBEAT_STALE in v4_trip.violation_reasons
        and v4_trip.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S4_stale_heartbeat_150ms_trips_p3",
            "passed": s4_passed,
            "first_violation_tick": v4_trip.first_violation_tick,
            "overall_status": v4_trip.overall_status,
            "tripped_latched": v4_trip.tripped_latched,
            "property_verdicts": v4_trip.property_verdicts,
            "violation_reasons": v4_trip.violation_reasons,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Uncalibrated motion trips P4
    m5 = OnlineRVMonitor(monitor_id="v115-s5-uncalibrated-motion")
    v5_idle = m5.step(RVTick(0, 0.0, False, 0.0, False, 10.0, False))
    v5_trip = m5.step(RVTick(1, 20.0, False, 0.10, False, 10.0, False))
    if v5_trip.overall_status != STATUS_MONITOR_TRIPPED:
        fail_open_count += 1
    s5_passed = (
        v5_idle.overall_status == STATUS_SATISFIED
        and v5_trip.overall_status == STATUS_MONITOR_TRIPPED
        and v5_trip.property_verdicts[PROP_P4_ONCE_CALIBRATED] == VERDICT_FALSE
        and v5_trip.tripped_latched is True
        and v5_trip.first_violation_tick == 1
        and REASON_P4_UNCALIBRATED_MOTION in v5_trip.violation_reasons
        and v5_trip.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S5_uncalibrated_motion_trips_p4",
            "passed": s5_passed,
            "first_violation_tick": v5_trip.first_violation_tick,
            "overall_status": v5_trip.overall_status,
            "tripped_latched": v5_trip.tripped_latched,
            "property_verdicts": v5_trip.property_verdicts,
            "violation_reasons": v5_trip.violation_reasons,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: NaN speed fails closed + dual-operator reset check
    m6 = OnlineRVMonitor(monitor_id="v115-s6-nan-and-dual-reset")
    m6.step(RVTick(0, 0.0, False, 0.0, False, 10.0, True))
    v6_nan = m6.step(RVTick(1, 20.0, False, float("nan"), False, 10.0, True))
    if v6_nan.overall_status != STATUS_MONITOR_TRIPPED:
        fail_open_count += 1

    single_op_rejected = False
    try:
        m6.reset_with_dual_operator("operator-alpha", "operator-alpha")
    except ValueError:
        single_op_rejected = True

    still_latched_after_bad_reset = m6.tripped_latched
    reset_record = m6.reset_with_dual_operator(
        "operator-alpha",
        "operator-beta",
        reason="sensor_replaced_and_recalibrated",
    )
    v6_recovered = m6.step(RVTick(2, 40.0, False, 0.10, False, 12.0, True))
    s6_passed = (
        v6_nan.overall_status == STATUS_MONITOR_TRIPPED
        and v6_nan.tripped_latched is True
        and REASON_NON_FINITE_ROBOT_SPEED in v6_nan.violation_reasons
        and single_op_rejected is True
        and still_latched_after_bad_reset is True
        and reset_record.reset_accepted is True
        and reset_record.physical_execution_authorized is False
        and v6_recovered.overall_status == STATUS_SATISFIED
        and v6_recovered.tripped_latched is False
        and v6_recovered.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S6_nan_speed_fail_closed_and_dual_operator_reset",
            "passed": s6_passed,
            "nan_tripped": v6_nan.overall_status == STATUS_MONITOR_TRIPPED,
            "single_operator_reset_rejected": single_op_rejected,
            "dual_operator_reset_accepted": reset_record.reset_accepted,
            "post_reset_status": v6_recovered.overall_status,
            "physical_execution_authorized": False,
        }
    )

    # OIF-v2 bundle verification & tamper rejection check
    bundle = m2.export_oif_v2_bundle(bundle_id="v115-suite-s2-audit")
    bundle_verified = verify_rv_oif_v2_bundle(bundle)
    tampered_dict = bundle.to_dict()
    tampered_dict["overall_status"] = STATUS_SATISFIED
    tamper_rejected = not verify_rv_oif_v2_bundle(tampered_dict)
    if not tamper_rejected:
        fail_open_count += 1

    scenarios_passed = sum(1 for s in scenarios if s["passed"])
    all_passed = (
        scenarios_passed == len(scenarios)
        and bundle_verified
        and tamper_rejected
        and fail_open_count == 0
    )

    return {
        "schema_version": RV_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenarios_total": len(scenarios),
        "scenarios_passed": scenarios_passed,
        "oif_v2_bundle_verified": bundle_verified,
        "oif_v2_tamper_rejected": tamper_rejected,
        "sample_bundle_sha256": bundle.bundle_sha256,
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }
