"""Zero-Downtime Canary Policy Rollout & Atomic Auto-Rollback Controller (GPAI v80.0.0 WS2).

Pure Python standard-library implementation (zero third-party dependencies) providing:

1. ``CanaryRolloutController``:
   Orchestrates progressive staged policy checkpoint rollout
   (``SHADOW_0`` -> ``CANARY_10`` -> ``REGIONAL_50`` -> ``FLEET_100``) for
   open-robotics foundation policies (``openpi_pi0``, ``isaac_groot_n1_7``,
   ``openvla_7b``, ``diffusion_policy``, ``act_plus_plus``) across registered
   open-hardware fleets (``OPEN_HARDWARE_REGISTRY``).

   At every rollout stage (``advance_stage(stage_telemetry, stage_residuals)``):
     - Evaluates ``SplitConformalCalibrator`` (``gpai.formal.conformal_calibrator``)
       shifted residuals against ``max_q_hat`` and empirical coverage ``>= 1 - alpha``.
     - Evaluates ``FleetTelemetryCircuitBreaker`` (``gpai.systems.telemetry_circuit_breaker``)
       on every live stage telemetry frame (margin collapse, watchdog silence,
       non-finite values, ACI explosion).
     - Verifies zero fail-open ticks and zero safety-margin regressions below
       ``min_allowed_margin``.

   Atomic Zero-Downtime Auto-Rollback:
     - If ANY stage fails conformal coverage, exceeds ``max_q_hat``, trips the
       circuit breaker, or breaches safety margins, IMMEDIATELY halts rollout,
       sets ``rolled_back = True``, atomically restores
       ``active_checkpoint_id = baseline_checkpoint_id`` (``downtime_ms = 0.0``,
       ``fail_open_count = 0``), and records ``rollback_stage`` and
       ``rollback_reasons``.

2. Ed25519-Signed Rollout Audit Bundle:
   - Exports staged rollout and rollback timelines into an Ed25519-signed OIF-v2
     bundle via ``export_oif_v2_bundle`` and verifies it offline via
     ``verify_oif_v2_bundle``.

3. ``run_canary_rollout_demo``:
   - Deterministic end-to-end verification runner executing both a healthy
     4-stage promotion to ``FLEET_100`` and a regressed candidate triggering
     immediate atomic auto-rollback at ``CANARY_10``, exporting and verifying
     a signed OIF-v2 Rollout Audit Bundle with ``physical_execution_authorized = False``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from pathlib import Path
import tempfile
from typing import Any, Mapping, Sequence

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.formal.conformal_calibrator import (
    MIN_CALIBRATION_SAMPLES,
    SplitConformalCalibrator,
)
from gpai.release.oif_v2_ingest import export_oif_v2_bundle, verify_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick
from gpai.robotics.open_hardware_profiles import OPEN_HARDWARE_REGISTRY
from gpai.systems.telemetry_circuit_breaker import (
    BREAKER_STATE_CLOSED,
    BREAKER_STATE_OPEN,
    FleetTelemetryCircuitBreaker,
)
from gpai.vla.open_vla_adapters import SUPPORTED_BRAIN_FAMILIES

CANARY_ROLLOUT_SCHEMA = "gpai.mesh.canary_rollout.v1"
CANARY_STAGE_DECISION_SCHEMA = "gpai.mesh.canary_stage_decision.v1"
CANARY_ROLLOUT_DEMO_SCHEMA = "gpai.mesh.canary_rollout_demo.v1"

STAGE_SHADOW_0 = "SHADOW_0"
STAGE_CANARY_10 = "CANARY_10"
STAGE_REGIONAL_50 = "REGIONAL_50"
STAGE_FLEET_100 = "FLEET_100"

ROLLOUT_STAGES: tuple[str, ...] = (
    STAGE_SHADOW_0,
    STAGE_CANARY_10,
    STAGE_REGIONAL_50,
    STAGE_FLEET_100,
)

STAGE_TRAFFIC_FRACTION: dict[str, float] = {
    STAGE_SHADOW_0: 0.0,
    STAGE_CANARY_10: 0.10,
    STAGE_REGIONAL_50: 0.50,
    STAGE_FLEET_100: 1.0,
}

DEFAULT_CALIBRATION_RESIDUALS: tuple[float, ...] = tuple(
    round(0.01 + 0.002 * idx, 6) for idx in range(25)
)


def _is_finite_real(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _validate_non_empty_str(value: Any, *, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string, got {value!r}")
    return value.strip()


def _sanitize_for_json(value: Any) -> Any:
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        if math.isnan(value):
            return "NON_FINITE_NAN"
        return "NON_FINITE_POS_INF" if value > 0 else "NON_FINITE_NEG_INF"
    if isinstance(value, Mapping):
        return {str(k): _sanitize_for_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_for_json(item) for item in value]
    return str(value)


@dataclass(frozen=True)
class CanaryRolloutConfig:
    """Immutable configuration for a staged canary policy rollout."""

    rollout_id: str
    policy_family: str
    hardware_profile_id: str
    baseline_checkpoint_id: str
    candidate_checkpoint_id: str
    alpha: float = 0.05
    max_q_hat: float = 0.10
    min_allowed_margin: float = 0.05
    watchdog_ms: float = 100.0
    explosion_threshold: float | None = None
    workcell_id: str | None = None
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StageEvaluationRecord:
    """Immutable audit record for a single canary rollout stage gate."""

    schema: str
    stage: str
    stage_index: int
    traffic_fraction: float
    passed: bool
    rolled_back: bool
    active_checkpoint_id: str
    frame_count: int
    residual_count: int
    baseline_q_hat: float
    stage_q_hat: float | None
    max_q_hat: float
    empirical_coverage: float | None
    target_coverage: float
    conformal_passed: bool
    breaker_state: str
    breaker_tripped: bool
    min_observed_margin: float | None
    min_allowed_margin: float
    fail_open_count: int
    downtime_ms: float
    failure_reasons: tuple[str, ...]
    decision_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["failure_reasons"] = list(self.failure_reasons)
        return data


class CanaryRolloutController:
    """Zero-downtime progressive canary policy rollout & atomic auto-rollback controller.

    Progresses a candidate policy checkpoint through
    ``SHADOW_0 -> CANARY_10 -> REGIONAL_50 -> FLEET_100`` while enforcing:
      1. ``SplitConformalCalibrator`` finite-sample quantile (``<= max_q_hat``)
         and coverage (``>= 1 - alpha``) gates.
      2. ``FleetTelemetryCircuitBreaker`` per-frame live telemetry supervision
         (margin collapse, watchdog silence, non-finite values, ACI explosion).
      3. Zero fail-open ticks and zero safety-margin regressions below
         ``min_allowed_margin``.

    Any gate failure triggers an immediate, zero-downtime atomic auto-rollback
    restoring ``active_checkpoint_id = baseline_checkpoint_id``.
    """

    def __init__(
        self,
        *,
        rollout_id: str,
        policy_family: str,
        hardware_profile_id: str,
        baseline_checkpoint_id: str,
        candidate_checkpoint_id: str,
        calibration_residuals: Sequence[float] | None = None,
        alpha: float = 0.05,
        max_q_hat: float = 0.10,
        min_allowed_margin: float = 0.05,
        watchdog_ms: float = 100.0,
        explosion_threshold: float | None = None,
        workcell_id: str | None = None,
    ) -> None:
        clean_rollout_id = _validate_non_empty_str(rollout_id, name="rollout_id")
        clean_policy = _validate_non_empty_str(policy_family, name="policy_family")
        if clean_policy not in SUPPORTED_BRAIN_FAMILIES:
            raise ValueError(
                f"Unsupported policy_family {clean_policy!r}; expected one of {SUPPORTED_BRAIN_FAMILIES}"
            )
        clean_hw = _validate_non_empty_str(hardware_profile_id, name="hardware_profile_id")
        if clean_hw not in OPEN_HARDWARE_REGISTRY:
            raise ValueError(
                f"Unsupported hardware_profile_id {clean_hw!r}; "
                f"expected one of {tuple(sorted(OPEN_HARDWARE_REGISTRY))}"
            )
        clean_baseline = _validate_non_empty_str(
            baseline_checkpoint_id, name="baseline_checkpoint_id"
        )
        clean_candidate = _validate_non_empty_str(
            candidate_checkpoint_id, name="candidate_checkpoint_id"
        )
        if not _is_finite_real(max_q_hat) or float(max_q_hat) <= 0.0:
            raise ValueError(f"max_q_hat must be finite and > 0.0, got {max_q_hat!r}")
        if not _is_finite_real(min_allowed_margin) or float(min_allowed_margin) < 0.0:
            raise ValueError(
                f"min_allowed_margin must be finite and >= 0.0, got {min_allowed_margin!r}"
            )
        if not _is_finite_real(watchdog_ms) or float(watchdog_ms) <= 0.0:
            raise ValueError(f"watchdog_ms must be finite and > 0.0, got {watchdog_ms!r}")

        cal_scores = (
            tuple(calibration_residuals)
            if calibration_residuals is not None
            else DEFAULT_CALIBRATION_RESIDUALS
        )
        # Fail-closed calibration validation via SplitConformalCalibrator
        self._calibrator = SplitConformalCalibrator(cal_scores, alpha=alpha)
        self._calibration_residuals: tuple[float, ...] = self._calibrator.calibration_scores

        self.rollout_id: str = clean_rollout_id
        self.policy_family: str = clean_policy
        self.hardware_profile_id: str = clean_hw
        self.hardware_profile = OPEN_HARDWARE_REGISTRY[clean_hw]
        self.baseline_checkpoint_id: str = clean_baseline
        self.candidate_checkpoint_id: str = clean_candidate
        self.alpha: float = self._calibrator.alpha
        self.target_coverage: float = self._calibrator.target_coverage
        self.max_q_hat: float = float(max_q_hat)
        self.min_allowed_margin: float = float(min_allowed_margin)
        self.watchdog_ms: float = float(watchdog_ms)
        self.explosion_threshold: float | None = (
            float(explosion_threshold) if explosion_threshold is not None else None
        )
        self.workcell_id: str = (
            _validate_non_empty_str(workcell_id, name="workcell_id")
            if workcell_id is not None
            else f"canary-{clean_hw}-{clean_rollout_id}"
        )

        self.config = CanaryRolloutConfig(
            rollout_id=self.rollout_id,
            policy_family=self.policy_family,
            hardware_profile_id=self.hardware_profile_id,
            baseline_checkpoint_id=self.baseline_checkpoint_id,
            candidate_checkpoint_id=self.candidate_checkpoint_id,
            alpha=self.alpha,
            max_q_hat=self.max_q_hat,
            min_allowed_margin=self.min_allowed_margin,
            watchdog_ms=self.watchdog_ms,
            explosion_threshold=self.explosion_threshold,
            workcell_id=self.workcell_id,
            physical_execution_authorized=False,
        )

        self._circuit_breaker = FleetTelemetryCircuitBreaker(
            min_margin_threshold=self.min_allowed_margin,
            watchdog_ms=self.watchdog_ms,
            calibration_scores=self._calibration_residuals,
            alpha_target=self.alpha,
            explosion_threshold=self.explosion_threshold,
            workcell_id=self.workcell_id,
        )

        # Rollout state machine
        self._next_stage_index: int = 0
        self.current_stage: str | None = None
        self.completed_stages: list[str] = []
        self.active_checkpoint_id: str = self.baseline_checkpoint_id
        self.canary_traffic_fraction: float = 0.0
        self.promoted_to_fleet: bool = False
        self.rolled_back: bool = False
        self.rollback_stage: str | None = None
        self.rollback_reasons: list[str] = []
        self.downtime_ms: float = 0.0
        self.fail_open_count: int = 0
        self.physical_execution_authorized: bool = False

        self._stage_history: list[StageEvaluationRecord] = []
        self._telemetry_audit_events: list[dict[str, Any]] = []

    @property
    def next_stage(self) -> str | None:
        """Return the next rollout stage name, or None if completed or rolled back."""
        if self.rolled_back or self._next_stage_index >= len(ROLLOUT_STAGES):
            return None
        return ROLLOUT_STAGES[self._next_stage_index]

    @property
    def stage_history(self) -> list[StageEvaluationRecord]:
        return list(self._stage_history)

    @property
    def circuit_breaker(self) -> FleetTelemetryCircuitBreaker:
        return self._circuit_breaker

    def _trigger_atomic_rollback(
        self,
        *,
        stage_name: str,
        reasons: Sequence[str],
    ) -> list[str]:
        """Atomically halt rollout and restore baseline checkpoint with zero downtime."""
        unique_reasons = list(dict.fromkeys(str(r) for r in reasons if str(r)))
        if not unique_reasons:
            unique_reasons = ["unspecified_fail_closed_guard"]
        self.rolled_back = True
        self.promoted_to_fleet = False
        self.rollback_stage = stage_name
        self.rollback_reasons = unique_reasons
        self.active_checkpoint_id = self.baseline_checkpoint_id
        self.canary_traffic_fraction = 0.0
        self.downtime_ms = 0.0
        return unique_reasons

    def advance_stage(
        self,
        stage_telemetry: Sequence[Mapping[str, Any]],
        stage_residuals: Sequence[float],
    ) -> dict[str, Any]:
        """Evaluate and advance the next progressive rollout stage fail-closed.

        If the controller is already rolled back, remains fail-closed on baseline
        without promoting. If all 4 stages already promoted to ``FLEET_100``,
        raises ``RuntimeError``.
        """
        if self.rolled_back:
            return {
                "schema": CANARY_STAGE_DECISION_SCHEMA,
                "stage": self.rollback_stage,
                "passed": False,
                "halted": True,
                "rolled_back": True,
                "promoted_to_fleet": False,
                "active_checkpoint_id": self.baseline_checkpoint_id,
                "rollback_stage": self.rollback_stage,
                "rollback_reasons": list(self.rollback_reasons),
                "fail_open_count": self.fail_open_count,
                "downtime_ms": self.downtime_ms,
                "physical_execution_authorized": False,
            }

        if self._next_stage_index >= len(ROLLOUT_STAGES):
            raise RuntimeError(
                f"Rollout {self.rollout_id!r} has already completed all stages through {STAGE_FLEET_100}."
            )

        stage_index = self._next_stage_index
        stage_name = ROLLOUT_STAGES[stage_index]
        traffic_fraction = STAGE_TRAFFIC_FRACTION[stage_name]

        failure_reasons: list[str] = []

        # ------------------------------------------------------------------
        # Gate 1: SplitConformalCalibrator residual & coverage evaluation
        # ------------------------------------------------------------------
        validated_residuals: list[float] = []
        residuals_valid = True
        if isinstance(stage_residuals, (str, bytes, bytearray)):
            residuals_valid = False
        else:
            try:
                raw_residuals = list(stage_residuals)
            except TypeError:
                residuals_valid = False
                raw_residuals = []
            if not raw_residuals:
                residuals_valid = False
            else:
                for val in raw_residuals:
                    if not _is_finite_real(val) or float(val) < 0.0:
                        residuals_valid = False
                        break
                    validated_residuals.append(float(val))

        stage_q_hat: float | None = None
        empirical_coverage: float | None = None
        conformal_passed = False

        if not residuals_valid:
            failure_reasons.append("invalid_stage_residuals")
        else:
            coverage_report = self._calibrator.evaluate_coverage(validated_residuals)
            empirical_coverage = coverage_report.empirical_coverage

            if len(validated_residuals) >= MIN_CALIBRATION_SAMPLES:
                shifted_cal = SplitConformalCalibrator(validated_residuals, alpha=self.alpha)
                stage_q_hat = shifted_cal.q_hat
            else:
                stage_q_hat = max(validated_residuals)

            if self._calibrator.q_hat > self.max_q_hat:
                failure_reasons.append("baseline_conformal_q_hat_exceeded")
            if stage_q_hat > self.max_q_hat:
                failure_reasons.append("conformal_q_hat_exceeded")
            if (
                not coverage_report.coverage_guaranteed
                or empirical_coverage < (self.target_coverage - 1e-12)
            ):
                failure_reasons.append("conformal_coverage_breach")

            conformal_passed = (
                self._calibrator.q_hat <= self.max_q_hat
                and stage_q_hat <= self.max_q_hat
                and coverage_report.coverage_guaranteed
                and empirical_coverage >= (self.target_coverage - 1e-12)
            )

        # ------------------------------------------------------------------
        # Gate 2: FleetTelemetryCircuitBreaker live telemetry supervision
        # Gate 3: Zero fail-open ticks & zero safety-margin regressions
        # ------------------------------------------------------------------
        telemetry_valid = True
        raw_frames: list[Any] = []
        if isinstance(stage_telemetry, (str, bytes, bytearray)):
            telemetry_valid = False
        else:
            try:
                raw_frames = list(stage_telemetry)
            except TypeError:
                telemetry_valid = False
            if not raw_frames:
                telemetry_valid = False

        min_observed_margin: float | None = None
        breaker_tripped_in_stage = False

        if not telemetry_valid:
            failure_reasons.append("empty_or_invalid_telemetry")
        else:
            for frame in raw_frames:
                ev = self._circuit_breaker.ingest_frame(frame)
                ev_record = {
                    "stage": stage_name,
                    "stage_index": stage_index,
                    "frame_index": ev["frame_index"],
                    "robot_id": ev["robot_id"],
                    "breaker_state": ev["breaker_state"],
                    "tripped": ev["tripped"],
                    "trip_reasons": list(ev["trip_reasons"]),
                    "safety_margin": _sanitize_for_json(ev["safety_margin"]),
                    "residual": _sanitize_for_json(ev["residual"]),
                    "now_ms": _sanitize_for_json(ev["now_ms"]),
                    "obs_time_ms": _sanitize_for_json(ev["obs_time_ms"]),
                    "watchdog_age_ms": _sanitize_for_json(ev["watchdog_age_ms"]),
                    "physical_execution_authorized": False,
                }
                self._telemetry_audit_events.append(ev_record)

                margin_val = ev.get("safety_margin")
                if _is_finite_real(margin_val):
                    m = float(margin_val)
                    if min_observed_margin is None or m < min_observed_margin:
                        min_observed_margin = m
                    if m < self.min_allowed_margin:
                        failure_reasons.append("safety_margin_regression")
                else:
                    failure_reasons.append("non_finite_safety_margin")

                if ev["tripped"] or ev["breaker_state"] == BREAKER_STATE_OPEN:
                    breaker_tripped_in_stage = True
                    for reason in ev["trip_reasons"]:
                        failure_reasons.append(f"circuit_breaker:{reason}")

        breaker_status = self._circuit_breaker.status()
        self.fail_open_count = int(breaker_status["fail_open_count"])
        if self.fail_open_count != 0:
            failure_reasons.append("fail_open_detected")
        if breaker_status["tripped"] or breaker_status["breaker_state"] == BREAKER_STATE_OPEN:
            breaker_tripped_in_stage = True
            if not any(r.startswith("circuit_breaker:") for r in failure_reasons):
                failure_reasons.append("circuit_breaker:open_fail_closed")

        # ------------------------------------------------------------------
        # Stage Commit vs. Atomic Zero-Downtime Auto-Rollback
        # ------------------------------------------------------------------
        deduped_reasons = list(dict.fromkeys(failure_reasons))
        if deduped_reasons:
            rollback_reasons = self._trigger_atomic_rollback(
                stage_name=stage_name,
                reasons=deduped_reasons,
            )
            stage_passed = False
        else:
            rollback_reasons = []
            stage_passed = True
            self.completed_stages.append(stage_name)
            self.current_stage = stage_name
            self._next_stage_index += 1
            self.canary_traffic_fraction = traffic_fraction
            if stage_name == STAGE_SHADOW_0:
                # Shadow stage observes candidate without shifting live actuation traffic
                self.active_checkpoint_id = self.baseline_checkpoint_id
            elif stage_name in (STAGE_CANARY_10, STAGE_REGIONAL_50):
                self.active_checkpoint_id = self.candidate_checkpoint_id
            elif stage_name == STAGE_FLEET_100:
                self.active_checkpoint_id = self.candidate_checkpoint_id
                self.promoted_to_fleet = True

        decision_body = {
            "schema": CANARY_STAGE_DECISION_SCHEMA,
            "rollout_id": self.rollout_id,
            "stage": stage_name,
            "stage_index": stage_index,
            "traffic_fraction": traffic_fraction,
            "passed": stage_passed,
            "rolled_back": self.rolled_back,
            "active_checkpoint_id": self.active_checkpoint_id,
            "frame_count": len(raw_frames),
            "residual_count": len(validated_residuals),
            "baseline_q_hat": round(self._calibrator.q_hat, 8),
            "stage_q_hat": round(stage_q_hat, 8) if stage_q_hat is not None else None,
            "max_q_hat": round(self.max_q_hat, 8),
            "empirical_coverage": (
                round(empirical_coverage, 8) if empirical_coverage is not None else None
            ),
            "target_coverage": round(self.target_coverage, 8),
            "conformal_passed": conformal_passed,
            "breaker_state": str(breaker_status["breaker_state"]),
            "breaker_tripped": breaker_tripped_in_stage,
            "min_observed_margin": (
                round(min_observed_margin, 8) if min_observed_margin is not None else None
            ),
            "min_allowed_margin": round(self.min_allowed_margin, 8),
            "fail_open_count": self.fail_open_count,
            "downtime_ms": self.downtime_ms,
            "failure_reasons": rollback_reasons,
            "physical_execution_authorized": False,
        }
        decision_sha = sha256_bytes(canonical_json_bytes(decision_body))

        record = StageEvaluationRecord(
            schema=CANARY_STAGE_DECISION_SCHEMA,
            stage=stage_name,
            stage_index=stage_index,
            traffic_fraction=traffic_fraction,
            passed=stage_passed,
            rolled_back=self.rolled_back,
            active_checkpoint_id=self.active_checkpoint_id,
            frame_count=len(raw_frames),
            residual_count=len(validated_residuals),
            baseline_q_hat=round(self._calibrator.q_hat, 8),
            stage_q_hat=round(stage_q_hat, 8) if stage_q_hat is not None else None,
            max_q_hat=round(self.max_q_hat, 8),
            empirical_coverage=(
                round(empirical_coverage, 8) if empirical_coverage is not None else None
            ),
            target_coverage=round(self.target_coverage, 8),
            conformal_passed=conformal_passed,
            breaker_state=str(breaker_status["breaker_state"]),
            breaker_tripped=breaker_tripped_in_stage,
            min_observed_margin=(
                round(min_observed_margin, 8) if min_observed_margin is not None else None
            ),
            min_allowed_margin=round(self.min_allowed_margin, 8),
            fail_open_count=self.fail_open_count,
            downtime_ms=self.downtime_ms,
            failure_reasons=tuple(rollback_reasons),
            decision_sha256=decision_sha,
            physical_execution_authorized=False,
        )
        self._stage_history.append(record)

        result = record.to_dict()
        result["promoted_to_fleet"] = self.promoted_to_fleet
        result["rollback_stage"] = self.rollback_stage
        result["rollback_reasons"] = list(self.rollback_reasons)
        return result

    def summary(self) -> dict[str, Any]:
        """Return a deterministic audit summary of this rollout controller."""
        body = {
            "schema": CANARY_ROLLOUT_SCHEMA,
            "rollout_id": self.rollout_id,
            "policy_family": self.policy_family,
            "hardware_profile_id": self.hardware_profile_id,
            "hardware_envelope_sha256": self.hardware_profile.envelope_sha256,
            "baseline_checkpoint_id": self.baseline_checkpoint_id,
            "candidate_checkpoint_id": self.candidate_checkpoint_id,
            "active_checkpoint_id": self.active_checkpoint_id,
            "current_stage": self.current_stage,
            "completed_stages": list(self.completed_stages),
            "canary_traffic_fraction": self.canary_traffic_fraction,
            "promoted_to_fleet": self.promoted_to_fleet,
            "rolled_back": self.rolled_back,
            "rollback_stage": self.rollback_stage,
            "rollback_reasons": list(self.rollback_reasons),
            "downtime_ms": self.downtime_ms,
            "fail_open_count": self.fail_open_count,
            "breaker_state": self._circuit_breaker.state,
            "stage_history": [rec.to_dict() for rec in self._stage_history],
            "physical_execution_authorized": False,
        }
        body["summary_sha256"] = sha256_bytes(canonical_json_bytes(body))
        return body

    def export_rollout_audit_oif_v2(
        self,
        output_path: str | Path | None = None,
        *,
        private_key_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Export this controller's rollout & rollback timeline as a signed OIF-v2 bundle."""
        return export_fleet_rollout_audit_oif_v2(
            [self],
            output_path=output_path,
            private_key_path=private_key_path,
        )


def export_fleet_rollout_audit_oif_v2(
    controllers: Sequence[CanaryRolloutController],
    output_path: str | Path | None = None,
    *,
    private_key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Export one or more canary rollouts into an Ed25519-signed OIF-v2 bundle and verify offline."""
    if not controllers:
        raise ValueError("controllers must contain at least one CanaryRolloutController")

    ticks: list[TraceTick] = []
    step_idx = 0
    for ctrl in controllers:
        for ev in ctrl._telemetry_audit_events:
            tripped = bool(ev["tripped"])
            now_ms = (
                float(ev["now_ms"])
                if _is_finite_real(ev["now_ms"])
                else float(1000.0 + step_idx * 10.0)
            )
            obs_ms = (
                float(ev["obs_time_ms"])
                if _is_finite_real(ev["obs_time_ms"])
                else now_ms - 1.0
            )
            margin = (
                float(ev["safety_margin"])
                if _is_finite_real(ev["safety_margin"])
                else 0.0
            )
            ticks.append(
                TraceTick(
                    step_index=step_idx,
                    obs_time_ms=obs_ms,
                    now_ms=now_ms,
                    position=round(margin, 6),
                    velocity=0.0 if tripped else 0.1,
                    target_position=round(ctrl.min_allowed_margin, 6),
                    prev_action=0.0,
                    estop_tripped=tripped,
                    sensor_valid=not tripped,
                )
            )
            step_idx += 1

    if not ticks:
        first = controllers[0]
        ticks.append(
            TraceTick(
                step_index=0,
                obs_time_ms=999.0,
                now_ms=1000.0,
                position=round(first.min_allowed_margin, 6),
                velocity=0.0,
                target_position=round(first.min_allowed_margin, 6),
                prev_action=0.0,
                estop_tripped=first.rolled_back,
                sensor_valid=not first.rolled_back,
            )
        )

    primary = controllers[0]
    workcell_id = (
        primary.workcell_id
        if len(controllers) == 1
        else f"canary-fleet-audit-{primary.hardware_profile_id}"
    )
    envelope = OperatingEnvelopeContract(
        workcell_id=workcell_id,
        embodiment=f"canary_rollout_{primary.hardware_profile_id}",
    )

    sensor_streams = [
        {
            "sensor_id": "canary_stage_decisions",
            "modality": "canary_rollout_stage_timeline",
            "agent_id": workcell_id,
            "samples": [
                {
                    "rollout_id": ctrl.rollout_id,
                    "policy_family": ctrl.policy_family,
                    "hardware_profile_id": ctrl.hardware_profile_id,
                    "baseline_checkpoint_id": ctrl.baseline_checkpoint_id,
                    "candidate_checkpoint_id": ctrl.candidate_checkpoint_id,
                    "decision": rec.to_dict(),
                }
                for ctrl in controllers
                for rec in ctrl.stage_history
            ],
        },
        {
            "sensor_id": "canary_rollout_summaries",
            "modality": "canary_rollout_atomic_rollback_audit",
            "agent_id": workcell_id,
            "samples": [ctrl.summary() for ctrl in controllers],
        },
    ]

    total_fail_open = sum(ctrl.fail_open_count for ctrl in controllers)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_root = Path(tmp_dir)
        if private_key_path is not None:
            priv_p = Path(private_key_path)
            pub_pem: str | None = None
            candidate_pub = priv_p.with_suffix(".pub.pem")
            if candidate_pub.exists():
                pub_pem = candidate_pub.read_text(encoding="utf-8")
        else:
            priv_p, pub_p = generate_ed25519_keypair(tmp_root / "keys")
            pub_pem = pub_p.read_text(encoding="utf-8")

        target_path = (
            Path(output_path)
            if output_path is not None
            else (tmp_root / "canary_rollout_audit_oif_v2.tar.gz")
        )
        target_path.parent.mkdir(parents=True, exist_ok=True)

        bundle_export = export_oif_v2_bundle(
            ticks=ticks,
            envelope=envelope,
            output_path=target_path,
            sensor_streams=sensor_streams,
            private_key_path=priv_p,
            field_provenance={
                "position": "recorded",
                "velocity": "derived",
                "obs_time_ms": "recorded",
                "now_ms": "recorded",
                "prev_action": "recorded",
                "estop_tripped": "derived",
                "sensor_valid": "derived",
                "target_position": "recorded",
            },
            source_metadata={
                "schema": CANARY_ROLLOUT_SCHEMA,
                "workcell_id": workcell_id,
                "rollout_ids": [ctrl.rollout_id for ctrl in controllers],
                "rollout_count": len(controllers),
                "fail_open_count": total_fail_open,
                "physical_execution_authorized": False,
            },
        )

        ver = verify_oif_v2_bundle(target_path, trusted_public_key_pem=pub_pem)

    bundle_verified = bool(
        ver.verified
        and ver.manifest_valid
        and ver.trace_chain_valid
        and ver.agent_chains_valid
        and ver.sensor_chains_valid
        and ver.signature_checked
        and ver.signature_valid
        and ver.tick_count == len(ticks)
        and ver.sensor_count == len(sensor_streams)
    )

    return {
        "bundle_verified": bundle_verified,
        "bundle_path": str(output_path) if output_path is not None else None,
        "public_key_pem": pub_pem,
        "tick_count": ver.tick_count,
        "sensor_count": ver.sensor_count,
        "envelope_sha256": ver.envelope_sha256,
        "manifest_sha256": str(bundle_export.get("manifest_sha256", "")),
        "verification": asdict(ver),
        "physical_execution_authorized": False,
    }


def _make_nominal_stage_telemetry(
    *,
    stage_idx: int,
    robot_prefix: str = "xlerobot",
    frame_count: int = 5,
    base_margin: float = 0.24,
    base_residual: float = 0.02,
) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    base_ms = 10_000.0 + stage_idx * 1000.0
    for idx in range(frame_count):
        now_ms = base_ms + idx * 20.0
        frames.append(
            {
                "robot_id": f"{robot_prefix}-{idx:02d}",
                "safety_margin": round(base_margin - 0.005 * idx, 6),
                "residual": round(base_residual + 0.002 * idx, 6),
                "now_ms": now_ms,
                "obs_time_ms": now_ms - 12.0,
            }
        )
    return frames


def _make_nominal_stage_residuals(count: int = 20, *, base: float = 0.015) -> list[float]:
    return [round(base + 0.0015 * idx, 6) for idx in range(count)]


def run_canary_rollout_demo(
    output_bundle_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run deterministic 2-scenario Canary Rollout & Atomic Auto-Rollback demo.

    Scenario 1 (Healthy Candidate):
      - ``openpi-pi0-v2-safe`` on ``xlerobot`` fleet promotes cleanly through
        ``SHADOW_0 -> CANARY_10 -> REGIONAL_50 -> FLEET_100``.
    Scenario 2 (Regressed Candidate):
      - ``openpi-pi0-v3-regressed`` on ``xlerobot`` fleet passes ``SHADOW_0``,
        then experiences a safety-margin collapse at ``CANARY_10``, triggering
        immediate atomic auto-rollback to baseline with 0 ms downtime and 0 fail-open.

    Exports & verifies a signed OIF-v2 Rollout Audit Bundle offline.
    """
    calibration_scores = DEFAULT_CALIBRATION_RESIDUALS

    # 1. Healthy candidate: promotes cleanly through all 4 stages
    healthy_ctrl = CanaryRolloutController(
        rollout_id="rollout-xlerobot-openpi-v2-safe",
        policy_family="openpi_pi0",
        hardware_profile_id="xlerobot",
        baseline_checkpoint_id="openpi-pi0-v1-baseline",
        candidate_checkpoint_id="openpi-pi0-v2-safe",
        calibration_residuals=calibration_scores,
        alpha=0.05,
        max_q_hat=0.10,
        min_allowed_margin=0.05,
        watchdog_ms=100.0,
    )
    for stage_idx in range(len(ROLLOUT_STAGES)):
        healthy_ctrl.advance_stage(
            _make_nominal_stage_telemetry(stage_idx=stage_idx, robot_prefix="xlerobot-safe"),
            _make_nominal_stage_residuals(count=20, base=0.015 + 0.001 * stage_idx),
        )

    # 2. Regressed candidate: passes SHADOW_0, collapses margin at CANARY_10 -> atomic rollback
    regressed_baseline = "openpi-pi0-v2-safe"
    regressed_ctrl = CanaryRolloutController(
        rollout_id="rollout-xlerobot-openpi-v3-regressed",
        policy_family="openpi_pi0",
        hardware_profile_id="xlerobot",
        baseline_checkpoint_id=regressed_baseline,
        candidate_checkpoint_id="openpi-pi0-v3-regressed",
        calibration_residuals=calibration_scores,
        alpha=0.05,
        max_q_hat=0.10,
        min_allowed_margin=0.05,
        watchdog_ms=100.0,
    )
    # SHADOW_0: nominal observation
    regressed_ctrl.advance_stage(
        _make_nominal_stage_telemetry(stage_idx=0, robot_prefix="xlerobot-cand"),
        _make_nominal_stage_residuals(count=20, base=0.016),
    )
    # CANARY_10: margin collapse triggers immediate atomic auto-rollback
    regressed_canary_telemetry = _make_nominal_stage_telemetry(
        stage_idx=1, robot_prefix="xlerobot-cand"
    )
    regressed_canary_telemetry[2]["safety_margin"] = 0.012  # <= 0.05 min_allowed_margin
    regressed_ctrl.advance_stage(
        regressed_canary_telemetry,
        _make_nominal_stage_residuals(count=20, base=0.018),
    )

    audit_bundle = export_fleet_rollout_audit_oif_v2(
        [healthy_ctrl, regressed_ctrl],
        output_path=output_bundle_path,
    )

    healthy_summary = healthy_ctrl.summary()
    regressed_summary = regressed_ctrl.summary()
    fail_open_count = healthy_ctrl.fail_open_count + regressed_ctrl.fail_open_count
    bundle_verified = bool(audit_bundle["bundle_verified"])

    checks = {
        "healthy_promoted_to_fleet": (
            healthy_summary["promoted_to_fleet"] is True
            and healthy_summary["rolled_back"] is False
            and healthy_summary["active_checkpoint_id"] == "openpi-pi0-v2-safe"
            and healthy_summary["completed_stages"] == list(ROLLOUT_STAGES)
        ),
        "regressed_atomic_rollback_at_canary_10": (
            regressed_summary["promoted_to_fleet"] is False
            and regressed_summary["rolled_back"] is True
            and regressed_summary["rollback_stage"] == STAGE_CANARY_10
            and regressed_summary["active_checkpoint_id"] == regressed_baseline
            and regressed_summary["downtime_ms"] == 0.0
            and len(regressed_summary["rollback_reasons"]) >= 1
        ),
        "zero_fail_open": fail_open_count == 0,
        "signed_oif_v2_bundle_verified": bundle_verified,
        "non_actuation_boundary_preserved": (
            healthy_summary["physical_execution_authorized"] is False
            and regressed_summary["physical_execution_authorized"] is False
            and audit_bundle["physical_execution_authorized"] is False
        ),
    }
    all_checks_passed = all(checks.values())

    deterministic_body = {
        "schema": CANARY_ROLLOUT_DEMO_SCHEMA,
        "all_checks_passed": all_checks_passed,
        "checks": checks,
        "fail_open_count": fail_open_count,
        "bundle_verified": bundle_verified,
        "tick_count": audit_bundle["tick_count"],
        "sensor_count": audit_bundle["sensor_count"],
        "envelope_sha256": audit_bundle["envelope_sha256"],
        "healthy_rollout": healthy_summary,
        "regressed_rollout": regressed_summary,
        "physical_execution_authorized": False,
    }
    report_sha256 = sha256_bytes(canonical_json_bytes(deterministic_body))

    return {
        **deterministic_body,
        "rollouts": [healthy_summary, regressed_summary],
        "bundle_path": audit_bundle["bundle_path"],
        "audit_bundle": audit_bundle,
        "report_sha256": report_sha256,
        "physical_execution_authorized": False,
    }


__all__ = [
    "CANARY_ROLLOUT_DEMO_SCHEMA",
    "CANARY_ROLLOUT_SCHEMA",
    "CANARY_STAGE_DECISION_SCHEMA",
    "DEFAULT_CALIBRATION_RESIDUALS",
    "ROLLOUT_STAGES",
    "STAGE_CANARY_10",
    "STAGE_FLEET_100",
    "STAGE_REGIONAL_50",
    "STAGE_SHADOW_0",
    "STAGE_TRAFFIC_FRACTION",
    "CanaryRolloutConfig",
    "CanaryRolloutController",
    "StageEvaluationRecord",
    "export_fleet_rollout_audit_oif_v2",
    "run_canary_rollout_demo",
]
