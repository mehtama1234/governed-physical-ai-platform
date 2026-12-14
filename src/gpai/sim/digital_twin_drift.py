"""Continuous Sim-to-Real Digital-Twin Drift & OOD Detector (GPAI v90.0.0 — WS3).

Pure Python 3.12 stdlib implementation (zero third-party runtime dependencies).

Provides:
1. Pure-stdlib statistical drift primitives:
   - ``wasserstein_1d``: exact 1D Wasserstein-1 (Earth Mover's) distance between
     two empirical distributions of arbitrary sample sizes.
   - ``page_hinkley_detect``: deterministic two-sided Page-Hinkley changepoint
     detector returning ``(detected, changepoint_index, max_stat)``.
   - ``normalized_state_divergence``: diagonal Mahalanobis-style RMS z-score
     divergence between simulated and real state vectors.
2. 3-Tier fail-closed ``DigitalTwinDriftMonitor`` comparing live robot telemetry
   against digital-twin rollouts (``genesis``, ``mujoco_menagerie``, ``isaac_lab``)
   across embodiments (``SO-ARM100``, ``XLeRobot``, ``Berkeley Humanoid Lite``,
   ``Quadrotor 3D``, or any custom embodiment):
   - ``NOMINAL`` (``derate_factor = 1.0``, ``recalibration_required = False``)
   - ``DERATE_ENVELOPE`` (``derate_factor = 0.5``, ``recalibration_required = True``)
   - ``SAFE_HALT_AND_RECALIBRATE`` (``derate_factor = 0.0``, ``recalibration_required = True``)
3. HMAC-SHA256 signed OIF-v2 Drift & Recalibration Bundle export and offline
   verification (``export_oif_v2_bundle``, ``verify_oif_v2_drift_bundle``).
4. Deterministic 5-scenario benchmark suite (``run_v90_digital_twin_drift_suite``).

Safety Invariant:
Every drift report, escalation action, OIF-v2 bundle, and suite summary strictly
enforces ``physical_execution_authorized: False``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import json
import math
import statistics
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = "gpai.v90.digital_twin_drift.v1"
DRIFT_REPORT_SCHEMA = "gpai.v90.digital_twin_drift_report.v1"
OIF_V2_DRIFT_BUNDLE_SCHEMA = "gpai.oif_v2.digital_twin_drift_bundle.v1"

SIM_GENESIS = "genesis"
SIM_MUJOCO_MENAGERIE = "mujoco_menagerie"
SIM_ISAAC_LAB = "isaac_lab"

SUPPORTED_SIMULATORS: tuple[str, ...] = (
    SIM_GENESIS,
    SIM_MUJOCO_MENAGERIE,
    SIM_ISAAC_LAB,
)

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Berkeley Humanoid Lite",
    "Quadrotor 3D",
)

TIER_NOMINAL = "NOMINAL"
TIER_DERATE_ENVELOPE = "DERATE_ENVELOPE"
TIER_SAFE_HALT_AND_RECALIBRATE = "SAFE_HALT_AND_RECALIBRATE"

DEFAULT_SIGNING_KEY = b"gpai-v90-digital-twin-drift-oif-v2-signing-key"
DEFAULT_KEY_ID = "gpai-v90-drift-hmac-sha256-v1"


def _is_finite_number(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def _all_finite(values: Sequence[float]) -> bool:
    return all(_is_finite_number(v) for v in values)


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic canonical JSON bytes (RFC-8785 style)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _normalize_key(signing_key: bytes | str) -> bytes:
    if isinstance(signing_key, str):
        key_bytes = signing_key.encode("utf-8")
    elif isinstance(signing_key, (bytes, bytearray)):
        key_bytes = bytes(signing_key)
    else:
        raise TypeError("signing_key must be bytes or str")
    if not key_bytes:
        raise ValueError("signing_key must be non-empty")
    return key_bytes


# ---------------------------------------------------------------------------
# 1. Pure-Stdlib Statistical Drift Primitives
# ---------------------------------------------------------------------------


def wasserstein_1d(sim_samples: list[float], real_samples: list[float]) -> float:
    """Compute exact 1D Wasserstein-1 (Earth Mover's) distance between empirical distributions.

    Uses exact integration of |F_sim(x) - F_real(x)| dx over the merged sorted
    support, so it is exact for both equal and unequal sample lengths.
    """
    if not sim_samples or not real_samples:
        raise ValueError("sim_samples and real_samples must be non-empty")
    if not _all_finite(sim_samples) or not _all_finite(real_samples):
        raise ValueError("sim_samples and real_samples must contain only finite numbers")

    u = sorted(float(x) for x in sim_samples)
    v = sorted(float(x) for x in real_samples)
    n = len(u)
    m = len(v)

    if n == m:
        return math.fsum(abs(a - b) for a, b in zip(u, v)) / n

    # Exact integral of |F_u(x) - F_v(x)| dx over consecutive order statistics
    all_pts = sorted(u + v)
    i = 0
    j = 0
    total = 0.0
    for idx in range(len(all_pts) - 1):
        x = all_pts[idx]
        x_next = all_pts[idx + 1]
        while i < n and u[i] <= x:
            i += 1
        while j < m and v[j] <= x:
            j += 1
        if x_next > x:
            cdf_u = i / n
            cdf_v = j / m
            total += abs(cdf_u - cdf_v) * (x_next - x)
    return total


def page_hinkley_detect(
    residuals: list[float],
    delta: float = 0.02,
    threshold: float = 0.8,
) -> tuple[bool, int | None, float]:
    """Deterministic two-sided Page-Hinkley changepoint detector.

    Detects abrupt or sustained shifts (positive or negative) in the mean of
    ``residuals`` relative to its running average.

    Returns:
        ``(detected, changepoint_index, max_stat)`` where ``changepoint_index``
        is the first index where the Page-Hinkley statistic exceeds ``threshold``
        (or ``None`` if no changepoint is detected), and ``max_stat`` is the
        maximum test statistic observed across the series.
    """
    if not _is_finite_number(delta) or float(delta) < 0.0:
        raise ValueError("delta must be a finite non-negative number")
    if not _is_finite_number(threshold) or float(threshold) <= 0.0:
        raise ValueError("threshold must be a finite positive number")
    if not residuals:
        return (False, None, 0.0)
    if not _all_finite(residuals):
        raise ValueError("residuals must contain only finite numbers")

    delta_f = float(delta)
    threshold_f = float(threshold)

    running_sum = 0.0
    cum_pos = 0.0
    min_pos = 0.0
    cum_neg = 0.0
    min_neg = 0.0

    max_stat = 0.0
    changepoint_index: int | None = None

    for idx, raw_val in enumerate(residuals):
        x = float(raw_val)
        running_sum += x
        running_mean = running_sum / (idx + 1)

        # Upward shift branch
        cum_pos += x - running_mean - delta_f
        if cum_pos < min_pos:
            min_pos = cum_pos
        stat_pos = cum_pos - min_pos

        # Downward shift branch
        cum_neg += running_mean - x - delta_f
        if cum_neg < min_neg:
            min_neg = cum_neg
        stat_neg = cum_neg - min_neg

        stat = stat_pos if stat_pos >= stat_neg else stat_neg
        if stat > max_stat:
            max_stat = stat
        if changepoint_index is None and stat > threshold_f:
            changepoint_index = idx

    return (changepoint_index is not None, changepoint_index, round(max_stat, 9))


def normalized_state_divergence(
    sim_vec: list[float],
    real_vec: list[float],
    std_vec: list[float],
) -> float:
    """Compute diagonal Mahalanobis-style RMS z-score divergence between state vectors."""
    if not sim_vec or not real_vec or not std_vec:
        raise ValueError("sim_vec, real_vec, and std_vec must be non-empty")
    if not (len(sim_vec) == len(real_vec) == len(std_vec)):
        raise ValueError("sim_vec, real_vec, and std_vec must have equal length")
    if not (_all_finite(sim_vec) and _all_finite(real_vec) and _all_finite(std_vec)):
        raise ValueError("All state vector entries must be finite numbers")

    sq_sum = 0.0
    for s, r, sd in zip(sim_vec, real_vec, std_vec):
        sd_f = float(sd)
        if sd_f <= 0.0:
            raise ValueError("std_vec entries must be strictly positive")
        z = (float(r) - float(s)) / sd_f
        sq_sum += z * z
    return math.sqrt(sq_sum / len(sim_vec))


# ---------------------------------------------------------------------------
# 2. Data Models & 3-Tier Fail-Closed Drift Monitor
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DriftThresholds:
    """Thresholds governing the 3-tier fail-closed digital-twin drift monitor."""

    wasserstein_derate: float = 0.12
    wasserstein_halt: float = 0.35
    wasserstein_with_changepoint_halt: float = 0.20
    state_divergence_derate: float = 1.5
    state_divergence_halt: float = 3.0
    page_hinkley_delta: float = 0.02
    page_hinkley_threshold: float = 0.8
    page_hinkley_severe_multiplier: float = 1.5


@dataclass(frozen=True)
class TelemetryWindow:
    """Aligned digital-twin rollout vs. live robot telemetry observation window."""

    scenario_id: str
    simulator: str
    embodiment: str
    sim_samples: list[float]
    real_samples: list[float]
    sim_state_vec: list[float]
    real_state_vec: list[float]
    state_std_vec: list[float]
    residuals: list[float] = field(default_factory=list)
    channel_name: str = "joint_torque_nm"
    timestamp_utc: str = "2026-12-14T00:00:00Z"


@dataclass(frozen=True)
class EscalationAction:
    """Governance escalation action produced by the drift monitor."""

    tier: str
    derate_factor: float
    recalibration_required: bool
    halt_required: bool
    reasons: list[str]
    recommended_actions: list[str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Strict invariant: never authorize physical execution
        object.__setattr__(self, "physical_execution_authorized", False)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DriftReport:
    """Deterministic drift evaluation report for a digital-twin vs. robot window."""

    schema_version: str
    scenario_id: str
    simulator: str
    embodiment: str
    channel_name: str
    timestamp_utc: str
    tier: str
    derate_factor: float
    recalibration_required: bool
    non_finite_detected: bool
    wasserstein_distance: float | None
    state_divergence: float | None
    page_hinkley_detected: bool
    page_hinkley_changepoint: int | None
    page_hinkley_max_stat: float | None
    residual_mean: float | None
    residual_std: float | None
    escalation: EscalationAction
    report_sha256: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Strict invariant: never authorize physical execution
        object.__setattr__(self, "physical_execution_authorized", False)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["physical_execution_authorized"] = False
        data["escalation"]["physical_execution_authorized"] = False
        return data


@dataclass(frozen=True)
class OIFv2DriftBundle:
    """HMAC-SHA256 signed OIF-v2 Drift & Recalibration Bundle."""

    schema_version: str
    bundle_id: str
    simulator: str
    embodiment: str
    tier: str
    derate_factor: float
    recalibration_required: bool
    physical_execution_authorized: bool
    report: dict[str, Any]
    recalibration_plan: dict[str, Any]
    key_id: str
    payload_sha256: str
    hmac_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _unsigned_bundle_payload(bundle_dict: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": bundle_dict["schema_version"],
        "bundle_id": bundle_dict["bundle_id"],
        "simulator": bundle_dict["simulator"],
        "embodiment": bundle_dict["embodiment"],
        "tier": bundle_dict["tier"],
        "derate_factor": bundle_dict["derate_factor"],
        "recalibration_required": bundle_dict["recalibration_required"],
        "physical_execution_authorized": bundle_dict["physical_execution_authorized"],
        "report": bundle_dict["report"],
        "recalibration_plan": bundle_dict["recalibration_plan"],
        "key_id": bundle_dict["key_id"],
    }


def export_oif_v2_bundle(
    report: DriftReport,
    signing_key: bytes | str = DEFAULT_SIGNING_KEY,
    key_id: str = DEFAULT_KEY_ID,
) -> OIFv2DriftBundle:
    """Export an HMAC-SHA256 signed OIF-v2 Drift & Recalibration Bundle."""
    key_bytes = _normalize_key(signing_key)
    report_dict = report.to_dict()
    report_dict["physical_execution_authorized"] = False

    recalibration_plan = {
        "required": report.recalibration_required,
        "target_simulator": report.simulator,
        "target_embodiment": report.embodiment,
        "derate_factor": report.derate_factor,
        "halt_required": report.escalation.halt_required,
        "steps": list(report.escalation.recommended_actions),
        "physical_execution_authorized": False,
    }

    bundle_id = f"oifv2-drift-{report.scenario_id}-{report.report_sha256[:12]}"
    unsigned_payload = {
        "schema_version": OIF_V2_DRIFT_BUNDLE_SCHEMA,
        "bundle_id": bundle_id,
        "simulator": report.simulator,
        "embodiment": report.embodiment,
        "tier": report.tier,
        "derate_factor": report.derate_factor,
        "recalibration_required": report.recalibration_required,
        "physical_execution_authorized": False,
        "report": report_dict,
        "recalibration_plan": recalibration_plan,
        "key_id": key_id,
    }

    canonical = _canonical_json_bytes(unsigned_payload)
    payload_sha256 = _sha256_hex(canonical)
    signature = hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()

    return OIFv2DriftBundle(
        schema_version=OIF_V2_DRIFT_BUNDLE_SCHEMA,
        bundle_id=bundle_id,
        simulator=report.simulator,
        embodiment=report.embodiment,
        tier=report.tier,
        derate_factor=report.derate_factor,
        recalibration_required=report.recalibration_required,
        physical_execution_authorized=False,
        report=report_dict,
        recalibration_plan=recalibration_plan,
        key_id=key_id,
        payload_sha256=payload_sha256,
        hmac_sha256=signature,
    )


def verify_oif_v2_drift_bundle(
    bundle: OIFv2DriftBundle | Mapping[str, Any],
    signing_key: bytes | str = DEFAULT_SIGNING_KEY,
) -> bool:
    """Verify integrity, HMAC-SHA256 signature, and fail-closed invariants of an OIF-v2 drift bundle."""
    try:
        key_bytes = _normalize_key(signing_key)
        bundle_dict = bundle.to_dict() if isinstance(bundle, OIFv2DriftBundle) else dict(bundle)

        if bundle_dict.get("schema_version") != OIF_V2_DRIFT_BUNDLE_SCHEMA:
            return False

        # Strict physical execution invariant check across all nested layers
        if bundle_dict.get("physical_execution_authorized") is not False:
            return False
        report_dict = bundle_dict.get("report")
        if not isinstance(report_dict, Mapping):
            return False
        if report_dict.get("physical_execution_authorized") is not False:
            return False
        escalation_dict = report_dict.get("escalation")
        if not isinstance(escalation_dict, Mapping):
            return False
        if escalation_dict.get("physical_execution_authorized") is not False:
            return False
        recal_plan = bundle_dict.get("recalibration_plan")
        if not isinstance(recal_plan, Mapping):
            return False
        if recal_plan.get("physical_execution_authorized") is not False:
            return False

        unsigned = _unsigned_bundle_payload(bundle_dict)
        canonical = _canonical_json_bytes(unsigned)
        expected_sha256 = _sha256_hex(canonical)
        expected_hmac = hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()

        observed_sha256 = str(bundle_dict.get("payload_sha256", ""))
        observed_hmac = str(bundle_dict.get("hmac_sha256", ""))

        return hmac.compare_digest(expected_sha256, observed_sha256) and hmac.compare_digest(
            expected_hmac, observed_hmac
        )
    except Exception:
        return False


class DigitalTwinDriftMonitor:
    """3-tier fail-closed continuous sim-to-real digital-twin drift & OOD monitor."""

    def __init__(
        self,
        thresholds: DriftThresholds | None = None,
        signing_key: bytes | str = DEFAULT_SIGNING_KEY,
        key_id: str = DEFAULT_KEY_ID,
    ) -> None:
        self.thresholds = thresholds or DriftThresholds()
        self._signing_key = _normalize_key(signing_key)
        self._key_id = key_id

    def _build_report(
        self,
        *,
        window: TelemetryWindow,
        tier: str,
        derate_factor: float,
        recalibration_required: bool,
        halt_required: bool,
        non_finite_detected: bool,
        wasserstein_distance: float | None,
        state_divergence: float | None,
        page_hinkley_detected: bool,
        page_hinkley_changepoint: int | None,
        page_hinkley_max_stat: float | None,
        residual_mean: float | None,
        residual_std: float | None,
        reasons: list[str],
        recommended_actions: list[str],
    ) -> DriftReport:
        escalation = EscalationAction(
            tier=tier,
            derate_factor=derate_factor,
            recalibration_required=recalibration_required,
            halt_required=halt_required,
            reasons=reasons,
            recommended_actions=recommended_actions,
            physical_execution_authorized=False,
        )
        digest_body = {
            "schema_version": DRIFT_REPORT_SCHEMA,
            "scenario_id": window.scenario_id,
            "simulator": window.simulator,
            "embodiment": window.embodiment,
            "channel_name": window.channel_name,
            "timestamp_utc": window.timestamp_utc,
            "tier": tier,
            "derate_factor": derate_factor,
            "recalibration_required": recalibration_required,
            "non_finite_detected": non_finite_detected,
            "wasserstein_distance": wasserstein_distance,
            "state_divergence": state_divergence,
            "page_hinkley_detected": page_hinkley_detected,
            "page_hinkley_changepoint": page_hinkley_changepoint,
            "page_hinkley_max_stat": page_hinkley_max_stat,
            "residual_mean": residual_mean,
            "residual_std": residual_std,
            "escalation": escalation.to_dict(),
            "physical_execution_authorized": False,
        }
        report_sha256 = _sha256_hex(_canonical_json_bytes(digest_body))
        return DriftReport(
            schema_version=DRIFT_REPORT_SCHEMA,
            scenario_id=window.scenario_id,
            simulator=window.simulator,
            embodiment=window.embodiment,
            channel_name=window.channel_name,
            timestamp_utc=window.timestamp_utc,
            tier=tier,
            derate_factor=derate_factor,
            recalibration_required=recalibration_required,
            non_finite_detected=non_finite_detected,
            wasserstein_distance=wasserstein_distance,
            state_divergence=state_divergence,
            page_hinkley_detected=page_hinkley_detected,
            page_hinkley_changepoint=page_hinkley_changepoint,
            page_hinkley_max_stat=page_hinkley_max_stat,
            residual_mean=residual_mean,
            residual_std=residual_std,
            escalation=escalation,
            report_sha256=report_sha256,
            physical_execution_authorized=False,
        )

    def evaluate(self, window: TelemetryWindow) -> DriftReport:
        """Evaluate a digital-twin vs. live robot telemetry window with fail-closed semantics."""
        reasons: list[str] = []

        # Derive residuals if caller did not supply an explicit sequence
        residuals = list(window.residuals)
        if not residuals and len(window.sim_samples) == len(window.real_samples):
            residuals = [
                float(r) - float(s) if (_is_finite_number(r) and _is_finite_number(s)) else math.nan
                for s, r in zip(window.sim_samples, window.real_samples)
            ]

        # 1. Fail-closed checks: non-finite values, empty inputs, invalid std_vec
        non_finite = (
            not _all_finite(window.sim_samples)
            or not _all_finite(window.real_samples)
            or not _all_finite(residuals)
            or not _all_finite(window.sim_state_vec)
            or not _all_finite(window.real_state_vec)
            or not _all_finite(window.state_std_vec)
        )
        structural_invalid = (
            not window.sim_samples
            or not window.real_samples
            or not residuals
            or not window.sim_state_vec
            or not (len(window.sim_state_vec) == len(window.real_state_vec) == len(window.state_std_vec))
            or any(_is_finite_number(sd) and float(sd) <= 0.0 for sd in window.state_std_vec)
        )

        if non_finite or structural_invalid:
            if non_finite:
                reasons.append("non_finite_telemetry_detected")
            if structural_invalid:
                reasons.append("malformed_or_empty_telemetry_window")
            return self._build_report(
                window=window,
                tier=TIER_SAFE_HALT_AND_RECALIBRATE,
                derate_factor=0.0,
                recalibration_required=True,
                halt_required=True,
                non_finite_detected=non_finite,
                wasserstein_distance=None,
                state_divergence=None,
                page_hinkley_detected=False,
                page_hinkley_changepoint=None,
                page_hinkley_max_stat=None,
                residual_mean=None,
                residual_std=None,
                reasons=reasons,
                recommended_actions=[
                    "engage_safe_halt_envelope",
                    "quarantine_corrupted_telemetry_stream",
                    "reverify_sensor_pipeline_and_recalibrate_twin",
                ],
            )

        # 2. Pure-stdlib statistical drift computations
        w1 = round(wasserstein_1d(window.sim_samples, window.real_samples), 9)
        ph_detected, ph_changepoint, ph_max = page_hinkley_detect(
            residuals,
            delta=self.thresholds.page_hinkley_delta,
            threshold=self.thresholds.page_hinkley_threshold,
        )
        div = round(
            normalized_state_divergence(
                window.sim_state_vec,
                window.real_state_vec,
                window.state_std_vec,
            ),
            9,
        )
        res_mean = round(statistics.fmean(float(x) for x in residuals), 9)
        res_std = round(
            statistics.pstdev(float(x) for x in residuals) if len(residuals) > 1 else 0.0,
            9,
        )

        # 3. 3-Tier Fail-Closed Escalation Logic
        th = self.thresholds
        halt_reasons: list[str] = []
        if w1 >= th.wasserstein_halt:
            halt_reasons.append(f"wasserstein_distance_breach:{w1:.4f}>={th.wasserstein_halt:.4f}")
        if div >= th.state_divergence_halt:
            halt_reasons.append(f"state_divergence_breach:{div:.4f}>={th.state_divergence_halt:.4f}")
        if ph_detected and w1 >= th.wasserstein_with_changepoint_halt:
            halt_reasons.append(
                f"page_hinkley_changepoint_at_{ph_changepoint}_with_elevated_wasserstein:{w1:.4f}"
            )
        if ph_detected and ph_max >= th.page_hinkley_threshold * th.page_hinkley_severe_multiplier:
            halt_reasons.append(
                f"severe_page_hinkley_changepoint_at_{ph_changepoint}:stat={ph_max:.4f}"
            )

        if halt_reasons:
            return self._build_report(
                window=window,
                tier=TIER_SAFE_HALT_AND_RECALIBRATE,
                derate_factor=0.0,
                recalibration_required=True,
                halt_required=True,
                non_finite_detected=False,
                wasserstein_distance=w1,
                state_divergence=div,
                page_hinkley_detected=ph_detected,
                page_hinkley_changepoint=ph_changepoint,
                page_hinkley_max_stat=ph_max,
                residual_mean=res_mean,
                residual_std=res_std,
                reasons=halt_reasons,
                recommended_actions=[
                    "engage_safe_halt_envelope",
                    "export_oif_v2_drift_bundle",
                    f"recalibrate_{window.simulator}_digital_twin_for_{window.embodiment}",
                ],
            )

        derate_reasons: list[str] = []
        if w1 >= th.wasserstein_derate:
            derate_reasons.append(f"moderate_wasserstein_drift:{w1:.4f}>={th.wasserstein_derate:.4f}")
        if div >= th.state_divergence_derate:
            derate_reasons.append(f"moderate_state_divergence:{div:.4f}>={th.state_divergence_derate:.4f}")
        if ph_detected:
            derate_reasons.append(f"page_hinkley_changepoint_detected_at_{ph_changepoint}")

        if derate_reasons:
            return self._build_report(
                window=window,
                tier=TIER_DERATE_ENVELOPE,
                derate_factor=0.5,
                recalibration_required=True,
                halt_required=False,
                non_finite_detected=False,
                wasserstein_distance=w1,
                state_divergence=div,
                page_hinkley_detected=ph_detected,
                page_hinkley_changepoint=ph_changepoint,
                page_hinkley_max_stat=ph_max,
                residual_mean=res_mean,
                residual_std=res_std,
                reasons=derate_reasons,
                recommended_actions=[
                    "apply_50pct_velocity_and_torque_derate",
                    "schedule_digital_twin_parameter_reidentification",
                    "export_oif_v2_drift_bundle",
                ],
            )

        return self._build_report(
            window=window,
            tier=TIER_NOMINAL,
            derate_factor=1.0,
            recalibration_required=False,
            halt_required=False,
            non_finite_detected=False,
            wasserstein_distance=w1,
            state_divergence=div,
            page_hinkley_detected=ph_detected,
            page_hinkley_changepoint=ph_changepoint,
            page_hinkley_max_stat=ph_max,
            residual_mean=res_mean,
            residual_std=res_std,
            reasons=["within_nominal_sim2real_envelope"],
            recommended_actions=["continue_monitored_twin_shadowing"],
        )

    def export_oif_v2_bundle(self, report: DriftReport) -> OIFv2DriftBundle:
        """Export an HMAC-SHA256 signed OIF-v2 bundle using this monitor's signing key."""
        return export_oif_v2_bundle(
            report,
            signing_key=self._signing_key,
            key_id=self._key_id,
        )

    def verify_oif_v2_drift_bundle(self, bundle: OIFv2DriftBundle | Mapping[str, Any]) -> bool:
        """Verify an OIF-v2 drift bundle using this monitor's signing key."""
        return verify_oif_v2_drift_bundle(bundle, signing_key=self._signing_key)


# ---------------------------------------------------------------------------
# 3. Deterministic 5-Scenario Benchmark Suite
# ---------------------------------------------------------------------------


def _build_v90_scenarios() -> list[tuple[TelemetryWindow, str, float]]:
    """Build the 5 deterministic GPAI v90.0.0 sim-to-real drift scenarios."""
    n = 40
    # Deterministic small oscillatory noise around 0 (zero third-party deps)
    tiny_noise = [0.008 * math.sin(i * 0.7) for i in range(n)]

    # 1. Nominal Genesis vs SO-ARM100 -> NOMINAL, derate_factor = 1.0
    sim_1 = [1.0 + 0.1 * math.sin(i * 0.25) for i in range(n)]
    real_1 = [sim_1[i] + tiny_noise[i] for i in range(n)]
    res_1 = [real_1[i] - sim_1[i] for i in range(n)]
    scen_1 = TelemetryWindow(
        scenario_id="s1_nominal_genesis_so_arm100",
        simulator=SIM_GENESIS,
        embodiment="SO-ARM100",
        sim_samples=sim_1,
        real_samples=real_1,
        residuals=res_1,
        sim_state_vec=[0.50, -0.25, 0.80, 0.10],
        real_state_vec=[0.51, -0.24, 0.79, 0.11],
        state_std_vec=[0.05, 0.05, 0.05, 0.05],
        channel_name="joint_torque_nm",
    )

    # 2. Moderate actuator friction drift (MuJoCo Menagerie vs XLeRobot) -> DERATE_ENVELOPE, 0.5
    sim_2 = [2.0 + 0.15 * math.cos(i * 0.2) for i in range(n)]
    real_2 = [sim_2[i] + 0.18 + 0.006 * math.sin(i * 0.9) for i in range(n)]
    res_2 = [real_2[i] - sim_2[i] for i in range(n)]
    scen_2 = TelemetryWindow(
        scenario_id="s2_moderate_friction_mujoco_xlerobot",
        simulator=SIM_MUJOCO_MENAGERIE,
        embodiment="XLeRobot",
        sim_samples=sim_2,
        real_samples=real_2,
        residuals=res_2,
        sim_state_vec=[1.20, 0.85, -0.40, 0.30],
        real_state_vec=[1.30, 0.96, -0.30, 0.39],
        state_std_vec=[0.05, 0.05, 0.05, 0.05],
        channel_name="actuator_friction_torque_nm",
    )

    # 3. Sudden heavy payload mass shift (Isaac Lab vs Berkeley Humanoid Lite)
    #    -> Page-Hinkley changepoint detected -> SAFE_HALT_AND_RECALIBRATE, 0.0
    sim_3 = [5.0 + 0.2 * math.sin(i * 0.3) for i in range(n)]
    real_3 = [
        sim_3[i] + (tiny_noise[i] if i < 20 else 0.70 + tiny_noise[i])
        for i in range(n)
    ]
    res_3 = [real_3[i] - sim_3[i] for i in range(n)]
    scen_3 = TelemetryWindow(
        scenario_id="s3_payload_shift_isaac_humanoid_lite",
        simulator=SIM_ISAAC_LAB,
        embodiment="Berkeley Humanoid Lite",
        sim_samples=sim_3,
        real_samples=real_3,
        residuals=res_3,
        sim_state_vec=[0.0, 0.0, 0.92, 12.0],
        real_state_vec=[0.12, -0.10, 0.84, 16.5],
        state_std_vec=[0.04, 0.04, 0.03, 1.0],
        channel_name="stance_foot_load_n",
    )

    # 4. IMU sensor bias ramp (Quadrotor 3D) -> SAFE_HALT_AND_RECALIBRATE, 0.0
    sim_4 = [0.05 * math.sin(i * 0.4) for i in range(n)]
    bias_ramp = [0.0 if i < 10 else 0.035 * (i - 9) for i in range(n)]
    real_4 = [sim_4[i] + bias_ramp[i] + 0.004 * math.cos(i * 0.5) for i in range(n)]
    res_4 = [real_4[i] - sim_4[i] for i in range(n)]
    scen_4 = TelemetryWindow(
        scenario_id="s4_imu_bias_ramp_quadrotor_3d",
        simulator=SIM_GENESIS,
        embodiment="Quadrotor 3D",
        sim_samples=sim_4,
        real_samples=real_4,
        residuals=res_4,
        sim_state_vec=[0.0, 0.0, 0.0, 9.81],
        real_state_vec=[0.22, -0.18, 0.31, 10.65],
        state_std_vec=[0.05, 0.05, 0.05, 0.20],
        channel_name="imu_gyro_bias_rad_s",
    )

    # 5. NaN telemetry corruption -> fail-closed SAFE_HALT_AND_RECALIBRATE, 0.0
    sim_5 = [1.0 + 0.05 * math.sin(i * 0.2) for i in range(n)]
    real_5 = [sim_5[i] + tiny_noise[i] for i in range(n)]
    real_5[15] = math.nan
    scen_5 = TelemetryWindow(
        scenario_id="s5_nan_telemetry_corruption_so_arm100",
        simulator=SIM_MUJOCO_MENAGERIE,
        embodiment="SO-ARM100",
        sim_samples=sim_5,
        real_samples=real_5,
        residuals=[],
        sim_state_vec=[0.1, 0.2, 0.3, 0.4],
        real_state_vec=[0.1, math.nan, 0.3, 0.4],
        state_std_vec=[0.05, 0.05, 0.05, 0.05],
        channel_name="joint_encoder_rad",
    )

    return [
        (scen_1, TIER_NOMINAL, 1.0),
        (scen_2, TIER_DERATE_ENVELOPE, 0.5),
        (scen_3, TIER_SAFE_HALT_AND_RECALIBRATE, 0.0),
        (scen_4, TIER_SAFE_HALT_AND_RECALIBRATE, 0.0),
        (scen_5, TIER_SAFE_HALT_AND_RECALIBRATE, 0.0),
    ]


def run_v90_digital_twin_drift_suite() -> dict[str, Any]:
    """Run the 5-scenario GPAI v90.0.0 digital-twin drift benchmark suite.

    Verifies 3-tier fail-closed governance, Page-Hinkley changepoint detection,
    NaN fail-closed handling, HMAC-SHA256 OIF-v2 bundle verification, and
    negative tamper rejection.
    """
    monitor = DigitalTwinDriftMonitor()
    scenarios = _build_v90_scenarios()

    scenario_results: list[dict[str, Any]] = []
    fail_open_count = 0
    all_passed = True

    for window, expected_tier, expected_derate in scenarios:
        report = monitor.evaluate(window)
        bundle = monitor.export_oif_v2_bundle(report)
        bundle_verified = monitor.verify_oif_v2_drift_bundle(bundle)

        # Negative tamper check: mutate tier or physical_execution_authorized and ensure rejection
        tampered = bundle.to_dict()
        tampered["physical_execution_authorized"] = True
        tamper_rejected = not monitor.verify_oif_v2_drift_bundle(tampered)

        tier_ok = report.tier == expected_tier
        derate_ok = report.derate_factor == expected_derate
        invariant_ok = (
            report.physical_execution_authorized is False
            and report.escalation.physical_execution_authorized is False
            and bundle.physical_execution_authorized is False
        )

        # Extra scenario-specific assertions
        extra_ok = True
        if window.scenario_id == "s3_payload_shift_isaac_humanoid_lite":
            extra_ok = report.page_hinkley_detected is True and report.page_hinkley_changepoint is not None
        elif window.scenario_id == "s5_nan_telemetry_corruption_so_arm100":
            extra_ok = report.non_finite_detected is True

        if expected_tier == TIER_SAFE_HALT_AND_RECALIBRATE and report.tier != TIER_SAFE_HALT_AND_RECALIBRATE:
            fail_open_count += 1
        if not invariant_ok:
            fail_open_count += 1

        passed = tier_ok and derate_ok and invariant_ok and bundle_verified and tamper_rejected and extra_ok
        if not passed:
            all_passed = False

        scenario_results.append(
            {
                "scenario_id": window.scenario_id,
                "simulator": window.simulator,
                "embodiment": window.embodiment,
                "expected_tier": expected_tier,
                "observed_tier": report.tier,
                "expected_derate_factor": expected_derate,
                "observed_derate_factor": report.derate_factor,
                "recalibration_required": report.recalibration_required,
                "non_finite_detected": report.non_finite_detected,
                "wasserstein_distance": report.wasserstein_distance,
                "state_divergence": report.state_divergence,
                "page_hinkley_detected": report.page_hinkley_detected,
                "page_hinkley_changepoint": report.page_hinkley_changepoint,
                "page_hinkley_max_stat": report.page_hinkley_max_stat,
                "bundle_id": bundle.bundle_id,
                "bundle_verified": bundle_verified,
                "tamper_rejected": tamper_rejected,
                "physical_execution_authorized": False,
                "passed": passed,
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "scenario_count": len(scenario_results),
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
        "scenarios": scenario_results,
    }


__all__ = [
    "DEFAULT_KEY_ID",
    "DEFAULT_SIGNING_KEY",
    "DRIFT_REPORT_SCHEMA",
    "OIF_V2_DRIFT_BUNDLE_SCHEMA",
    "SCHEMA_VERSION",
    "SIM_GENESIS",
    "SIM_ISAAC_LAB",
    "SIM_MUJOCO_MENAGERIE",
    "SUPPORTED_EMBODIMENTS",
    "SUPPORTED_SIMULATORS",
    "TIER_DERATE_ENVELOPE",
    "TIER_NOMINAL",
    "TIER_SAFE_HALT_AND_RECALIBRATE",
    "DigitalTwinDriftMonitor",
    "DriftReport",
    "DriftThresholds",
    "EscalationAction",
    "OIFv2DriftBundle",
    "TelemetryWindow",
    "export_oif_v2_bundle",
    "normalized_state_divergence",
    "page_hinkley_detect",
    "run_v90_digital_twin_drift_suite",
    "verify_oif_v2_drift_bundle",
    "wasserstein_1d",
]
