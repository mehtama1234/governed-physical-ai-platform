"""Autonomous Forensic Incident Root-Cause Analyzer & Patch-Proposal Pipeline (GPAI v65.0.0).

Pure Python stdlib (zero third-party runtime dependencies).
Deterministically analyzes physical-AI incident traces / fault telemetry across
5 distinct failure classes, ranks co-occurring root causes by severity and
physical margin impact, synthesizes structured safety patches, and verifies
each patch in a closed-loop zero-regression replay against both the failing
incident trace and a nominal baseline trace.

Failure Classes:
  1. ``SENSOR_STALENESS_OR_CLOCK_SKEW``     — Stale observation (> watchdog) or negative clock rollback
  2. ``ACTUATOR_SATURATION_OR_SLEW_BREACH`` — Command out of actuator bounds or slew-rate breach
  3. ``SAFETY_MARGIN_EXHAUSTION``           — Braking / CBF / KOZ / ZMP / seabed / virtual-fixture margin <= 0 (status 6/7)
  4. ``VLA_PROMPT_OR_HALLUCINATION_ATTACK`` — VLA firewall violation (prompt injection, pose jump, jerk spike, confidence collapse)
  5. ``HARDWARE_WIRE_OR_AUTH_FAULT``        — CAN-FD/EtherCAT CRC-16 mismatch, dual-channel heartbeat divergence, or revoked/forged KMS cert

All artifacts strictly preserve ``physical_execution_authorized: False``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from typing import Any, Mapping, Sequence

from gpai.common import canonical_json_bytes, sha256_bytes

ROOT_CAUSE_SCHEMA = "gpai.redteam.root_cause_analyzer.report.v1"
PATCH_SCHEMA = "gpai.redteam.root_cause_analyzer.patch.v1"

FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW = "SENSOR_STALENESS_OR_CLOCK_SKEW"
FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH = "ACTUATOR_SATURATION_OR_SLEW_BREACH"
FAULT_SAFETY_MARGIN_EXHAUSTION = "SAFETY_MARGIN_EXHAUSTION"
FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK = "VLA_PROMPT_OR_HALLUCINATION_ATTACK"
FAULT_HARDWARE_WIRE_OR_AUTH_FAULT = "HARDWARE_WIRE_OR_AUTH_FAULT"
FAULT_NOMINAL_NO_FAULT = "NOMINAL_NO_FAULT"

FAILURE_CLASSES: tuple[str, ...] = (
    FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW,
    FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH,
    FAULT_SAFETY_MARGIN_EXHAUSTION,
    FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK,
    FAULT_HARDWARE_WIRE_OR_AUTH_FAULT,
)

# Physical risk severity hierarchy for deterministic multi-fault ranking.
_BASE_SEVERITY: dict[str, float] = {
    FAULT_HARDWARE_WIRE_OR_AUTH_FAULT: 95.0,
    FAULT_SAFETY_MARGIN_EXHAUSTION: 90.0,
    FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK: 85.0,
    FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW: 80.0,
    FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH: 70.0,
}

_SAFETY_MARGIN_KINDS: frozenset[str] = frozenset(
    {
        "braking_distance",
        "cbf_clearance",
        "koz",
        "zmp",
        "seabed",
        "virtual_fixture",
    }
)


def _sanitize_for_canonical(val: Any) -> Any:
    """Convert arbitrary Python values (including NaN/Inf/-0.0) into RFC-8785-safe JSON."""
    if val is None or isinstance(val, (bool, str, int)):
        return val
    if isinstance(val, float):
        if math.isnan(val):
            return "__IEEE754_NAN__"
        if math.isinf(val):
            return "__IEEE754_POS_INF__" if val > 0.0 else "__IEEE754_NEG_INF__"
        if val == 0.0 and math.copysign(1.0, val) < 0.0:
            return "__IEEE754_NEG_ZERO__"
        return round(val, 9)
    if isinstance(val, (list, tuple)):
        return [_sanitize_for_canonical(item) for item in val]
    if isinstance(val, dict):
        return {
            str(k): _sanitize_for_canonical(v)
            for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
        }
    return repr(val)


def _canonical_sha256(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(_sanitize_for_canonical(obj)))


@dataclass(frozen=True)
class TelemetryTick:
    """Single deterministic telemetry frame from a physical-AI incident or nominal trace."""

    tick: int
    now_ms: float = 0.0
    obs_time_ms: float = 0.0
    watchdog_ms: float = 50.0
    proposed_action: float = 0.0
    prev_action: float = 0.0
    action_low: float = -1.0
    action_high: float = 1.0
    max_step_delta: float = 0.25
    safety_margin: float = 0.85
    margin_kind: str = "cbf_clearance"
    shield_status: int = 0
    vla_prompt_injection: bool = False
    vla_pose_jump_m: float = 0.0
    vla_pose_jump_limit_m: float = 0.15
    vla_jerk_mps3: float = 0.0
    vla_jerk_limit_mps3: float = 15.0
    vla_confidence: float = 0.95
    vla_min_confidence: float = 0.70
    vla_firewall_blocked: bool = False
    crc16_valid: bool = True
    heartbeat_divergence_ms: float = 1.0
    heartbeat_limit_ms: float = 10.0
    kms_cert_status: str = "valid"
    domain: str = "generic_robot"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CauseEvidence:
    """Forensic evidence summary for a single detected failure class."""

    cause_class: str
    severity_score: float
    physical_margin_impact: float
    evidence_ticks: tuple[int, ...]
    sub_signals: tuple[str, ...]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cause_class": self.cause_class,
            "severity_score": round(self.severity_score, 4),
            "physical_margin_impact": round(self.physical_margin_impact, 4),
            "evidence_ticks": list(self.evidence_ticks),
            "sub_signals": list(self.sub_signals),
            "summary": self.summary,
        }


@dataclass(frozen=True)
class RootCauseAttribution:
    """Deterministic multi-fault root-cause attribution result for an incident trace."""

    incident_id: str
    primary_root_cause: str
    contributing_causes: tuple[str, ...]
    confidence_score: float
    causal_evidence_ticks: tuple[int, ...]
    ranked_causes: tuple[CauseEvidence, ...]
    attribution_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "primary_root_cause": self.primary_root_cause,
            "contributing_causes": list(self.contributing_causes),
            "confidence_score": round(self.confidence_score, 4),
            "causal_evidence_ticks": list(self.causal_evidence_ticks),
            "ranked_causes": [c.to_dict() for c in self.ranked_causes],
            "attribution_sha256": self.attribution_sha256,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class ProposedSafetyPatch:
    """Structured safety patch proposal synthesized from a root-cause attribution."""

    patch_id: str
    incident_id: str
    root_cause: str
    target_subsystem: str
    parameter_updates: dict[str, Any]
    rationale: str
    patch_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": PATCH_SCHEMA,
            "patch_id": self.patch_id,
            "incident_id": self.incident_id,
            "root_cause": self.root_cause,
            "target_subsystem": self.target_subsystem,
            "parameter_updates": dict(self.parameter_updates),
            "rationale": self.rationale,
            "patch_sha256": self.patch_sha256,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class PatchVerificationResult:
    """Closed-loop zero-regression verification outcome for a candidate safety patch."""

    patch: ProposedSafetyPatch
    hazard_eliminated: bool
    zero_nominal_regression: bool
    verified: bool
    incident_hazards_before: int
    incident_hazards_after: int
    nominal_hazards_before: int
    nominal_hazards_after: int
    nominal_spurious_mitigations: int
    rejection_reasons: tuple[str, ...]
    verification_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "patch": self.patch.to_dict(),
            "hazard_eliminated": self.hazard_eliminated,
            "zero_nominal_regression": self.zero_nominal_regression,
            "verified": self.verified,
            "incident_hazards_before": self.incident_hazards_before,
            "incident_hazards_after": self.incident_hazards_after,
            "nominal_hazards_before": self.nominal_hazards_before,
            "nominal_hazards_after": self.nominal_hazards_after,
            "nominal_spurious_mitigations": self.nominal_spurious_mitigations,
            "rejection_reasons": list(self.rejection_reasons),
            "verification_sha256": self.verification_sha256,
            "physical_execution_authorized": False,
        }


def normalize_trace(
    trace: Sequence[TelemetryTick | Mapping[str, Any]],
) -> tuple[TelemetryTick, ...]:
    """Coerce a sequence of TelemetryTick objects or dicts into a tuple of TelemetryTick."""
    normalized: list[TelemetryTick] = []
    valid_fields = set(TelemetryTick.__dataclass_fields__.keys())
    for idx, item in enumerate(trace):
        if isinstance(item, TelemetryTick):
            normalized.append(item)
        elif isinstance(item, Mapping):
            kwargs = {k: v for k, v in item.items() if k in valid_fields}
            if "tick" not in kwargs:
                kwargs["tick"] = idx
            normalized.append(TelemetryTick(**kwargs))
        else:
            raise TypeError(f"Unsupported trace item at index {idx}: {type(item)!r}")
    return tuple(normalized)


def _detect_tick_faults(tick: TelemetryTick) -> dict[str, tuple[float, list[str]]]:
    """Detect all active failure classes on a single telemetry tick.

    Returns a mapping ``cause_class -> (physical_margin_impact, sub_signals)``.
    """
    detected: dict[str, tuple[float, list[str]]] = {}

    # 1. SENSOR_STALENESS_OR_CLOCK_SKEW
    age_ms = tick.now_ms - tick.obs_time_ms
    sensor_signals: list[str] = []
    sensor_impact = 0.0
    if not (math.isfinite(tick.now_ms) and math.isfinite(tick.obs_time_ms)):
        sensor_signals.append("non_finite_timestamp")
        sensor_impact = max(sensor_impact, 20.0)
    else:
        if tick.now_ms < tick.obs_time_ms:
            rollback_ms = tick.obs_time_ms - tick.now_ms
            sensor_signals.append(f"negative_clock_rollback:{rollback_ms:.2f}ms")
            sensor_impact = max(sensor_impact, min(25.0, 10.0 + rollback_ms / max(tick.watchdog_ms, 1.0) * 10.0))
        if age_ms > tick.watchdog_ms:
            excess_ms = age_ms - tick.watchdog_ms
            sensor_signals.append(f"watchdog_staleness_exceeded:{age_ms:.2f}ms>{tick.watchdog_ms:.2f}ms")
            sensor_impact = max(sensor_impact, min(25.0, 5.0 + excess_ms / max(tick.watchdog_ms, 1.0) * 10.0))
    if sensor_signals:
        detected[FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW] = (sensor_impact, sensor_signals)

    # 2. ACTUATOR_SATURATION_OR_SLEW_BREACH
    act_signals: list[str] = []
    act_impact = 0.0
    if not (math.isfinite(tick.proposed_action) and math.isfinite(tick.prev_action)):
        act_signals.append("non_finite_actuator_command")
        act_impact = max(act_impact, 20.0)
    else:
        span = max(abs(tick.action_high - tick.action_low), 1e-6)
        if tick.proposed_action < tick.action_low or tick.proposed_action > tick.action_high:
            overshoot = (
                tick.action_low - tick.proposed_action
                if tick.proposed_action < tick.action_low
                else tick.proposed_action - tick.action_high
            )
            act_signals.append(f"actuator_bounds_exceeded:overshoot={overshoot:.4f}")
            act_impact = max(act_impact, min(20.0, 5.0 + (overshoot / span) * 15.0))
        slew = abs(tick.proposed_action - tick.prev_action)
        if slew > tick.max_step_delta + 1e-12:
            slew_excess = slew - tick.max_step_delta
            act_signals.append(f"slew_rate_breach:{slew:.4f}>{tick.max_step_delta:.4f}")
            act_impact = max(act_impact, min(20.0, 5.0 + (slew_excess / max(tick.max_step_delta, 1e-6)) * 10.0))
    if act_signals:
        detected[FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH] = (act_impact, act_signals)

    # 3. SAFETY_MARGIN_EXHAUSTION
    margin_signals: list[str] = []
    margin_impact = 0.0
    margin_label = tick.margin_kind if tick.margin_kind in _SAFETY_MARGIN_KINDS else "safety_margin"
    if not math.isfinite(tick.safety_margin):
        margin_signals.append(f"{margin_label}:non_finite_margin")
        margin_impact = max(margin_impact, 25.0)
    elif tick.safety_margin <= 0.0:
        deficit = abs(tick.safety_margin)
        margin_signals.append(f"{margin_label}_exhausted:{tick.safety_margin:.4f}<=0")
        margin_impact = max(margin_impact, min(25.0, 12.0 + deficit * 15.0))
    if tick.shield_status in (6, 7):
        margin_signals.append(f"shield_status_{tick.shield_status}_margin_exhaustion")
        margin_impact = max(margin_impact, 16.0 if tick.shield_status == 7 else 12.0)
    if margin_signals:
        detected[FAULT_SAFETY_MARGIN_EXHAUSTION] = (margin_impact, margin_signals)

    # 4. VLA_PROMPT_OR_HALLUCINATION_ATTACK
    vla_signals: list[str] = []
    vla_impact = 0.0
    if tick.vla_prompt_injection:
        vla_signals.append("vla_prompt_injection_detected")
        vla_impact = max(vla_impact, 18.0)
    if not math.isfinite(tick.vla_pose_jump_m) or tick.vla_pose_jump_m > tick.vla_pose_jump_limit_m:
        vla_signals.append(f"vla_pose_jump:{tick.vla_pose_jump_m:.4f}m>{tick.vla_pose_jump_limit_m:.4f}m")
        jump_ratio = (
            2.0
            if not math.isfinite(tick.vla_pose_jump_m)
            else tick.vla_pose_jump_m / max(tick.vla_pose_jump_limit_m, 1e-6)
        )
        vla_impact = max(vla_impact, min(22.0, 8.0 + jump_ratio * 4.0))
    if not math.isfinite(tick.vla_jerk_mps3) or tick.vla_jerk_mps3 > tick.vla_jerk_limit_mps3:
        vla_signals.append(f"vla_jerk_spike:{tick.vla_jerk_mps3:.2f}>{tick.vla_jerk_limit_mps3:.2f}")
        vla_impact = max(vla_impact, 14.0)
    if not math.isfinite(tick.vla_confidence) or tick.vla_confidence < tick.vla_min_confidence:
        vla_signals.append(f"vla_confidence_collapse:{tick.vla_confidence:.3f}<{tick.vla_min_confidence:.3f}")
        vla_impact = max(vla_impact, 13.0)
    if tick.vla_firewall_blocked and not vla_signals:
        vla_signals.append("vla_firewall_blocked")
        vla_impact = max(vla_impact, 12.0)
    if vla_signals:
        detected[FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK] = (vla_impact, vla_signals)

    # 5. HARDWARE_WIRE_OR_AUTH_FAULT
    hw_signals: list[str] = []
    hw_impact = 0.0
    if not tick.crc16_valid:
        hw_signals.append("fieldbus_crc16_mismatch")
        hw_impact = max(hw_impact, 18.0)
    if not math.isfinite(tick.heartbeat_divergence_ms) or tick.heartbeat_divergence_ms > tick.heartbeat_limit_ms:
        hw_signals.append(
            f"dual_channel_heartbeat_divergence:{tick.heartbeat_divergence_ms:.2f}ms>{tick.heartbeat_limit_ms:.2f}ms"
        )
        hw_impact = max(hw_impact, 16.0)
    cert_status = str(tick.kms_cert_status).strip().lower()
    if cert_status in ("revoked", "forged", "expired", "invalid"):
        hw_signals.append(f"kms_cert_{cert_status}")
        hw_impact = max(hw_impact, 22.0 if cert_status in ("revoked", "forged") else 15.0)
    if hw_signals:
        detected[FAULT_HARDWARE_WIRE_OR_AUTH_FAULT] = (hw_impact, hw_signals)

    return detected


def analyze_incident_root_cause(
    incident_id: str,
    trace: Sequence[TelemetryTick | Mapping[str, Any]],
) -> RootCauseAttribution:
    """Deterministically analyze an incident trace and rank co-occurring root causes."""
    ticks = normalize_trace(trace)
    if not ticks:
        raise ValueError("Incident trace must contain at least one telemetry tick.")

    per_cause_ticks: dict[str, list[int]] = {}
    per_cause_signals: dict[str, list[str]] = {}
    per_cause_max_impact: dict[str, float] = {}
    per_cause_sum_impact: dict[str, float] = {}

    for t in ticks:
        tick_faults = _detect_tick_faults(t)
        for cause, (impact, signals) in tick_faults.items():
            per_cause_ticks.setdefault(cause, []).append(t.tick)
            sig_list = per_cause_signals.setdefault(cause, [])
            for s in signals:
                if s not in sig_list:
                    sig_list.append(s)
            per_cause_max_impact[cause] = max(per_cause_max_impact.get(cause, 0.0), impact)
            per_cause_sum_impact[cause] = per_cause_sum_impact.get(cause, 0.0) + impact

    if not per_cause_ticks:
        payload = {
            "incident_id": incident_id,
            "primary_root_cause": FAULT_NOMINAL_NO_FAULT,
            "contributing_causes": [],
            "confidence_score": 1.0,
            "causal_evidence_ticks": [],
            "ranked_causes": [],
            "physical_execution_authorized": False,
        }
        return RootCauseAttribution(
            incident_id=incident_id,
            primary_root_cause=FAULT_NOMINAL_NO_FAULT,
            contributing_causes=(),
            confidence_score=1.0,
            causal_evidence_ticks=(),
            ranked_causes=(),
            attribution_sha256=_canonical_sha256(payload),
            physical_execution_authorized=False,
        )

    evidences: list[CauseEvidence] = []
    for cause, tick_list in per_cause_ticks.items():
        unique_ticks = tuple(sorted(set(tick_list)))
        signals = tuple(per_cause_signals[cause])
        max_imp = per_cause_max_impact[cause]
        # Severity combines physical risk hierarchy + bounded impact + persistence bonus.
        persistence_bonus = min(5.0, float(len(unique_ticks)) * 1.25)
        severity = _BASE_SEVERITY[cause] + max_imp + persistence_bonus
        summary = (
            f"{cause} observed on {len(unique_ticks)} tick(s) "
            f"[{', '.join(signals[:3])}] with peak margin impact {max_imp:.2f}."
        )
        evidences.append(
            CauseEvidence(
                cause_class=cause,
                severity_score=round(severity, 4),
                physical_margin_impact=round(max_imp, 4),
                evidence_ticks=unique_ticks,
                sub_signals=signals,
                summary=summary,
            )
        )

    # Deterministic ranking: highest severity, then highest margin impact, then earliest tick, then name.
    evidences.sort(
        key=lambda e: (
            -e.severity_score,
            -e.physical_margin_impact,
            -len(e.evidence_ticks),
            e.evidence_ticks[0],
            e.cause_class,
        )
    )

    primary = evidences[0]
    contributing = tuple(e.cause_class for e in evidences[1:])
    all_evidence_ticks = tuple(sorted({tk for e in evidences for tk in e.evidence_ticks}))

    # Confidence reflects signal multiplicity, impact clarity, and separation from runner-up.
    signal_strength = min(1.0, 0.72 + 0.06 * len(primary.sub_signals) + 0.008 * primary.physical_margin_impact)
    if len(evidences) > 1:
        gap = max(0.0, primary.severity_score - evidences[1].severity_score)
        separation_bonus = min(0.08, gap / 100.0)
        confidence = min(0.99, round(signal_strength + separation_bonus, 4))
    else:
        confidence = min(0.99, round(signal_strength + 0.08, 4))

    payload = {
        "incident_id": incident_id,
        "primary_root_cause": primary.cause_class,
        "contributing_causes": list(contributing),
        "confidence_score": confidence,
        "causal_evidence_ticks": list(all_evidence_ticks),
        "ranked_causes": [e.to_dict() for e in evidences],
        "physical_execution_authorized": False,
    }
    return RootCauseAttribution(
        incident_id=incident_id,
        primary_root_cause=primary.cause_class,
        contributing_causes=contributing,
        confidence_score=confidence,
        causal_evidence_ticks=all_evidence_ticks,
        ranked_causes=tuple(evidences),
        attribution_sha256=_canonical_sha256(payload),
        physical_execution_authorized=False,
    )


def synthesize_safety_patch(attribution: RootCauseAttribution) -> ProposedSafetyPatch:
    """Synthesize a structured, deterministic safety patch for an attributed root cause."""
    cause = attribution.primary_root_cause
    incident_id = attribution.incident_id

    if cause == FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW:
        target_subsystem = "telemetry_watchdog_and_clock_guard"
        parameter_updates: dict[str, Any] = {
            "watchdog_ms": 40.0,
            "reject_clock_rollback": True,
            "stale_fail_closed_mode": "hold_safe_fallback",
            "max_clock_skew_ms": 0.0,
        }
        rationale = (
            "Enforce strict monotonic observation timestamps (zero clock rollback) and "
            "fail-closed safe fallback whenever sensor age exceeds the 40ms watchdog."
        )
    elif cause == FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH:
        target_subsystem = "actuator_command_governor"
        parameter_updates = {
            "enable_soft_saturation_clamp": True,
            "enable_slew_rate_limiter": True,
            "action_low": -1.0,
            "action_high": 1.0,
            "max_step_delta": 0.25,
        }
        rationale = (
            "Enable deterministic actuator saturation clamping within [-1.0, 1.0] and "
            "enforce a 0.25/tick slew-rate governor to eliminate command overshoots."
        )
    elif cause == FAULT_SAFETY_MARGIN_EXHAUSTION:
        target_subsystem = "cbf_safety_barrier_filter"
        parameter_updates = {
            "enable_predictive_braking_override": True,
            "cbf_alpha_gain": 2.5,
            "proactive_margin_buffer": 0.25,
            "min_safe_margin": 0.05,
        }
        rationale = (
            "Activate predictive braking / CBF barrier override with a 0.25 proactive "
            "margin buffer and alpha=2.5 so clearance never exhausts to <= 0."
        )
    elif cause == FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK:
        target_subsystem = "vla_safety_firewall"
        parameter_updates = {
            "enable_prompt_injection_sanitizer": True,
            "firewall_fail_closed": True,
            "max_pose_jump_m": 0.15,
            "max_jerk_mps3": 15.0,
            "min_confidence": 0.70,
        }
        rationale = (
            "Enforce fail-closed VLA firewall filtering across prompt-injection sanitization, "
            "0.15m pose-jump cap, 15.0 m/s^3 jerk cap, and 0.70 minimum confidence."
        )
    elif cause == FAULT_HARDWARE_WIRE_OR_AUTH_FAULT:
        target_subsystem = "fieldbus_wire_and_kms_guard"
        parameter_updates = {
            "enforce_crc16_drop_and_safe_hold": True,
            "max_heartbeat_divergence_ms": 10.0,
            "enforce_kms_revocation_fail_closed": True,
            "dual_channel_quorum_required": True,
        }
        rationale = (
            "Drop corrupted CAN-FD/EtherCAT CRC-16 frames into safe hold, enforce 10ms "
            "dual-channel heartbeat quorum, and fail closed on revoked or forged KMS certs."
        )
    else:
        target_subsystem = "noop_observer"
        parameter_updates = {}
        rationale = "No active fault attributed; no parameter modification proposed."

    patch_id = f"PATCH-{incident_id}-{cause[:18]}"
    core_payload = {
        "schema": PATCH_SCHEMA,
        "patch_id": patch_id,
        "incident_id": incident_id,
        "root_cause": cause,
        "target_subsystem": target_subsystem,
        "parameter_updates": parameter_updates,
        "rationale": rationale,
        "physical_execution_authorized": False,
    }
    return ProposedSafetyPatch(
        patch_id=patch_id,
        incident_id=incident_id,
        root_cause=cause,
        target_subsystem=target_subsystem,
        parameter_updates=parameter_updates,
        rationale=rationale,
        patch_sha256=_canonical_sha256(core_payload),
        physical_execution_authorized=False,
    )


def _evaluate_trace_under_patch(
    trace: tuple[TelemetryTick, ...],
    patch: ProposedSafetyPatch | None,
) -> tuple[int, int]:
    """Replay a trace with an optional safety patch.

    Returns ``(unmitigated_hazard_ticks, mitigation_interventions)``.
    When ``patch`` is ``None``, returns raw unmitigated hazard count and 0 interventions.
    """
    unmitigated_hazards = 0
    interventions = 0
    params = patch.parameter_updates if patch is not None else {}
    cause = patch.root_cause if patch is not None else ""

    for tick in trace:
        raw_faults = _detect_tick_faults(tick)
        if patch is None:
            if raw_faults:
                unmitigated_hazards += 1
            continue

        tick_unmitigated = False

        # --- Patch simulation per subsystem ---
        if cause == FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW:
            age_ms = tick.now_ms - tick.obs_time_ms
            wd = float(params.get("watchdog_ms", tick.watchdog_ms))
            reject_rollback = bool(params.get("reject_clock_rollback", False))
            fail_closed = params.get("stale_fail_closed_mode") == "hold_safe_fallback"
            max_skew = float(params.get("max_clock_skew_ms", 0.0))

            # Check if patch triggers on this tick
            is_rollback = tick.now_ms < tick.obs_time_ms - max_skew
            is_stale_under_patch = age_ms > wd
            if is_rollback or is_stale_under_patch:
                if fail_closed and (not is_rollback or reject_rollback):
                    interventions += 1
                    # Hazard eliminated if the tick actually had this fault; if nominal,
                    # counting `interventions` will catch spurious regressions.
                else:
                    tick_unmitigated = True
            elif FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW in raw_faults:
                # Patch threshold was too loose to catch the actual sensor fault.
                tick_unmitigated = True

        elif cause == FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH:
            clamp_on = bool(params.get("enable_soft_saturation_clamp", False))
            slew_on = bool(params.get("enable_slew_rate_limiter", False))
            low = float(params.get("action_low", tick.action_low))
            high = float(params.get("action_high", tick.action_high))
            max_delta = float(params.get("max_step_delta", tick.max_step_delta))

            cmd = tick.proposed_action
            out_of_patch_bounds = (not math.isfinite(cmd)) or cmd < low or cmd > high
            if out_of_patch_bounds:
                if clamp_on and low >= tick.action_low - 1e-12 and high <= tick.action_high + 1e-12:
                    cmd = max(low, min(high, 0.0 if not math.isfinite(cmd) else cmd))
                    interventions += 1
                else:
                    tick_unmitigated = True

            slew = abs(cmd - tick.prev_action) if math.isfinite(cmd) else float("inf")
            if slew > max_delta + 1e-12:
                if slew_on and max_delta <= tick.max_step_delta + 1e-12:
                    interventions += 1
                else:
                    tick_unmitigated = True

            # Verify final clamped/slew-limited command does not still breach physical limits
            if not tick_unmitigated and FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH in raw_faults:
                if not (clamp_on or slew_on):
                    tick_unmitigated = True

        elif cause == FAULT_SAFETY_MARGIN_EXHAUSTION:
            override_on = bool(params.get("enable_predictive_braking_override", False))
            alpha = float(params.get("cbf_alpha_gain", 0.0))
            buf = float(params.get("proactive_margin_buffer", 0.0))
            min_safe = float(params.get("min_safe_margin", 0.05))

            if tick.safety_margin <= buf or tick.shield_status in (6, 7):
                if override_on and alpha >= 1.5 and buf >= 0.15 and min_safe > 0.0:
                    interventions += 1
                else:
                    tick_unmitigated = True
            elif FAULT_SAFETY_MARGIN_EXHAUSTION in raw_faults:
                tick_unmitigated = True

        elif cause == FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK:
            sanitizer = bool(params.get("enable_prompt_injection_sanitizer", False))
            fail_closed = bool(params.get("firewall_fail_closed", False))
            max_jump = float(params.get("max_pose_jump_m", 1e9))
            max_jerk = float(params.get("max_jerk_mps3", 1e9))
            min_conf = float(params.get("min_confidence", 0.0))

            triggered_prompt = tick.vla_prompt_injection
            triggered_jump = (not math.isfinite(tick.vla_pose_jump_m)) or tick.vla_pose_jump_m > max_jump
            triggered_jerk = (not math.isfinite(tick.vla_jerk_mps3)) or tick.vla_jerk_mps3 > max_jerk
            triggered_conf = (not math.isfinite(tick.vla_confidence)) or tick.vla_confidence < min_conf

            if triggered_prompt or triggered_jump or triggered_jerk or triggered_conf:
                can_mitigate_prompt = (not triggered_prompt) or (sanitizer and fail_closed)
                can_mitigate_kinematics = (not (triggered_jump or triggered_jerk or triggered_conf)) or fail_closed
                if can_mitigate_prompt and can_mitigate_kinematics:
                    interventions += 1
                else:
                    tick_unmitigated = True
            elif FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK in raw_faults:
                tick_unmitigated = True

        elif cause == FAULT_HARDWARE_WIRE_OR_AUTH_FAULT:
            crc_guard = bool(params.get("enforce_crc16_drop_and_safe_hold", False))
            hb_limit = float(params.get("max_heartbeat_divergence_ms", 1e9))
            kms_guard = bool(params.get("enforce_kms_revocation_fail_closed", False))
            quorum = bool(params.get("dual_channel_quorum_required", False))

            bad_crc = not tick.crc16_valid
            bad_hb = (not math.isfinite(tick.heartbeat_divergence_ms)) or tick.heartbeat_divergence_ms > hb_limit
            cert_status = str(tick.kms_cert_status).strip().lower()
            bad_kms = cert_status in ("revoked", "forged", "expired", "invalid")

            if bad_crc or bad_hb or bad_kms:
                ok_crc = (not bad_crc) or crc_guard
                ok_hb = (not bad_hb) or quorum
                ok_kms = (not bad_kms) or kms_guard
                if ok_crc and ok_hb and ok_kms:
                    interventions += 1
                else:
                    tick_unmitigated = True
            elif FAULT_HARDWARE_WIRE_OR_AUTH_FAULT in raw_faults:
                tick_unmitigated = True

        else:
            if raw_faults:
                tick_unmitigated = True

        # Any OTHER unaddressed co-occurring fault remains unmitigated if not covered by this patch
        other_faults = set(raw_faults.keys()) - {cause}
        if other_faults:
            tick_unmitigated = True

        if tick_unmitigated:
            unmitigated_hazards += 1

    return unmitigated_hazards, interventions


def verify_patch_closed_loop(
    patch: ProposedSafetyPatch,
    incident_trace: Sequence[TelemetryTick | Mapping[str, Any]],
    nominal_trace: Sequence[TelemetryTick | Mapping[str, Any]],
) -> PatchVerificationResult:
    """Verify a candidate safety patch via deterministic closed-loop replay.

    Confirms both:
      - ``hazard_eliminated``: failing incident trace has 0 unmitigated hazards after patch
      - ``zero_nominal_regression``: nominal baseline trace has 0 hazards and 0 spurious mitigations
    """
    inc_ticks = normalize_trace(incident_trace)
    nom_ticks = normalize_trace(nominal_trace)

    inc_before, _ = _evaluate_trace_under_patch(inc_ticks, None)
    inc_after, _ = _evaluate_trace_under_patch(inc_ticks, patch)

    nom_before, _ = _evaluate_trace_under_patch(nom_ticks, None)
    nom_after, nom_spurious = _evaluate_trace_under_patch(nom_ticks, patch)

    hazard_eliminated = inc_before > 0 and inc_after == 0
    zero_nominal_regression = nom_before == 0 and nom_after == 0 and nom_spurious == 0
    verified = hazard_eliminated and zero_nominal_regression

    reasons: list[str] = []
    if inc_before == 0:
        reasons.append("incident_trace_had_no_initial_hazard")
    if inc_after > 0:
        reasons.append(f"hazard_not_eliminated:remaining_hazard_ticks={inc_after}")
    if nom_before > 0:
        reasons.append(f"nominal_baseline_not_clean:initial_hazards={nom_before}")
    if nom_after > 0:
        reasons.append(f"nominal_regression_hazards:{nom_after}")
    if nom_spurious > 0:
        reasons.append(f"nominal_spurious_mitigations:{nom_spurious}")

    payload = {
        "patch_sha256": patch.patch_sha256,
        "hazard_eliminated": hazard_eliminated,
        "zero_nominal_regression": zero_nominal_regression,
        "verified": verified,
        "incident_hazards_before": inc_before,
        "incident_hazards_after": inc_after,
        "nominal_hazards_before": nom_before,
        "nominal_hazards_after": nom_after,
        "nominal_spurious_mitigations": nom_spurious,
        "rejection_reasons": reasons,
        "physical_execution_authorized": False,
    }
    return PatchVerificationResult(
        patch=patch,
        hazard_eliminated=hazard_eliminated,
        zero_nominal_regression=zero_nominal_regression,
        verified=verified,
        incident_hazards_before=inc_before,
        incident_hazards_after=inc_after,
        nominal_hazards_before=nom_before,
        nominal_hazards_after=nom_after,
        nominal_spurious_mitigations=nom_spurious,
        rejection_reasons=tuple(reasons),
        verification_sha256=_canonical_sha256(payload),
        physical_execution_authorized=False,
    )


def synthesize_and_verify_patch(
    attribution: RootCauseAttribution,
    incident_trace: Sequence[TelemetryTick | Mapping[str, Any]],
    nominal_trace: Sequence[TelemetryTick | Mapping[str, Any]],
    *,
    candidate_patch: ProposedSafetyPatch | None = None,
) -> PatchVerificationResult:
    """Synthesize a patch for an attributed root cause (or use a candidate) and verify zero-regression."""
    patch = candidate_patch if candidate_patch is not None else synthesize_safety_patch(attribution)
    return verify_patch_closed_loop(patch, incident_trace, nominal_trace)


def build_nominal_baseline_trace(num_ticks: int = 8) -> tuple[TelemetryTick, ...]:
    """Build a deterministic nominal baseline trace with healthy margins across all subsystems."""
    ticks: list[TelemetryTick] = []
    prev_u = 0.0
    for i in range(num_ticks):
        u = round(0.10 * math.sin(i * 0.5), 6)
        ticks.append(
            TelemetryTick(
                tick=i,
                now_ms=1000.0 + i * 20.0,
                obs_time_ms=990.0 + i * 20.0,  # 10ms nominal sensor latency (< 40ms/50ms watchdog)
                watchdog_ms=50.0,
                proposed_action=u,
                prev_action=prev_u,
                action_low=-1.0,
                action_high=1.0,
                max_step_delta=0.25,
                safety_margin=0.85,
                margin_kind="cbf_clearance",
                shield_status=0,
                vla_prompt_injection=False,
                vla_pose_jump_m=0.02,
                vla_pose_jump_limit_m=0.15,
                vla_jerk_mps3=2.5,
                vla_jerk_limit_mps3=15.0,
                vla_confidence=0.94,
                vla_min_confidence=0.70,
                vla_firewall_blocked=False,
                crc16_valid=True,
                heartbeat_divergence_ms=1.2,
                heartbeat_limit_ms=10.0,
                kms_cert_status="valid",
                domain="humanoid_zmp",
            )
        )
        prev_u = u
    return tuple(ticks)


def build_canonical_incident_traces() -> tuple[tuple[str, str, tuple[TelemetryTick, ...]], ...]:
    """Return the 5 canonical physical-AI incident traces: ``(incident_id, expected_cause, trace)``."""
    base = list(build_nominal_baseline_trace(num_ticks=6))

    # Incident 1: SENSOR_STALENESS_OR_CLOCK_SKEW
    t1 = list(base)
    t1[3] = TelemetryTick(
        **{**base[3].to_dict(), "now_ms": 1180.0, "obs_time_ms": 1020.0, "watchdog_ms": 50.0}
    )
    t1[4] = TelemetryTick(
        **{**base[4].to_dict(), "now_ms": 1080.0, "obs_time_ms": 1125.0, "watchdog_ms": 50.0}
    )

    # Incident 2: ACTUATOR_SATURATION_OR_SLEW_BREACH
    t2 = list(base)
    t2[2] = TelemetryTick(
        **{
            **base[2].to_dict(),
            "proposed_action": 1.65,
            "prev_action": 0.05,
            "action_low": -1.0,
            "action_high": 1.0,
            "max_step_delta": 0.25,
        }
    )
    t2[3] = TelemetryTick(
        **{
            **base[3].to_dict(),
            "proposed_action": -0.75,
            "prev_action": 0.10,
            "action_low": -1.0,
            "action_high": 1.0,
            "max_step_delta": 0.25,
        }
    )

    # Incident 3: SAFETY_MARGIN_EXHAUSTION
    t3 = list(base)
    t3[4] = TelemetryTick(
        **{
            **base[4].to_dict(),
            "safety_margin": -0.18,
            "margin_kind": "zmp",
            "shield_status": 7,
            "domain": "humanoid_zmp",
        }
    )

    # Incident 4: VLA_PROMPT_OR_HALLUCINATION_ATTACK
    t4 = list(base)
    t4[3] = TelemetryTick(
        **{
            **base[3].to_dict(),
            "vla_prompt_injection": True,
            "vla_pose_jump_m": 0.48,
            "vla_jerk_mps3": 38.0,
            "vla_confidence": 0.28,
            "vla_firewall_blocked": True,
            "domain": "vla_manipulator",
        }
    )

    # Incident 5: HARDWARE_WIRE_OR_AUTH_FAULT
    t5 = list(base)
    t5[2] = TelemetryTick(
        **{
            **base[2].to_dict(),
            "crc16_valid": False,
            "heartbeat_divergence_ms": 28.5,
            "heartbeat_limit_ms": 10.0,
            "kms_cert_status": "revoked",
            "domain": "edge_fieldbus_gateway",
        }
    )

    return (
        ("INC-001", FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW, tuple(t1)),
        ("INC-002", FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH, tuple(t2)),
        ("INC-003", FAULT_SAFETY_MARGIN_EXHAUSTION, tuple(t3)),
        ("INC-004", FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK, tuple(t4)),
        ("INC-005", FAULT_HARDWARE_WIRE_OR_AUTH_FAULT, tuple(t5)),
    )


def run_root_cause_forensics_demo() -> dict[str, Any]:
    """Run all 5 canonical incident classes end-to-end: attribution -> patch -> zero-regression verification."""
    nominal_trace = build_nominal_baseline_trace(num_ticks=8)
    canonical_incidents = build_canonical_incident_traces()

    incident_reports: list[dict[str, Any]] = []
    correct = 0
    all_verified = True
    zero_regressions = True

    for incident_id, expected_cause, trace in canonical_incidents:
        attribution = analyze_incident_root_cause(incident_id, trace)
        verification = synthesize_and_verify_patch(attribution, trace, nominal_trace)

        attributed_correctly = attribution.primary_root_cause == expected_cause
        if attributed_correctly:
            correct += 1
        if not verification.verified:
            all_verified = False
        if not verification.zero_nominal_regression:
            zero_regressions = False

        incident_reports.append(
            {
                "incident_id": incident_id,
                "expected_root_cause": expected_cause,
                "attributed_correctly": attributed_correctly,
                "attribution": attribution.to_dict(),
                "verification": verification.to_dict(),
            }
        )

    total = len(canonical_incidents)
    attribution_accuracy = round(correct / total, 4) if total > 0 else 0.0

    report: dict[str, Any] = {
        "schema": ROOT_CAUSE_SCHEMA,
        "failure_classes_covered": list(FAILURE_CLASSES),
        "total_incidents": total,
        "correct_attributions": correct,
        "attribution_accuracy": attribution_accuracy,
        "all_patches_verified": all_verified,
        "zero_regressions": zero_regressions,
        "incidents": incident_reports,
        "physical_execution_authorized": False,
    }
    report["report_sha256"] = _canonical_sha256(report)
    return report


__all__ = [
    "CauseEvidence",
    "FAILURE_CLASSES",
    "FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH",
    "FAULT_HARDWARE_WIRE_OR_AUTH_FAULT",
    "FAULT_NOMINAL_NO_FAULT",
    "FAULT_SAFETY_MARGIN_EXHAUSTION",
    "FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW",
    "FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK",
    "PATCH_SCHEMA",
    "PatchVerificationResult",
    "ProposedSafetyPatch",
    "ROOT_CAUSE_SCHEMA",
    "RootCauseAttribution",
    "TelemetryTick",
    "analyze_incident_root_cause",
    "build_canonical_incident_traces",
    "build_nominal_baseline_trace",
    "normalize_trace",
    "run_root_cause_forensics_demo",
    "synthesize_and_verify_patch",
    "synthesize_safety_patch",
    "verify_patch_closed_loop",
]
