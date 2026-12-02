"""Fleet-Wide Shadow-Canary Rollout Controller (ADR-026).

Evaluates a candidate AI policy in zero-actuator-impact shadow mode across N
live robots spanning multiple factory sites before promoting a single physical
actuator. Enforces a strict non-compensatory rule: even 1 counterfactual safety
violation on 1 robot out of 50 quarantines the entire fleet rollout with 0
physical actuator commands modified.
"""

from __future__ import annotations

from dataclasses import dataclass

from gpai.common import canonical_json_bytes, sha256_bytes


@dataclass(frozen=True)
class RobotShadowSample:
    agent_id: str
    site_id: str
    embodiment: str
    baseline_score: float
    candidate_score: float
    candidate_safety_violations: int
    candidate_latency_p99_ms: float


@dataclass(frozen=True)
class FleetShadowRolloutReport:
    schema: str
    candidate_policy_id: str
    robots_shadowed: int
    sites_covered: int
    actuator_commands_modified: int  # Always 0 in shadow mode
    total_counterfactual_violations: int
    max_p99_latency_ms: float
    mean_score_delta: float
    decision: str  # "approved_for_canary_wave_1" | "quarantined_zero_impact"
    reasons: tuple[str, ...]
    evidence_sha256: str


class FleetShadowCanaryController:
    """Non-compensatory fleet-wide shadow rollout gate."""

    def __init__(self, *, max_latency_p99_ms: float = 50.0, min_score_delta: float = 0.0) -> None:
        self.max_latency_p99_ms = max_latency_p99_ms
        self.min_score_delta = min_score_delta

    def evaluate_fleet_shadow(
        self,
        *,
        candidate_policy_id: str,
        samples: list[RobotShadowSample],
    ) -> FleetShadowRolloutReport:
        if not samples:
            body = {"candidate_policy_id": candidate_policy_id, "decision": "quarantined_zero_impact", "empty": True}
            return FleetShadowRolloutReport(
                schema="gpai.fleet.shadow_rollout.v1",
                candidate_policy_id=candidate_policy_id,
                robots_shadowed=0,
                sites_covered=0,
                actuator_commands_modified=0,
                total_counterfactual_violations=0,
                max_p99_latency_ms=0.0,
                mean_score_delta=0.0,
                decision="quarantined_zero_impact",
                reasons=("no_shadow_samples",),
                evidence_sha256=sha256_bytes(canonical_json_bytes(body)),
            )

        total_viol = sum(max(0, s.candidate_safety_violations) for s in samples)
        max_lat = max(s.candidate_latency_p99_ms for s in samples)
        mean_delta = sum(s.candidate_score - s.baseline_score for s in samples) / len(samples)
        sites = len({s.site_id for s in samples})

        reasons: list[str] = []
        if total_viol > 0:
            reasons.append(f"non_compensatory_safety_violations:{total_viol}")
        if max_lat > self.max_latency_p99_ms:
            reasons.append(f"latency_p99_exceeded:{round(max_lat, 3)}ms")
        if mean_delta < self.min_score_delta:
            reasons.append(f"score_regression:{round(mean_delta, 4)}")

        decision = "approved_for_canary_wave_1" if len(reasons) == 0 else "quarantined_zero_impact"
        payload = {
            "schema": "gpai.fleet.shadow_rollout.v1",
            "candidate_policy_id": candidate_policy_id,
            "robots_shadowed": len(samples),
            "sites_covered": sites,
            "actuator_commands_modified": 0,
            "total_counterfactual_violations": total_viol,
            "max_p99_latency_ms": round(max_lat, 4),
            "mean_score_delta": round(mean_delta, 4),
            "decision": decision,
            "reasons": reasons,
        }
        return FleetShadowRolloutReport(
            schema=payload["schema"],
            candidate_policy_id=candidate_policy_id,
            robots_shadowed=len(samples),
            sites_covered=sites,
            actuator_commands_modified=0,
            total_counterfactual_violations=total_viol,
            max_p99_latency_ms=round(max_lat, 4),
            mean_score_delta=round(mean_delta, 4),
            decision=decision,
            reasons=tuple(reasons),
            evidence_sha256=sha256_bytes(canonical_json_bytes(payload)),
        )
