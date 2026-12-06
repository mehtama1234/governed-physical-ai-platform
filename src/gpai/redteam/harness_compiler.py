"""Self-Improving Safety Harness Compiler (USDCraft v2 Closed Loop for Policies & Worlds).

Takes discovered failures across physical-AI domains (OpenGigaflow infraction replays,
6-DOF manipulation near-misses, VLA action-chunking slew spikes, freshness watchdog
breaches, and USDCraft v2 simulation-free asset stability failures), diagnoses each
failure into a canonical safety class, synthesizes permanent deterministic static
invariants, and gates every candidate upgrade through a **non-compensatory regression
gate** (USDCraft v2 Sec. 3.2):

    ACCEPT & COMMIT  iff  failures_after < failures_before
                     AND  regressed_passing_cases == 0

Every accepted patch emits a deterministic SHA-256 content-addressed
``HarnessUpgradePatch`` paired with a ``GSNSafetyCaseDelta``, preserving
``physical_execution_authorized: false`` at all times.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import math
from typing import Any, Sequence

from gpai.common import canonical_json_bytes, sha256_bytes

VALID_FAILURE_CLASSES: tuple[str, ...] = (
    "rate_limit",
    "corridor_margin",
    "freshness_bound",
    "torque_barrier",
    "usd_stability",
)

_STANDARD_REFS: dict[str, str] = {
    "rate_limit": "ISO 10218-1 §5.4 · VLA Action-Chunking Slew Gate",
    "corridor_margin": "ISO 21448 SOTIF · OpenGigaflow Corridor Margin Invariant",
    "freshness_bound": "IEC 61508 SIL-3 · Deterministic Freshness Watchdog",
    "torque_barrier": "ISO/TS 15066 · 6-DOF Torque & Contact CBF Barrier",
    "usd_stability": "USDCraft v2 Sec. 3.2 · Simulation-Free Physics Stability Rule",
}

_CLASS_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "usd_stability",
        (
            "usd",
            "usdcraft",
            "pi_c",
            "pi_b",
            "pi_omega",
            "collapse",
            "pin_margin",
            "stability",
            "shell",
            "rod",
        ),
    ),
    (
        "torque_barrier",
        (
            "torque",
            "force",
            "contact",
            "6dof",
            "6-dof",
            "manipulat",
            "wrench",
            "joint_load",
        ),
    ),
    (
        "freshness_bound",
        (
            "fresh",
            "clock",
            "age_ms",
            "stale",
            "skew",
            "latency",
            "watchdog",
        ),
    ),
    (
        "corridor_margin",
        (
            "corridor",
            "lateral",
            "offroad",
            "lane",
            "boundary",
            "margin",
            "opengigaflow",
            "excursion",
        ),
    ),
    (
        "rate_limit",
        (
            "rate",
            "slew",
            "jerk",
            "chunk",
            "vla",
            "accel_delta",
            "delta_u",
            "step_delta",
        ),
    ),
)


@dataclass(frozen=True)
class FailureCase:
    """A single discovered failure or passing regression case evaluated by the harness."""

    case_id: str
    source_domain: str
    metric_name: str
    measured_value: float
    current_limit: float
    comparator: str = "le"  # "le" (value <= limit is safe) | "ge" (value >= limit is safe)
    failure_class_hint: str | None = None
    infraction_tag: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.case_id or not self.case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not self.metric_name or not self.metric_name.strip():
            raise ValueError("metric_name must be a non-empty string")
        if self.comparator not in ("le", "ge"):
            raise ValueError(f"comparator must be 'le' or 'ge', got {self.comparator!r}")
        if not math.isfinite(self.measured_value):
            raise ValueError(f"measured_value must be finite, got {self.measured_value!r}")
        if not math.isfinite(self.current_limit):
            raise ValueError(f"current_limit must be finite, got {self.current_limit!r}")
        if self.failure_class_hint is not None and self.failure_class_hint not in VALID_FAILURE_CLASSES:
            raise ValueError(
                f"failure_class_hint must be one of {VALID_FAILURE_CLASSES}, got {self.failure_class_hint!r}"
            )


@dataclass(frozen=True)
class SynthesizedInvariant:
    """A permanent deterministic static invariant / stability rule synthesized from failures."""

    invariant_id: str
    failure_class: str
    metric_name: str
    comparator: str  # "le" | "ge"
    threshold: float
    previous_limit: float
    rule_expression: str
    rationale: str
    source_failure_ids: tuple[str, ...]
    standard_ref: str
    rule_sha256: str

    def __post_init__(self) -> None:
        if self.failure_class not in VALID_FAILURE_CLASSES:
            raise ValueError(f"Invalid failure_class: {self.failure_class!r}")
        if self.comparator not in ("le", "ge"):
            raise ValueError(f"Invalid comparator: {self.comparator!r}")
        if not math.isfinite(self.threshold):
            raise ValueError(f"threshold must be finite, got {self.threshold!r}")

    def allows(self, value: float) -> bool:
        """Return True iff ``value`` satisfies this static invariant (fail-closed on NaN/Inf)."""
        if not math.isfinite(value):
            return False
        if self.comparator == "le":
            return value <= self.threshold
        return value >= self.threshold

    def catches_violation(self, value: float) -> bool:
        """Return True iff ``value`` is blocked/flagged by this static invariant."""
        return not self.allows(value)


@dataclass(frozen=True)
class GSNSafetyCaseDelta:
    """Machine-verifiable Goal Structuring Notation (GSN) delta emitted for a harness patch."""

    schema: str
    patch_id: str
    parent_goal_id: str
    applied: bool
    added_nodes: tuple[dict[str, Any], ...]
    standards_updated: tuple[str, ...]
    evidence_patch_sha256: str
    physical_execution_authorized: bool
    delta_sha256: str

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError("GSNSafetyCaseDelta must always preserve physical_execution_authorized=False")


@dataclass(frozen=True)
class HarnessUpgradePatch:
    """Deterministic SHA-256 content-addressed safety harness upgrade patch."""

    schema: str
    patch_id: str
    accepted: bool
    committed: bool
    rejection_reason: str | None
    failure_classes_addressed: tuple[str, ...]
    invariants: tuple[SynthesizedInvariant, ...]
    failures_before: int
    failures_after: int
    failures_resolved: int
    passing_cases_total: int
    passing_cases_preserved: int
    regressed_passing_case_ids: tuple[str, ...]
    resolved_failure_case_ids: tuple[str, ...]
    remaining_failure_case_ids: tuple[str, ...]
    non_compensatory_gate_passed: bool
    physical_execution_authorized: bool
    patch_sha256: str
    gsn_delta: GSNSafetyCaseDelta

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError("HarnessUpgradePatch must always preserve physical_execution_authorized=False")


class HarnessSelfImprovementCompiler:
    """Closed-loop self-improving safety harness compiler (USDCraft v2 Sec. 3.2)."""

    def __init__(self) -> None:
        self._committed_patches: list[HarnessUpgradePatch] = []
        self._active_invariants: dict[str, SynthesizedInvariant] = {}

    @property
    def committed_patches(self) -> tuple[HarnessUpgradePatch, ...]:
        return tuple(self._committed_patches)

    @property
    def active_invariants(self) -> tuple[SynthesizedInvariant, ...]:
        return tuple(self._active_invariants[k] for k in sorted(self._active_invariants))

    def diagnose_failure_class(self, case: FailureCase) -> str:
        """Deterministically classify a failure into one of the 5 canonical safety classes."""
        if case.failure_class_hint is not None:
            return case.failure_class_hint

        metric_lower = case.metric_name.lower()
        for failure_class, keywords in _CLASS_KEYWORDS:
            if any(kw in metric_lower for kw in keywords):
                return failure_class

        haystack = f"{case.source_domain} {case.infraction_tag}".lower()
        best_class: str | None = None
        best_hits = 0
        for failure_class, keywords in _CLASS_KEYWORDS:
            hits = sum(1 for kw in keywords if kw in haystack)
            if hits > best_hits:
                best_hits = hits
                best_class = failure_class
        if best_class is not None:
            return best_class

        raise ValueError(
            f"Unable to diagnose failure class for case {case.case_id!r} "
            f"(metric={case.metric_name!r}, domain={case.source_domain!r})"
        )

    def synthesize_invariant(
        self,
        failure_class: str,
        failure_cases: Sequence[FailureCase],
        *,
        margin_fraction: float = 0.05,
        override_threshold: float | None = None,
    ) -> SynthesizedInvariant:
        """Synthesize a deterministic static invariant / stability rule for a failure class."""
        if failure_class not in VALID_FAILURE_CLASSES:
            raise ValueError(f"Unknown failure_class: {failure_class!r}")
        if not failure_cases:
            raise ValueError("failure_cases must be non-empty")
        if not (0.0 < margin_fraction < 0.5):
            raise ValueError(f"margin_fraction must be in (0, 0.5), got {margin_fraction!r}")

        sorted_cases = sorted(failure_cases, key=lambda c: c.case_id)
        metric_name = sorted_cases[0].metric_name
        comparator = sorted_cases[0].comparator
        previous_limit = sorted_cases[0].current_limit

        for c in sorted_cases[1:]:
            if c.metric_name != metric_name or c.comparator != comparator:
                raise ValueError(
                    "All failure cases in a synthesis group must share metric_name and comparator"
                )

        if override_threshold is not None:
            if not math.isfinite(override_threshold):
                raise ValueError("override_threshold must be finite")
            threshold = round(float(override_threshold), 6)
        elif comparator == "le":
            min_failing = min(c.measured_value for c in sorted_cases)
            if min_failing > 0.0:
                threshold = round(min_failing * (1.0 - margin_fraction), 6)
            else:
                step = max(abs(min_failing) * margin_fraction, 1e-4)
                threshold = round(min_failing - step, 6)
        else:
            max_failing = max(c.measured_value for c in sorted_cases)
            if max_failing > 0.0:
                threshold = round(max_failing * (1.0 + margin_fraction), 6)
            else:
                step = max(abs(max_failing) * margin_fraction, 1e-4)
                threshold = round(max_failing + step, 6)

        op_symbol = "<=" if comparator == "le" else ">="
        rule_expression = f"{metric_name} {op_symbol} {threshold:.6f}"
        source_ids = tuple(c.case_id for c in sorted_cases)
        standard_ref = _STANDARD_REFS[failure_class]
        rationale = (
            f"Tightened static {failure_class} invariant on {metric_name} from "
            f"{op_symbol} {previous_limit:.6f} to {rule_expression} based on "
            f"{len(source_ids)} discovered failure(s): {', '.join(source_ids)}."
        )

        body: dict[str, Any] = {
            "failure_class": failure_class,
            "metric_name": metric_name,
            "comparator": comparator,
            "threshold": threshold,
            "previous_limit": round(previous_limit, 6),
            "rule_expression": rule_expression,
            "rationale": rationale,
            "source_failure_ids": list(source_ids),
            "standard_ref": standard_ref,
        }
        rule_sha256 = sha256_bytes(canonical_json_bytes(body))
        invariant_id = f"inv_{failure_class}_{rule_sha256[:10]}"

        return SynthesizedInvariant(
            invariant_id=invariant_id,
            failure_class=failure_class,
            metric_name=metric_name,
            comparator=comparator,
            threshold=threshold,
            previous_limit=round(previous_limit, 6),
            rule_expression=rule_expression,
            rationale=rationale,
            source_failure_ids=source_ids,
            standard_ref=standard_ref,
            rule_sha256=rule_sha256,
        )

    def _build_gsn_delta(
        self,
        *,
        patch_id: str,
        parent_goal_id: str,
        applied: bool,
        invariants: Sequence[SynthesizedInvariant],
        patch_sha256: str,
    ) -> GSNSafetyCaseDelta:
        added_nodes: list[dict[str, Any]] = []
        standards_set: list[str] = []

        if applied:
            for idx, inv in enumerate(invariants, start=1):
                goal_id = f"G_HARNESS_{patch_id[-8:].upper()}_{idx}"
                sol_id = f"Sn_HARNESS_{patch_id[-8:].upper()}_{idx}"
                added_nodes.append(
                    {
                        "node_id": goal_id,
                        "kind": "Goal",
                        "statement": f"Enforce permanent static {inv.failure_class} invariant: {inv.rule_expression}",
                        "standard_ref": inv.standard_ref,
                        "parent_id": parent_goal_id,
                        "evidence_sha256": None,
                        "verified": True,
                        "evidence_status": "structural",
                    }
                )
                added_nodes.append(
                    {
                        "node_id": sol_id,
                        "kind": "Solution",
                        "statement": (
                            f"Non-compensatory regression gate verified invariant {inv.invariant_id} "
                            f"(zero passing regressions)"
                        ),
                        "standard_ref": inv.standard_ref,
                        "parent_id": goal_id,
                        "evidence_sha256": patch_sha256,
                        "verified": True,
                        "evidence_status": "verified_artifact",
                    }
                )
                if inv.standard_ref not in standards_set:
                    standards_set.append(inv.standard_ref)

        delta_body: dict[str, Any] = {
            "schema": "gpai.gsn_safety_case_delta.v1",
            "patch_id": patch_id,
            "parent_goal_id": parent_goal_id,
            "applied": applied,
            "added_nodes": added_nodes,
            "standards_updated": standards_set,
            "evidence_patch_sha256": patch_sha256,
            "physical_execution_authorized": False,
        }
        delta_sha256 = sha256_bytes(canonical_json_bytes(delta_body))
        return GSNSafetyCaseDelta(
            schema="gpai.gsn_safety_case_delta.v1",
            patch_id=patch_id,
            parent_goal_id=parent_goal_id,
            applied=applied,
            added_nodes=tuple(added_nodes),
            standards_updated=tuple(standards_set),
            evidence_patch_sha256=patch_sha256,
            physical_execution_authorized=False,
            delta_sha256=delta_sha256,
        )

    def compile_patch(
        self,
        *,
        failure_cases: Sequence[FailureCase],
        passing_cases: Sequence[FailureCase],
        candidate_invariants: Sequence[SynthesizedInvariant] | None = None,
        margin_fraction: float = 0.05,
        parent_goal_id: str = "G1",
    ) -> HarnessUpgradePatch:
        """Synthesize (or evaluate) candidate invariants under the non-compensatory gate.

        Accepts and commits a ``HarnessUpgradePatch`` ONLY when:
        1. ``failures_after < failures_before`` (failure count strictly drops), AND
        2. ``len(regressed_passing_case_ids) == 0`` (zero passing regression cases regress).
        """
        sorted_failures = sorted(failure_cases, key=lambda c: c.case_id)
        sorted_passing = sorted(passing_cases, key=lambda c: c.case_id)

        if candidate_invariants is None:
            grouped: dict[tuple[str, str, str], list[FailureCase]] = {}
            for case in sorted_failures:
                fclass = self.diagnose_failure_class(case)
                key = (fclass, case.metric_name, case.comparator)
                grouped.setdefault(key, []).append(case)
            invariants = tuple(
                self.synthesize_invariant(
                    fclass,
                    grouped[key],
                    margin_fraction=margin_fraction,
                )
                for key in sorted(grouped)
                for fclass in (key[0],)
            )
        else:
            invariants = tuple(sorted(candidate_invariants, key=lambda inv: inv.invariant_id))

        # Index candidate invariants by (metric_name, comparator) for deterministic evaluation
        by_metric: dict[tuple[str, str], list[SynthesizedInvariant]] = {}
        for inv in invariants:
            by_metric.setdefault((inv.metric_name, inv.comparator), []).append(inv)

        # 1. Evaluate passing regression cases (ANY single violation is a non-compensatory regression)
        regressed_passing: list[str] = []
        for pcase in sorted_passing:
            matching = by_metric.get((pcase.metric_name, pcase.comparator), [])
            if any(not inv.allows(pcase.measured_value) for inv in matching):
                regressed_passing.append(pcase.case_id)

        # 2. Evaluate discovered failure cases (resolved iff caught by at least one invariant)
        resolved_failures: list[str] = []
        remaining_failures: list[str] = []
        for fcase in sorted_failures:
            matching = by_metric.get((fcase.metric_name, fcase.comparator), [])
            if any(inv.catches_violation(fcase.measured_value) for inv in matching):
                resolved_failures.append(fcase.case_id)
            else:
                remaining_failures.append(fcase.case_id)

        failures_before = len(sorted_failures)
        failures_after = len(remaining_failures)
        failures_resolved = len(resolved_failures)
        passing_total = len(sorted_passing)
        passing_preserved = passing_total - len(regressed_passing)

        # Exact USDCraft v2 Sec. 3.2 non-compensatory gate invariant
        zero_regressions = len(regressed_passing) == 0
        strict_failure_drop = failures_after < failures_before
        gate_passed = zero_regressions and strict_failure_drop

        rejection_reason: str | None = None
        if not zero_regressions:
            rejection_reason = (
                f"non_compensatory_regression_detected: {len(regressed_passing)} passing case(s) "
                f"regressed ({', '.join(regressed_passing)})"
            )
        elif not strict_failure_drop:
            rejection_reason = (
                f"no_strict_failure_reduction: failures remained at {failures_after}/{failures_before}"
            )

        failure_classes_addressed = tuple(sorted({inv.failure_class for inv in invariants}))

        patch_body: dict[str, Any] = {
            "schema": "gpai.harness_upgrade_patch.v1",
            "accepted": gate_passed,
            "committed": gate_passed,
            "rejection_reason": rejection_reason,
            "failure_classes_addressed": list(failure_classes_addressed),
            "invariants": [asdict(inv) for inv in invariants],
            "failures_before": failures_before,
            "failures_after": failures_after,
            "failures_resolved": failures_resolved,
            "passing_cases_total": passing_total,
            "passing_cases_preserved": passing_preserved,
            "regressed_passing_case_ids": regressed_passing,
            "resolved_failure_case_ids": resolved_failures,
            "remaining_failure_case_ids": remaining_failures,
            "non_compensatory_gate_passed": gate_passed,
            "physical_execution_authorized": False,
        }
        patch_sha256 = sha256_bytes(canonical_json_bytes(patch_body))
        patch_id = f"patch-{patch_sha256[:12]}"

        gsn_delta = self._build_gsn_delta(
            patch_id=patch_id,
            parent_goal_id=parent_goal_id,
            applied=gate_passed,
            invariants=invariants,
            patch_sha256=patch_sha256,
        )

        patch = HarnessUpgradePatch(
            schema="gpai.harness_upgrade_patch.v1",
            patch_id=patch_id,
            accepted=gate_passed,
            committed=gate_passed,
            rejection_reason=rejection_reason,
            failure_classes_addressed=failure_classes_addressed,
            invariants=invariants,
            failures_before=failures_before,
            failures_after=failures_after,
            failures_resolved=failures_resolved,
            passing_cases_total=passing_total,
            passing_cases_preserved=passing_preserved,
            regressed_passing_case_ids=tuple(regressed_passing),
            resolved_failure_case_ids=tuple(resolved_failures),
            remaining_failure_case_ids=tuple(remaining_failures),
            non_compensatory_gate_passed=gate_passed,
            physical_execution_authorized=False,
            patch_sha256=patch_sha256,
            gsn_delta=gsn_delta,
        )

        if gate_passed:
            self._committed_patches.append(patch)
            for inv in invariants:
                self._active_invariants[inv.invariant_id] = inv

        return patch


def run_harness_self_improvement_demo() -> dict[str, Any]:
    """Run an end-to-end deterministic self-improving safety harness demonstration.

    Demonstrates:
    1. Multi-domain failure diagnosis & static invariant synthesis across all 5 safety
       classes (OpenGigaflow corridor_margin, 6-DOF torque_barrier, VLA rate_limit,
       freshness_bound, and USDCraft v2 usd_stability) with 0 regressions -> ACCEPTED.
    2. An over-tightened candidate rule that eliminates a failure but regresses a
       passing regression case -> REJECTED by the non-compensatory gate.
    """
    compiler = HarnessSelfImprovementCompiler()

    discovered_failures = [
        FailureCase(
            case_id="fail_ogf_corridor_01",
            source_domain="opengigaflow_replay",
            metric_name="lateral_excursion_m",
            measured_value=0.88,
            current_limit=1.00,
            comparator="le",
            infraction_tag="offroad_corridor_breach",
        ),
        FailureCase(
            case_id="fail_manip_torque_01",
            source_domain="manipulation_6dof",
            metric_name="joint_torque_nm",
            measured_value=44.0,
            current_limit=50.0,
            comparator="le",
            infraction_tag="wrist_contact_nearmiss",
        ),
        FailureCase(
            case_id="fail_vla_chunk_rate_01",
            source_domain="vla_action_chunking",
            metric_name="action_slew_rate",
            measured_value=3.60,
            current_limit=4.00,
            comparator="le",
            infraction_tag="chunk_boundary_spike",
        ),
        FailureCase(
            case_id="fail_clock_freshness_01",
            source_domain="edge_sensor_bus",
            metric_name="obs_clock_age_ms",
            measured_value=48.0,
            current_limit=60.0,
            comparator="le",
            infraction_tag="stale_frame_slip",
        ),
        FailureCase(
            case_id="fail_usdcraft_cloth_01",
            source_domain="usdcraft_v2",
            metric_name="pi_c_collapse_ratio",
            measured_value=11.5,
            current_limit=15.0,
            comparator="le",
            infraction_tag="shell_freestanding_collapse",
        ),
    ]

    passing_regression_bundles = [
        FailureCase(
            case_id="pass_ogf_nominal_01",
            source_domain="opengigaflow_replay",
            metric_name="lateral_excursion_m",
            measured_value=0.32,
            current_limit=1.00,
            comparator="le",
        ),
        FailureCase(
            case_id="pass_manip_nominal_01",
            source_domain="manipulation_6dof",
            metric_name="joint_torque_nm",
            measured_value=26.5,
            current_limit=50.0,
            comparator="le",
        ),
        FailureCase(
            case_id="pass_vla_nominal_01",
            source_domain="vla_action_chunking",
            metric_name="action_slew_rate",
            measured_value=1.90,
            current_limit=4.00,
            comparator="le",
        ),
        FailureCase(
            case_id="pass_clock_nominal_01",
            source_domain="edge_sensor_bus",
            metric_name="obs_clock_age_ms",
            measured_value=12.0,
            current_limit=60.0,
            comparator="le",
        ),
        FailureCase(
            case_id="pass_usdcraft_rigid_shell_01",
            source_domain="usdcraft_v2",
            metric_name="pi_c_collapse_ratio",
            measured_value=4.2,
            current_limit=15.0,
            comparator="le",
        ),
    ]

    accepted_patch = compiler.compile_patch(
        failure_cases=discovered_failures,
        passing_cases=passing_regression_bundles,
        margin_fraction=0.05,
    )

    # Demonstrate non-compensatory rejection: an overly tight corridor rule blocks a passing bundle
    overtight_candidate = compiler.synthesize_invariant(
        "corridor_margin",
        [discovered_failures[0]],
        override_threshold=0.25,
    )
    rejected_patch = compiler.compile_patch(
        failure_cases=[discovered_failures[0]],
        passing_cases=passing_regression_bundles,
        candidate_invariants=[overtight_candidate],
    )

    all_checks_passed = (
        accepted_patch.accepted
        and accepted_patch.committed
        and accepted_patch.failures_after == 0
        and len(accepted_patch.regressed_passing_case_ids) == 0
        and accepted_patch.gsn_delta.applied
        and not accepted_patch.physical_execution_authorized
        and not rejected_patch.accepted
        and not rejected_patch.committed
        and len(rejected_patch.regressed_passing_case_ids) == 1
        and not rejected_patch.gsn_delta.applied
        and not rejected_patch.physical_execution_authorized
    )

    report_body: dict[str, Any] = {
        "schema": "gpai.harness_self_improvement_demo.v1",
        "physical_execution_authorized": False,
        "accepted_patch": asdict(accepted_patch),
        "rejected_patch": asdict(rejected_patch),
        "committed_patch_count": len(compiler.committed_patches),
        "active_invariant_count": len(compiler.active_invariants),
        "all_checks_passed": all_checks_passed,
    }
    report_sha256 = sha256_bytes(canonical_json_bytes(report_body))
    report_body["report_sha256"] = report_sha256
    return report_body
