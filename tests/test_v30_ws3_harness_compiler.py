"""v30.0.0 WS3 Tests: Self-Improving Safety Harness Compiler (USDCraft v2 Closed Loop)."""

from __future__ import annotations

import json
import math
import unittest

from gpai.redteam.harness_compiler import (
    VALID_FAILURE_CLASSES,
    FailureCase,
    GSNSafetyCaseDelta,
    HarnessSelfImprovementCompiler,
    HarnessUpgradePatch,
    SynthesizedInvariant,
    run_harness_self_improvement_demo,
)


class TestV30WS3HarnessCompiler(unittest.TestCase):
    def test_failure_diagnosis_and_invariant_synthesis_all_five_classes(self) -> None:
        compiler = HarnessSelfImprovementCompiler()
        cases = [
            (
                FailureCase(
                    case_id="f_rate",
                    source_domain="vla_action_chunking",
                    metric_name="action_slew_rate",
                    measured_value=3.4,
                    current_limit=4.0,
                    comparator="le",
                    infraction_tag="chunk_spike",
                ),
                "rate_limit",
            ),
            (
                FailureCase(
                    case_id="f_corridor",
                    source_domain="opengigaflow_replay",
                    metric_name="lateral_offset_m",
                    measured_value=0.92,
                    current_limit=1.0,
                    comparator="le",
                    infraction_tag="offroad",
                ),
                "corridor_margin",
            ),
            (
                FailureCase(
                    case_id="f_freshness",
                    source_domain="sensor_bus",
                    metric_name="obs_clock_age_ms",
                    measured_value=52.0,
                    current_limit=60.0,
                    comparator="le",
                    infraction_tag="stale_frame",
                ),
                "freshness_bound",
            ),
            (
                FailureCase(
                    case_id="f_torque",
                    source_domain="manipulation_6dof",
                    metric_name="joint_torque_nm",
                    measured_value=45.0,
                    current_limit=50.0,
                    comparator="le",
                    infraction_tag="wrist_overload",
                ),
                "torque_barrier",
            ),
            (
                FailureCase(
                    case_id="f_usd",
                    source_domain="usdcraft_v2",
                    metric_name="pin_margin_mm",
                    measured_value=1.2,
                    current_limit=1.0,
                    comparator="ge",
                    infraction_tag="pin_detachment_stability",
                ),
                "usd_stability",
            ),
        ]

        diagnosed = set()
        for case, expected_class in cases:
            cls = compiler.diagnose_failure_class(case)
            self.assertEqual(cls, expected_class)
            diagnosed.add(cls)

            inv = compiler.synthesize_invariant(cls, [case], margin_fraction=0.05)
            self.assertIsInstance(inv, SynthesizedInvariant)
            self.assertEqual(inv.failure_class, expected_class)
            self.assertTrue(inv.catches_violation(case.measured_value))
            # Fail-closed on non-finite values
            self.assertFalse(inv.allows(math.nan))
            self.assertFalse(inv.allows(math.inf))

        self.assertEqual(diagnosed, set(VALID_FAILURE_CLASSES))

    def test_non_compensatory_gate_rejects_candidate_causing_any_passing_regression(self) -> None:
        compiler = HarnessSelfImprovementCompiler()

        # Three discovered failures that a candidate rule will resolve
        failures = [
            FailureCase(
                case_id="fail_corridor_1",
                source_domain="opengigaflow_replay",
                metric_name="lateral_excursion_m",
                measured_value=0.90,
                current_limit=1.00,
                comparator="le",
            ),
            FailureCase(
                case_id="fail_corridor_2",
                source_domain="opengigaflow_replay",
                metric_name="lateral_excursion_m",
                measured_value=0.85,
                current_limit=1.00,
                comparator="le",
            ),
            FailureCase(
                case_id="fail_corridor_3",
                source_domain="opengigaflow_replay",
                metric_name="lateral_excursion_m",
                measured_value=0.82,
                current_limit=1.00,
                comparator="le",
            ),
        ]

        # Passing regression bundle where one nominal case sits at 0.55m
        passing = [
            FailureCase(
                case_id="pass_nominal_a",
                source_domain="opengigaflow_replay",
                metric_name="lateral_excursion_m",
                measured_value=0.20,
                current_limit=1.00,
                comparator="le",
            ),
            FailureCase(
                case_id="pass_nominal_b",
                source_domain="opengigaflow_replay",
                metric_name="lateral_excursion_m",
                measured_value=0.55,
                current_limit=1.00,
                comparator="le",
            ),
        ]

        # Candidate threshold 0.50 resolves ALL 3 failures (3 -> 0) but regresses pass_nominal_b (0.55 > 0.50).
        # Under a compensatory score (+3 resolved vs -1 regressed), this would look positive,
        # but USDCraft v2 Sec. 3.2 non-compensatory gate MUST REJECT it.
        overtight = compiler.synthesize_invariant(
            "corridor_margin",
            failures,
            override_threshold=0.50,
        )
        rejected = compiler.compile_patch(
            failure_cases=failures,
            passing_cases=passing,
            candidate_invariants=[overtight],
        )

        self.assertFalse(rejected.accepted)
        self.assertFalse(rejected.committed)
        self.assertFalse(rejected.non_compensatory_gate_passed)
        self.assertEqual(rejected.failures_before, 3)
        self.assertEqual(rejected.failures_after, 0)
        self.assertEqual(rejected.failures_resolved, 3)
        self.assertEqual(rejected.regressed_passing_case_ids, ("pass_nominal_b",))
        self.assertIsNotNone(rejected.rejection_reason)
        self.assertIn("non_compensatory_regression_detected", rejected.rejection_reason or "")
        self.assertFalse(rejected.gsn_delta.applied)
        self.assertEqual(rejected.gsn_delta.added_nodes, ())
        self.assertFalse(rejected.physical_execution_authorized)
        self.assertFalse(rejected.gsn_delta.physical_execution_authorized)
        self.assertEqual(len(compiler.committed_patches), 0)
        self.assertEqual(len(compiler.active_invariants), 0)

    def test_gate_rejects_when_failure_count_does_not_strictly_drop(self) -> None:
        compiler = HarnessSelfImprovementCompiler()
        failure = FailureCase(
            case_id="fail_torque_1",
            source_domain="manipulation_6dof",
            metric_name="joint_torque_nm",
            measured_value=42.0,
            current_limit=50.0,
            comparator="le",
        )
        passing = FailureCase(
            case_id="pass_torque_1",
            source_domain="manipulation_6dof",
            metric_name="joint_torque_nm",
            measured_value=20.0,
            current_limit=50.0,
            comparator="le",
        )
        # Threshold 48.0 is too loose to catch failure at 42.0
        too_loose = compiler.synthesize_invariant("torque_barrier", [failure], override_threshold=48.0)
        rejected = compiler.compile_patch(
            failure_cases=[failure],
            passing_cases=[passing],
            candidate_invariants=[too_loose],
        )
        self.assertFalse(rejected.accepted)
        self.assertFalse(rejected.committed)
        self.assertEqual(rejected.failures_before, 1)
        self.assertEqual(rejected.failures_after, 1)
        self.assertEqual(rejected.regressed_passing_case_ids, ())
        self.assertIn("no_strict_failure_reduction", rejected.rejection_reason or "")

    def test_accepted_patch_deterministic_sha256_and_gsn_delta(self) -> None:
        failures = [
            FailureCase(
                case_id="fail_usd_02",
                source_domain="usdcraft_v2",
                metric_name="pi_c_collapse_ratio",
                measured_value=12.0,
                current_limit=15.0,
                comparator="le",
            ),
            FailureCase(
                case_id="fail_fresh_01",
                source_domain="edge_bus",
                metric_name="obs_clock_age_ms",
                measured_value=55.0,
                current_limit=60.0,
                comparator="le",
            ),
        ]
        passing = [
            FailureCase(
                case_id="pass_usd_01",
                source_domain="usdcraft_v2",
                metric_name="pi_c_collapse_ratio",
                measured_value=4.0,
                current_limit=15.0,
                comparator="le",
            ),
            FailureCase(
                case_id="pass_fresh_01",
                source_domain="edge_bus",
                metric_name="obs_clock_age_ms",
                measured_value=10.0,
                current_limit=60.0,
                comparator="le",
            ),
        ]

        c1 = HarnessSelfImprovementCompiler()
        patch_a = c1.compile_patch(failure_cases=failures, passing_cases=passing)

        # Reversed input order must yield identical SHA-256 content addresses
        c2 = HarnessSelfImprovementCompiler()
        patch_b = c2.compile_patch(failure_cases=list(reversed(failures)), passing_cases=list(reversed(passing)))

        self.assertTrue(patch_a.accepted)
        self.assertTrue(patch_a.committed)
        self.assertTrue(patch_a.non_compensatory_gate_passed)
        self.assertEqual(patch_a.failures_before, 2)
        self.assertEqual(patch_a.failures_after, 0)
        self.assertEqual(patch_a.regressed_passing_case_ids, ())
        self.assertFalse(patch_a.physical_execution_authorized)
        self.assertEqual(len(patch_a.patch_sha256), 64)
        self.assertEqual(patch_a.patch_sha256, patch_b.patch_sha256)
        self.assertEqual(patch_a.patch_id, patch_b.patch_id)
        self.assertEqual(patch_a.gsn_delta.delta_sha256, patch_b.gsn_delta.delta_sha256)

        # GSN delta checks
        delta = patch_a.gsn_delta
        self.assertIsInstance(delta, GSNSafetyCaseDelta)
        self.assertTrue(delta.applied)
        self.assertFalse(delta.physical_execution_authorized)
        self.assertEqual(delta.evidence_patch_sha256, patch_a.patch_sha256)
        self.assertEqual(len(delta.added_nodes), 4)  # 2 invariants * (1 Goal + 1 Solution)
        solutions = [n for n in delta.added_nodes if n["kind"] == "Solution"]
        self.assertEqual(len(solutions), 2)
        for sol in solutions:
            self.assertEqual(sol["evidence_sha256"], patch_a.patch_sha256)
            self.assertEqual(sol["evidence_status"], "verified_artifact")

        # Committed state updated
        self.assertEqual(len(c1.committed_patches), 1)
        self.assertEqual(len(c1.active_invariants), 2)

        # Safety invariant: physical_execution_authorized=True is forbidden
        with self.assertRaises(ValueError):
            GSNSafetyCaseDelta(
                schema="gpai.gsn_safety_case_delta.v1",
                patch_id="patch-bad",
                parent_goal_id="G1",
                applied=True,
                added_nodes=(),
                standards_updated=(),
                evidence_patch_sha256="0" * 64,
                physical_execution_authorized=True,
                delta_sha256="0" * 64,
            )

    def test_end_to_end_demo_report_is_json_serializable_and_deterministic(self) -> None:
        rep1 = run_harness_self_improvement_demo()
        rep2 = run_harness_self_improvement_demo()

        serialized = json.dumps(rep1, sort_keys=True)
        parsed = json.loads(serialized)

        self.assertEqual(parsed["schema"], "gpai.harness_self_improvement_demo.v1")
        self.assertFalse(parsed["physical_execution_authorized"])
        self.assertTrue(parsed["all_checks_passed"])
        self.assertEqual(parsed["committed_patch_count"], 1)
        self.assertEqual(parsed["active_invariant_count"], 5)
        self.assertEqual(set(parsed["accepted_patch"]["failure_classes_addressed"]), set(VALID_FAILURE_CLASSES))
        self.assertTrue(parsed["accepted_patch"]["accepted"])
        self.assertFalse(parsed["rejected_patch"]["accepted"])
        self.assertEqual(parsed["rejected_patch"]["regressed_passing_case_ids"], ["pass_ogf_nominal_01"])
        self.assertEqual(rep1["report_sha256"], rep2["report_sha256"])


if __name__ == "__main__":
    unittest.main()
