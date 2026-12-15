"""Tests for GPAI v140.0.0 WS3: Deterministic Fault-Tree Analysis (FTA) & Minimal Cut-Set Verifier."""

from __future__ import annotations

import json
import math

import pytest

from gpai.formal.fault_tree_verifier import (
    FTA_PROOF_BUNDLE_SCHEMA,
    FTA_SUITE_SCHEMA,
    FTA_VERDICT_SCHEMA,
    REASON_EMPTY_GATE_CHILDREN,
    REASON_INVALID_K_OF_N,
    REASON_INVALID_PFH_TYPE,
    REASON_INVALID_SIL_TARGET,
    REASON_NON_FINITE_PFH,
    REASON_OUT_OF_RANGE_PFH,
    REASON_PFH_EXCEEDS_SIL_TARGET,
    REASON_SINGLE_POINT_OF_FAILURE,
    SIL_2,
    SIL_3,
    SIL_4,
    SIL_TARGETS,
    AndGate,
    BasicEvent,
    FTAProofBundle,
    FTAVerdict,
    FaultTreeVerifier,
    KOfNGate,
    OrGate,
    build_dual_channel_exceeding_sil3_tree,
    build_invalid_pfh_tree,
    build_sil4_2oo3_with_sto_tree,
    build_spof_or_gate_tree,
    compute_minimal_cut_sets,
    evaluate_pfh,
    run_v140_fault_tree_suite,
    verify_fta_proof_bundle,
)


def test_mocus_minimal_cut_sets_and_subsumption_minimization() -> None:
    """Shared event across AND(OR(A, B), OR(A, C)) collapses {A, B} and {A, C} via {A}."""
    a = BasicEvent("A", 1e-4)
    b = BasicEvent("B", 1e-4)
    c = BasicEvent("C", 1e-4)
    d = BasicEvent("D", 1e-4)

    # (A OR B) AND (A OR C) -> minimal cut sets must be {A} and {B, C}
    shared_tree = AndGate([OrGate([a, b]), OrGate([a, c])])
    mcs = compute_minimal_cut_sets(shared_tree)
    assert mcs == [frozenset({"A"}), frozenset({"B", "C"})]

    # OR(AND(A, B, C), AND(A, B), D) -> {A, B, C} subsumed by {A, B}
    subsumed_tree = OrGate([AndGate([a, b, c]), AndGate([a, b]), d])
    mcs_subsumed = compute_minimal_cut_sets(subsumed_tree)
    assert mcs_subsumed == [frozenset({"D"}), frozenset({"A", "B"})]

    # 2-of-3 voter ANDed with independent STO -> 3 order-3 minimal cut sets
    mcs_2oo3_sto = compute_minimal_cut_sets(build_sil4_2oo3_with_sto_tree())
    assert mcs_2oo3_sto == [
        frozenset({"COMPUTE_CH_A", "COMPUTE_CH_B", "HW_STO_RELAY"}),
        frozenset({"COMPUTE_CH_A", "COMPUTE_CH_C", "HW_STO_RELAY"}),
        frozenset({"COMPUTE_CH_B", "COMPUTE_CH_C", "HW_STO_RELAY"}),
    ]


def test_exact_independent_pfh_math_for_and_or_kofn() -> None:
    """Verify exact independent PFH equations for AND, OR, and k-of-n gates."""
    e1 = BasicEvent("E1", 0.1)
    e2 = BasicEvent("E2", 0.2)
    e3 = BasicEvent("E3", 0.3)

    # AND: p1 * p2 * p3 = 0.006
    assert math.isclose(evaluate_pfh(AndGate([e1, e2, e3])), 0.006, rel_tol=1e-12)

    # OR: 1 - (1 - 0.1)*(1 - 0.2)*(1 - 0.3) = 1 - 0.504 = 0.496
    assert math.isclose(evaluate_pfh(OrGate([e1, e2, e3])), 0.496, rel_tol=1e-12)

    # 2-of-3 heterogeneous: p1*p2*(1-p3) + p1*(1-p2)*p3 + (1-p1)*p2*p3 + p1*p2*p3
    expected_2oo3 = (
        0.1 * 0.2 * 0.7
        + 0.1 * 0.8 * 0.3
        + 0.9 * 0.2 * 0.3
        + 0.1 * 0.2 * 0.3
    )
    assert math.isclose(evaluate_pfh(KOfNGate(2, [e1, e2, e3])), expected_2oo3, rel_tol=1e-12)

    # Edge cases: 1-of-n == OR, n-of-n == AND
    assert math.isclose(
        evaluate_pfh(KOfNGate(1, [e1, e2, e3])),
        evaluate_pfh(OrGate([e1, e2, e3])),
        rel_tol=1e-12,
    )
    assert math.isclose(
        evaluate_pfh(KOfNGate(3, [e1, e2, e3])),
        evaluate_pfh(AndGate([e1, e2, e3])),
        rel_tol=1e-12,
    )

    # Ultra-small PFH precision without catastrophic cancellation
    tiny_or = OrGate([BasicEvent("T1", 1e-12), BasicEvent("T2", 2e-12)])
    assert math.isclose(evaluate_pfh(tiny_or), 3e-12, rel_tol=1e-11)

    # Exact SIL targets dictionary
    assert SIL_TARGETS == {SIL_2: 1e-6, SIL_3: 1e-7, SIL_4: 1e-8}


def test_scenario1_sil4_2oo3_voter_with_hw_sto_passes() -> None:
    """Scenario 1: 2oo3 voter + independent hardware STO passes SIL-4 with 0 SPOFs."""
    verifier = FaultTreeVerifier()
    bundle = verifier.verify_and_seal(
        tree_id="test-s1-sil4",
        root=build_sil4_2oo3_with_sto_tree(),
        target_sil=SIL_4,
        forbid_spof=True,
    )
    verdict = bundle.verdict

    expected_pfh = (3.0 * (1e-4) ** 2 - 2.0 * (1e-4) ** 3) * 1e-4
    assert verdict.schema_version == FTA_VERDICT_SCHEMA
    assert verdict.sil_gate_passed is True
    assert verdict.top_event_pfh is not None
    assert math.isclose(verdict.top_event_pfh, expected_pfh, rel_tol=1e-12)
    assert verdict.top_event_pfh < SIL_TARGETS[SIL_4]
    assert verdict.minimal_cut_set_count == 3
    assert verdict.min_cut_set_order == 3
    assert verdict.spof_count == 0
    assert verdict.spof_events == []
    assert verdict.blocking_reasons == []
    assert verdict.physical_execution_authorized is False

    assert bundle.schema_version == FTA_PROOF_BUNDLE_SCHEMA
    assert len(bundle.payload_sha256) == 64
    assert len(bundle.attestation_hmac) == 64
    assert bundle.physical_execution_authorized is False
    assert verify_fta_proof_bundle(bundle) is True


def test_scenario2_spof_or_gate_blocked_even_under_pfh_ceiling() -> None:
    """Scenario 2: OR-gate SPOF is blocked by SINGLE_POINT_OF_FAILURE_DETECTED."""
    verifier = FaultTreeVerifier()
    tree = build_spof_or_gate_tree()

    bundle_strict = verifier.verify_and_seal(
        tree_id="test-s2-spof-strict",
        root=tree,
        target_sil=SIL_3,
        forbid_spof=True,
    )
    v = bundle_strict.verdict
    assert v.sil_gate_passed is False
    assert v.top_event_pfh is not None and v.top_event_pfh < SIL_TARGETS[SIL_3]
    assert v.spof_count == 1
    assert v.spof_events == ["SHARED_POWER_BUS"]
    assert v.min_cut_set_order == 1
    assert REASON_SINGLE_POINT_OF_FAILURE in v.blocking_reasons
    assert v.physical_execution_authorized is False
    assert verify_fta_proof_bundle(bundle_strict) is True

    # When forbid_spof=False, the same tree passes SIL-3 since PFH < 1e-7
    verdict_relaxed = verifier.evaluate(
        tree_id="test-s2-spof-relaxed",
        root=tree,
        target_sil=SIL_3,
        forbid_spof=False,
    )
    assert verdict_relaxed.sil_gate_passed is True
    assert verdict_relaxed.physical_execution_authorized is False


def test_scenario3_dual_channel_exceeding_sil3_blocked() -> None:
    """Scenario 3: Dual-channel redundant architecture with PFH = 2.5e-6 > 1e-7 is blocked."""
    verifier = FaultTreeVerifier()
    bundle = verifier.verify_and_seal(
        tree_id="test-s3-exceeds-sil3",
        root=build_dual_channel_exceeding_sil3_tree(),
        target_sil=SIL_3,
        forbid_spof=True,
    )
    v = bundle.verdict

    assert v.sil_gate_passed is False
    assert v.top_event_pfh is not None
    assert math.isclose(v.top_event_pfh, 2.5e-6, rel_tol=1e-12)
    assert v.spof_count == 0
    assert v.min_cut_set_order == 2
    assert v.blocking_reasons == [REASON_PFH_EXCEEDS_SIL_TARGET]
    assert v.physical_execution_authorized is False
    assert verify_fta_proof_bundle(bundle) is True


def test_scenario4_fail_closed_invalid_pfh_and_gate_bounds() -> None:
    """Scenario 4: NaN, Inf, negative, >1.0 PFH, invalid k-of-n, empty gate, unknown SIL fail closed."""
    verifier = FaultTreeVerifier()

    # NaN + negative PFH
    bundle_invalid = verifier.verify_and_seal(
        tree_id="test-s4-nan-neg",
        root=build_invalid_pfh_tree(),
        target_sil=SIL_3,
    )
    v = bundle_invalid.verdict
    assert v.sil_gate_passed is False
    assert v.top_event_pfh is None
    assert REASON_NON_FINITE_PFH in v.blocking_reasons
    assert REASON_OUT_OF_RANGE_PFH in v.blocking_reasons
    assert v.physical_execution_authorized is False
    assert verify_fta_proof_bundle(bundle_invalid) is True

    # +Inf and >1.0 PFH
    v_inf_gt1 = verifier.evaluate(
        tree_id="test-s4-inf-gt1",
        root=OrGate([BasicEvent("INF_E", float("inf")), BasicEvent("GT1_E", 1.05)]),
        target_sil=SIL_2,
    )
    assert v_inf_gt1.sil_gate_passed is False
    assert REASON_NON_FINITE_PFH in v_inf_gt1.blocking_reasons
    assert REASON_OUT_OF_RANGE_PFH in v_inf_gt1.blocking_reasons

    # Bool PFH rejected
    v_bool = verifier.evaluate(
        tree_id="test-s4-bool-pfh",
        root=BasicEvent("BOOL_E", True),  # type: ignore[arg-type]
        target_sil=SIL_2,
    )
    assert v_bool.sil_gate_passed is False
    assert REASON_INVALID_PFH_TYPE in v_bool.blocking_reasons

    # Invalid k-of-n (k=0, k > n)
    v_bad_k = verifier.evaluate(
        tree_id="test-s4-bad-k",
        root=KOfNGate(4, [BasicEvent("A", 1e-4), BasicEvent("B", 1e-4)]),
        target_sil=SIL_3,
    )
    assert v_bad_k.sil_gate_passed is False
    assert REASON_INVALID_K_OF_N in v_bad_k.blocking_reasons

    # Empty gate children
    v_empty = verifier.evaluate(
        tree_id="test-s4-empty-gate",
        root=AndGate([]),
        target_sil=SIL_3,
    )
    assert v_empty.sil_gate_passed is False
    assert REASON_EMPTY_GATE_CHILDREN in v_empty.blocking_reasons

    # Unknown SIL target
    v_bad_sil = verifier.evaluate(
        tree_id="test-s4-unknown-sil",
        root=build_sil4_2oo3_with_sto_tree(),
        target_sil="SIL_99",
    )
    assert v_bad_sil.sil_gate_passed is False
    assert REASON_INVALID_SIL_TARGET in v_bad_sil.blocking_reasons

    # Direct evaluators raise ValueError on invalid inputs
    with pytest.raises(ValueError):
        evaluate_pfh(BasicEvent("E_NAN", float("nan")))
    with pytest.raises(ValueError):
        compute_minimal_cut_sets(KOfNGate(0, [BasicEvent("A", 1e-4)]))


def test_scenario5_negative_hmac_and_digest_tamper_rejection() -> None:
    """Scenario 5: Any mutation to verdict, AST, digest, HMAC, physical flag, or key is rejected."""
    verifier = FaultTreeVerifier(signing_key="custom-test-key-v140")
    bundle = verifier.verify_and_seal(
        tree_id="test-s5-tamper",
        root=build_sil4_2oo3_with_sto_tree(),
        target_sil=SIL_4,
    )
    assert verify_fta_proof_bundle(bundle, signing_key="custom-test-key-v140") is True

    # 1. Verdict tampering
    tampered_verdict = bundle.to_dict()
    tampered_verdict["verdict"]["sil_gate_passed"] = False
    assert verify_fta_proof_bundle(tampered_verdict, signing_key="custom-test-key-v140") is False

    # 2. AST tampering
    tampered_ast = bundle.to_dict()
    tampered_ast["tree_ast"]["gate_id"] = "FORGED_GATE"
    assert verify_fta_proof_bundle(tampered_ast, signing_key="custom-test-key-v140") is False

    # 3. SHA-256 digest tampering
    tampered_digest = bundle.to_dict()
    tampered_digest["payload_sha256"] = "a" * 64
    assert verify_fta_proof_bundle(tampered_digest, signing_key="custom-test-key-v140") is False

    # 4. HMAC tampering
    tampered_hmac = bundle.to_dict()
    tampered_hmac["attestation_hmac"] = "b" * 64
    assert verify_fta_proof_bundle(tampered_hmac, signing_key="custom-test-key-v140") is False

    # 5. physical_execution_authorized tampering
    tampered_phys_top = bundle.to_dict()
    tampered_phys_top["physical_execution_authorized"] = True
    assert verify_fta_proof_bundle(tampered_phys_top, signing_key="custom-test-key-v140") is False

    tampered_phys_verdict = bundle.to_dict()
    tampered_phys_verdict["verdict"]["physical_execution_authorized"] = True
    assert verify_fta_proof_bundle(tampered_phys_verdict, signing_key="custom-test-key-v140") is False

    # 6. Wrong signing key
    assert verify_fta_proof_bundle(bundle, signing_key="wrong-key") is False


def test_physical_execution_authorized_always_false_enforced() -> None:
    """Dataclasses refuse physical_execution_authorized=True at construction time."""
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        FTAVerdict(
            schema_version=FTA_VERDICT_SCHEMA,
            tree_id="bad-verdict",
            target_sil=SIL_4,
            target_pfh_ceiling=1e-8,
            forbid_spof=True,
            sil_gate_passed=True,
            top_event_pfh=1e-12,
            minimal_cut_sets=[["A", "B"]],
            minimal_cut_set_count=1,
            min_cut_set_order=2,
            spof_events=[],
            spof_count=0,
            blocking_reasons=[],
            physical_execution_authorized=True,
        )

    valid_verdict = FaultTreeVerifier().evaluate(
        "ok-tree", build_sil4_2oo3_with_sto_tree(), target_sil=SIL_4
    )
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        FTAProofBundle(
            schema_version=FTA_PROOF_BUNDLE_SCHEMA,
            tree_id="bad-bundle",
            verdict=valid_verdict,
            tree_ast={},
            payload_sha256="0" * 64,
            attestation_hmac="0" * 64,
            physical_execution_authorized=True,
        )


def test_run_v140_fault_tree_suite_deterministic_and_json_serializable() -> None:
    """Suite entrypoint runs all 5 scenarios deterministically with zero fail-opens."""
    suite_a = run_v140_fault_tree_suite()
    suite_b = run_v140_fault_tree_suite()

    assert suite_a["schema_version"] == FTA_SUITE_SCHEMA
    assert suite_a["all_passed"] is True
    assert suite_a["passed_scenarios"] == 5
    assert suite_a["total_scenarios"] == 5
    assert suite_a["fail_open_count"] == 0
    assert suite_a["physical_execution_authorized"] is False
    assert len(suite_a["suite_digest"]) == 64
    assert suite_a == suite_b

    for scenario in suite_a["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False

    # Verify strict JSON round-trip (allow_nan=False guarantees zero NaN/Inf leakage)
    encoded = json.dumps(suite_a, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["schema_version"] == "gpai.v140.fault_tree.v1"
    assert decoded["all_passed"] is True
    assert decoded["physical_execution_authorized"] is False
