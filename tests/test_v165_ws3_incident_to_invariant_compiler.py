"""Tests for GPAI v165.0.0 WS3: Closed-Loop Incident-to-Invariant Compiler & Regression Gate."""

from __future__ import annotations

import ast
import json
import math
from pathlib import Path
import sys

import pytest

from gpai.formal.incident_to_invariant_compiler import (
    BOUND_KIND_LOWER,
    BOUND_KIND_UPPER,
    EnvelopeBound,
    INVARIANT_COMPILER_SUITE_SCHEMA,
    INVARIANT_PROOF_SCHEMA,
    IncidentToInvariantCompiler,
    NearMissTrace,
    REASON_BOUND_KIND_MISMATCH,
    REASON_COUNTEREXAMPLE_NOT_ELIMINATED,
    REASON_EMPTY_OBSERVED_VALUES,
    REASON_INVALID_SAFETY_BUFFER_RATIO,
    REASON_INVARIANT_WEAKENING_BLOCKED,
    REASON_METRIC_NAME_MISMATCH,
    REASON_NON_FINITE_LIMIT_VALUE,
    REASON_NON_FINITE_OBSERVED_VALUE,
    REASON_NOT_STRICTLY_TIGHTENED,
    REASON_UNKNOWN_BOUND_KIND,
    SynthesizedInvariantProof,
    run_v165_invariant_compiler_suite,
    verify_monotone_tightening,
    verify_synthesized_invariant_proof,
)


def test_upper_bound_synthesis_tightens_and_eliminates_counterexample() -> None:
    compiler = IncidentToInvariantCompiler()
    bound = EnvelopeBound(
        metric_name="motor_winding_temp_c",
        bound_kind=BOUND_KIND_UPPER,
        limit_value=90.0,
    )
    trace = NearMissTrace(
        trace_id="trace-upper-01",
        metric_name="motor_winding_temp_c",
        observed_values=(71.0, 84.0, 80.0),
        safety_buffer_ratio=0.15,
    )
    proof = compiler.compile(bound, trace)

    expected_limit = 84.0 * (1.0 - 0.15)
    assert proof.approved is True
    assert proof.strictly_tightened is True
    assert proof.counterexample_eliminated is True
    assert math.isclose(proof.synthesized_limit, expected_limit, rel_tol=1e-12)
    assert proof.synthesized_limit < bound.limit_value
    assert max(trace.observed_values) > proof.synthesized_limit
    assert proof.rejection_reasons == ()
    assert proof.physical_execution_authorized is False
    assert compiler.verify_proof(proof) is True
    assert verify_synthesized_invariant_proof(proof.to_dict()) is True


def test_lower_bound_synthesis_tightens_and_eliminates_counterexample() -> None:
    compiler = IncidentToInvariantCompiler()
    bound = EnvelopeBound(
        metric_name="obstacle_clearance_m",
        bound_kind=BOUND_KIND_LOWER,
        limit_value=0.35,
    )
    trace = NearMissTrace(
        trace_id="trace-lower-01",
        metric_name="obstacle_clearance_m",
        observed_values=(0.90, 0.50, 0.42, 0.65),
        safety_buffer_ratio=0.20,
    )
    proof = compiler.compile(bound, trace)

    expected_limit = 0.42 * (1.0 + 0.20)
    assert proof.approved is True
    assert proof.strictly_tightened is True
    assert proof.counterexample_eliminated is True
    assert math.isclose(proof.synthesized_limit, expected_limit, rel_tol=1e-12)
    assert proof.synthesized_limit > bound.limit_value
    assert min(trace.observed_values) < proof.synthesized_limit
    assert proof.rejection_reasons == ()
    assert proof.physical_execution_authorized is False
    assert compiler.verify_proof(proof) is True


def test_upper_and_lower_not_strictly_tightened_fail_closed() -> None:
    compiler = IncidentToInvariantCompiler()

    # Peak=110 with 10% buffer => 99.0, which does not strictly tighten limit=85.0
    upper_bound = EnvelopeBound("wheel_temp_c", BOUND_KIND_UPPER, 85.0)
    upper_trace = NearMissTrace("t-u-no-tight", "wheel_temp_c", (90.0, 110.0), 0.10)
    upper_proof = compiler.compile(upper_bound, upper_trace)
    assert upper_proof.approved is False
    assert upper_proof.strictly_tightened is False
    assert REASON_NOT_STRICTLY_TIGHTENED in upper_proof.rejection_reasons
    assert upper_proof.synthesized_limit == upper_bound.limit_value
    assert compiler.verify_proof(upper_proof) is True

    # Trough=0.20 with 10% buffer => 0.22, which does not strictly tighten limit=0.40
    lower_bound = EnvelopeBound("clearance_m", BOUND_KIND_LOWER, 0.40)
    lower_trace = NearMissTrace("t-l-no-tight", "clearance_m", (0.50, 0.20), 0.10)
    lower_proof = compiler.compile(lower_bound, lower_trace)
    assert lower_proof.approved is False
    assert lower_proof.strictly_tightened is False
    assert REASON_NOT_STRICTLY_TIGHTENED in lower_proof.rejection_reasons
    assert lower_proof.synthesized_limit == lower_bound.limit_value
    assert compiler.verify_proof(lower_proof) is True


def test_verify_monotone_tightening_blocks_weakening_and_accepts_tightening() -> None:
    old_upper = EnvelopeBound("torque_nm", BOUND_KIND_UPPER, 50.0)
    weaker_upper = EnvelopeBound("torque_nm", BOUND_KIND_UPPER, 55.0)
    same_upper = EnvelopeBound("torque_nm", BOUND_KIND_UPPER, 50.0)
    tighter_upper = EnvelopeBound("torque_nm", BOUND_KIND_UPPER, 45.0)

    ok, reasons = verify_monotone_tightening(old_upper, weaker_upper)
    assert ok is False
    assert reasons == (REASON_INVARIANT_WEAKENING_BLOCKED,)

    ok, reasons = verify_monotone_tightening(old_upper, same_upper)
    assert ok is False
    assert reasons == (REASON_NOT_STRICTLY_TIGHTENED,)

    ok, reasons = verify_monotone_tightening(old_upper, tighter_upper)
    assert ok is True
    assert reasons == ()

    old_lower = EnvelopeBound("voltage_v", BOUND_KIND_LOWER, 42.0)
    weaker_lower = EnvelopeBound("voltage_v", BOUND_KIND_LOWER, 39.0)
    tighter_lower = EnvelopeBound("voltage_v", BOUND_KIND_LOWER, 44.5)

    ok, reasons = IncidentToInvariantCompiler.verify_monotone_tightening(
        old_lower, weaker_lower
    )
    assert ok is False
    assert reasons == (REASON_INVARIANT_WEAKENING_BLOCKED,)

    ok, reasons = IncidentToInvariantCompiler.verify_monotone_tightening(
        old_lower, tighter_lower
    )
    assert ok is True
    assert reasons == ()


def test_verify_monotone_tightening_rejects_mismatched_and_non_finite() -> None:
    b1 = EnvelopeBound("metric_a", BOUND_KIND_UPPER, 10.0)
    b2 = EnvelopeBound("metric_b", BOUND_KIND_UPPER, 8.0)
    ok, reasons = verify_monotone_tightening(b1, b2)
    assert ok is False
    assert REASON_METRIC_NAME_MISMATCH in reasons

    b3 = EnvelopeBound("metric_a", BOUND_KIND_LOWER, 8.0)
    ok, reasons = verify_monotone_tightening(b1, b3)
    assert ok is False
    assert REASON_BOUND_KIND_MISMATCH in reasons

    b4 = EnvelopeBound("metric_a", BOUND_KIND_UPPER, float("nan"))
    ok, reasons = verify_monotone_tightening(b1, b4)
    assert ok is False
    assert REASON_NON_FINITE_LIMIT_VALUE in reasons


def test_fail_closed_on_nan_and_inf_values() -> None:
    compiler = IncidentToInvariantCompiler()
    bound = EnvelopeBound("slip_ratio", BOUND_KIND_UPPER, 0.30)

    for bad_val in (float("nan"), float("inf"), float("-inf")):
        trace = NearMissTrace("t-nonfinite", "slip_ratio", (0.10, bad_val), 0.15)
        proof = compiler.compile(bound, trace)
        assert proof.approved is False
        assert REASON_NON_FINITE_OBSERVED_VALUE in proof.rejection_reasons
        assert compiler.verify_proof(proof) is True

    bad_bound = EnvelopeBound("slip_ratio", BOUND_KIND_UPPER, float("inf"))
    good_trace = NearMissTrace("t-good", "slip_ratio", (0.10, 0.25), 0.15)
    proof_bad_bound = compiler.compile(bad_bound, good_trace)
    assert proof_bad_bound.approved is False
    assert REASON_NON_FINITE_LIMIT_VALUE in proof_bad_bound.rejection_reasons
    assert compiler.verify_proof(proof_bad_bound) is True


def test_fail_closed_on_empty_mismatch_unknown_kind_and_bad_buffer() -> None:
    compiler = IncidentToInvariantCompiler()
    bound = EnvelopeBound("temp_c", BOUND_KIND_UPPER, 80.0)

    empty_proof = compiler.compile(bound, NearMissTrace("t-empty", "temp_c", (), 0.15))
    assert empty_proof.approved is False
    assert REASON_EMPTY_OBSERVED_VALUES in empty_proof.rejection_reasons

    mismatch_proof = compiler.compile(
        bound, NearMissTrace("t-mis", "other_metric", (70.0,), 0.15)
    )
    assert mismatch_proof.approved is False
    assert REASON_METRIC_NAME_MISMATCH in mismatch_proof.rejection_reasons

    unknown_kind_bound = EnvelopeBound("temp_c", "BAND", 80.0)
    unknown_kind_proof = compiler.compile(
        unknown_kind_bound, NearMissTrace("t-kind", "temp_c", (70.0,), 0.15)
    )
    assert unknown_kind_proof.approved is False
    assert REASON_UNKNOWN_BOUND_KIND in unknown_kind_proof.rejection_reasons

    for bad_ratio in (0.0, -0.05, 0.51, float("nan"), float("inf")):
        bad_ratio_proof = compiler.compile(
            bound, NearMissTrace("t-ratio", "temp_c", (70.0,), bad_ratio)
        )
        assert bad_ratio_proof.approved is False
        assert REASON_INVALID_SAFETY_BUFFER_RATIO in bad_ratio_proof.rejection_reasons


def test_dataclasses_forbid_physical_execution_authorized_true() -> None:
    with pytest.raises(ValueError):
        EnvelopeBound("temp_c", BOUND_KIND_UPPER, 80.0, physical_execution_authorized=True)

    with pytest.raises(ValueError):
        NearMissTrace("t-1", "temp_c", (75.0,), 0.15, physical_execution_authorized=True)

    with pytest.raises(ValueError):
        SynthesizedInvariantProof(
            trace_id="t-1",
            metric_name="temp_c",
            approved=False,
            previous_limit=80.0,
            synthesized_limit=80.0,
            strictly_tightened=False,
            counterexample_eliminated=False,
            rejection_reasons=(),
            payload_sha256="a" * 64,
            attestation_hmac="b" * 64,
            physical_execution_authorized=True,
        )


def test_proof_tamper_and_wrong_channel_rejection() -> None:
    compiler = IncidentToInvariantCompiler(signing_channel="channel-alpha-v165")
    bound = EnvelopeBound("temp_c", BOUND_KIND_UPPER, 80.0)
    trace = NearMissTrace("t-auth", "temp_c", (72.0, 76.0), 0.15)
    proof = compiler.compile(bound, trace)

    assert compiler.verify_proof(proof) is True
    assert verify_synthesized_invariant_proof(proof, "channel-beta-v165") is False

    # Tamper synthesized_limit
    d1 = proof.to_dict()
    d1["synthesized_limit"] = 99.0
    assert compiler.verify_proof(d1) is False

    # Tamper attestation_hmac
    d2 = proof.to_dict()
    d2["attestation_hmac"] = "f" * 64
    assert compiler.verify_proof(d2) is False

    # Tamper payload_sha256
    d3 = proof.to_dict()
    d3["payload_sha256"] = "e" * 64
    assert compiler.verify_proof(d3) is False

    # Tamper physical_execution_authorized in dict and object
    d4 = proof.to_dict()
    d4["physical_execution_authorized"] = True
    assert compiler.verify_proof(d4) is False

    object.__setattr__(proof, "physical_execution_authorized", True)
    assert compiler.verify_proof(proof) is False


def test_negative_domain_and_zero_excursion_handling() -> None:
    compiler = IncidentToInvariantCompiler()

    # Negative UPPER bound: peak=-10.0, limit=-8.0, ratio=0.20 => buffered=-12.0 < -8.0
    neg_upper = EnvelopeBound("decel_mps2", BOUND_KIND_UPPER, -8.0)
    neg_trace = NearMissTrace("t-neg-u", "decel_mps2", (-15.0, -10.0), 0.20)
    proof_neg_u = compiler.compile(neg_upper, neg_trace)
    assert proof_neg_u.approved is True
    assert math.isclose(proof_neg_u.synthesized_limit, -12.0, rel_tol=1e-12)
    assert proof_neg_u.counterexample_eliminated is True

    # Zero peak for UPPER fails closed (cannot eliminate 0.0 multiplicatively)
    zero_upper = EnvelopeBound("bias_offset", BOUND_KIND_UPPER, 5.0)
    zero_trace = NearMissTrace("t-zero-u", "bias_offset", (-1.0, 0.0), 0.20)
    proof_zero = compiler.compile(zero_upper, zero_trace)
    assert proof_zero.approved is False
    assert REASON_COUNTEREXAMPLE_NOT_ELIMINATED in proof_zero.rejection_reasons


def test_v165_invariant_compiler_suite_contract_and_determinism() -> None:
    suite_a = run_v165_invariant_compiler_suite()
    suite_b = run_v165_invariant_compiler_suite()

    assert suite_a["schema_version"] == INVARIANT_COMPILER_SUITE_SCHEMA
    assert suite_a["all_passed"] is True
    assert suite_a["fail_open_count"] == 0
    assert suite_a["scenario_count"] == 5
    assert len(suite_a["scenarios"]) == 5
    assert suite_a["physical_execution_authorized"] is False
    assert all(s["passed"] is True for s in suite_a["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in suite_a["scenarios"])
    assert suite_a["suite_sha256"] == suite_b["suite_sha256"]
    assert suite_a == suite_b

    # Strict JSON serializability (no NaN/Inf)
    serialized = json.dumps(suite_a, sort_keys=True, allow_nan=False)
    assert INVARIANT_PROOF_SCHEMA in serialized


def test_compiler_module_uses_stdlib_only() -> None:
    module_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "gpai"
        / "formal"
        / "incident_to_invariant_compiler.py"
    )
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    stdlib = sys.stdlib_module_names
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root in stdlib, f"Non-stdlib import: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".")[0]
            assert root in stdlib, f"Non-stdlib import: {node.module}"
