"""Tests for GPAI v90.0.0 WS2: Temporal-Logic (STL) Multi-Robot Mission Planner & Formal Plan Gate."""

from __future__ import annotations

from dataclasses import asdict
import json
import math
import pytest

from gpai.formal.stl_mission_verifier import (
    Always,
    And,
    DEFAULT_STL_SIGNING_KEY,
    Eventually,
    INVALID_ROBUSTNESS_SENTINEL,
    MissionPlanTrace,
    Not,
    Or,
    Predicate,
    REASON_EMPTY_TRACE,
    REASON_INVALID_DT,
    REASON_MISMATCHED_SIGNAL_LENGTHS,
    REASON_MISSING_REQUIRED_SIGNAL,
    REASON_NON_FINITE_SIGNAL_VALUE,
    REASON_STL_SPEC_VIOLATED,
    REASON_TEMPORAL_WINDOW_OUT_OF_BOUNDS,
    STL_MISSION_SUITE_SCHEMA,
    STLMissionVerifier,
    SUPPORTED_EMBODIMENTS,
    Until,
    build_default_mission_spec,
    evaluate_stl_robustness,
    run_v90_stl_mission_suite,
    verify_stl_proof_bundle,
)


def _make_trace(signals: dict[str, list[float]], *, mission_id: str = "mission-test") -> MissionPlanTrace:
    return MissionPlanTrace(
        mission_id=mission_id,
        robots=["so-arm-01", "xlerobot-01"],
        embodiments=["SO-ARM100", "XLeRobot"],
        dt_s=0.5,
        signals=signals,
    )


def test_predicate_and_boolean_operators_quantitative_robustness() -> None:
    trace = _make_trace({"x": [1.5, 0.5], "y": [0.4, 0.9]})

    p_ge = Predicate("x", ">=", 1.0)
    p_le = Predicate("y", "<=", 0.7)
    p_gt = Predicate("x", ">", 1.0)
    p_lt = Predicate("y", "<", 0.7)

    assert math.isclose(evaluate_stl_robustness(p_ge, trace, t=0), 0.5)
    assert math.isclose(evaluate_stl_robustness(p_gt, trace, t=0), 0.5)
    assert math.isclose(evaluate_stl_robustness(p_le, trace, t=0), 0.3)
    assert math.isclose(evaluate_stl_robustness(p_lt, trace, t=0), 0.3)

    # Not negates robustness
    assert math.isclose(evaluate_stl_robustness(Not(p_ge), trace, t=0), -0.5)
    # And takes min(0.5, 0.3) = 0.3
    assert math.isclose(evaluate_stl_robustness(And(p_ge, p_le), trace, t=0), 0.3)
    # Or takes max(0.5, 0.3) = 0.5
    assert math.isclose(evaluate_stl_robustness(Or(p_ge, p_le), trace, t=0), 0.5)

    # At t=1: x=0.5 -> rho=-0.5, y=0.9 -> rho=-0.2
    assert math.isclose(evaluate_stl_robustness(And(p_ge, p_le), trace, t=1), -0.5)
    assert math.isclose(evaluate_stl_robustness(Or(p_ge, p_le), trace, t=1), -0.2)


def test_always_and_eventually_operators() -> None:
    trace = _make_trace({"sep": [1.2, 1.0, 0.65, 1.1, 1.3], "goal": [0.1, 0.4, 0.85, 1.15, 0.9]})

    # G_[0,4](sep >= 0.8) -> min at tick 2: 0.65 - 0.8 = -0.15
    g_all = Always(Predicate("sep", ">=", 0.8), 0, 4)
    assert math.isclose(evaluate_stl_robustness(g_all, trace), -0.15)

    # G_[3,4](sep >= 0.8) -> min at tick 3: 1.1 - 0.8 = +0.3
    g_tail = Always(Predicate("sep", ">=", 0.8), 3, 4)
    assert math.isclose(evaluate_stl_robustness(g_tail, trace), 0.3)

    # F_[0,4](goal >= 1.0) -> max at tick 3: 1.15 - 1.0 = +0.15
    f_all = Eventually(Predicate("goal", ">=", 1.0), 0, 4)
    assert math.isclose(evaluate_stl_robustness(f_all, trace), 0.15)

    # F_[0,2](goal >= 1.0) -> max at tick 2: 0.85 - 1.0 = -0.15
    f_early = Eventually(Predicate("goal", ">=", 1.0), 0, 2)
    assert math.isclose(evaluate_stl_robustness(f_early, trace), -0.15)


def test_until_operator_quantitative_semantics() -> None:
    # Safe while approaching until handoff completes at tick 3
    trace_ok = _make_trace(
        {
            "safe": [1.2, 1.1, 1.05, 1.0, 0.5],  # >= 0.8 on ticks 0..3, drops at tick 4
            "done": [0.0, 0.2, 0.5, 1.2, 1.3],   # >= 1.0 at ticks 3, 4
        }
    )
    until_spec = Until(Predicate("safe", ">=", 0.8), Predicate("done", ">=", 1.0), 1, 4)
    # At t'=3: min(done[3]-1.0=0.2, min_{t'' in 0..3}(safe-0.8)=0.2) = 0.2
    # At t'=4: min(done[4]-1.0=0.3, min_{t'' in 0..4}(safe-0.8)=-0.3) = -0.3
    # Max over t' in [1,4] is +0.2
    assert math.isclose(evaluate_stl_robustness(until_spec, trace_ok), 0.2)

    # Violated because safe drops before done reaches 1.0
    trace_bad = _make_trace(
        {
            "safe": [1.2, 0.6, 1.05, 1.0, 1.0],  # dips to 0.6 at tick 1 -> rho = -0.2
            "done": [0.0, 0.2, 0.5, 1.2, 1.3],
        }
    )
    # For t'=1: min(-0.8, -0.2) = -0.8; t'=2: min(-0.5, -0.2) = -0.5;
    # t'=3: min(0.2, -0.2) = -0.2; t'=4: min(0.3, -0.2) = -0.2 -> max = -0.2
    assert math.isclose(evaluate_stl_robustness(until_spec, trace_bad), -0.2)


def test_strict_positive_and_custom_robustness_margin() -> None:
    trace = _make_trace({"sep": [0.80, 0.85, 0.90]})
    spec = Always(Predicate("sep", ">=", 0.80), 0, 2)

    # Exact boundary rho == 0.0 is rejected under strict_positive=True
    strict_verifier = STLMissionVerifier(min_robustness_margin=0.0, strict_positive=True)
    v_strict = strict_verifier.verify(trace, spec)
    assert v_strict.approved is False
    assert math.isclose(v_strict.robustness, 0.0)
    assert v_strict.physical_execution_authorized is False

    # Exact boundary rho == 0.0 is accepted under strict_positive=False
    non_strict = STLMissionVerifier(min_robustness_margin=0.0, strict_positive=False)
    v_non_strict = non_strict.verify(trace, spec)
    assert v_non_strict.approved is True
    assert v_non_strict.physical_execution_authorized is False

    # Positive margin requirement
    trace_margin = _make_trace({"sep": [0.95, 0.92, 0.98]})
    v_fail_margin = strict_verifier.verify(trace_margin, spec, min_robustness_margin=0.15)
    assert v_fail_margin.approved is False  # rho = 0.12 < 0.15
    v_pass_margin = strict_verifier.verify(trace_margin, spec, min_robustness_margin=0.10)
    assert v_pass_margin.approved is True   # rho = 0.12 >= 0.10


def test_counterexample_tick_and_signal_localization() -> None:
    horizon = 20
    signals = {
        "min_pairwise_sep_m": [1.3] * horizon,
        "min_battery_soc_pct": [75.0] * horizon,
        "max_joint_torque_ratio": [0.55] * horizon,
        "handoff_progress": [k / (horizon - 1) * 1.1 for k in range(horizon)],
    }
    signals["min_pairwise_sep_m"][12] = 0.42
    trace = _make_trace(signals, mission_id="mission-sep-breach")

    verifier = STLMissionVerifier()
    verdict = verifier.verify(trace, build_default_mission_spec(horizon - 1))

    assert verdict.approved is False
    assert verdict.valid_numeric is True
    assert math.isclose(verdict.robustness, 0.42 - 0.80, abs_tol=1e-6)
    assert verdict.critical_tick == 12
    assert verdict.critical_signal == "min_pairwise_sep_m"
    assert verdict.counterexample is not None
    assert verdict.counterexample.critical_tick == 12
    assert verdict.counterexample.critical_time_s == pytest.approx(6.0)
    assert verdict.counterexample.critical_signal == "min_pairwise_sep_m"
    assert verdict.counterexample.observed_value == pytest.approx(0.42)
    assert verdict.counterexample.threshold == pytest.approx(0.80)
    assert verdict.counterexample.physical_execution_authorized is False
    assert verdict.physical_execution_authorized is False
    assert any(REASON_STL_SPEC_VIOLATED in r for r in verdict.rejection_reasons)


def test_fail_closed_validation_nan_inf_missing_mismatched_empty() -> None:
    verifier = STLMissionVerifier()
    spec = Always(Predicate("sep", ">=", 0.8), 0, 2)

    # 1. Empty signals dict
    v_empty = verifier.verify(_make_trace({}), spec)
    assert v_empty.approved is False
    assert v_empty.valid_numeric is False
    assert v_empty.robustness == INVALID_ROBUSTNESS_SENTINEL
    assert any(REASON_EMPTY_TRACE in r for r in v_empty.rejection_reasons)
    assert v_empty.physical_execution_authorized is False

    # 2. Mismatched signal lengths
    v_mismatch = verifier.verify(_make_trace({"sep": [1.0, 1.1, 1.2], "batt": [80.0, 79.0]}), spec)
    assert v_mismatch.approved is False
    assert v_mismatch.valid_numeric is False
    assert any(REASON_MISMATCHED_SIGNAL_LENGTHS in r for r in v_mismatch.rejection_reasons)

    # 3. Missing required signal
    v_missing = verifier.verify(_make_trace({"other": [1.0, 1.1, 1.2]}), spec)
    assert v_missing.approved is False
    assert v_missing.valid_numeric is False
    assert any(REASON_MISSING_REQUIRED_SIGNAL in r for r in v_missing.rejection_reasons)

    # 4. NaN value
    v_nan = verifier.verify(_make_trace({"sep": [1.0, float("nan"), 1.2]}), spec)
    assert v_nan.approved is False
    assert v_nan.valid_numeric is False
    assert any(REASON_NON_FINITE_SIGNAL_VALUE in r for r in v_nan.rejection_reasons)

    # 5. +Inf and -Inf values
    for bad_val in (float("inf"), float("-inf")):
        v_inf = verifier.verify(_make_trace({"sep": [1.0, bad_val, 1.2]}), spec)
        assert v_inf.approved is False
        assert v_inf.valid_numeric is False
        assert any(REASON_NON_FINITE_SIGNAL_VALUE in r for r in v_inf.rejection_reasons)

    # 6. Invalid dt_s
    bad_dt = MissionPlanTrace(
        mission_id="bad-dt",
        robots=["r1"],
        embodiments=["SO-ARM100"],
        dt_s=0.0,
        signals={"sep": [1.0, 1.1, 1.2]},
    )
    v_dt = verifier.verify(bad_dt, spec)
    assert v_dt.approved is False
    assert v_dt.valid_numeric is False
    assert any(REASON_INVALID_DT in r for r in v_dt.rejection_reasons)


def test_temporal_window_out_of_bounds_fails_closed() -> None:
    verifier = STLMissionVerifier()
    trace = _make_trace({"sep": [1.2, 1.1, 1.3]})
    # Window [10, 15] is completely outside a 3-tick trace
    spec = Always(Predicate("sep", ">=", 0.8), 10, 15)
    verdict = verifier.verify(trace, spec)

    assert verdict.approved is False
    assert verdict.valid_numeric is False
    assert any(REASON_TEMPORAL_WINDOW_OUT_OF_BOUNDS in r for r in verdict.rejection_reasons)
    assert verdict.physical_execution_authorized is False


def test_oif_v2_proof_bundle_signing_and_tamper_detection() -> None:
    verifier = STLMissionVerifier(signing_key=DEFAULT_STL_SIGNING_KEY)
    trace = _make_trace({"sep": [1.2, 1.1, 1.3]})
    spec = Always(Predicate("sep", ">=", 0.8), 0, 2)
    verdict = verifier.verify(trace, spec)
    bundle = verifier.export_proof_bundle(verdict, trace)

    assert bundle.physical_execution_authorized is False
    assert verify_stl_proof_bundle(bundle, signing_key=DEFAULT_STL_SIGNING_KEY) is True
    assert verify_stl_proof_bundle(asdict(bundle), signing_key=DEFAULT_STL_SIGNING_KEY) is True

    # Wrong signing key fails
    assert verify_stl_proof_bundle(bundle, signing_key="wrong-key") is False

    # Tampered robustness fails
    tampered_rho = asdict(bundle)
    tampered_rho["robustness"] = 99.0
    assert verify_stl_proof_bundle(tampered_rho, signing_key=DEFAULT_STL_SIGNING_KEY) is False

    # Tampered nested verdict fails
    tampered_verdict = asdict(bundle)
    tampered_verdict["verdict"]["approved"] = False
    assert verify_stl_proof_bundle(tampered_verdict, signing_key=DEFAULT_STL_SIGNING_KEY) is False

    # Attempted safety boundary bypass fails
    tampered_auth = asdict(bundle)
    tampered_auth["physical_execution_authorized"] = True
    assert verify_stl_proof_bundle(tampered_auth, signing_key=DEFAULT_STL_SIGNING_KEY) is False


def test_run_v90_stl_mission_suite_end_to_end() -> None:
    result = run_v90_stl_mission_suite()

    assert result["schema_version"] == STL_MISSION_SUITE_SCHEMA == "gpai.v90.stl_mission.v1"
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["physical_execution_authorized"] is False
    assert result["mission_count"] == 5
    assert result["approved_count"] == 1
    assert result["rejected_count"] == 4
    assert result["proof_bundles_verified"] is True
    assert result["tamper_rejected"] is True
    assert set(result["embodiments_covered"]) == set(SUPPORTED_EMBODIMENTS)
    assert len(result["suite_bundle_sha256"]) == 64

    # Strict JSON serializability (no NaN / Inf tokens anywhere)
    encoded = json.dumps(result, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["schema_version"] == "gpai.v90.stl_mission.v1"

    # Verify individual mission expectations
    missions = {m["mission_id"]: m for m in result["missions"]}
    m1 = missions["mission-01-nominal-cooperative-handoff"]
    m2 = missions["mission-02-pairwise-separation-breach"]
    m3 = missions["mission-03-battery-reserve-depletion"]
    m4 = missions["mission-04-handoff-liveness-failure"]
    m5 = missions["mission-05-corrupt-nan-sensor-injection"]

    assert m1["approved"] is True and m1["robustness"] > 0.0
    assert m2["approved"] is False and m2["critical_tick"] == 12
    assert m2["critical_signal"] == "min_pairwise_sep_m"
    assert m3["approved"] is False and m3["critical_tick"] == 18
    assert m3["critical_signal"] == "min_battery_soc_pct"
    assert m4["approved"] is False and m4["critical_signal"] == "handoff_progress"
    assert m5["approved"] is False and m5["valid_numeric"] is False

    # Every mission verdict, counterexample, and proof bundle enforces physical_execution_authorized=False
    for m in result["missions"]:
        assert m["physical_execution_authorized"] is False
        if m["counterexample"] is not None:
            assert m["counterexample"]["physical_execution_authorized"] is False
    for b in result["proof_bundles"]:
        assert b["physical_execution_authorized"] is False


def test_suite_determinism() -> None:
    r1 = run_v90_stl_mission_suite()
    r2 = run_v90_stl_mission_suite()
    assert r1["suite_bundle_sha256"] == r2["suite_bundle_sha256"]
    assert r1 == r2
