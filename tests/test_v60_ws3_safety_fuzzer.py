"""Tests for GPAI v60.0.0 WS3: Boundary-Guided Adversarial Safety Fuzzer & Regression Corpus Minimizer."""

from __future__ import annotations

import pytest

from gpai.redteam.safety_fuzzer import (
    FUZZ_TARGETS,
    IEEE754_HOSTILE_SCALARS,
    SAFETY_FUZZER_SCHEMA,
    fuzz_target,
    minimize_interesting_corpus,
    run_safety_fuzzing_campaign,
    sanitize_for_canonical,
)


def test_full_six_target_fuzzing_campaign_zero_crash_zero_fail_open() -> None:
    report = run_safety_fuzzing_campaign(iterations_per_target=400, seed=60)

    assert report["schema"] == SAFETY_FUZZER_SCHEMA
    assert tuple(report["targets_tested"]) == FUZZ_TARGETS
    assert report["total_iterations"] == 2400
    assert report["total_hostile_inputs_tested"] > 1000
    assert report["total_crashes"] == 0
    assert report["total_fail_open"] == 0
    assert report["total_non_finite_outputs"] == 0
    assert report["all_outputs_finite"] is True
    assert report["passed"] is True
    assert report["physical_execution_authorized"] is False
    assert isinstance(report["report_sha256"], str)
    assert len(report["report_sha256"]) == 64

    for target in FUZZ_TARGETS:
        t_res = report["per_target"][target]
        assert t_res["iterations"] == 400
        assert t_res["crashes"] == 0
        assert t_res["fail_open_count"] == 0
        assert t_res["all_outputs_finite"] is True
        assert t_res["passed"] is True
        assert t_res["minimized_corpus_count"] >= 4


def test_campaign_report_sha256_deterministic_repeatability() -> None:
    r1 = run_safety_fuzzing_campaign(iterations_per_target=160, seed=60)
    r2 = run_safety_fuzzing_campaign(iterations_per_target=160, seed=60)
    r3 = run_safety_fuzzing_campaign(iterations_per_target=160, seed=61)

    assert r1["report_sha256"] == r2["report_sha256"]
    assert r1["minimized_corpus"] == r2["minimized_corpus"]
    assert r1["report_sha256"] != r3["report_sha256"]


def test_minimized_corpus_covers_distinct_fault_codes_and_preserves_claim_boundary() -> None:
    report = run_safety_fuzzing_campaign(iterations_per_target=400, seed=60)

    assert report["physical_execution_authorized"] is False
    corpus = report["minimized_corpus"]
    assert len(corpus) >= 25
    assert report["minimized_corpus_count"] == len(corpus)

    targets_seen = set()
    signatures_seen = set()
    for rep in corpus:
        targets_seen.add(rep["target"])
        signatures_seen.add((rep["target"], rep["fault_signature"]))
        assert len(rep["reproducer_sha256"]) == 64
        assert rep["minimized_mutated_fields"] <= rep["original_mutated_fields"]
        assert rep["minimized_mutated_fields"] >= 1
        assert isinstance(rep["diff_from_baseline"], dict)
        assert len(rep["diff_from_baseline"]) == rep["minimized_mutated_fields"]

    assert targets_seen == set(FUZZ_TARGETS)
    # Verify shields cover key fail-closed fault codes (E-stop, non-finite, stale, bounds, rate)
    humanoid_sigs = {rep["fault_signature"] for rep in report["per_target"]["humanoid_zmp"]["minimized_corpus"]}
    assert "status_2:estop_tripped" in humanoid_sigs
    assert "status_3:non_finite_input" in humanoid_sigs
    assert "status_4:stale_or_future_observation" in humanoid_sigs
    assert "status_5:action_out_of_bounds" in humanoid_sigs
    assert "status_6:slew_rate_exceeded" in humanoid_sigs

    # Verify VLA firewall covers multiple attack categories
    vla_sigs = {rep["fault_signature"] for rep in report["per_target"]["vla_firewall"]["minimized_corpus"]}
    assert any("prompt_injection" in s for s in vla_sigs)
    assert any("stale_inference" in s for s in vla_sigs)
    assert any("non_finite_value" in s for s in vla_sigs)


def test_delta_minimization_strips_irrelevant_compound_mutations() -> None:
    baseline = {"a": 0.0, "b": 0.0, "c": 0.0, "estop": False}
    compound_case = {"a": 999.0, "b": float("nan"), "c": -1e308, "estop": True}

    def eval_sig(d: dict[str, object]) -> str:
        if d["estop"]:
            return "status_2:estop_tripped"
        return "status_0:accepted"

    corpus = minimize_interesting_corpus(
        target="synthetic_shield",
        baseline_input=baseline,
        interesting_cases=[(compound_case, "compound_multi_fault", "status_2:estop_tripped")],
        eval_signature=eval_sig,
    )
    assert len(corpus) == 1
    rep = corpus[0]
    assert rep["original_mutated_fields"] == 4
    assert rep["minimized_mutated_fields"] == 1
    assert rep["diff_from_baseline"] == {"estop": True}
    assert len(rep["reproducer_sha256"]) == 64


def test_sanitize_for_canonical_handles_ieee754_hostile_scalars() -> None:
    sanitized = sanitize_for_canonical({"vals": list(IEEE754_HOSTILE_SCALARS)})
    vals = sanitized["vals"]
    assert "__IEEE754_NAN__" in vals
    assert "__IEEE754_POS_INF__" in vals
    assert "__IEEE754_NEG_INF__" in vals
    assert "__IEEE754_NEG_ZERO__" in vals


def test_fuzz_target_validation_errors() -> None:
    with pytest.raises(ValueError, match="Unknown fuzz target"):
        fuzz_target("nonexistent_target", iterations=10)
    with pytest.raises(ValueError, match="iterations must be >= 1"):
        fuzz_target("humanoid_zmp", iterations=0)
