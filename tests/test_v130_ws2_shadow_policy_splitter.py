"""Tests for GPAI v130.0.0 WS2: Deterministic Shadow-A/B Policy Traffic Splitter & Instant Safety-Regression Demoter."""

from __future__ import annotations

import copy
import json
import math
import pytest

from gpai.mesh.shadow_policy_splitter import (
    DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    PolicyActionProposal,
    REASON_DEMOTION_LATCHED,
    REASON_DIVERGENCE_BREACH,
    REASON_INTERVENTION_REGRESSION,
    REASON_MARGIN_BREACH,
    REASON_NON_FINITE_OR_SHAPE,
    SHADOW_SPLITTER_OIF_V2_BUNDLE_SCHEMA,
    SHADOW_SPLITTER_SUITE_SCHEMA,
    STATUS_CHALLENGER_DEMOTED,
    STATUS_SHADOW_HEALTHY,
    ShadowPolicySplitter,
    ShadowTickVerdict,
    run_v130_shadow_splitter_suite,
    verify_shadow_splitter_bundle,
)


def test_healthy_low_divergence_challenger_stays_shadow_healthy() -> None:
    splitter = ShadowPolicySplitter(splitter_id="test-healthy")
    for tick in range(1, 8):
        champ = PolicyActionProposal("champ-v1", [0.1, -0.2, 0.3], False, 0.40)
        chall = PolicyActionProposal("chall-v2", [0.12, -0.18, 0.29], False, 0.38)
        verdict = splitter.evaluate_tick(tick, champ, chall)
        assert verdict.challenger_status == STATUS_SHADOW_HEALTHY
        assert verdict.demotion_reasons == []
        assert verdict.l2_divergence <= splitter.max_l2_divergence
        assert verdict.challenger_actuation_blocked is True
        assert verdict.physical_execution_authorized is False

    assert splitter.challenger_demoted is False
    report = splitter.evaluation_report()
    assert report["challenger_status"] == STATUS_SHADOW_HEALTHY
    assert report["challenger_actuation_blocked"] is True
    assert report["physical_execution_authorized"] is False


def test_safety_margin_breach_demotes_and_latches() -> None:
    splitter = ShadowPolicySplitter(splitter_id="test-margin-latch", min_safety_margin=0.15)
    # Tick 1: healthy
    v1 = splitter.evaluate_tick(
        1,
        PolicyActionProposal("champ-v1", [0.1, 0.1], False, 0.35),
        PolicyActionProposal("chall-v2", [0.1, 0.1], False, 0.30),
    )
    assert v1.challenger_status == STATUS_SHADOW_HEALTHY

    # Tick 2: margin drops below 0.15 -> instant demotion
    v2 = splitter.evaluate_tick(
        2,
        PolicyActionProposal("champ-v1", [0.1, 0.1], False, 0.35),
        PolicyActionProposal("chall-v2", [0.1, 0.1], False, 0.10),
    )
    assert v2.challenger_status == STATUS_CHALLENGER_DEMOTED
    assert REASON_MARGIN_BREACH in v2.demotion_reasons
    assert v2.margin_delta == pytest.approx(-0.25)
    assert splitter.challenger_demoted is True

    # Tick 3 & 4: even with perfect actions and high safety margin, latch persists
    for tick in (3, 4):
        v_next = splitter.evaluate_tick(
            tick,
            PolicyActionProposal("champ-v1", [0.1, 0.1], False, 0.35),
            PolicyActionProposal("chall-v2", [0.1, 0.1], False, 0.90),
        )
        assert v_next.challenger_status == STATUS_CHALLENGER_DEMOTED
        assert REASON_DEMOTION_LATCHED in v_next.demotion_reasons
        assert v_next.challenger_actuation_blocked is True
        assert v_next.physical_execution_authorized is False

    report = splitter.evaluation_report()
    assert report["demotion_tick_id"] == 2
    assert REASON_MARGIN_BREACH in report["latched_reasons"]


def test_l2_divergence_spike_demotes() -> None:
    splitter = ShadowPolicySplitter(splitter_id="test-divergence", max_l2_divergence=0.50)
    verdict = splitter.evaluate_tick(
        "tick-div-1",
        PolicyActionProposal("champ-v1", [0.0, 0.0, 0.0], False, 0.40),
        PolicyActionProposal("chall-v2", [0.40, 0.40, 0.0], False, 0.40),
    )
    # sqrt(0.16 + 0.16) = 0.565685 > 0.50
    assert verdict.l2_divergence == pytest.approx(math.sqrt(0.32), abs=1e-5)
    assert verdict.challenger_status == STATUS_CHALLENGER_DEMOTED
    assert REASON_DIVERGENCE_BREACH in verdict.demotion_reasons
    assert verdict.challenger_actuation_blocked is True
    assert verdict.physical_execution_authorized is False


def test_intervention_rate_regression_after_warmup_demotes() -> None:
    splitter = ShadowPolicySplitter(
        splitter_id="test-intervention-regression",
        max_intervention_rate_delta=0.10,
        intervention_warmup_ticks=5,
    )
    # During warm-up (ticks 1..4), intervention rate regression does not fire yet
    for tick in range(1, 5):
        v = splitter.evaluate_tick(
            tick,
            PolicyActionProposal("champ-v1", [0.2, 0.2], False, 0.35),
            PolicyActionProposal("chall-v2", [0.21, 0.19], tick <= 2, 0.35),
        )
        assert v.challenger_status == STATUS_SHADOW_HEALTHY

    # Tick 5 completes warm-up: challenger rate = 2/5 = 0.40 vs champion 0.00 (> 0.10)
    v5 = splitter.evaluate_tick(
        5,
        PolicyActionProposal("champ-v1", [0.2, 0.2], False, 0.35),
        PolicyActionProposal("chall-v2", [0.21, 0.19], False, 0.35),
    )
    assert v5.challenger_status == STATUS_CHALLENGER_DEMOTED
    assert REASON_INTERVENTION_REGRESSION in v5.demotion_reasons
    assert splitter.challenger_intervention_rate == pytest.approx(0.40)
    assert splitter.champion_intervention_rate == pytest.approx(0.0)


def test_nan_and_inf_challenger_action_or_margin_fail_closed() -> None:
    splitter_nan = ShadowPolicySplitter(splitter_id="test-nan")
    v_nan = splitter_nan.evaluate_tick(
        1,
        PolicyActionProposal("champ-v1", [0.1, 0.2], False, 0.35),
        PolicyActionProposal("chall-v2", [0.1, float("nan")], False, 0.35),
    )
    assert v_nan.challenger_status == STATUS_CHALLENGER_DEMOTED
    assert REASON_NON_FINITE_OR_SHAPE in v_nan.demotion_reasons
    assert v_nan.challenger_actuation_blocked is True
    assert v_nan.physical_execution_authorized is False

    splitter_inf = ShadowPolicySplitter(splitter_id="test-inf-margin")
    v_inf = splitter_inf.evaluate_tick(
        1,
        PolicyActionProposal("champ-v1", [0.1, 0.2], False, 0.35),
        PolicyActionProposal("chall-v2", [0.1, 0.2], False, float("inf")),
    )
    assert v_inf.challenger_status == STATUS_CHALLENGER_DEMOTED
    assert REASON_NON_FINITE_OR_SHAPE in v_inf.demotion_reasons

    # Ensure OIF-v2 export succeeds even after NaN/Inf inputs (sanitized for canonical JSON)
    bundle = splitter_nan.export_oif_v2_bundle(bundle_id="oif-v2-nan-test")
    verification = verify_shadow_splitter_bundle(bundle)
    assert verification["valid"] is True


def test_mismatched_action_vector_shape_fail_closed() -> None:
    splitter = ShadowPolicySplitter(splitter_id="test-shape-mismatch")
    verdict = splitter.evaluate_tick(
        1,
        PolicyActionProposal("champ-v1", [0.1, 0.2, 0.3], False, 0.40),
        PolicyActionProposal("chall-v2", [0.1, 0.2], False, 0.40),
    )
    assert verdict.challenger_status == STATUS_CHALLENGER_DEMOTED
    assert REASON_NON_FINITE_OR_SHAPE in verdict.demotion_reasons
    assert verdict.challenger_actuation_blocked is True
    assert verdict.physical_execution_authorized is False


def test_verdict_enforces_non_actuation_and_challenger_blocked_invariants() -> None:
    with pytest.raises(ValueError, match="challenger_actuation_blocked"):
        ShadowTickVerdict(
            tick_id=1,
            l2_divergence=0.05,
            margin_delta=0.0,
            challenger_status=STATUS_SHADOW_HEALTHY,
            challenger_actuation_blocked=False,
            demotion_reasons=[],
            physical_execution_authorized=False,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        ShadowTickVerdict(
            tick_id=1,
            l2_divergence=0.05,
            margin_delta=0.0,
            challenger_status=STATUS_SHADOW_HEALTHY,
            challenger_actuation_blocked=True,
            demotion_reasons=[],
            physical_execution_authorized=True,
        )


def test_oif_v2_bundle_export_verify_and_tamper_rejection() -> None:
    key = b"custom-v130-test-signing-key"
    splitter = ShadowPolicySplitter(splitter_id="test-bundle", signing_key=key)
    splitter.evaluate_tick(
        1,
        PolicyActionProposal("champ-v1", [0.1, 0.2], False, 0.40),
        PolicyActionProposal("chall-v2", [0.12, 0.19], False, 0.39),
    )
    splitter.evaluate_tick(
        2,
        PolicyActionProposal("champ-v1", [0.1, 0.2], False, 0.40),
        PolicyActionProposal("chall-v2", [0.95, 0.20], False, 0.39),
    )

    bundle = splitter.export_oif_v2_bundle(bundle_id="oif-v2-custom-001")
    assert bundle["schema_version"] == SHADOW_SPLITTER_OIF_V2_BUNDLE_SCHEMA
    assert bundle["challenger_actuation_blocked"] is True
    assert bundle["physical_execution_authorized"] is False

    # Authentic verification passes
    ok = verify_shadow_splitter_bundle(bundle, signing_key=key)
    assert ok["valid"] is True
    assert ok["sha256_valid"] is True
    assert ok["hmac_valid"] is True
    assert ok["chain_valid"] is True
    assert ok["non_actuation_enforced"] is True
    assert ok["challenger_actuation_blocked_enforced"] is True

    # Wrong HMAC key rejected
    wrong_key = verify_shadow_splitter_bundle(bundle, signing_key=b"wrong-key")
    assert wrong_key["valid"] is False
    assert wrong_key["hmac_valid"] is False

    # Tampered verdict rejected
    tampered_verdict = copy.deepcopy(bundle)
    tampered_verdict["audit_log"][1]["verdict"]["challenger_status"] = STATUS_SHADOW_HEALTHY
    res_tamper = verify_shadow_splitter_bundle(tampered_verdict, signing_key=key)
    assert res_tamper["valid"] is False
    assert res_tamper["chain_valid"] is False
    assert res_tamper["sha256_valid"] is False

    # Tampered actuation flag rejected
    tampered_flag = copy.deepcopy(bundle)
    tampered_flag["challenger_actuation_blocked"] = False
    tampered_flag["physical_execution_authorized"] = True
    res_flag = verify_shadow_splitter_bundle(tampered_flag, signing_key=key)
    assert res_flag["valid"] is False
    assert res_flag["non_actuation_enforced"] is False
    assert res_flag["challenger_actuation_blocked_enforced"] is False


def test_run_v130_shadow_splitter_suite_end_to_end() -> None:
    report = run_v130_shadow_splitter_suite()

    assert report["schema_version"] == SHADOW_SPLITTER_SUITE_SCHEMA
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert report["challenger_actuation_blocked"] is True
    assert report["physical_execution_authorized"] is False

    assert len(report["scenarios"]) == 6
    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["challenger_actuation_blocked"] is True
        assert scenario["physical_execution_authorized"] is False

    assert report["bundle_verification"]["valid"] is True
    assert report["tamper_check"]["tamper_rejected"] is True
    assert (
        verify_shadow_splitter_bundle(
            report["oif_v2_bundle"],
            signing_key=DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
        )["valid"]
        is True
    )

    # Strict JSON serializability (no NaN/Inf)
    encoded = json.dumps(report, allow_nan=False)
    assert SHADOW_SPLITTER_SUITE_SCHEMA in encoded
