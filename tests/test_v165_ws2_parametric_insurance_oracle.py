"""Tests for GPAI v165.0.0 WS2: Parametric Robotics Insurance & Risk-Pool Oracle."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json

import pytest

from gpai.compliance.parametric_insurance_oracle import (
    ACTION_CLAIM_DENIED,
    ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM,
    ACTION_COVERAGE_SUSPENDED,
    ACTION_POLICY_BOUND,
    ASIL_D,
    FleetUnderwritingSnapshot,
    ParametricClaimRequest,
    ParametricInsuranceOracle,
    ParametricOracleVerdict,
    REASON_BROKEN_BLACKBOX_CHAIN,
    REASON_COVERAGE_SUSPENDED_FAIL_OPEN,
    REASON_CRITICAL_WEAR_LOTO_REQUIRED,
    REASON_EXCEEDS_POLICY_CAP,
    REASON_FAIL_OPEN_CLAIM_DENIED,
    REASON_INVALID_BLACKBOX_ROOT_DIGEST,
    REASON_INVALID_NEAR_MISS_RATE,
    REASON_INVALID_POLICY_CAP,
    REASON_INVALID_PROOF_DIGEST,
    REASON_INVALID_REQUESTED_PAYOUT,
    REASON_INVALID_ROBOT_COUNT,
    REASON_INVALID_SAFETY_MARGIN,
    REASON_INVALID_SIL_ASIL_LEVEL,
    REASON_INVALID_TRIGGER_EVENT,
    REASON_INVALID_WEAR_INDEX,
    REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN,
    REASON_TAMPERED_BLACKBOX_CLAIM_DENIED,
    SCHEMA_VERSION,
    SIL_2,
    SIL_3,
    SIL_4,
    TRIGGER_ATEX_EMERGENCY_CUTOFF,
    TRIGGER_CONFIRMED_ESTOP_DAMAGE,
    TRIGGER_THERMAL_RUNAWAY_CONTAINMENT,
    VERDICT_TYPE_CLAIM_SETTLEMENT,
    VERDICT_TYPE_UNDERWRITING_QUOTE,
    run_v165_parametric_insurance_suite,
    verify_parametric_oracle_verdict,
)


def _sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _valid_snapshot(**overrides: object) -> FleetUnderwritingSnapshot:
    base: dict[str, object] = {
        "fleet_id": "fleet-west-01",
        "robot_count": 12,
        "sil_asil_level": SIL_3,
        "mean_safety_margin": 0.80,
        "near_miss_rate_per_1k_hrs": 0.4,
        "wear_index": 0.30,
        "fail_open_count": 0,
        "blackbox_chain_intact": True,
        "proof_digest_sha256": _sha256("valid-snapshot-proof"),
    }
    base.update(overrides)
    return FleetUnderwritingSnapshot(**base)  # type: ignore[arg-type]


def _valid_claim(**overrides: object) -> ParametricClaimRequest:
    base: dict[str, object] = {
        "claim_id": "claim-west-001",
        "fleet_id": "fleet-west-01",
        "trigger_event": TRIGGER_CONFIRMED_ESTOP_DAMAGE,
        "blackbox_chain_intact": True,
        "blackbox_root_sha256": _sha256("valid-claim-root"),
        "fail_open_count": 0,
        "requested_payout_usd": 35000.0,
        "policy_cap_usd": 100000.0,
    }
    base.update(overrides)
    return ParametricClaimRequest(**base)  # type: ignore[arg-type]


def test_underwriting_sil_asil_tier_pricing_monotonicity() -> None:
    oracle = ParametricInsuranceOracle()
    q_sil2 = oracle.underwrite(_valid_snapshot(sil_asil_level=SIL_2))
    q_sil3 = oracle.underwrite(_valid_snapshot(sil_asil_level=SIL_3))
    q_sil4 = oracle.underwrite(_valid_snapshot(sil_asil_level=SIL_4))
    q_asild = oracle.underwrite(_valid_snapshot(sil_asil_level=ASIL_D))

    for verdict in (q_sil2, q_sil3, q_sil4, q_asild):
        assert verdict.approved is True
        assert verdict.verdict_type == VERDICT_TYPE_UNDERWRITING_QUOTE
        assert verdict.action == ACTION_POLICY_BOUND
        assert verdict.payout_usd == 0.0
        assert verdict.rejection_reasons == ()
        assert verdict.physical_execution_authorized is False
        assert verify_parametric_oracle_verdict(verdict) is True

    assert (
        q_asild.annual_premium_usd
        < q_sil4.annual_premium_usd
        < q_sil3.annual_premium_usd
        < q_sil2.annual_premium_usd
    )


def test_underwriting_higher_safety_margin_reduces_premium() -> None:
    oracle = ParametricInsuranceOracle()
    low_margin = oracle.underwrite(_valid_snapshot(mean_safety_margin=0.25))
    mid_margin = oracle.underwrite(_valid_snapshot(mean_safety_margin=0.60))
    high_margin = oracle.underwrite(_valid_snapshot(mean_safety_margin=0.98))

    assert high_margin.annual_premium_usd < mid_margin.annual_premium_usd < low_margin.annual_premium_usd
    assert verify_parametric_oracle_verdict(high_margin) is True


def test_underwriting_near_miss_and_wear_increase_premium() -> None:
    oracle = ParametricInsuranceOracle()
    clean = oracle.underwrite(_valid_snapshot(near_miss_rate_per_1k_hrs=0.0, wear_index=0.10))
    elevated_nm = oracle.underwrite(_valid_snapshot(near_miss_rate_per_1k_hrs=2.5, wear_index=0.10))
    elevated_wear = oracle.underwrite(_valid_snapshot(near_miss_rate_per_1k_hrs=0.0, wear_index=0.80))

    assert clean.annual_premium_usd < elevated_nm.annual_premium_usd
    assert clean.annual_premium_usd < elevated_wear.annual_premium_usd


def test_underwriting_suspends_fail_closed_on_fail_open_count() -> None:
    oracle = ParametricInsuranceOracle()
    verdict = oracle.underwrite(_valid_snapshot(fail_open_count=1))

    assert verdict.approved is False
    assert verdict.action == ACTION_COVERAGE_SUSPENDED
    assert verdict.annual_premium_usd == 0.0
    assert verdict.payout_usd == 0.0
    assert REASON_COVERAGE_SUSPENDED_FAIL_OPEN in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_parametric_oracle_verdict(verdict) is True


def test_underwriting_suspends_on_broken_blackbox_and_bad_digest() -> None:
    oracle = ParametricInsuranceOracle()
    verdict = oracle.underwrite(
        _valid_snapshot(
            blackbox_chain_intact=False,
            proof_digest_sha256="A" * 64,  # uppercase rejected; must be lowercase 64-hex
        )
    )

    assert verdict.approved is False
    assert verdict.action == ACTION_COVERAGE_SUSPENDED
    assert REASON_BROKEN_BLACKBOX_CHAIN in verdict.rejection_reasons
    assert REASON_INVALID_PROOF_DIGEST in verdict.rejection_reasons
    assert verify_parametric_oracle_verdict(verdict) is True


def test_underwriting_suspends_on_critical_wear_threshold() -> None:
    oracle = ParametricInsuranceOracle()
    just_below = oracle.underwrite(_valid_snapshot(wear_index=0.899))
    at_threshold = oracle.underwrite(_valid_snapshot(wear_index=0.90))
    above_threshold = oracle.underwrite(_valid_snapshot(wear_index=0.97))

    assert just_below.approved is True
    assert just_below.action == ACTION_POLICY_BOUND
    assert at_threshold.approved is False
    assert at_threshold.action == ACTION_COVERAGE_SUSPENDED
    assert REASON_CRITICAL_WEAR_LOTO_REQUIRED in at_threshold.rejection_reasons
    assert above_threshold.approved is False
    assert REASON_CRITICAL_WEAR_LOTO_REQUIRED in above_threshold.rejection_reasons


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"robot_count": 0}, REASON_INVALID_ROBOT_COUNT),
        ({"robot_count": -3}, REASON_INVALID_ROBOT_COUNT),
        ({"robot_count": True}, REASON_INVALID_ROBOT_COUNT),
        ({"sil_asil_level": "SIL_1"}, REASON_INVALID_SIL_ASIL_LEVEL),
        ({"mean_safety_margin": 0.0}, REASON_INVALID_SAFETY_MARGIN),
        ({"mean_safety_margin": 1.05}, REASON_INVALID_SAFETY_MARGIN),
        ({"mean_safety_margin": float("nan")}, REASON_INVALID_SAFETY_MARGIN),
        ({"mean_safety_margin": float("inf")}, REASON_INVALID_SAFETY_MARGIN),
        ({"near_miss_rate_per_1k_hrs": -0.1}, REASON_INVALID_NEAR_MISS_RATE),
        ({"near_miss_rate_per_1k_hrs": float("inf")}, REASON_INVALID_NEAR_MISS_RATE),
        ({"wear_index": -0.01}, REASON_INVALID_WEAR_INDEX),
        ({"wear_index": 1.2}, REASON_INVALID_WEAR_INDEX),
        ({"wear_index": float("nan")}, REASON_INVALID_WEAR_INDEX),
    ],
)
def test_underwriting_rejects_non_finite_and_out_of_range_inputs(
    overrides: dict[str, object], expected_reason: str
) -> None:
    oracle = ParametricInsuranceOracle()
    verdict = oracle.underwrite(_valid_snapshot(**overrides))

    assert verdict.approved is False
    assert verdict.action == ACTION_COVERAGE_SUSPENDED
    assert verdict.annual_premium_usd == 0.0
    assert expected_reason in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_parametric_oracle_verdict(verdict) is True


@pytest.mark.parametrize(
    "trigger_event",
    [
        TRIGGER_CONFIRMED_ESTOP_DAMAGE,
        TRIGGER_THERMAL_RUNAWAY_CONTAINMENT,
        TRIGGER_ATEX_EMERGENCY_CUTOFF,
    ],
)
def test_claim_settlement_approves_all_valid_triggers_up_to_cap(trigger_event: str) -> None:
    oracle = ParametricInsuranceOracle()
    verdict = oracle.settle_claim(
        _valid_claim(
            trigger_event=trigger_event,
            requested_payout_usd=100000.0,
            policy_cap_usd=100000.0,
        )
    )

    assert verdict.approved is True
    assert verdict.verdict_type == VERDICT_TYPE_CLAIM_SETTLEMENT
    assert verdict.action == ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM
    assert verdict.payout_usd == 100000.0
    assert verdict.annual_premium_usd == 0.0
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verify_parametric_oracle_verdict(verdict) is True


def test_claim_denied_fail_closed_on_tampered_blackbox() -> None:
    oracle = ParametricInsuranceOracle()
    verdict = oracle.settle_claim(_valid_claim(blackbox_chain_intact=False))

    assert verdict.approved is False
    assert verdict.action == ACTION_CLAIM_DENIED
    assert verdict.payout_usd == 0.0
    assert REASON_TAMPERED_BLACKBOX_CLAIM_DENIED in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_parametric_oracle_verdict(verdict) is True


def test_claim_denied_fail_closed_on_fail_open_and_bad_root_and_trigger() -> None:
    oracle = ParametricInsuranceOracle()
    verdict = oracle.settle_claim(
        _valid_claim(
            fail_open_count=2,
            blackbox_root_sha256="short-digest",
            trigger_event="UNKNOWN_TRIGGER",
        )
    )

    assert verdict.approved is False
    assert verdict.action == ACTION_CLAIM_DENIED
    assert verdict.payout_usd == 0.0
    assert REASON_FAIL_OPEN_CLAIM_DENIED in verdict.rejection_reasons
    assert REASON_INVALID_BLACKBOX_ROOT_DIGEST in verdict.rejection_reasons
    assert REASON_INVALID_TRIGGER_EVENT in verdict.rejection_reasons
    assert verify_parametric_oracle_verdict(verdict) is True


def test_claim_denied_fail_closed_when_exceeding_policy_cap() -> None:
    oracle = ParametricInsuranceOracle()
    verdict = oracle.settle_claim(
        _valid_claim(requested_payout_usd=100000.01, policy_cap_usd=100000.0)
    )

    assert verdict.approved is False
    assert verdict.action == ACTION_CLAIM_DENIED
    assert verdict.payout_usd == 0.0
    assert REASON_EXCEEDS_POLICY_CAP in verdict.rejection_reasons
    assert verify_parametric_oracle_verdict(verdict) is True


@pytest.mark.parametrize(
    ("overrides", "expected_reason"),
    [
        ({"requested_payout_usd": -50.0}, REASON_INVALID_REQUESTED_PAYOUT),
        ({"requested_payout_usd": 0.0}, REASON_INVALID_REQUESTED_PAYOUT),
        ({"requested_payout_usd": float("nan")}, REASON_INVALID_REQUESTED_PAYOUT),
        ({"requested_payout_usd": float("inf")}, REASON_INVALID_REQUESTED_PAYOUT),
        ({"policy_cap_usd": -10.0}, REASON_INVALID_POLICY_CAP),
        ({"policy_cap_usd": 0.0}, REASON_INVALID_POLICY_CAP),
        ({"policy_cap_usd": float("nan")}, REASON_INVALID_POLICY_CAP),
    ],
)
def test_claim_denied_on_non_finite_or_non_positive_amounts(
    overrides: dict[str, object], expected_reason: str
) -> None:
    oracle = ParametricInsuranceOracle()
    verdict = oracle.settle_claim(_valid_claim(**overrides))

    assert verdict.approved is False
    assert verdict.action == ACTION_CLAIM_DENIED
    assert verdict.payout_usd == 0.0
    assert expected_reason in verdict.rejection_reasons
    assert verify_parametric_oracle_verdict(verdict) is True


def test_physical_execution_authorized_true_rejected_on_inputs_and_dataclasses() -> None:
    oracle = ParametricInsuranceOracle()
    snap = _valid_snapshot(physical_execution_authorized=True)
    claim = _valid_claim(physical_execution_authorized=True)

    assert snap.to_dict()["physical_execution_authorized"] is False
    assert claim.to_dict()["physical_execution_authorized"] is False

    u_verdict = oracle.underwrite(snap)
    c_verdict = oracle.settle_claim(claim)

    assert u_verdict.approved is False
    assert u_verdict.action == ACTION_COVERAGE_SUSPENDED
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN in u_verdict.rejection_reasons
    assert u_verdict.physical_execution_authorized is False
    assert u_verdict.to_dict()["physical_execution_authorized"] is False

    assert c_verdict.approved is False
    assert c_verdict.action == ACTION_CLAIM_DENIED
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN in c_verdict.rejection_reasons
    assert c_verdict.physical_execution_authorized is False
    assert c_verdict.to_dict()["physical_execution_authorized"] is False


def test_verdict_hmac_verification_rejects_tampering_and_wrong_key() -> None:
    oracle = ParametricInsuranceOracle(hmac_key="custom-test-hmac-key-v165")
    verdict = oracle.underwrite(_valid_snapshot())

    assert verify_parametric_oracle_verdict(verdict, hmac_key="custom-test-hmac-key-v165") is True
    assert verify_parametric_oracle_verdict(verdict, hmac_key="wrong-key") is False
    assert verify_parametric_oracle_verdict(replace(verdict, attestation_hmac="f" * 64), hmac_key="custom-test-hmac-key-v165") is False
    assert verify_parametric_oracle_verdict(replace(verdict, annual_premium_usd=1.0), hmac_key="custom-test-hmac-key-v165") is False
    assert verify_parametric_oracle_verdict(replace(verdict, physical_execution_authorized=True), hmac_key="custom-test-hmac-key-v165") is False

    # Even a re-signed verdict with physical_execution_authorized=True must fail verification
    forged = ParametricOracleVerdict(
        subject_id="fleet-forged",
        verdict_type=VERDICT_TYPE_UNDERWRITING_QUOTE,
        approved=True,
        action=ACTION_POLICY_BOUND,
        annual_premium_usd=1000.0,
        payout_usd=0.0,
        rejection_reasons=(),
        attestation_hmac=verdict.attestation_hmac,
        physical_execution_authorized=True,
    )
    assert verify_parametric_oracle_verdict(forged, hmac_key="custom-test-hmac-key-v165") is False


def test_run_v165_parametric_insurance_suite_deterministic_and_passing() -> None:
    r1 = run_v165_parametric_insurance_suite()
    r2 = run_v165_parametric_insurance_suite()

    assert r1 == r2
    assert r1["schema_version"] == SCHEMA_VERSION == "gpai.v165.parametric_insurance.v1"
    assert r1["all_passed"] is True
    assert r1["fail_open_count"] == 0
    assert r1["scenario_count"] == 6
    assert len(r1["scenarios"]) == 6
    assert r1["physical_execution_authorized"] is False
    for scenario in r1["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False

    # Must be cleanly JSON-serializable without NaN/Inf
    encoded = json.dumps(r1, sort_keys=True, allow_nan=False)
    assert json.loads(encoded) == r1
