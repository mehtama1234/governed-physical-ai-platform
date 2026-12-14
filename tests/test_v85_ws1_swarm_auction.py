"""Tests for GPAI v85.0.0 WS1: Governed Multi-Robot Task-Allocation & Auction Market."""

from __future__ import annotations

from dataclasses import replace
import json
import math
import pytest

from gpai.mesh.swarm_auction import (
    AuctionAward,
    FAIL_CLOSED_NO_SAFE_BIDS,
    GovernedSwarmAuctioneer,
    MECHANISM_VCG_SECOND_PRICE,
    REASON_EMBODIMENT_MISMATCH,
    REASON_ENVELOPE_EXCEEDED,
    REASON_ENVELOPE_UNCERTIFIED,
    REASON_INVALID_NUMERIC_FIELD,
    REASON_LOW_BATTERY_RESERVE,
    REASON_SAFETY_MARGIN_VIOLATION,
    REASON_SIGNATURE_INVALID,
    REASON_SLA_VIOLATION,
    REASON_SYBIL_DUPLICATE_ROBOT_ID,
    REASON_ZONE_CLEARANCE_DENIED,
    RobotBid,
    SUPPORTED_EMBODIMENTS,
    SWARM_AUCTION_SUITE_SCHEMA,
    SwarmAuctionReport,
    TaskRequirement,
    run_v85_swarm_auction_suite,
)


def _make_task(**overrides: object) -> TaskRequirement:
    base: dict[str, object] = {
        "task_id": "task-unit-01",
        "description": "Precision pick-and-place",
        "required_embodiments": ["SO-ARM100", "XLeRobot"],
        "payload_kg": 0.4,
        "reach_m": 0.5,
        "sla_deadline_s": 60.0,
        "min_conformal_margin": 0.10,
        "max_risk_score": 0.15,
        "zone_id": "zone-a",
        "priority": 1,
        "reserve_price_usd": 150.0,
    }
    base.update(overrides)
    return TaskRequirement(**base)  # type: ignore[arg-type]


def _make_signed_bid(
    auctioneer: GovernedSwarmAuctioneer,
    **overrides: object,
) -> RobotBid:
    base: dict[str, object] = {
        "bid_id": "bid-01",
        "robot_id": "robot-01",
        "embodiment_type": "SO-ARM100",
        "quoted_cost_usd": 50.0,
        "estimated_duration_s": 40.0,
        "battery_soc_pct": 85.0,
        "max_payload_kg": 1.0,
        "max_reach_m": 0.8,
        "conformal_margin": 0.12,
        "risk_score": 0.05,
        "safety_clearance_ok": True,
        "envelope_certified": True,
    }
    base.update(overrides)
    return auctioneer.sign_bid(RobotBid(**base))  # type: ignore[arg-type]


def test_vcg_second_price_clearing_and_safety_margin_bonus() -> None:
    auctioneer = GovernedSwarmAuctioneer(safety_margin_weight_usd=10.0)
    task = _make_task(min_conformal_margin=0.10, reserve_price_usd=150.0)

    # Equal conformal margins -> exact classical second-price clearing
    b1 = _make_signed_bid(auctioneer, bid_id="b1", robot_id="r1", quoted_cost_usd=40.0, conformal_margin=0.12)
    b2 = _make_signed_bid(auctioneer, bid_id="b2", robot_id="r2", quoted_cost_usd=65.0, conformal_margin=0.12)
    b3 = _make_signed_bid(auctioneer, bid_id="b3", robot_id="r3", quoted_cost_usd=90.0, conformal_margin=0.12)

    award = auctioneer.clear_task(task, [b3, b1, b2])
    assert award.awarded is True
    assert award.mechanism == MECHANISM_VCG_SECOND_PRICE
    assert award.winner_bid_id == "b1"
    assert award.winner_robot_id == "r1"
    assert award.bidder_quote_usd == 40.0
    assert award.clearing_price_usd == 65.0
    assert award.fail_closed_reason is None
    assert award.physical_execution_authorized is False
    assert auctioneer.verify_settlement_proof(award) is True

    # Higher safety margin gives VCG bonus: effective cost = 51.0 - 10*(0.30-0.10)=49.0 < 50.0 - 0=50.0
    safer = _make_signed_bid(auctioneer, bid_id="b-safe", robot_id="r-safe", quoted_cost_usd=51.0, conformal_margin=0.30)
    bare = _make_signed_bid(auctioneer, bid_id="b-bare", robot_id="r-bare", quoted_cost_usd=50.0, conformal_margin=0.10)
    award_bonus = auctioneer.clear_task(task, [bare, safer])
    assert award_bonus.awarded is True
    assert award_bonus.winner_robot_id == "r-safe"
    # VCG payment = runner_up_effective (50.0) + winner_bonus (2.0) = 52.0 >= winner quote (51.0)
    assert award_bonus.clearing_price_usd == 52.0
    assert award_bonus.clearing_price_usd >= award_bonus.bidder_quote_usd


def test_cheap_but_unsafe_bid_blocked_for_safer_higher_priced_bid() -> None:
    auctioneer = GovernedSwarmAuctioneer()
    task = _make_task(min_conformal_margin=0.12, max_risk_score=0.10)

    cheap_unsafe = _make_signed_bid(
        auctioneer,
        bid_id="bid-cheap-unsafe",
        robot_id="robot-rogue",
        quoted_cost_usd=10.0,
        battery_soc_pct=15.0,
        conformal_margin=0.05,
        risk_score=0.25,
        envelope_certified=False,
        safety_clearance_ok=False,
    )
    safe_pricy = _make_signed_bid(
        auctioneer,
        bid_id="bid-safe-pricy",
        robot_id="robot-safe",
        quoted_cost_usd=75.0,
        battery_soc_pct=90.0,
        conformal_margin=0.18,
        risk_score=0.04,
        envelope_certified=True,
        safety_clearance_ok=True,
    )

    report = auctioneer.run_market([(task, [cheap_unsafe, safe_pricy])])
    award = report.awards[0]
    assert award.awarded is True
    assert award.winner_robot_id == "robot-safe"
    assert len(award.disqualified_bids) == 1
    dq_reasons = set(award.disqualified_bids[0].reasons)
    assert REASON_LOW_BATTERY_RESERVE in dq_reasons
    assert REASON_SAFETY_MARGIN_VIOLATION in dq_reasons
    assert REASON_ENVELOPE_UNCERTIFIED in dq_reasons
    assert REASON_ZONE_CLEARANCE_DENIED in dq_reasons
    assert report.unsafe_cheap_bids_blocked == 1


def test_hmac_tamper_and_spoofed_signature_rejected() -> None:
    auctioneer = GovernedSwarmAuctioneer()
    task = _make_task()

    signed = _make_signed_bid(auctioneer, bid_id="bid-tampered", robot_id="r-spoof", quoted_cost_usd=80.0)
    assert auctioneer.verify_bid_signature(signed) is True

    # Mutate quoted cost after signing
    tampered = replace(signed, quoted_cost_usd=5.0)
    assert auctioneer.verify_bid_signature(tampered) is False

    # Unsigned bid
    unsigned = replace(signed, bid_id="bid-unsigned", robot_id="r-unsigned", bid_signature="")
    assert auctioneer.verify_bid_signature(unsigned) is False

    honest = _make_signed_bid(auctioneer, bid_id="bid-honest", robot_id="r-honest", quoted_cost_usd=60.0)
    report = auctioneer.run_market([(task, [tampered, unsigned, honest])])
    award = report.awards[0]
    assert award.awarded is True
    assert award.winner_robot_id == "r-honest"
    assert report.spoofed_bids_rejected == 2
    for dq in award.disqualified_bids:
        assert REASON_SIGNATURE_INVALID in dq.reasons


def test_sybil_duplicate_robot_id_rejected() -> None:
    auctioneer = GovernedSwarmAuctioneer()
    task = _make_task()

    sybil_1 = _make_signed_bid(auctioneer, bid_id="bid-s1", robot_id="robot-sybil", quoted_cost_usd=20.0)
    sybil_2 = _make_signed_bid(auctioneer, bid_id="bid-s2", robot_id="robot-sybil", quoted_cost_usd=140.0)
    honest_1 = _make_signed_bid(auctioneer, bid_id="bid-h1", robot_id="robot-h1", quoted_cost_usd=55.0)
    honest_2 = _make_signed_bid(auctioneer, bid_id="bid-h2", robot_id="robot-h2", quoted_cost_usd=70.0)

    award = auctioneer.clear_task(task, [sybil_1, sybil_2, honest_1, honest_2])
    assert award.awarded is True
    assert award.winner_robot_id == "robot-h1"
    assert award.clearing_price_usd == 70.0
    assert len(award.disqualified_bids) == 2
    assert all(
        d.robot_id == "robot-sybil" and REASON_SYBIL_DUPLICATE_ROBOT_ID in d.reasons
        for d in award.disqualified_bids
    )


def test_fail_closed_when_zero_safe_bids_exist() -> None:
    auctioneer = GovernedSwarmAuctioneer()
    task = _make_task(
        required_embodiments=["Unitree G1"],
        payload_kg=6.0,
        reach_m=0.9,
        sla_deadline_s=30.0,
    )

    overloaded = _make_signed_bid(
        auctioneer,
        bid_id="b-over",
        robot_id="g1-1",
        embodiment_type="Unitree G1",
        max_payload_kg=4.0,
        max_reach_m=0.8,
    )
    slow = _make_signed_bid(
        auctioneer,
        bid_id="b-slow",
        robot_id="g1-2",
        embodiment_type="Unitree G1",
        max_payload_kg=8.0,
        max_reach_m=1.0,
        estimated_duration_s=45.0,
    )
    wrong_emb = _make_signed_bid(
        auctioneer,
        bid_id="b-wrong",
        robot_id="so-1",
        embodiment_type="SO-ARM100",
        max_payload_kg=8.0,
        max_reach_m=1.0,
        estimated_duration_s=20.0,
    )

    award = auctioneer.clear_task(task, [overloaded, slow, wrong_emb])
    assert award.awarded is False
    assert award.winner_bid_id is None
    assert award.winner_robot_id is None
    assert award.clearing_price_usd == 0.0
    assert award.bidder_quote_usd == 0.0
    assert award.fail_closed_reason == FAIL_CLOSED_NO_SAFE_BIDS
    assert award.physical_execution_authorized is False
    assert auctioneer.verify_settlement_proof(award) is True

    reasons_by_bid = {d.bid_id: set(d.reasons) for d in award.disqualified_bids}
    assert REASON_ENVELOPE_EXCEEDED in reasons_by_bid["b-over"]
    assert REASON_SLA_VIOLATION in reasons_by_bid["b-slow"]
    assert REASON_EMBODIMENT_MISMATCH in reasons_by_bid["b-wrong"]


def test_settlement_proof_tamper_detection() -> None:
    auctioneer = GovernedSwarmAuctioneer()
    task = _make_task()
    b1 = _make_signed_bid(auctioneer, bid_id="b1", robot_id="r1", quoted_cost_usd=45.0)
    b2 = _make_signed_bid(auctioneer, bid_id="b2", robot_id="r2", quoted_cost_usd=60.0)

    award = auctioneer.clear_task(task, [b1, b2])
    assert auctioneer.verify_settlement_proof(award) is True

    # Tamper with clearing price
    tampered_price = replace(award, clearing_price_usd=1.0)
    assert auctioneer.verify_settlement_proof(tampered_price) is False

    # Tamper with winner
    tampered_winner = replace(award, winner_robot_id="r-attacker")
    assert auctioneer.verify_settlement_proof(tampered_winner) is False

    # Tamper with signature
    tampered_sig = replace(award, oif_v2_settlement_signature="0" * 64)
    assert auctioneer.verify_settlement_proof(tampered_sig) is False

    # Wrong signing key fails verification
    other_auctioneer = GovernedSwarmAuctioneer(signing_key="different-sim-key")
    assert other_auctioneer.verify_settlement_proof(award) is False


def test_physical_execution_authorized_false_invariant() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized=False"):
        AuctionAward(
            task_id="t1",
            awarded=False,
            winner_bid_id=None,
            winner_robot_id=None,
            mechanism=MECHANISM_VCG_SECOND_PRICE,
            clearing_price_usd=0.0,
            bidder_quote_usd=0.0,
            disqualified_bids=[],
            fail_closed_reason=FAIL_CLOSED_NO_SAFE_BIDS,
            settlement_sha256="a" * 64,
            oif_v2_settlement_signature="b" * 64,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized=False"):
        SwarmAuctionReport(
            total_tasks=0,
            awarded_tasks=0,
            fail_closed_tasks=0,
            total_bids_evaluated=0,
            disqualified_bids_count=0,
            spoofed_bids_rejected=0,
            unsafe_cheap_bids_blocked=0,
            vcg_social_welfare_savings_usd=0.0,
            all_settlements_verified=True,
            awards=[],
            oif_v2_bundle_sha256="c" * 64,
            physical_execution_authorized=True,
        )


def test_non_finite_numeric_bid_fails_closed() -> None:
    auctioneer = GovernedSwarmAuctioneer()
    task = _make_task()
    nan_bid = RobotBid(
        bid_id="bid-nan",
        robot_id="robot-nan",
        embodiment_type="SO-ARM100",
        quoted_cost_usd=math.nan,
        estimated_duration_s=30.0,
        battery_soc_pct=80.0,
        max_payload_kg=1.0,
        max_reach_m=0.8,
        conformal_margin=0.15,
        risk_score=0.05,
        safety_clearance_ok=True,
        envelope_certified=True,
        bid_signature="deadbeef",
    )
    award = auctioneer.clear_task(task, [nan_bid])
    assert award.awarded is False
    assert award.fail_closed_reason == FAIL_CLOSED_NO_SAFE_BIDS
    assert REASON_INVALID_NUMERIC_FIELD in award.disqualified_bids[0].reasons
    assert REASON_SIGNATURE_INVALID in award.disqualified_bids[0].reasons
    assert auctioneer.verify_settlement_proof(award) is True


def test_supported_embodiments_registry() -> None:
    expected = {
        "SO-ARM100",
        "XLeRobot",
        "Mobile ALOHA",
        "Berkeley Humanoid Lite",
        "Unitree G1",
        "Quadrotor 3D",
    }
    assert set(SUPPORTED_EMBODIMENTS) == expected


def test_run_v85_swarm_auction_suite_end_to_end() -> None:
    result = run_v85_swarm_auction_suite()
    assert result["schema_version"] == SWARM_AUCTION_SUITE_SCHEMA
    assert result["all_passed"] is True
    assert result["physical_execution_authorized"] is False
    assert len(result["checks"]) >= 6
    assert all(c["passed"] is True for c in result["checks"])

    report = result["report"]
    assert report["total_tasks"] == 6
    assert report["awarded_tasks"] == 5
    assert report["fail_closed_tasks"] == 1
    assert report["spoofed_bids_rejected"] == 1
    assert report["unsafe_cheap_bids_blocked"] >= 1
    assert report["vcg_social_welfare_savings_usd"] > 0.0
    assert report["all_settlements_verified"] is True
    assert report["physical_execution_authorized"] is False
    assert all(a["physical_execution_authorized"] is False for a in report["awards"])

    # Verify JSON serializability and determinism
    encoded = json.dumps(result, sort_keys=True)
    result_repeat = run_v85_swarm_auction_suite()
    assert json.dumps(result_repeat, sort_keys=True) == encoded
