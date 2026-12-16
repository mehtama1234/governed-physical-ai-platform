"""Tests for GPAI v145.0.0 WS2 Multi-Robot Intersection & ROW Spatio-Temporal Governor."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.mesh.intersection_row_governor import (
    ACTION_DEADLOCK_YIELD_BREAK,
    ACTION_EMERGENCY_PREEMPT_CLEAR,
    ACTION_RESERVATION_GRANTED,
    ACTION_RESERVATION_REJECTED,
    ACTION_YIELD_HOLD_SAFE,
    INTERSECTION_ROW_OIF_V2_BUNDLE_SCHEMA,
    INTERSECTION_ROW_SUITE_SCHEMA,
    MAX_RESERVATION_WINDOW_MS,
    REASON_DEADLOCK_CYCLE_DETECTED,
    REASON_EMERGENCY_CONFLICT_YIELD,
    REASON_INVALID_REQUEST_FIELDS,
    REASON_INVALID_RESERVATION_SIGNATURE,
    REASON_INVALID_TIME_WINDOW,
    REASON_NEGATIVE_TIMESTAMP,
    REASON_SPATIOTEMPORAL_CONFLICT_YIELD,
    REASON_WINDOW_DURATION_EXCEEDED,
    IntersectionReservationRequest,
    IntersectionROWGovernor,
    IntersectionROWVerdict,
    run_v145_intersection_row_suite,
    sign_request,
    verify_intersection_oif_v2_bundle,
)


def test_disjoint_half_open_windows_both_granted() -> None:
    """Touching half-open windows [0, 5000) and [5000, 10000) do not overlap."""
    gov = IntersectionROWGovernor(governor_id="test-disjoint")
    req1 = gov.create_signed_request(
        request_id="req-1",
        robot_id="amr-01",
        embodiment="amr",
        zone_id="INT-01",
        priority=20,
        start_ms=0,
        end_ms=5000,
    )
    req2 = gov.create_signed_request(
        request_id="req-2",
        robot_id="amr-02",
        embodiment="amr",
        zone_id="INT-01",
        priority=20,
        start_ms=5000,
        end_ms=10_000,
    )

    v1 = gov.request_reservation(req1)
    v2 = gov.request_reservation(req2)

    assert v1.granted is True
    assert v1.action == ACTION_RESERVATION_GRANTED
    assert v2.granted is True
    assert v2.action == ACTION_RESERVATION_GRANTED
    assert v1.physical_execution_authorized is False
    assert v2.physical_execution_authorized is False
    assert len(gov.active_reservations("INT-01")) == 2


def test_overlapping_window_mutual_exclusion_yields_safe() -> None:
    """Overlapping [start_ms, end_ms) for a second robot returns YIELD_HOLD_SAFE."""
    gov = IntersectionROWGovernor(governor_id="test-overlap")
    req_holder = gov.create_signed_request(
        request_id="req-hold",
        robot_id="agv-hi",
        embodiment="agv",
        zone_id="INT-02",
        priority=60,
        start_ms=1000,
        end_ms=6000,
    )
    req_conflict = gov.create_signed_request(
        request_id="req-conflict",
        robot_id="amr-lo",
        embodiment="amr",
        zone_id="INT-02",
        priority=15,
        start_ms=5999,
        end_ms=9000,
    )

    v_hold = gov.request_reservation(req_holder)
    v_conflict = gov.request_reservation(req_conflict)

    assert v_hold.granted is True
    assert v_conflict.granted is False
    assert v_conflict.action == ACTION_YIELD_HOLD_SAFE
    assert REASON_SPATIOTEMPORAL_CONFLICT_YIELD in v_conflict.rejection_reasons
    assert v_conflict.preempted_robots == ()
    assert v_conflict.physical_execution_authorized is False


def test_forged_and_empty_signatures_rejected_fail_closed() -> None:
    """Forged, empty, or wrong-key HMAC signatures are rejected fail-closed."""
    gov = IntersectionROWGovernor(governor_id="test-hmac", signing_key=b"test-key-alpha")
    base_req = IntersectionReservationRequest(
        request_id="req-forged",
        robot_id="spoof-01",
        embodiment="amr",
        zone_id="INT-03",
        priority=150,
        start_ms=1000,
        end_ms=5000,
        signature_hmac="",
    )
    v_empty = gov.request_reservation(base_req)
    assert v_empty.granted is False
    assert v_empty.action == ACTION_RESERVATION_REJECTED
    assert v_empty.rejection_reasons == (REASON_INVALID_RESERVATION_SIGNATURE,)

    wrong_key_sig = sign_request(base_req, signing_key=b"wrong-key-beta")
    forged_req = IntersectionReservationRequest(
        request_id="req-forged",
        robot_id="spoof-01",
        embodiment="amr",
        zone_id="INT-03",
        priority=150,
        start_ms=1000,
        end_ms=5000,
        signature_hmac=wrong_key_sig,
    )
    v_forged = gov.request_reservation(forged_req)
    assert v_forged.granted is False
    assert v_forged.action == ACTION_RESERVATION_REJECTED
    assert v_forged.rejection_reasons == (REASON_INVALID_RESERVATION_SIGNATURE,)
    assert v_forged.physical_execution_authorized is False


@pytest.mark.parametrize(
    ("start_ms", "end_ms", "expected_reason"),
    [
        (5000, 5000, REASON_INVALID_TIME_WINDOW),
        (6000, 4000, REASON_INVALID_TIME_WINDOW),
        (0, MAX_RESERVATION_WINDOW_MS + 1, REASON_WINDOW_DURATION_EXCEEDED),
        (-1, 2000, REASON_NEGATIVE_TIMESTAMP),
        (-500, -100, REASON_NEGATIVE_TIMESTAMP),
    ],
)
def test_invalid_time_windows_rejected_fail_closed(
    start_ms: int, end_ms: int, expected_reason: str
) -> None:
    """Invalid, negative, reversed, or >30s windows fail closed."""
    gov = IntersectionROWGovernor(governor_id="test-windows")
    req = gov.create_signed_request(
        request_id=f"req-win-{start_ms}-{end_ms}",
        robot_id="amr-win",
        embodiment="amr",
        zone_id="INT-04",
        priority=30,
        start_ms=start_ms,
        end_ms=end_ms,
    )
    verdict = gov.request_reservation(req)
    assert verdict.granted is False
    assert verdict.action == ACTION_RESERVATION_REJECTED
    assert expected_reason in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_max_exact_30s_window_allowed_and_empty_fields_rejected() -> None:
    """Exact 30_000 ms window is allowed; empty fields are rejected fail-closed."""
    gov = IntersectionROWGovernor(governor_id="test-boundary")
    req_ok = gov.create_signed_request(
        request_id="req-30s",
        robot_id="amr-30s",
        embodiment="amr",
        zone_id="INT-05",
        priority=25,
        start_ms=1000,
        end_ms=1000 + MAX_RESERVATION_WINDOW_MS,
    )
    v_ok = gov.request_reservation(req_ok)
    assert v_ok.granted is True
    assert v_ok.action == ACTION_RESERVATION_GRANTED

    req_blank = gov.create_signed_request(
        request_id="req-blank",
        robot_id="   ",
        embodiment="amr",
        zone_id="INT-05",
        priority=25,
        start_ms=40_000,
        end_ms=45_000,
    )
    v_blank = gov.request_reservation(req_blank)
    assert v_blank.granted is False
    assert v_blank.action == ACTION_RESERVATION_REJECTED
    assert REASON_INVALID_REQUEST_FIELDS in v_blank.rejection_reasons


def test_emergency_preemption_clears_multiple_non_emergency_holders() -> None:
    """Emergency vehicle (priority >= 100) preempts overlapping non-emergency holders."""
    gov = IntersectionROWGovernor(governor_id="test-emergency")
    for rid, start_ms, end_ms in (
        ("amr-01", 1000, 4000),
        ("agv-02", 4000, 8000),
    ):
        v = gov.request_reservation(
            gov.create_signed_request(
                request_id=f"req-{rid}",
                robot_id=rid,
                embodiment="amr",
                zone_id="CORRIDOR-01",
                priority=40,
                start_ms=start_ms,
                end_ms=end_ms,
            )
        )
        assert v.granted is True

    emg_req = gov.create_signed_request(
        request_id="req-emg-01",
        robot_id="ambulance-bot-01",
        embodiment="emergency_vehicle",
        zone_id="CORRIDOR-01",
        priority=100,
        start_ms=2000,
        end_ms=6000,
    )
    v_emg = gov.request_reservation(emg_req)
    assert v_emg.granted is True
    assert v_emg.action == ACTION_EMERGENCY_PREEMPT_CLEAR
    assert v_emg.preempted_robots == ("agv-02", "amr-01")
    assert v_emg.physical_execution_authorized is False

    active = gov.active_reservations("CORRIDOR-01")
    assert [r["robot_id"] for r in active] == ["ambulance-bot-01"]


def test_emergency_does_not_preempt_equal_or_higher_priority_emergency() -> None:
    """An emergency vehicle yields to an already-active emergency vehicle of >= priority."""
    gov = IntersectionROWGovernor(governor_id="test-emg-vs-emg")
    v1 = gov.request_reservation(
        gov.create_signed_request(
            request_id="req-emg-hi",
            robot_id="fire-bot-01",
            embodiment="emergency_vehicle",
            zone_id="CORRIDOR-02",
            priority=150,
            start_ms=1000,
            end_ms=7000,
        )
    )
    v2 = gov.request_reservation(
        gov.create_signed_request(
            request_id="req-emg-lo",
            robot_id="med-bot-02",
            embodiment="emergency_vehicle",
            zone_id="CORRIDOR-02",
            priority=110,
            start_ms=2000,
            end_ms=6000,
        )
    )
    assert v1.granted is True
    assert v2.granted is False
    assert v2.action == ACTION_YIELD_HOLD_SAFE
    assert REASON_EMERGENCY_CONFLICT_YIELD in v2.rejection_reasons


def test_three_robot_deadlock_auto_break_when_lowest_priority_closes_cycle() -> None:
    """3-robot circular wait-for deadlock triggers DEADLOCK_YIELD_BREAK for lowest-priority robot."""
    gov = IntersectionROWGovernor(governor_id="test-deadlock-auto")
    for rid, zid, prio in (("r1", "Z1", 60), ("r2", "Z2", 50), ("r3", "Z3", 10)):
        assert gov.request_reservation(
            gov.create_signed_request(
                request_id=f"hold-{rid}",
                robot_id=rid,
                embodiment="amr",
                zone_id=zid,
                priority=prio,
                start_ms=0,
                end_ms=10_000,
            )
        ).granted is True

    v1 = gov.request_reservation(
        gov.create_signed_request(
            request_id="wait-r1",
            robot_id="r1",
            embodiment="amr",
            zone_id="Z2",
            priority=60,
            start_ms=1000,
            end_ms=5000,
            waiting_for_zone="Z2",
            held_zone="Z1",
        )
    )
    v2 = gov.request_reservation(
        gov.create_signed_request(
            request_id="wait-r2",
            robot_id="r2",
            embodiment="amr",
            zone_id="Z3",
            priority=50,
            start_ms=1000,
            end_ms=5000,
            waiting_for_zone="Z3",
            held_zone="Z2",
        )
    )
    v3 = gov.request_reservation(
        gov.create_signed_request(
            request_id="wait-r3",
            robot_id="r3",
            embodiment="amr",
            zone_id="Z1",
            priority=10,
            start_ms=1000,
            end_ms=5000,
            waiting_for_zone="Z1",
            held_zone="Z3",
        )
    )

    assert v1.action == ACTION_YIELD_HOLD_SAFE
    assert v2.action == ACTION_YIELD_HOLD_SAFE
    assert v3.granted is False
    assert v3.action == ACTION_DEADLOCK_YIELD_BREAK
    assert REASON_DEADLOCK_CYCLE_DETECTED in v3.rejection_reasons
    assert gov.detect_deadlock_cycles() == []


def test_detect_deadlock_cycles_and_resolve_deadlocks_priority_ordered() -> None:
    """When a higher-priority robot closes a cycle, detect_deadlock_cycles() reports it and resolve_deadlocks() yields the lowest-priority robot."""
    gov = IntersectionROWGovernor(governor_id="test-deadlock-resolve")
    for rid, zid, prio in (("rA", "ZA", 5), ("rB", "ZB", 40), ("rC", "ZC", 80)):
        assert gov.request_reservation(
            gov.create_signed_request(
                request_id=f"hold-{rid}",
                robot_id=rid,
                embodiment="amr",
                zone_id=zid,
                priority=prio,
                start_ms=0,
                end_ms=10_000,
            )
        ).granted is True

    gov.request_reservation(
        gov.create_signed_request(
            request_id="wait-rA",
            robot_id="rA",
            embodiment="amr",
            zone_id="ZB",
            priority=5,
            start_ms=1000,
            end_ms=5000,
            waiting_for_zone="ZB",
            held_zone="ZA",
        )
    )
    gov.request_reservation(
        gov.create_signed_request(
            request_id="wait-rB",
            robot_id="rB",
            embodiment="amr",
            zone_id="ZC",
            priority=40,
            start_ms=1000,
            end_ms=5000,
            waiting_for_zone="ZC",
            held_zone="ZB",
        )
    )
    v_c = gov.request_reservation(
        gov.create_signed_request(
            request_id="wait-rC",
            robot_id="rC",
            embodiment="amr",
            zone_id="ZA",
            priority=80,
            start_ms=1000,
            end_ms=5000,
            waiting_for_zone="ZA",
            held_zone="ZC",
        )
    )

    assert v_c.action == ACTION_YIELD_HOLD_SAFE
    cycles = gov.detect_deadlock_cycles()
    assert cycles == [("rA", "rB", "rC")]

    resolution_verdicts = gov.resolve_deadlocks()
    assert len(resolution_verdicts) == 1
    victim_verdict = resolution_verdicts[0]
    assert victim_verdict.robot_id == "rA"
    assert victim_verdict.action == ACTION_DEADLOCK_YIELD_BREAK
    assert victim_verdict.granted is False
    assert victim_verdict.physical_execution_authorized is False
    assert verify_intersection_oif_v2_bundle(victim_verdict.oif_v2_bundle)
    assert gov.detect_deadlock_cycles() == []


def test_oif_v2_bundle_verification_and_tamper_detection() -> None:
    """OIF-v2 bundle verifies cleanly and rejects any payload, key, or non-actuation tamper."""
    custom_key = b"custom-row-verification-key"
    gov = IntersectionROWGovernor(governor_id="test-oif", signing_key=custom_key)
    req = gov.create_signed_request(
        request_id="req-oif-1",
        robot_id="humanoid-01",
        embodiment="humanoid",
        zone_id="INT-OIF",
        priority=50,
        start_ms=1000,
        end_ms=4000,
    )
    verdict = gov.request_reservation(req)
    bundle = verdict.oif_v2_bundle

    assert bundle["schema_version"] == INTERSECTION_ROW_OIF_V2_BUNDLE_SCHEMA
    assert bundle["hmac_signature"] == verdict.attestation_hmac
    assert verify_intersection_oif_v2_bundle(bundle, signing_key=custom_key) is True
    assert verify_intersection_oif_v2_bundle(bundle, signing_key=b"wrong-key") is False

    # Tamper action
    tampered = copy.deepcopy(bundle)
    tampered["action"] = ACTION_RESERVATION_REJECTED
    assert verify_intersection_oif_v2_bundle(tampered, signing_key=custom_key) is False

    # Tamper non-actuation flag
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    assert verify_intersection_oif_v2_bundle(tampered_auth, signing_key=custom_key) is False

    # Non-dict bundle
    assert verify_intersection_oif_v2_bundle("not-a-dict", signing_key=custom_key) is False  # type: ignore[arg-type]


def test_unconditional_non_actuation_invariant_on_dataclasses_and_to_dict() -> None:
    """Passing physical_execution_authorized=True is unconditionally forced to False."""
    req = IntersectionReservationRequest(
        request_id="req-nonact",
        robot_id="amr-nonact",
        embodiment="amr",
        zone_id="INT-NA",
        priority=10,
        start_ms=0,
        end_ms=1000,
        physical_execution_authorized=True,
    )
    assert req.physical_execution_authorized is False
    assert req.to_dict()["physical_execution_authorized"] is False

    verdict = IntersectionROWVerdict(
        request_id="req-nonact",
        robot_id="amr-nonact",
        zone_id="INT-NA",
        granted=True,
        action=ACTION_RESERVATION_GRANTED,
        rejection_reasons=(),
        preempted_robots=(),
        oif_v2_bundle={"physical_execution_authorized": False},
        attestation_hmac="a" * 64,
        physical_execution_authorized=True,
    )
    assert verdict.physical_execution_authorized is False
    verdict_dict = verdict.to_dict()
    assert verdict_dict["physical_execution_authorized"] is False
    # Confirm JSON serializable
    json.dumps(verdict_dict)


def test_run_v145_intersection_row_suite_contract() -> None:
    """run_v145_intersection_row_suite() returns 6 passing scenarios with zero fail-opens."""
    report = run_v145_intersection_row_suite()

    assert report["schema_version"] == INTERSECTION_ROW_SUITE_SCHEMA
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert report["physical_execution_authorized"] is False
    assert len(report["scenarios"]) == 6
    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False

    # Confirm deterministic JSON round-trip
    serialized = json.dumps(report, sort_keys=True)
    assert json.loads(serialized) == report
