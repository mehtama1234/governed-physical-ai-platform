"""Pytest suite for GPAI v135.0.0 WS2 Building-Systems Interlock Governor."""

from __future__ import annotations

import copy
import json

from gpai.mesh.building_interlock_governor import (
    ACTION_CROSSING_CLEARED,
    ACTION_FIRE_ALARM_EGRESS_CLEAR,
    ACTION_HOLD_OUTSIDE_INTERLOCK,
    BUILDING_INTERLOCK_OIF_V2_BUNDLE_SCHEMA,
    BUILDING_INTERLOCK_SUITE_SCHEMA,
    BuildingInterlockGovernor,
    DEFAULT_BUNDLE_SIGNING_KEY,
    InterlockVerdict,
    PLCInterlockPermit,
    REASON_FIRE_ALARM_ACTIVE,
    REASON_INVALID_ASSET_TYPE,
    REASON_PERMIT_EXPIRED_OR_TTL_EXCEEDED,
    REASON_PERMIT_REPLAY_DETECTED,
    REASON_PHYSICAL_INTERLOCK_NOT_CLEAR,
    REASON_PLC_HMAC_INVALID,
    run_v135_building_interlock_suite,
    verify_interlock_bundle,
)


def test_valid_elevator_permit_cleared() -> None:
    governor = BuildingInterlockGovernor()
    permit = governor.issue_signed_permit(
        permit_id="permit-elev-100",
        asset_type="ELEVATOR",
        asset_id="elev-01",
        robot_id="unitree-g1-01",
        issued_at_s=500,
        expires_at_s=530,  # Exact 30s max TTL is allowed
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    assert governor.verify_permit_hmac(permit) is True
    verdict = governor.evaluate(permit, now_s=510)
    assert verdict.action == ACTION_CROSSING_CLEARED
    assert verdict.crossing_allowed is True
    assert verdict.rejection_reasons == []
    assert permit.physical_execution_authorized is False
    assert verdict.physical_execution_authorized is False


def test_fire_alarm_overrides_everything_egress_clear() -> None:
    governor = BuildingInterlockGovernor()
    # Even with an otherwise valid signed permit (or invalid HMAC), fire alarm overrides everything.
    valid_fire_permit = governor.issue_signed_permit(
        permit_id="permit-fire-200",
        asset_type="FIRE_DOOR",
        asset_id="firedoor-02",
        robot_id="unitree-g1-02",
        issued_at_s=600,
        expires_at_s=620,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=True,
    )
    verdict = governor.evaluate(valid_fire_permit, now_s=605)
    assert verdict.action == ACTION_FIRE_ALARM_EGRESS_CLEAR
    assert verdict.crossing_allowed is False
    assert REASON_FIRE_ALARM_ACTIVE in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False

    # Even with forged HMAC and expired timestamp, fire alarm still triggers FIRE_ALARM_EGRESS_CLEAR.
    forged_fire_permit = PLCInterlockPermit(
        permit_id="permit-fire-201",
        asset_type="ELEVATOR",
        asset_id="elev-02",
        robot_id="unitree-g1-03",
        issued_at_s=100,
        expires_at_s=110,
        door_fully_open=False,
        light_curtain_clear=False,
        fire_alarm_active=True,
        plc_hmac="deadbeef",
    )
    verdict2 = governor.evaluate(forged_fire_permit, now_s=9999)
    assert verdict2.action == ACTION_FIRE_ALARM_EGRESS_CLEAR
    assert verdict2.crossing_allowed is False
    assert verdict2.physical_execution_authorized is False


def test_expired_permit_held_outside() -> None:
    governor = BuildingInterlockGovernor()
    permit = governor.issue_signed_permit(
        permit_id="permit-conv-300",
        asset_type="CONVEYOR_GATE",
        asset_id="conv-03",
        robot_id="xlerobot-03",
        issued_at_s=1000,
        expires_at_s=1020,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    verdict = governor.evaluate(permit, now_s=1021)
    assert verdict.action == ACTION_HOLD_OUTSIDE_INTERLOCK
    assert verdict.crossing_allowed is False
    assert REASON_PERMIT_EXPIRED_OR_TTL_EXCEEDED in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_ttl_exceeding_30s_rejected() -> None:
    governor = BuildingInterlockGovernor()
    permit = governor.issue_signed_permit(
        permit_id="permit-ttl-301",
        asset_type="ELEVATOR",
        asset_id="elev-03",
        robot_id="xlerobot-04",
        issued_at_s=2000,
        expires_at_s=2031,  # 31s TTL > 30s max
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    verdict = governor.evaluate(permit, now_s=2005)
    assert verdict.action == ACTION_HOLD_OUTSIDE_INTERLOCK
    assert verdict.crossing_allowed is False
    assert REASON_PERMIT_EXPIRED_OR_TTL_EXCEEDED in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_light_curtain_and_door_not_clear_held_outside() -> None:
    governor = BuildingInterlockGovernor()
    curtain_blocked = governor.issue_signed_permit(
        permit_id="permit-dock-400",
        asset_type="DOCK_LEVELER",
        asset_id="dock-04",
        robot_id="berkeley-humanoid-04",
        issued_at_s=3000,
        expires_at_s=3020,
        door_fully_open=True,
        light_curtain_clear=False,
        fire_alarm_active=False,
    )
    v1 = governor.evaluate(curtain_blocked, now_s=3005)
    assert v1.action == ACTION_HOLD_OUTSIDE_INTERLOCK
    assert v1.crossing_allowed is False
    assert REASON_PHYSICAL_INTERLOCK_NOT_CLEAR in v1.rejection_reasons

    door_partial = governor.issue_signed_permit(
        permit_id="permit-dock-401",
        asset_type="DOCK_LEVELER",
        asset_id="dock-04",
        robot_id="berkeley-humanoid-04",
        issued_at_s=3000,
        expires_at_s=3020,
        door_fully_open=False,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    v2 = governor.evaluate(door_partial, now_s=3005)
    assert v2.action == ACTION_HOLD_OUTSIDE_INTERLOCK
    assert v2.crossing_allowed is False
    assert REASON_PHYSICAL_INTERLOCK_NOT_CLEAR in v2.rejection_reasons


def test_forged_plc_hmac_held_outside() -> None:
    governor = BuildingInterlockGovernor()
    permit = governor.issue_signed_permit(
        permit_id="permit-hmac-500",
        asset_type="ELEVATOR",
        asset_id="elev-05",
        robot_id="so-arm100-05",
        issued_at_s=4000,
        expires_at_s=4020,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    # Tamper with the permit after signing (change robot_id without re-signing)
    permit.robot_id = "rogue-robot-99"
    assert governor.verify_permit_hmac(permit) is False

    verdict = governor.evaluate(permit, now_s=4005)
    assert verdict.action == ACTION_HOLD_OUTSIDE_INTERLOCK
    assert verdict.crossing_allowed is False
    assert REASON_PLC_HMAC_INVALID in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_replayed_permit_id_held_outside() -> None:
    governor = BuildingInterlockGovernor()
    p_first = governor.issue_signed_permit(
        permit_id="permit-replay-600",
        asset_type="CONVEYOR_GATE",
        asset_id="conv-06",
        robot_id="unitree-g1-06",
        issued_at_s=5000,
        expires_at_s=5020,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    v_first = governor.evaluate(p_first, now_s=5005)
    assert v_first.action == ACTION_CROSSING_CLEARED
    assert v_first.crossing_allowed is True

    # Reuse the same permit_id for a different crossing
    p_replay = governor.issue_signed_permit(
        permit_id="permit-replay-600",
        asset_type="CONVEYOR_GATE",
        asset_id="conv-06",
        robot_id="unitree-g1-07",
        issued_at_s=5006,
        expires_at_s=5026,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    v_replay = governor.evaluate(p_replay, now_s=5010)
    assert v_replay.action == ACTION_HOLD_OUTSIDE_INTERLOCK
    assert v_replay.crossing_allowed is False
    assert REASON_PERMIT_REPLAY_DETECTED in v_replay.rejection_reasons


def test_invalid_asset_type_fails_closed() -> None:
    governor = BuildingInterlockGovernor()
    permit = governor.issue_signed_permit(
        permit_id="permit-asset-700",
        asset_type="UNKNOWN_GATE",
        asset_id="gate-99",
        robot_id="unitree-g1-08",
        issued_at_s=6000,
        expires_at_s=6015,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    verdict = governor.evaluate(permit, now_s=6005)
    assert verdict.action == ACTION_HOLD_OUTSIDE_INTERLOCK
    assert verdict.crossing_allowed is False
    assert REASON_INVALID_ASSET_TYPE in verdict.rejection_reasons


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    governor = BuildingInterlockGovernor()
    p1 = governor.issue_signed_permit(
        permit_id="permit-oif-800",
        asset_type="ELEVATOR",
        asset_id="elev-08",
        robot_id="unitree-g1-08",
        issued_at_s=7000,
        expires_at_s=7020,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    governor.evaluate(p1, now_s=7005)

    bundle = governor.export_oif_v2_bundle(bundle_id="oif-v2-test-bundle")
    assert bundle["schema_version"] == BUILDING_INTERLOCK_OIF_V2_BUNDLE_SCHEMA
    assert bundle["physical_execution_authorized"] is False

    ok = verify_interlock_bundle(bundle, signing_key=DEFAULT_BUNDLE_SIGNING_KEY)
    assert ok["valid"] is True
    assert ok["sha256_valid"] is True
    assert ok["hmac_valid"] is True
    assert ok["chain_valid"] is True
    assert ok["non_actuation_enforced"] is True
    assert ok["physical_execution_authorized"] is False

    # Tamper with verdict inside audit_log
    tampered = copy.deepcopy(bundle)
    tampered["audit_log"][0]["verdict"]["crossing_allowed"] = False
    bad = verify_interlock_bundle(tampered, signing_key=DEFAULT_BUNDLE_SIGNING_KEY)
    assert bad["valid"] is False
    assert bad["chain_valid"] is False
    assert bad["sha256_valid"] is False
    assert bad["hmac_valid"] is False
    assert bad["physical_execution_authorized"] is False

    # Wrong signing key rejected
    wrong_key = verify_interlock_bundle(bundle, signing_key=b"wrong-key")
    assert wrong_key["valid"] is False
    assert wrong_key["hmac_valid"] is False


def test_non_actuation_invariant_enforced_everywhere() -> None:
    permit = PLCInterlockPermit(
        permit_id="permit-nonact-900",
        asset_type="ELEVATOR",
        asset_id="elev-09",
        robot_id="unitree-g1-09",
        issued_at_s=8000,
        expires_at_s=8015,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
        plc_hmac="",
        physical_execution_authorized=True,  # Attempt to force True
    )
    assert permit.physical_execution_authorized is False
    assert permit.to_dict()["physical_execution_authorized"] is False

    verdict = InterlockVerdict(
        permit_id="permit-nonact-900",
        robot_id="unitree-g1-09",
        asset_id="elev-09",
        action=ACTION_CROSSING_CLEARED,
        crossing_allowed=True,
        physical_execution_authorized=True,  # Attempt to force True
    )
    assert verdict.physical_execution_authorized is False
    assert verdict.to_dict()["physical_execution_authorized"] is False


def test_run_v135_building_interlock_suite() -> None:
    report = run_v135_building_interlock_suite()
    # Must be strictly JSON-serializable
    serialized = json.dumps(report)
    assert len(serialized) > 0

    assert report["schema_version"] == BUILDING_INTERLOCK_SUITE_SCHEMA
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert report["physical_execution_authorized"] is False
    assert report["bundle_verification"]["valid"] is True
    assert report["tamper_check"]["tamper_rejected"] is True
    assert report["oif_v2_bundle"]["physical_execution_authorized"] is False
    assert all(s["passed"] is True for s in report["scenarios"])
    assert all(s["verdict"]["physical_execution_authorized"] is False for s in report["scenarios"])
