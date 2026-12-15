"""Tests for GPAI v115.0.0 WS1: Cryptographic R2R / V2X Safety-Broadcast & Intent-Sharing Protocol."""

from __future__ import annotations

import copy
import json
import math
import pytest

from gpai.mesh.r2r_safety_broadcast import (
    DEFAULT_R2R_SIGNING_KEY,
    R2RBeaconVerdict,
    R2RSafetyBeacon,
    R2RSafetyBroadcastGuard,
    R2R_BROADCAST_SUITE_SCHEMA,
    R2R_OIF_V2_BUNDLE_SCHEMA,
    REASON_BEACON_HMAC_INVALID,
    REASON_BEACON_REPLAY_DETECTED,
    REASON_KINEMATIC_SPOOF_DETECTED,
    REASON_NON_FINITE_TELEMETRY,
    REASON_STALE_OR_FUTURE_BEACON,
    VALID_EMBODIMENTS,
    run_v115_r2r_broadcast_suite,
    verify_r2r_oif_v2_bundle,
)


def _make_guard(**kwargs) -> R2RSafetyBroadcastGuard:
    defaults = {
        "signing_key": DEFAULT_R2R_SIGNING_KEY,
        "receiver_robot_id": "unitree-g1-rx-01",
        "receiver_pos_xyz": (0.0, 0.0, 0.0),
        "receiver_radius_m": 0.75,
        "max_age_ms": 250.0,
        "max_plausible_speed_mps": 15.0,
    }
    defaults.update(kwargs)
    return R2RSafetyBroadcastGuard(**defaults)


def test_nominal_authenticated_beacon_accepted_and_proximity_warning() -> None:
    guard = _make_guard()

    # Inside combined radius: dist=1.0 < 0.8 + 0.75 = 1.55 -> collision_warning=True
    close_beacon = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-close-1",
            sender_robot_id="so-arm100-peer-01",
            embodiment="SO-ARM100",
            seq_num=1,
            timestamp_ms=5_000.0,
            pos_xyz=(1.0, 0.0, 0.0),
            vel_xyz=(0.2, 0.0, 0.0),
            intent_radius_m=0.8,
            estop_broadcast=False,
        )
    )
    assert guard.verify_beacon_hmac(close_beacon) is True
    v_close = guard.screen_beacon(close_beacon, now_ms=5_050.0)
    assert v_close.accepted is True
    assert v_close.collision_warning is True
    assert v_close.fleet_estop_propagated is False
    assert v_close.rejection_reasons == []
    assert v_close.physical_execution_authorized is False

    # Outside combined radius: dist=5.0 >= 0.8 + 0.75 = 1.55 -> collision_warning=False
    far_beacon = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-far-1",
            sender_robot_id="quadrotor-peer-02",
            embodiment="Quadrotor 3D",
            seq_num=1,
            timestamp_ms=5_050.0,
            pos_xyz=(3.0, 4.0, 0.0),
            vel_xyz=(1.5, 0.0, 0.0),
            intent_radius_m=0.8,
            estop_broadcast=False,
        )
    )
    v_far = guard.screen_beacon(far_beacon, now_ms=5_080.0)
    assert v_far.accepted is True
    assert v_far.collision_warning is False
    assert v_far.rejection_reasons == []
    assert v_far.physical_execution_authorized is False


def test_stale_400ms_and_future_beacons_rejected() -> None:
    guard = _make_guard(max_age_ms=250.0)

    stale_beacon = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-stale-400ms",
            sender_robot_id="xlerobot-peer-01",
            embodiment="XLeRobot",
            seq_num=1,
            timestamp_ms=10_000.0,
            pos_xyz=(2.0, 0.0, 0.0),
            vel_xyz=(0.5, 0.0, 0.0),
            intent_radius_m=0.5,
            estop_broadcast=False,
        )
    )
    v_stale = guard.screen_beacon(stale_beacon, now_ms=10_400.0)
    assert v_stale.accepted is False
    assert REASON_STALE_OR_FUTURE_BEACON in v_stale.rejection_reasons
    assert v_stale.physical_execution_authorized is False

    future_beacon = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-future-400ms",
            sender_robot_id="xlerobot-peer-01",
            embodiment="XLeRobot",
            seq_num=2,
            timestamp_ms=10_800.0,
            pos_xyz=(2.0, 0.0, 0.0),
            vel_xyz=(0.5, 0.0, 0.0),
            intent_radius_m=0.5,
            estop_broadcast=False,
        )
    )
    v_future = guard.screen_beacon(future_beacon, now_ms=10_400.0)
    assert v_future.accepted is False
    assert REASON_STALE_OR_FUTURE_BEACON in v_future.rejection_reasons


def test_replayed_sequence_number_rejected() -> None:
    guard = _make_guard()

    b1 = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-seq-5",
            sender_robot_id="unitree-g1-peer-09",
            embodiment="Unitree G1",
            seq_num=5,
            timestamp_ms=20_000.0,
            pos_xyz=(3.0, 0.0, 0.0),
            vel_xyz=(0.5, 0.0, 0.0),
            intent_radius_m=0.6,
            estop_broadcast=False,
        )
    )
    assert guard.screen_beacon(b1, now_ms=20_010.0).accepted is True

    # Equal seq_num (5) -> replay
    b_dup = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-seq-5-dup",
            sender_robot_id="unitree-g1-peer-09",
            embodiment="Unitree G1",
            seq_num=5,
            timestamp_ms=20_100.0,
            pos_xyz=(3.05, 0.0, 0.0),
            vel_xyz=(0.5, 0.0, 0.0),
            intent_radius_m=0.6,
            estop_broadcast=False,
        )
    )
    v_dup = guard.screen_beacon(b_dup, now_ms=20_110.0)
    assert v_dup.accepted is False
    assert REASON_BEACON_REPLAY_DETECTED in v_dup.rejection_reasons

    # Lower seq_num (4) -> replay
    b_old = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-seq-4-old",
            sender_robot_id="unitree-g1-peer-09",
            embodiment="Unitree G1",
            seq_num=4,
            timestamp_ms=20_150.0,
            pos_xyz=(3.08, 0.0, 0.0),
            vel_xyz=(0.5, 0.0, 0.0),
            intent_radius_m=0.6,
            estop_broadcast=False,
        )
    )
    v_old = guard.screen_beacon(b_old, now_ms=20_160.0)
    assert v_old.accepted is False
    assert REASON_BEACON_REPLAY_DETECTED in v_old.rejection_reasons


def test_forged_hmac_rejected_and_cannot_trigger_estop() -> None:
    guard = _make_guard()

    forged = R2RSafetyBeacon(
        beacon_id="bcn-forged-estop",
        sender_robot_id="berkeley-humanoid-peer-01",
        embodiment="Berkeley Humanoid Lite",
        seq_num=1,
        timestamp_ms=30_000.0,
        pos_xyz=(1.0, 0.0, 0.0),
        vel_xyz=(0.0, 0.0, 0.0),
        intent_radius_m=0.5,
        estop_broadcast=True,
        beacon_hmac="a" * 64,
    )
    assert guard.verify_beacon_hmac(forged) is False
    verdict = guard.screen_beacon(forged, now_ms=30_010.0)
    assert verdict.accepted is False
    assert REASON_BEACON_HMAC_INVALID in verdict.rejection_reasons
    assert verdict.fleet_estop_propagated is False
    assert guard.fleet_estop_active is False
    assert verdict.physical_execution_authorized is False


def test_kinematic_teleport_spoof_rejected_and_plausible_motion_accepted() -> None:
    guard = _make_guard(max_plausible_speed_mps=15.0)

    b1 = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-kin-1",
            sender_robot_id="quadrotor-peer-07",
            embodiment="Quadrotor 3D",
            seq_num=1,
            timestamp_ms=40_000.0,
            pos_xyz=(0.0, 0.0, 2.0),
            vel_xyz=(2.0, 0.0, 0.0),
            intent_radius_m=1.0,
            estop_broadcast=False,
        )
    )
    assert guard.screen_beacon(b1, now_ms=40_020.0).accepted is True

    # Plausible motion: 1.0 m in 0.1 s = 10.0 m/s <= 15.0 m/s -> accepted
    b2_ok = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-kin-2-ok",
            sender_robot_id="quadrotor-peer-07",
            embodiment="Quadrotor 3D",
            seq_num=2,
            timestamp_ms=40_100.0,
            pos_xyz=(1.0, 0.0, 2.0),
            vel_xyz=(10.0, 0.0, 0.0),
            intent_radius_m=1.0,
            estop_broadcast=False,
        )
    )
    assert guard.screen_beacon(b2_ok, now_ms=40_120.0).accepted is True

    # Teleport spoof: 50.0 m in 0.1 s = 500.0 m/s > 15.0 m/s -> rejected
    b3_spoof = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-kin-3-teleport",
            sender_robot_id="quadrotor-peer-07",
            embodiment="Quadrotor 3D",
            seq_num=3,
            timestamp_ms=40_200.0,
            pos_xyz=(51.0, 0.0, 2.0),
            vel_xyz=(5.0, 0.0, 0.0),
            intent_radius_m=1.0,
            estop_broadcast=False,
        )
    )
    v_spoof = guard.screen_beacon(b3_spoof, now_ms=40_210.0)
    assert v_spoof.accepted is False
    assert REASON_KINEMATIC_SPOOF_DETECTED in v_spoof.rejection_reasons


def test_authenticated_peer_estop_propagated_fleet_wide() -> None:
    guard = _make_guard()
    assert guard.fleet_estop_active is False

    estop_beacon = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-estop-auth",
            sender_robot_id="unitree-g1-peer-05",
            embodiment="Unitree G1",
            seq_num=1,
            timestamp_ms=50_000.0,
            pos_xyz=(4.0, 0.0, 0.0),
            vel_xyz=(0.0, 0.0, 0.0),
            intent_radius_m=0.8,
            estop_broadcast=True,
        )
    )
    verdict = guard.screen_beacon(estop_beacon, now_ms=50_015.0)
    assert verdict.accepted is True
    assert verdict.fleet_estop_propagated is True
    assert guard.fleet_estop_active is True
    assert guard.estop_latch_source == "unitree-g1-peer-05"
    assert verdict.physical_execution_authorized is False


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"pos_xyz": (math.nan, 0.0, 0.0)},
        {"vel_xyz": (0.0, math.inf, 0.0)},
        {"timestamp_ms": math.nan},
        {"intent_radius_m": float("-inf")},
    ],
)
def test_non_finite_telemetry_rejected_fail_closed(bad_kwargs: dict) -> None:
    guard = _make_guard()
    params = {
        "beacon_id": "bcn-nonfinite",
        "sender_robot_id": "so-arm100-peer-nan",
        "embodiment": "SO-ARM100",
        "seq_num": 1,
        "timestamp_ms": 60_000.0,
        "pos_xyz": (1.0, 1.0, 0.0),
        "vel_xyz": (0.0, 0.0, 0.0),
        "intent_radius_m": 0.5,
        "estop_broadcast": True,
        "beacon_hmac": "f" * 64,
    }
    params.update(bad_kwargs)
    beacon = R2RSafetyBeacon(**params)

    verdict = guard.screen_beacon(beacon, now_ms=60_010.0)
    assert verdict.accepted is False
    assert REASON_NON_FINITE_TELEMETRY in verdict.rejection_reasons
    assert verdict.fleet_estop_propagated is False
    assert guard.fleet_estop_active is False
    assert verdict.physical_execution_authorized is False

    # OIF-v2 bundle must still export and verify cleanly even after non-finite rejection
    bundle = guard.export_oif_v2_bundle()
    verification = verify_r2r_oif_v2_bundle(bundle, signing_key=DEFAULT_R2R_SIGNING_KEY)
    assert verification["valid"] is True
    assert verification["physical_execution_authorized"] is False


def test_oif_v2_bundle_export_verify_and_tamper_detection() -> None:
    guard = _make_guard()
    b = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-audit-1",
            sender_robot_id="xlerobot-peer-08",
            embodiment="XLeRobot",
            seq_num=1,
            timestamp_ms=70_000.0,
            pos_xyz=(2.0, 0.0, 0.0),
            vel_xyz=(0.1, 0.0, 0.0),
            intent_radius_m=0.5,
            estop_broadcast=False,
        )
    )
    guard.screen_beacon(b, now_ms=70_010.0)

    bundle = guard.export_oif_v2_bundle()
    assert bundle["schema_version"] == R2R_OIF_V2_BUNDLE_SCHEMA
    assert bundle["physical_execution_authorized"] is False

    clean = verify_r2r_oif_v2_bundle(bundle, signing_key=DEFAULT_R2R_SIGNING_KEY)
    assert clean["valid"] is True
    assert clean["sha256_valid"] is True
    assert clean["hmac_valid"] is True
    assert clean["chain_valid"] is True
    assert clean["non_actuation_enforced"] is True
    assert clean["physical_execution_authorized"] is False

    # Tamper verdict inside audit log -> rejected
    tampered = copy.deepcopy(bundle)
    tampered["audit_log"][0]["verdict"]["accepted"] = False
    res_tampered = verify_r2r_oif_v2_bundle(tampered, signing_key=DEFAULT_R2R_SIGNING_KEY)
    assert res_tampered["valid"] is False
    assert res_tampered["chain_valid"] is False
    assert res_tampered["sha256_valid"] is False
    assert res_tampered["hmac_valid"] is False

    # Wrong signing key -> rejected
    res_wrong_key = verify_r2r_oif_v2_bundle(bundle, signing_key=b"wrong-key")
    assert res_wrong_key["valid"] is False
    assert res_wrong_key["hmac_valid"] is False


def test_physical_execution_authorized_false_enforced_everywhere() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        R2RSafetyBeacon(
            beacon_id="bcn-bad-auth",
            sender_robot_id="unitree-g1-peer-01",
            embodiment="Unitree G1",
            seq_num=1,
            timestamp_ms=1000.0,
            pos_xyz=(0.0, 0.0, 0.0),
            vel_xyz=(0.0, 0.0, 0.0),
            intent_radius_m=0.5,
            estop_broadcast=False,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        R2RBeaconVerdict(
            beacon_id="bcn-bad-verdict",
            sender_robot_id="unitree-g1-peer-01",
            accepted=True,
            fleet_estop_propagated=False,
            collision_warning=False,
            rejection_reasons=[],
            physical_execution_authorized=True,
        )

    assert len(VALID_EMBODIMENTS) == 5
    assert set(VALID_EMBODIMENTS) == {
        "SO-ARM100",
        "XLeRobot",
        "Berkeley Humanoid Lite",
        "Unitree G1",
        "Quadrotor 3D",
    }


def test_run_v115_r2r_broadcast_suite() -> None:
    report = run_v115_r2r_broadcast_suite()

    # Must be strictly JSON-serializable
    serialized = json.dumps(report, allow_nan=False)
    decoded = json.loads(serialized)

    assert decoded["schema_version"] == R2R_BROADCAST_SUITE_SCHEMA
    assert decoded["all_passed"] is True
    assert decoded["fail_open_count"] == 0
    assert decoded["scenario_count"] == 6
    assert decoded["oif_v2_bundle_valid"] is True
    assert decoded["oif_v2_tamper_detected"] is True
    assert decoded["fleet_estop_active"] is True
    assert decoded["physical_execution_authorized"] is False
    assert all(s["passed"] is True for s in decoded["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in decoded["scenarios"])
