"""Pytest suite for GPAI v110.0.0 WS1: Multi-Zone 3D Geofence & Corridor UTM Engine."""

from __future__ import annotations

import copy
import json
import math
import pytest

from gpai.robotics.geofence_utm import (
    CorridorLeaseRequest,
    GeofenceUTMCoordinator,
    GeofenceUTMVerdict,
    GeofenceVolume,
    run_v110_geofence_utm_suite,
    segment_to_cylinder_distance_3d,
    segment_to_segment_distance_3d,
    verify_geofence_utm_bundle,
)


def _make_standard_coordinator() -> GeofenceUTMCoordinator:
    keep_in = GeofenceVolume(
        zone_id="keep-in-yard",
        zone_type="KEEP_IN",
        center_xyz=(0.0, 0.0, 0.0),
        radius_m=50.0,
        z_min_m=0.0,
        z_max_m=30.0,
    )
    keep_out = GeofenceVolume(
        zone_id="keep-out-tower",
        zone_type="KEEP_OUT",
        center_xyz=(15.0, 0.0, 0.0),
        radius_m=4.0,
        z_min_m=0.0,
        z_max_m=25.0,
    )
    return GeofenceUTMCoordinator(zones=[keep_in, keep_out])


def test_valid_keep_in_lease_cleared() -> None:
    coord = _make_standard_coordinator()
    req = CorridorLeaseRequest(
        lease_id="lease-01",
        robot_id="quad-01",
        embodiment="Quadrotor 3D",
        start_xyz=(-20.0, 15.0, 8.0),
        end_xyz=(20.0, 15.0, 8.0),
        t_start_s=0.0,
        t_end_s=20.0,
        safety_buffer_m=1.5,
    )
    verdict = coord.request_corridor_lease(req)

    assert verdict.approved is True
    assert verdict.action == "CORRIDOR_CLEARED"
    assert math.isclose(verdict.min_keep_out_margin_m, 11.0, abs_tol=1e-4)
    assert verdict.conflicting_lease_ids == []
    assert verdict.alerts == []
    assert verdict.physical_execution_authorized is False
    assert len(coord.active_leases) == 1


def test_keep_out_obstacle_intrusion_triggers_rth() -> None:
    coord = _make_standard_coordinator()
    # Direct penetration through keep-out cylinder at (15, 0, z in [0, 25]), r=4
    req_direct = CorridorLeaseRequest(
        lease_id="lease-g1-intrude",
        robot_id="g1-01",
        embodiment="Unitree G1",
        start_xyz=(5.0, 0.0, 2.0),
        end_xyz=(25.0, 0.0, 2.0),
        t_start_s=0.0,
        t_end_s=10.0,
        safety_buffer_m=1.0,
    )
    v_direct = coord.request_corridor_lease(req_direct)
    assert v_direct.approved is False
    assert v_direct.action == "GEOFENCE_RETURN_TO_HOME"
    assert v_direct.min_keep_out_margin_m <= 0.0
    assert "KEEP_OUT_INTRUSION:keep-out-tower" in v_direct.alerts
    assert v_direct.physical_execution_authorized is False

    # Grazing within safety_buffer_m (distance = 0.5m < buffer 1.0m)
    req_buffer = CorridorLeaseRequest(
        lease_id="lease-g1-buffer",
        robot_id="g1-02",
        embodiment="Unitree G1",
        start_xyz=(5.0, 4.5, 2.0),
        end_xyz=(25.0, 4.5, 2.0),
        t_start_s=0.0,
        t_end_s=10.0,
        safety_buffer_m=1.0,
    )
    v_buffer = coord.request_corridor_lease(req_buffer)
    assert v_buffer.approved is False
    assert v_buffer.action == "GEOFENCE_RETURN_TO_HOME"
    assert math.isclose(v_buffer.min_keep_out_margin_m, 0.5, abs_tol=1e-4)
    assert "KEEP_OUT_INTRUSION:keep-out-tower" in v_buffer.alerts
    assert len(coord.active_leases) == 0


def test_keep_in_boundary_exit_triggers_rth() -> None:
    coord = _make_standard_coordinator()
    # Radial exit beyond radius 50m
    req_radial = CorridorLeaseRequest(
        lease_id="lease-xle-radial",
        robot_id="xle-01",
        embodiment="XLeRobot",
        start_xyz=(40.0, 0.0, 1.0),
        end_xyz=(60.0, 0.0, 1.0),
        t_start_s=0.0,
        t_end_s=10.0,
        safety_buffer_m=1.0,
    )
    v_radial = coord.request_corridor_lease(req_radial)
    assert v_radial.approved is False
    assert v_radial.action == "GEOFENCE_RETURN_TO_HOME"
    assert "KEEP_IN_BOUNDARY_EXIT" in v_radial.alerts
    assert v_radial.physical_execution_authorized is False

    # Altitude exit above z_max_m = 30m
    req_alt = CorridorLeaseRequest(
        lease_id="lease-quad-alt",
        robot_id="quad-02",
        embodiment="Quadrotor 3D",
        start_xyz=(-10.0, 15.0, 10.0),
        end_xyz=(-10.0, 15.0, 35.0),
        t_start_s=0.0,
        t_end_s=10.0,
        safety_buffer_m=1.0,
    )
    v_alt = coord.request_corridor_lease(req_alt)
    assert v_alt.approved is False
    assert v_alt.action == "GEOFENCE_RETURN_TO_HOME"
    assert "KEEP_IN_BOUNDARY_EXIT" in v_alt.alerts
    assert v_alt.physical_execution_authorized is False


def test_4d_spatiotemporal_corridor_conflict_and_non_overlapping_clearance() -> None:
    coord = _make_standard_coordinator()
    req_a = CorridorLeaseRequest(
        lease_id="lease-a",
        robot_id="quad-a",
        embodiment="Quadrotor 3D",
        start_xyz=(-20.0, 15.0, 8.0),
        end_xyz=(20.0, 15.0, 8.0),
        t_start_s=0.0,
        t_end_s=20.0,
        safety_buffer_m=1.5,
    )
    va = coord.request_corridor_lease(req_a)
    assert va.approved is True
    assert va.action == "CORRIDOR_CLEARED"

    # Crossing path with overlapping time window [5, 15] -> CORRIDOR_HOLD
    req_b = CorridorLeaseRequest(
        lease_id="lease-b",
        robot_id="quad-b",
        embodiment="Quadrotor 3D",
        start_xyz=(0.0, 5.0, 8.0),
        end_xyz=(0.0, 25.0, 8.0),
        t_start_s=5.0,
        t_end_s=15.0,
        safety_buffer_m=1.5,
    )
    vb = coord.request_corridor_lease(req_b)
    assert vb.approved is False
    assert vb.action == "CORRIDOR_HOLD"
    assert vb.conflicting_lease_ids == ["lease-a"]
    assert "CORRIDOR_CONFLICT:lease-a" in vb.alerts
    assert vb.physical_execution_authorized is False

    # Same crossing path in back-to-back non-overlapping time window [20, 35] -> CORRIDOR_CLEARED
    req_c = CorridorLeaseRequest(
        lease_id="lease-c",
        robot_id="bhl-c",
        embodiment="Berkeley Humanoid Lite",
        start_xyz=(0.0, 5.0, 8.0),
        end_xyz=(0.0, 25.0, 8.0),
        t_start_s=20.0,
        t_end_s=35.0,
        safety_buffer_m=1.5,
    )
    vc = coord.request_corridor_lease(req_c)
    assert vc.approved is True
    assert vc.action == "CORRIDOR_CLEARED"
    assert vc.conflicting_lease_ids == []
    assert vc.physical_execution_authorized is False

    # Releasing lease-a allows req_b's window to be cleared
    assert coord.release_lease("lease-a") is True
    vb_retry = coord.request_corridor_lease(req_b)
    assert vb_retry.approved is True
    assert vb_retry.action == "CORRIDOR_CLEARED"


def test_fail_closed_rejects_nan_inf_and_invalid_time_windows() -> None:
    coord = _make_standard_coordinator()

    # NaN coordinate
    v_nan = coord.request_corridor_lease(
        CorridorLeaseRequest(
            lease_id="lease-nan",
            robot_id="xle-nan",
            embodiment="XLeRobot",
            start_xyz=(float("nan"), 10.0, 1.0),
            end_xyz=(10.0, 10.0, 1.0),
            t_start_s=0.0,
            t_end_s=10.0,
        )
    )
    assert v_nan.approved is False
    assert v_nan.action == "FAIL_CLOSED_REJECT"
    assert "NON_FINITE_COORDINATE:start_xyz" in v_nan.alerts
    assert v_nan.physical_execution_authorized is False

    # Inf coordinate
    v_inf = coord.request_corridor_lease(
        CorridorLeaseRequest(
            lease_id="lease-inf",
            robot_id="xle-inf",
            embodiment="XLeRobot",
            start_xyz=(0.0, 10.0, 1.0),
            end_xyz=(0.0, float("inf"), 1.0),
            t_start_s=0.0,
            t_end_s=10.0,
        )
    )
    assert v_inf.approved is False
    assert v_inf.action == "FAIL_CLOSED_REJECT"
    assert "NON_FINITE_COORDINATE:end_xyz" in v_inf.alerts

    # Invalid time window (t_end_s <= t_start_s)
    v_time = coord.request_corridor_lease(
        CorridorLeaseRequest(
            lease_id="lease-bad-time",
            robot_id="quad-t",
            embodiment="Quadrotor 3D",
            start_xyz=(-10.0, 15.0, 5.0),
            end_xyz=(10.0, 15.0, 5.0),
            t_start_s=10.0,
            t_end_s=10.0,
        )
    )
    assert v_time.approved is False
    assert v_time.action == "FAIL_CLOSED_REJECT"
    assert "INVALID_TIME_WINDOW:t_end_s<=t_start_s" in v_time.alerts
    assert v_time.physical_execution_authorized is False


def test_3d_segment_and_cylinder_geometry_math() -> None:
    # Intersecting orthogonal segments at (0, 0, 5)
    assert math.isclose(
        segment_to_segment_distance_3d((-5.0, 0.0, 5.0), (5.0, 0.0, 5.0), (0.0, -5.0, 5.0), (0.0, 5.0, 5.0)),
        0.0,
        abs_tol=1e-9,
    )
    # Parallel 3D segments separated by 3m in Y and 4m in Z -> exact distance 5.0m
    assert math.isclose(
        segment_to_segment_distance_3d((0.0, 0.0, 0.0), (10.0, 0.0, 0.0), (0.0, 3.0, 4.0), (10.0, 3.0, 4.0)),
        5.0,
        abs_tol=1e-9,
    )
    # Skew segments separated vertically by 2.5m
    assert math.isclose(
        segment_to_segment_distance_3d((-4.0, 0.0, 0.0), (4.0, 0.0, 0.0), (0.0, -4.0, 2.5), (0.0, 4.0, 2.5)),
        2.5,
        abs_tol=1e-9,
    )
    # Degenerate zero-length point-to-segment distance
    assert math.isclose(
        segment_to_segment_distance_3d((3.0, 4.0, 0.0), (3.0, 4.0, 0.0), (0.0, 0.0, 0.0), (10.0, 0.0, 0.0)),
        4.0,
        abs_tol=1e-9,
    )

    cyl = GeofenceVolume(
        zone_id="cyl-01",
        zone_type="KEEP_OUT",
        center_xyz=(0.0, 0.0, 0.0),
        radius_m=3.0,
        z_min_m=0.0,
        z_max_m=10.0,
    )
    # Horizontal segment at y = 5, z = 5 -> radial clearance = 5 - 3 = 2.0m
    assert math.isclose(
        segment_to_cylinder_distance_3d((-10.0, 5.0, 5.0), (10.0, 5.0, 5.0), cyl),
        2.0,
        abs_tol=1e-6,
    )
    # Segment above top rim at y = 6 (radial gap = 3), z = 14 (vertical gap = 4) -> hypot(3, 4) = 5.0m
    assert math.isclose(
        segment_to_cylinder_distance_3d((-10.0, 6.0, 14.0), (10.0, 6.0, 14.0), cyl),
        5.0,
        abs_tol=1e-6,
    )
    # Segment passing through center of cylinder -> negative signed distance (-3.0m)
    assert segment_to_cylinder_distance_3d((-10.0, 0.0, 5.0), (10.0, 0.0, 5.0), cyl) < -2.5


def test_physical_execution_authorized_false_enforced() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized must always be False"):
        GeofenceUTMVerdict(
            lease_id="lease-illegal",
            robot_id="quad-illegal",
            approved=True,
            action="CORRIDOR_CLEARED",
            min_keep_out_margin_m=10.0,
            physical_execution_authorized=True,
        )


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    coord = _make_standard_coordinator()
    coord.request_corridor_lease(
        CorridorLeaseRequest(
            lease_id="lease-audit-01",
            robot_id="quad-01",
            embodiment="Quadrotor 3D",
            start_xyz=(-15.0, 15.0, 5.0),
            end_xyz=(15.0, 15.0, 5.0),
            t_start_s=0.0,
            t_end_s=10.0,
        )
    )
    bundle = coord.export_oif_v2_bundle()
    verified = verify_geofence_utm_bundle(bundle)
    assert verified["valid"] is True
    assert verified["sha256_valid"] is True
    assert verified["hmac_valid"] is True
    assert verified["chain_valid"] is True
    assert verified["non_actuation_enforced"] is True
    assert verified["physical_execution_authorized"] is False

    # Tamper 1: mutate summary count
    tampered_summary = copy.deepcopy(bundle)
    tampered_summary["summary"]["cleared_count"] = 99
    res1 = verify_geofence_utm_bundle(tampered_summary)
    assert res1["valid"] is False
    assert res1["sha256_valid"] is False

    # Tamper 2: mutate audit_log entry
    tampered_log = copy.deepcopy(bundle)
    tampered_log["audit_log"][0]["verdict"]["action"] = "CORRIDOR_HOLD"
    res2 = verify_geofence_utm_bundle(tampered_log)
    assert res2["valid"] is False
    assert res2["chain_valid"] is False

    # Tamper 3: flip physical_execution_authorized to True
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res3 = verify_geofence_utm_bundle(tampered_auth)
    assert res3["valid"] is False
    assert res3["non_actuation_enforced"] is False

    # Tamper 4: wrong HMAC signing key
    res4 = verify_geofence_utm_bundle(bundle, signing_key=b"wrong-key")
    assert res4["valid"] is False
    assert res4["hmac_valid"] is False


def test_run_v110_geofence_utm_suite_end_to_end() -> None:
    report = run_v110_geofence_utm_suite()

    assert report["schema_version"] == "gpai.v110.geofence_utm.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["scenario_count"] == 6
    assert report["bundle_verification"]["valid"] is True
    assert report["tamper_rejection_verified"] is True

    for scenario_name, scenario in report["scenarios"].items():
        assert scenario["passed"] is True, f"Scenario {scenario_name} failed"
        assert scenario["verdict"]["physical_execution_authorized"] is False

    # Strictly JSON-serializable with allow_nan=False
    serialized = json.dumps(report, allow_nan=False)
    assert isinstance(serialized, str) and len(serialized) > 100
