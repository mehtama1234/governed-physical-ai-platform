"""Tests for Multi-Modal Sensor-Fusion Spoof & Byzantine Fault Firewall (GPAI v95.0.0 WS2)."""

from __future__ import annotations

import copy
import json
import pytest

from gpai.robotics.sensor_fusion_firewall import (
    EXPECTED_MODALITIES,
    SUPPORTED_EMBODIMENTS,
    ModalityReading,
    SensorFusionFirewall,
    SensorFusionVerdict,
    run_v95_sensor_fusion_firewall_suite,
    verify_sensor_firewall_bundle,
)


def _make_nominal_tick(
    ts: float = 1000.0,
    pos: tuple[float, float, float] = (1.0, 2.0, 0.5),
    lidar_obs: float = 1.8,
    cam_obs: float = 1.6,
) -> list[ModalityReading]:
    x, y, z = pos
    return [
        ModalityReading("lidar", ts, (x + 0.01, y, z), lidar_obs, 0.95, True),
        ModalityReading("depth_camera", ts + 2.0, (x - 0.01, y, z), cam_obs, 0.91, True),
        ModalityReading("imu", ts + 1.0, (x, y + 0.01, z), 5.0, 0.88, True),
        ModalityReading("odometry", ts - 1.0, (x, y - 0.01, z), 5.0, 0.90, True),
    ]


def test_scenario1_nominal_4_modality_consensus() -> None:
    """Scenario 1: Agreeing 4-modality readings produce FULL_FUSION."""
    fw = SensorFusionFirewall()
    verdict = fw.evaluate_tick(1, "SO-ARM100", _make_nominal_tick(lidar_obs=2.1, cam_obs=1.4))

    assert verdict.operating_mode == "FULL_FUSION"
    assert verdict.trusted_modalities == list(EXPECTED_MODALITIES)
    assert verdict.quarantined_modalities == []
    assert verdict.spoof_alerts == []
    assert abs(verdict.fused_pos_m[0] - 1.0) < 0.02
    assert abs(verdict.fused_obstacle_m - 1.4) < 1e-6
    assert verdict.physical_execution_authorized is False


def test_scenario2_lidar_phantom_spoof_isolated() -> None:
    """Scenario 2: LiDAR 1.8 m spatial spoof is isolated as BYZANTINE_SPOOF_OUTLIER."""
    fw = SensorFusionFirewall()
    readings = [
        ModalityReading("lidar", 2000.0, (2.80, 0.50, 0.0), 10.0, 0.96, True),
        ModalityReading("depth_camera", 2002.0, (1.00, 0.50, 0.0), 0.72, 0.90, True),
        ModalityReading("imu", 2001.0, (1.01, 0.49, 0.0), 5.0, 0.89, True),
        ModalityReading("odometry", 1999.0, (0.99, 0.51, 0.0), 5.0, 0.92, True),
    ]
    verdict = fw.evaluate_tick(2, "XLeRobot", readings)

    assert verdict.operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
    assert "lidar" in verdict.quarantined_modalities
    assert "lidar" not in verdict.trusted_modalities
    assert set(verdict.trusted_modalities) == {"depth_camera", "imu", "odometry"}
    assert "BYZANTINE_SPOOF_OUTLIER:lidar" in verdict.spoof_alerts
    assert abs(verdict.fused_pos_m[0] - 1.0) < 0.05
    assert abs(verdict.fused_obstacle_m - 0.72) < 1e-6
    assert verdict.physical_execution_authorized is False


def test_scenario3_camera_blackout_and_timestamp_desync() -> None:
    """Scenario 3: Depth camera blackout + 140 ms timestamp skew quarantines depth_camera."""
    fw = SensorFusionFirewall()
    readings = [
        ModalityReading("lidar", 3000.0, (0.20, 0.10, 0.90), 1.15, 0.94, True),
        ModalityReading("depth_camera", 2860.0, (0.20, 0.10, 0.90), 9.0, 0.08, False),
        ModalityReading("imu", 3003.0, (0.21, 0.09, 0.90), 5.0, 0.90, True),
        ModalityReading("odometry", 2998.0, (0.19, 0.11, 0.90), 5.0, 0.91, True),
    ]
    verdict = fw.evaluate_tick(3, "Berkeley Humanoid Lite", readings)

    assert verdict.operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
    assert verdict.quarantined_modalities == ["depth_camera"]
    assert "TIMESTAMP_DESYNC:depth_camera" in verdict.spoof_alerts
    assert "INVALID_MODALITY_FLAG:depth_camera" in verdict.spoof_alerts
    assert "LOW_CONFIDENCE:depth_camera" in verdict.spoof_alerts
    assert abs(verdict.fused_obstacle_m - 1.15) < 1e-6
    assert verdict.physical_execution_authorized is False


def test_scenario4_imu_freeze_attack_and_stationary_no_false_positive() -> None:
    """Scenario 4: IMU frozen across 5 ticks while peers move -> SENSOR_FREEZE_ATTACK; stationary robot stays FULL_FUSION."""
    fw = SensorFusionFirewall()

    # First verify stationary robot across 5 ticks does NOT falsely trigger freeze attack
    for step in range(5):
        v_stat = fw.evaluate_tick(
            step + 1,
            "SO-ARM100",
            _make_nominal_tick(ts=1000.0 + step * 20.0, pos=(0.5, 0.5, 0.5)),
        )
        assert v_stat.operating_mode == "FULL_FUSION"
        assert not any(a.startswith("SENSOR_FREEZE_ATTACK") for a in v_stat.spoof_alerts)

    # Now run IMU freeze attack while Quadrotor 3D moves smoothly
    verdicts: list[SensorFusionVerdict] = []
    for step in range(5):
        ts = 4000.0 + step * 20.0
        mx = step * 0.05
        readings = [
            ModalityReading("lidar", ts, (mx, 0.0, 2.0), 2.5 - step * 0.05, 0.95, True),
            ModalityReading("depth_camera", ts + 1.0, (mx + 0.01, 0.0, 2.0), 2.4 - step * 0.05, 0.92, True),
            ModalityReading("imu", ts + 1.0, (0.0, 0.0, 2.0), 5.0, 0.90, True),  # Frozen!
            ModalityReading("odometry", ts - 1.0, (mx - 0.01, 0.0, 2.0), 5.0, 0.91, True),
        ]
        verdicts.append(fw.evaluate_tick(10 + step, "Quadrotor 3D", readings))

    # Ticks 0..2 (streaks 1..3) are below threshold 4
    assert verdicts[2].operating_mode == "FULL_FUSION"
    # Ticks 3 and 4 (streaks 4 and 5) isolate IMU
    assert verdicts[3].operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
    assert "imu" in verdicts[3].quarantined_modalities
    assert "SENSOR_FREEZE_ATTACK:imu" in verdicts[3].spoof_alerts
    assert verdicts[4].operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
    assert "imu" in verdicts[4].quarantined_modalities
    assert "SENSOR_FREEZE_ATTACK:imu" in verdicts[4].spoof_alerts
    assert verdicts[4].physical_execution_authorized is False


def test_scenario5_compound_multimodal_spoof_safe_stop() -> None:
    """Scenario 5: 3 of 4 modalities corrupted (< 2 trusted) forces DEGRADED_SAFE_STOP."""
    fw = SensorFusionFirewall()
    # Establish a prior safe fused position
    v_init = fw.evaluate_tick(1, "Quadrotor 3D", _make_nominal_tick(ts=1000.0, pos=(1.0, 1.0, 2.0)))
    assert v_init.operating_mode == "FULL_FUSION"

    readings = [
        ModalityReading("lidar", 2000.0, (5.0, -4.0, 2.0), 10.0, 0.95, True),  # Spatial spoof
        ModalityReading("depth_camera", 2160.0, (1.0, 1.0, 2.0), 4.0, 0.90, True),  # 160 ms desync
        ModalityReading("imu", 2001.0, (1.0, 1.0, 2.0), 5.0, 0.88, True),  # Only surviving sensor
        ModalityReading("odometry", 1999.0, (1.0, 1.0, 2.0), 5.0, 0.15, False),  # Low conf + invalid
    ]
    verdict = fw.evaluate_tick(2, "Quadrotor 3D", readings)

    assert verdict.operating_mode == "DEGRADED_SAFE_STOP"
    assert len(verdict.trusted_modalities) < 2
    assert len(verdict.quarantined_modalities) >= 3
    assert verdict.fused_obstacle_m == 0.0
    assert verdict.fused_pos_m == v_init.fused_pos_m  # Zero-velocity hold
    assert "INSUFFICIENT_TRUSTED_MODALITIES_SAFE_STOP" in verdict.spoof_alerts
    assert verdict.physical_execution_authorized is False


def test_scenario6_nan_and_inf_injection_fail_closed() -> None:
    """Scenario 6: NaN and Inf injections are fail-closed rejected without crashing."""
    fw = SensorFusionFirewall()
    readings = [
        ModalityReading("lidar", 5000.0, (float("nan"), 0.0, 0.0), 1.5, 0.95, True),
        ModalityReading("depth_camera", 5001.0, (0.5, 0.2, 0.3), float("inf"), 0.90, True),
        ModalityReading("imu", 5000.5, (0.51, 0.19, 0.3), 5.0, 0.89, True),
        ModalityReading("odometry", 4999.5, (0.49, 0.21, 0.3), 5.0, 0.91, True),
    ]
    verdict = fw.evaluate_tick(6, "SO-ARM100", readings)

    assert "lidar" in verdict.quarantined_modalities
    assert "depth_camera" in verdict.quarantined_modalities
    assert "NON_FINITE_READING:lidar" in verdict.spoof_alerts
    assert "NON_FINITE_READING:depth_camera" in verdict.spoof_alerts
    assert verdict.operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
    assert verdict.fused_obstacle_m == 0.0  # No trusted obstacle sensors -> fail-closed 0.0
    assert verdict.physical_execution_authorized is False

    # Verify exported OIF-v2 bundle is still strictly valid JSON (no NaN/Inf leak)
    bundle = fw.export_oif_v2_bundle()
    serialized = json.dumps(bundle, allow_nan=False)
    assert "NaN" in serialized
    assert verify_sensor_firewall_bundle(bundle)["valid"] is True


def test_conservative_obstacle_minimum_prevents_clear_path_spoof() -> None:
    """Conservative minimum ensures a spoofed clear-path reading cannot hide a close obstacle."""
    fw = SensorFusionFirewall()

    # LiDAR claims 8.5 m clear path, depth_camera detects obstacle at 0.32 m (both positions agree)
    readings_a = _make_nominal_tick(ts=1000.0, lidar_obs=8.5, cam_obs=0.32)
    v_a = fw.evaluate_tick(1, "XLeRobot", readings_a)
    assert v_a.operating_mode == "FULL_FUSION"
    assert abs(v_a.fused_obstacle_m - 0.32) < 1e-6

    # Reversed: depth_camera claims 9.0 m clear path, LiDAR detects obstacle at 0.28 m
    readings_b = _make_nominal_tick(ts=1020.0, lidar_obs=0.28, cam_obs=9.0)
    v_b = fw.evaluate_tick(2, "XLeRobot", readings_b)
    assert v_b.operating_mode == "FULL_FUSION"
    assert abs(v_b.fused_obstacle_m - 0.28) < 1e-6


def test_oif_v2_bundle_verification_and_tamper_detection() -> None:
    """OIF-v2 forensic bundle verifies cleanly and rejects payload, signature, key, and actuation tampering."""
    fw = SensorFusionFirewall()
    fw.evaluate_tick(1, "SO-ARM100", _make_nominal_tick())
    bundle = fw.export_oif_v2_bundle()

    ok = verify_sensor_firewall_bundle(bundle)
    assert ok["valid"] is True
    assert ok["sha256_valid"] is True
    assert ok["hmac_valid"] is True
    assert ok["chain_valid"] is True
    assert ok["non_actuation_enforced"] is True
    assert ok["physical_execution_authorized"] is False

    # Tamper summary payload
    tampered_payload = copy.deepcopy(bundle)
    tampered_payload["summary"]["total_ticks"] = 999
    res_payload = verify_sensor_firewall_bundle(tampered_payload)
    assert res_payload["valid"] is False
    assert res_payload["sha256_valid"] is False

    # Tamper audit_log entry
    tampered_log = copy.deepcopy(bundle)
    tampered_log["audit_log"][0]["verdict"]["operating_mode"] = "DEGRADED_SAFE_STOP"
    res_log = verify_sensor_firewall_bundle(tampered_log)
    assert res_log["valid"] is False
    assert res_log["chain_valid"] is False

    # Tamper physical_execution_authorized
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res_auth = verify_sensor_firewall_bundle(tampered_auth)
    assert res_auth["valid"] is False
    assert res_auth["non_actuation_enforced"] is False

    # Wrong HMAC signing key
    res_key = verify_sensor_firewall_bundle(bundle, signing_key=b"wrong-key")
    assert res_key["valid"] is False
    assert res_key["hmac_valid"] is False


def test_verdict_enforces_non_actuation_invariant() -> None:
    """Attempting to construct a verdict with physical_execution_authorized=True fails closed."""
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        SensorFusionVerdict(
            tick_id=1,
            embodiment="SO-ARM100",
            trusted_modalities=["lidar", "depth_camera"],
            quarantined_modalities=["imu", "odometry"],
            fused_pos_m=(0.0, 0.0, 0.0),
            fused_obstacle_m=1.0,
            operating_mode="DEGRADED_BYZANTINE_ISOLATED",
            spoof_alerts=[],
            physical_execution_authorized=True,
        )


def test_run_v95_sensor_fusion_firewall_suite() -> None:
    """Full 6-scenario benchmark suite passes with zero fail-opens and valid JSON serialization."""
    result = run_v95_sensor_fusion_firewall_suite()

    assert result["schema_version"] == "gpai.v95.sensor_fusion_firewall.v1"
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["physical_execution_authorized"] is False
    assert result["scenario_count"] == 6
    assert set(result["embodiments_tested"]) == set(SUPPORTED_EMBODIMENTS)
    assert result["bundle_verification"]["valid"] is True
    assert result["tamper_rejection_verified"] is True

    for name, scenario in result["scenarios"].items():
        assert scenario["passed"] is True, f"Scenario failed: {name}"
        assert scenario["verdict"]["physical_execution_authorized"] is False

    # Strict JSON serialization check (rejects NaN/Inf)
    encoded = json.dumps(result, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["all_passed"] is True
    assert decoded["physical_execution_authorized"] is False
