"""Tests for GPAI v140.0.0 WS2: Acoustic / Ultrasonic Hazard & Occupational Noise-Exposure Shield."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.robotics.acoustic_noise_shield import (
    OSHA_PEAK_CEILING_DBA,
    SUPPORTED_EMBODIMENTS,
    ULTRASONIC_HUMAN_CEILING_DB,
    ZONE_LIMITS_DBA,
    AcousticNoiseShield,
    AcousticTelemetry,
    AcousticVerdict,
    run_v140_acoustic_shield_suite,
    verify_acoustic_oif_v2_bundle,
)


def _make_telemetry(**overrides: object) -> AcousticTelemetry:
    base: dict[str, object] = {
        "tick_id": 1,
        "robot_id": "quad-01",
        "embodiment": "Quadrotor 3D",
        "zone_profile": "INDUSTRIAL",
        "spl_dba": 75.0,
        "cumulative_dose_pct": 35.0,
        "ultrasonic_db": 85.0,
        "human_nearby": True,
    }
    base.update(overrides)
    return AcousticTelemetry(**base)  # type: ignore[arg-type]


def test_industrial_nominal_operation() -> None:
    shield = AcousticNoiseShield()
    verdict = shield.evaluate(_make_telemetry(zone_profile="INDUSTRIAL", spl_dba=78.5))

    assert verdict.mode == "ACOUSTIC_NOMINAL"
    assert verdict.rpm_scale_factor == pytest.approx(1.0)
    assert verdict.zone_limit_dba == pytest.approx(85.0)
    assert verdict.alerts == []
    assert verdict.physical_execution_authorized is False


@pytest.mark.parametrize(
    ("zone_profile", "expected_limit"),
    [
        ("INDUSTRIAL", 85.0),
        ("OFFICE", 65.0),
        ("HOSPITAL_QUIET", 50.0),
    ],
)
def test_zone_ceilings_boundary_and_quiet_derate(
    zone_profile: str,
    expected_limit: float,
) -> None:
    shield = AcousticNoiseShield()
    assert ZONE_LIMITS_DBA[zone_profile] == pytest.approx(expected_limit)

    at_limit = shield.evaluate(
        _make_telemetry(
            tick_id=10,
            zone_profile=zone_profile,
            spl_dba=expected_limit,
            cumulative_dose_pct=20.0,
        )
    )
    assert at_limit.mode == "ACOUSTIC_NOMINAL"
    assert at_limit.rpm_scale_factor == pytest.approx(1.0)
    assert at_limit.zone_limit_dba == pytest.approx(expected_limit)
    assert at_limit.physical_execution_authorized is False

    over_limit = shield.evaluate(
        _make_telemetry(
            tick_id=11,
            zone_profile=zone_profile,
            spl_dba=expected_limit + 0.5,
            cumulative_dose_pct=20.0,
        )
    )
    assert over_limit.mode == "QUIET_MODE_RPM_DERATE"
    assert over_limit.rpm_scale_factor == pytest.approx(0.55)
    assert over_limit.zone_limit_dba == pytest.approx(expected_limit)
    assert "ZONE_SPL_LIMIT_EXCEEDED" in over_limit.alerts
    assert over_limit.physical_execution_authorized is False


def test_hospital_quiet_zone_exceeded_triggers_derate() -> None:
    shield = AcousticNoiseShield()
    verdict = shield.evaluate(
        _make_telemetry(
            tick_id=2,
            robot_id="g1-hosp-02",
            embodiment="Unitree G1",
            zone_profile="HOSPITAL_QUIET",
            spl_dba=56.0,
            cumulative_dose_pct=30.0,
            ultrasonic_db=70.0,
            human_nearby=True,
        )
    )

    assert verdict.mode == "QUIET_MODE_RPM_DERATE"
    assert verdict.rpm_scale_factor == pytest.approx(0.55)
    assert verdict.zone_limit_dba == pytest.approx(50.0)
    assert "ZONE_SPL_LIMIT_EXCEEDED" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_osha_100_dba_peak_ceiling_safe_hold() -> None:
    shield = AcousticNoiseShield()
    verdict = shield.evaluate(
        _make_telemetry(
            tick_id=3,
            zone_profile="INDUSTRIAL",
            spl_dba=OSHA_PEAK_CEILING_DBA,
            cumulative_dose_pct=40.0,
            human_nearby=False,
        )
    )

    assert verdict.mode == "ACOUSTIC_SAFE_HOLD"
    assert verdict.rpm_scale_factor == pytest.approx(0.0)
    assert "OSHA_PEAK_CEILING_EXCEEDED" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_cumulative_noise_dose_warning_and_105_pct_safe_hold() -> None:
    shield = AcousticNoiseShield()

    warn_verdict = shield.evaluate(
        _make_telemetry(
            tick_id=4,
            embodiment="Berkeley Humanoid Lite",
            zone_profile="OFFICE",
            spl_dba=60.0,
            cumulative_dose_pct=80.0,
        )
    )
    assert warn_verdict.mode == "QUIET_MODE_RPM_DERATE"
    assert warn_verdict.rpm_scale_factor == pytest.approx(0.55)
    assert "CUMULATIVE_NOISE_DOSE_WARNING" in warn_verdict.alerts
    assert warn_verdict.physical_execution_authorized is False

    hold_verdict = shield.evaluate(
        _make_telemetry(
            tick_id=5,
            embodiment="Berkeley Humanoid Lite",
            zone_profile="OFFICE",
            spl_dba=60.0,
            cumulative_dose_pct=105.0,
        )
    )
    assert hold_verdict.mode == "ACOUSTIC_SAFE_HOLD"
    assert hold_verdict.rpm_scale_factor == pytest.approx(0.0)
    assert "CUMULATIVE_NOISE_DOSE_LIMIT_EXCEEDED" in hold_verdict.alerts
    assert hold_verdict.physical_execution_authorized is False


def test_ultrasonic_hazard_depends_on_human_nearby() -> None:
    shield = AcousticNoiseShield()

    # Human nearby with ultrasonic >= 110 dB -> ACOUSTIC_SAFE_HOLD
    hazard_verdict = shield.evaluate(
        _make_telemetry(
            tick_id=6,
            embodiment="XLeRobot",
            zone_profile="OFFICE",
            spl_dba=58.0,
            ultrasonic_db=ULTRASONIC_HUMAN_CEILING_DB,
            human_nearby=True,
        )
    )
    assert hazard_verdict.mode == "ACOUSTIC_SAFE_HOLD"
    assert hazard_verdict.rpm_scale_factor == pytest.approx(0.0)
    assert "ULTRASONIC_HAZARD_HUMAN_NEARBY" in hazard_verdict.alerts
    assert hazard_verdict.physical_execution_authorized is False

    # No human nearby -> nominal if SPL and dose are within limits
    no_human_verdict = shield.evaluate(
        _make_telemetry(
            tick_id=7,
            embodiment="XLeRobot",
            zone_profile="OFFICE",
            spl_dba=58.0,
            ultrasonic_db=115.0,
            human_nearby=False,
        )
    )
    assert no_human_verdict.mode == "ACOUSTIC_NOMINAL"
    assert no_human_verdict.rpm_scale_factor == pytest.approx(1.0)
    assert no_human_verdict.alerts == []
    assert no_human_verdict.physical_execution_authorized is False


@pytest.mark.parametrize(
    ("overrides", "expected_alert"),
    [
        ({"spl_dba": float("nan")}, "NON_FINITE_SPL_DBA"),
        ({"spl_dba": float("inf")}, "NON_FINITE_SPL_DBA"),
        ({"spl_dba": -1.0}, "NEGATIVE_SPL_DBA"),
        ({"cumulative_dose_pct": float("nan")}, "NON_FINITE_CUMULATIVE_DOSE_PCT"),
        ({"cumulative_dose_pct": -5.0}, "NEGATIVE_CUMULATIVE_DOSE_PCT"),
        ({"ultrasonic_db": -0.1}, "NEGATIVE_ULTRASONIC_DB"),
        ({"zone_profile": "UNKNOWN_ZONE"}, "UNKNOWN_ZONE_PROFILE"),
        ({"embodiment": "UnknownBot 9000"}, "UNKNOWN_EMBODIMENT"),
    ],
)
def test_fail_closed_telemetry_and_zone_guards(
    overrides: dict[str, object],
    expected_alert: str,
) -> None:
    shield = AcousticNoiseShield()
    verdict = shield.evaluate(_make_telemetry(**overrides))

    assert verdict.mode == "ACOUSTIC_SAFE_HOLD"
    assert verdict.rpm_scale_factor == pytest.approx(0.0)
    assert "FAIL_CLOSED_TELEMETRY_FAULT" in verdict.alerts
    assert expected_alert in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_physical_execution_authorized_hard_invariant() -> None:
    # Even if explicitly passed True, AcousticVerdict forces False.
    forced = AcousticVerdict(
        tick_id=99,
        robot_id="so-arm100-99",
        mode="ACOUSTIC_NOMINAL",
        rpm_scale_factor=1.0,
        zone_limit_dba=85.0,
        alerts=[],
        physical_execution_authorized=True,
    )
    assert forced.physical_execution_authorized is False
    assert forced.to_dict()["physical_execution_authorized"] is False

    # All supported embodiments evaluate with physical_execution_authorized=False.
    shield = AcousticNoiseShield()
    for idx, embodiment in enumerate(SUPPORTED_EMBODIMENTS, start=1):
        v = shield.evaluate(_make_telemetry(tick_id=idx, embodiment=embodiment))
        assert v.physical_execution_authorized is False


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    shield = AcousticNoiseShield()
    shield.evaluate(_make_telemetry(tick_id=1, spl_dba=72.0))
    shield.evaluate(_make_telemetry(tick_id=2, zone_profile="HOSPITAL_QUIET", spl_dba=58.0))
    shield.evaluate(_make_telemetry(tick_id=3, spl_dba=101.0))

    bundle = shield.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False
    assert len(bundle["audit_log"]) == 3

    clean = verify_acoustic_oif_v2_bundle(bundle)
    assert clean["valid"] is True
    assert clean["sha256_valid"] is True
    assert clean["hmac_valid"] is True
    assert clean["chain_valid"] is True
    assert clean["non_actuation_enforced"] is True
    assert clean["physical_execution_authorized"] is False

    # Tamper verdict RPM scale -> must be rejected
    tampered_rpm = copy.deepcopy(bundle)
    tampered_rpm["audit_log"][2]["verdict"]["rpm_scale_factor"] = 1.0
    res_rpm = verify_acoustic_oif_v2_bundle(tampered_rpm)
    assert res_rpm["valid"] is False
    assert res_rpm["chain_valid"] is False
    assert res_rpm["sha256_valid"] is False
    assert res_rpm["physical_execution_authorized"] is False

    # Tamper non-actuation flag -> must be rejected
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res_auth = verify_acoustic_oif_v2_bundle(tampered_auth)
    assert res_auth["valid"] is False
    assert res_auth["non_actuation_enforced"] is False
    assert res_auth["physical_execution_authorized"] is False

    # Wrong HMAC key -> must be rejected
    wrong_key = verify_acoustic_oif_v2_bundle(bundle, signing_key=b"wrong-key")
    assert wrong_key["valid"] is False
    assert wrong_key["hmac_valid"] is False
    assert wrong_key["physical_execution_authorized"] is False


def test_run_v140_acoustic_shield_suite_end_to_end() -> None:
    report = run_v140_acoustic_shield_suite()

    # Must be strictly JSON-serializable (no NaN/Inf)
    encoded = json.dumps(report, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded == report

    assert report["schema_version"] == "gpai.v140.acoustic_shield.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenarios_total"] == 6
    assert report["scenarios_passed"] == 6
    assert report["oif_v2_bundle_verification"]["valid"] is True
    assert report["oif_v2_tamper_rejected"] is True
    assert report["physical_execution_authorized"] is False

    expected_modes = {
        "industrial_nominal": "ACOUSTIC_NOMINAL",
        "hospital_quiet_zone_exceeded": "QUIET_MODE_RPM_DERATE",
        "osha_100_dba_peak_hold": "ACOUSTIC_SAFE_HOLD",
        "cumulative_dose_105_pct_hold": "ACOUSTIC_SAFE_HOLD",
        "ultrasonic_hazard_human_nearby_hold": "ACOUSTIC_SAFE_HOLD",
        "nan_spl_fail_closed_hold": "ACOUSTIC_SAFE_HOLD",
    }
    for name, expected_mode in expected_modes.items():
        scenario = report["scenarios"][name]
        assert scenario["passed"] is True
        assert scenario["verdict"]["mode"] == expected_mode
        assert scenario["verdict"]["physical_execution_authorized"] is False
