"""Tests for ATEX / IECEx Hazardous-Atmosphere Intrinsic-Safety Shield (GPAI v145.0.0 WS1)."""

from __future__ import annotations

import copy
import json
import math
import pytest

from gpai.robotics.atex_hazmat_shield import (
    ATEXHazmatShield,
    ATEXTelemetry,
    ATEXVerdict,
    MAX_DERATE_POWER_SCALE,
    OIF_V2_DOMAIN_SEPARATOR,
    OIF_V2_SCHEMA_VERSION,
    SUITE_SCHEMA_VERSION,
    TEMP_CLASS_CEILINGS_C,
    run_v145_atex_hazmat_suite,
    verify_atex_oif_v2_bundle,
)


def _make_telemetry(**overrides: object) -> ATEXTelemetry:
    base: dict[str, object] = {
        "robot_id": "atex-bot-01",
        "embodiment": "Unitree G1",
        "zone": "ZONE_2",
        "temp_class": "T4",
        "gas_lel_pct": 2.0,
        "surface_temp_c": 50.0,
        "spark_energy_uj": 5.0,
        "purge_pressure_pa": 120.0,
        "commanded_power_scale": 0.85,
        "timestamp_ms": 1700000000000,
    }
    base.update(overrides)
    return ATEXTelemetry(**base)  # type: ignore[arg-type]


def test_zone_2_nominal_safe_verdict_and_oif_bundle() -> None:
    shield = ATEXHazmatShield()
    verdict = shield.evaluate(_make_telemetry(zone="ZONE_2", commanded_power_scale=0.9))

    assert verdict.approved is True
    assert verdict.action == "NOMINAL_SAFE"
    assert math.isclose(verdict.effective_power_scale, 0.9, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verdict.attestation_hmac == verdict.oif_v2_bundle["attestation_hmac"]
    assert verify_atex_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_gas_lel_derate_band_10_to_20_pct() -> None:
    shield = ATEXHazmatShield()
    verdict = shield.evaluate(
        _make_telemetry(zone="ZONE_1", gas_lel_pct=14.0, commanded_power_scale=0.95)
    )

    assert verdict.approved is True
    assert verdict.action == "DERATE_THERMAL_OR_GAS"
    assert 0.0 < verdict.effective_power_scale <= MAX_DERATE_POWER_SCALE
    assert math.isclose(verdict.effective_power_scale, 0.3, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert "GAS_LEL_DERATE_BAND" in verdict.oif_v2_bundle["decision"]["derate_triggers"]
    assert verify_atex_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_surface_temp_derate_at_85_pct_of_temp_class_ceiling() -> None:
    shield = ATEXHazmatShield()
    # T5 ceiling is 100 C; 85% is 85.0 C; 92.5 C is halfway through the derate band.
    verdict = shield.evaluate(
        _make_telemetry(
            zone="ZONE_2",
            temp_class="T5",
            surface_temp_c=92.5,
            commanded_power_scale=0.9,
        )
    )

    assert verdict.approved is True
    assert verdict.action == "DERATE_THERMAL_OR_GAS"
    assert 0.0 < verdict.effective_power_scale <= MAX_DERATE_POWER_SCALE
    assert math.isclose(verdict.effective_power_scale, 0.25, abs_tol=1e-6)
    assert "SURFACE_TEMP_DERATE_BAND" in verdict.oif_v2_bundle["decision"]["derate_triggers"]


def test_derate_never_exceeds_commanded_power_scale() -> None:
    shield = ATEXHazmatShield()
    # At 10% LEL, derate cap is 0.5, but commanded is 0.2 -> must stay 0.2
    verdict = shield.evaluate(
        _make_telemetry(zone="ZONE_1", gas_lel_pct=10.0, commanded_power_scale=0.2)
    )

    assert verdict.approved is True
    assert verdict.action == "DERATE_THERMAL_OR_GAS"
    assert math.isclose(verdict.effective_power_scale, 0.2, abs_tol=1e-6)


def test_explosive_gas_lel_cutoff_at_20_pct_boundary() -> None:
    shield = ATEXHazmatShield()
    verdict = shield.evaluate(_make_telemetry(zone="ZONE_0", gas_lel_pct=20.0))

    assert verdict.approved is False
    assert verdict.action == "INTRINSIC_SAFE_CUTOFF"
    assert verdict.effective_power_scale == 0.0
    assert "EXPLOSIVE_GAS_LEL_TRIP" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


@pytest.mark.parametrize(
    ("temp_class", "ceiling_c"),
    [
        ("T1", 450.0),
        ("T2", 300.0),
        ("T3", 200.0),
        ("T4", 135.0),
        ("T5", 100.0),
        ("T6", 85.0),
    ],
)
def test_all_temp_class_ceilings_trigger_cutoff(temp_class: str, ceiling_c: float) -> None:
    assert TEMP_CLASS_CEILINGS_C[temp_class] == ceiling_c
    shield = ATEXHazmatShield()
    verdict = shield.evaluate(
        _make_telemetry(temp_class=temp_class, surface_temp_c=ceiling_c)
    )

    assert verdict.approved is False
    assert verdict.action == "INTRINSIC_SAFE_CUTOFF"
    assert verdict.effective_power_scale == 0.0
    assert "SURFACE_TEMP_CLASS_EXCEEDED" in verdict.rejection_reasons


def test_zone_0_and_zone_1_spark_and_purge_cutoff_vs_zone_2() -> None:
    shield = ATEXHazmatShield()

    for zone in ("ZONE_0", "ZONE_1"):
        verdict = shield.evaluate(
            _make_telemetry(zone=zone, spark_energy_uj=20.1, purge_pressure_pa=49.9)
        )
        assert verdict.approved is False
        assert verdict.action == "INTRINSIC_SAFE_CUTOFF"
        assert verdict.effective_power_scale == 0.0
        assert "SPARK_IGNITION_ENERGY_EXCEEDED" in verdict.rejection_reasons
        assert "PURGE_PRESSURE_LOSS" in verdict.rejection_reasons

    # Zone 2 does not trip on Zone 0/1 spark/purge rules alone
    zone2_verdict = shield.evaluate(
        _make_telemetry(zone="ZONE_2", spark_energy_uj=25.0, purge_pressure_pa=30.0)
    )
    assert zone2_verdict.approved is True
    assert zone2_verdict.action == "NOMINAL_SAFE"


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"gas_lel_pct": float("nan")},
        {"surface_temp_c": float("inf")},
        {"spark_energy_uj": float("-inf")},
        {"gas_lel_pct": -0.1},
        {"surface_temp_c": -5.0},
        {"spark_energy_uj": -1.0},
        {"purge_pressure_pa": -10.0},
        {"timestamp_ms": -1},
        {"zone": "ZONE_99"},
        {"temp_class": "T7"},
        {"commanded_power_scale": -0.05},
        {"commanded_power_scale": 1.05},
    ],
)
def test_fail_closed_on_invalid_telemetry(bad_kwargs: dict[str, object]) -> None:
    shield = ATEXHazmatShield()
    verdict = shield.evaluate(_make_telemetry(**bad_kwargs))

    assert verdict.approved is False
    assert verdict.action == "INTRINSIC_SAFE_CUTOFF"
    assert verdict.effective_power_scale == 0.0
    assert len(verdict.rejection_reasons) >= 1
    assert verdict.physical_execution_authorized is False
    assert verify_atex_oif_v2_bundle(verdict.oif_v2_bundle) is True
    # Ensure to_dict() is strictly JSON serializable even for NaN/Inf inputs
    serialized = json.dumps(verdict.to_dict(), allow_nan=False)
    assert "physical_execution_authorized" in serialized


def test_oif_v2_hmac_tamper_and_wrong_key_and_domain_rejection() -> None:
    custom_key = b"custom-refinery-atex-hmac-material-v1"
    shield = ATEXHazmatShield(signing_key=custom_key)
    verdict = shield.evaluate(_make_telemetry())
    bundle = verdict.oif_v2_bundle

    assert bundle["schema_version"] == OIF_V2_SCHEMA_VERSION
    assert bundle["domain"] == OIF_V2_DOMAIN_SEPARATOR
    assert verify_atex_oif_v2_bundle(bundle, signing_key=custom_key) is True
    assert verify_atex_oif_v2_bundle(bundle, signing_key=b"wrong-key") is False
    assert verify_atex_oif_v2_bundle(bundle) is False

    tampered_decision = copy.deepcopy(bundle)
    tampered_decision["decision"]["effective_power_scale"] = 1.0
    assert verify_atex_oif_v2_bundle(tampered_decision, signing_key=custom_key) is False

    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    assert verify_atex_oif_v2_bundle(tampered_auth, signing_key=custom_key) is False

    tampered_domain = copy.deepcopy(bundle)
    tampered_domain["domain"] = "other.domain"
    assert verify_atex_oif_v2_bundle(tampered_domain, signing_key=custom_key) is False


def test_physical_execution_authorized_is_unconditionally_false() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _make_telemetry(physical_execution_authorized=True)

    shield = ATEXHazmatShield()
    verdict = shield.evaluate(_make_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        ATEXVerdict(
            robot_id="atex-bot-01",
            approved=True,
            action="NOMINAL_SAFE",
            effective_power_scale=0.5,
            rejection_reasons=(),
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_verdict_to_dict_is_json_safe_and_defensively_copied() -> None:
    shield = ATEXHazmatShield()
    verdict = shield.evaluate(_make_telemetry())
    as_dict = verdict.to_dict()

    assert as_dict["physical_execution_authorized"] is False
    assert as_dict["oif_v2_bundle"]["physical_execution_authorized"] is False
    as_dict["oif_v2_bundle"]["decision"]["approved"] = False
    # Original verdict bundle must remain intact and verifiable
    assert verify_atex_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_run_v145_atex_hazmat_suite_all_6_scenarios_pass() -> None:
    report = run_v145_atex_hazmat_suite()

    assert report["schema_version"] == SUITE_SCHEMA_VERSION
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert report["physical_execution_authorized"] is False
    assert len(report["scenarios"]) == 6

    expected_ids = [
        "zone_2_nominal",
        "zone_1_derate_gas_14pct_lel",
        "zone_0_lel_cutoff",
        "t6_surface_temp_cutoff",
        "zone_1_purge_and_spark_cutoff",
        "non_finite_fail_closed_and_hmac_tamper",
    ]
    assert [s["scenario_id"] for s in report["scenarios"]] == expected_ids
    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False
        assert scenario["verdict"]["physical_execution_authorized"] is False

    # Ensure full suite report is strictly JSON serializable
    json.dumps(report, allow_nan=False)
