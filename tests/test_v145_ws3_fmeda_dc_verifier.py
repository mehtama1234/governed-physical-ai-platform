"""Tests for GPAI v145.0.0 WS3: ISO 26262 / IEC 61508 FMEDA & Hardware Diagnostic-Coverage Verifier."""

from __future__ import annotations

import ast
import math
from pathlib import Path
import sys

import pytest

from gpai.formal.fmeda_dc_verifier import (
    ASIL_B,
    ASIL_C,
    ASIL_D,
    ASIL_TARGETS,
    FMEDA_PROOF_BUNDLE_SCHEMA,
    FMEDA_SUITE_SCHEMA,
    FMEDA_VERDICT_SCHEMA,
    FMEDADCVerifier,
    FMEDAMetrics,
    FMEDAProofBundle,
    FMEDAVerdict,
    HardwareFailureMode,
    REASON_DC_LFM_OUT_OF_RANGE,
    REASON_DC_SPF_OUT_OF_RANGE,
    REASON_EMPTY_FAILURE_MODES,
    REASON_INVALID_NUMERIC_FIELD,
    REASON_LFM_BELOW_ASIL_TARGET,
    REASON_NEGATIVE_FIT_RATE,
    REASON_NON_FINITE_FIT_RATE,
    REASON_PMHF_EXCEEDS_ASIL_TARGET,
    REASON_SPFM_BELOW_ASIL_TARGET,
    REASON_UNKNOWN_TARGET_ASIL,
    REASON_ZERO_SAFETY_RELATED_FIT,
    build_asilc_lfm_pmhf_violation_modes,
    build_asild_lockstep_mcu_dual_sto_modes,
    build_asild_spfm_violation_modes,
    compute_fmeda_metrics,
    run_v145_fmeda_dc_suite,
    verify_fmeda_proof_bundle,
)


def test_asil_targets_match_iso26262_spec() -> None:
    assert ASIL_TARGETS == {
        "ASIL_B": {"min_spfm": 0.90, "min_lfm": 0.60, "max_pmhf_fit": 100.0},
        "ASIL_C": {"min_spfm": 0.97, "min_lfm": 0.80, "max_pmhf_fit": 100.0},
        "ASIL_D": {"min_spfm": 0.99, "min_lfm": 0.90, "max_pmhf_fit": 10.0},
    }


def test_exact_iso26262_fmeda_metric_computation() -> None:
    modes = [
        HardwareFailureMode("MCU", "core_fault", 100.0, True, True, 0.99, 0.90),
        HardwareFailureMode("EXT_CLK", "osc_drift", 10.0, True, False, 0.99, 0.99),
        HardwareFailureMode("LED", "open_circuit", 50.0, False, False, 0.0, 0.0),
    ]
    metrics = compute_fmeda_metrics(modes)

    # Non-safety-related LED (50 FIT) must be excluded from lambda_sr.
    # EXT_CLK has has_safety_mechanism=False, so its dc_spf=0.99 must NOT apply.
    # lambda_sr = 100 + 10 = 110
    # lambda_spf_rf = 100*(1-0.99) + 10*(1-0) = 1.0 + 10.0 = 11.0
    # lambda_mpf = 100*0.99 = 99.0
    # lambda_mpf_l = 100*0.99*(1-0.90) = 9.9
    # spfm = 1 - 11/110 = 0.90
    # lfm = 1 - 9.9/(110 - 11) = 1 - 9.9/99 = 0.90
    # pmhf_fit = 11.0 + 0.01*9.9 = 11.099
    assert math.isclose(metrics.lambda_sr, 110.0, rel_tol=1e-12)
    assert math.isclose(metrics.lambda_spf_rf, 11.0, rel_tol=1e-12)
    assert math.isclose(metrics.lambda_mpf, 99.0, rel_tol=1e-12)
    assert math.isclose(metrics.lambda_mpf_l, 9.9, rel_tol=1e-12)
    assert math.isclose(metrics.spfm, 0.90, rel_tol=1e-12)
    assert math.isclose(metrics.lfm, 0.90, rel_tol=1e-12)
    assert math.isclose(metrics.pmhf_fit, 11.099, rel_tol=1e-12)
    assert metrics.total_mode_count == 3
    assert metrics.safety_related_mode_count == 2
    assert metrics.physical_execution_authorized is False


def test_lfm_zero_when_no_safety_mechanism_coverage() -> None:
    modes = [
        HardwareFailureMode("UNPROTECTED_REG", "stuck_high", 20.0, True, False, 0.0, 0.0),
    ]
    metrics = compute_fmeda_metrics(modes)
    assert math.isclose(metrics.lambda_sr, 20.0, rel_tol=1e-12)
    assert math.isclose(metrics.lambda_spf_rf, 20.0, rel_tol=1e-12)
    assert math.isclose(metrics.spfm, 0.0, abs_tol=1e-12)
    assert math.isclose(metrics.lfm, 0.0, abs_tol=1e-12)
    assert math.isclose(metrics.pmhf_fit, 20.0, rel_tol=1e-12)


def test_asild_lockstep_mcu_dual_sto_passes_and_seals() -> None:
    verifier = FMEDADCVerifier()
    bundle = verifier.verify_and_seal(
        analysis_id="test-asild-pass",
        modes=build_asild_lockstep_mcu_dual_sto_modes(),
        target_asil=ASIL_D,
    )
    verdict = bundle.verdict
    assert verdict.schema_version == FMEDA_VERDICT_SCHEMA
    assert bundle.schema_version == FMEDA_PROOF_BUNDLE_SCHEMA
    assert verdict.asil_gate_passed is True
    assert verdict.blocking_reasons == []
    assert verdict.metrics is not None
    assert verdict.metrics.spfm >= 0.99
    assert verdict.metrics.lfm >= 0.90
    assert verdict.metrics.pmhf_fit <= 10.0
    assert verdict.physical_execution_authorized is False
    assert bundle.physical_execution_authorized is False
    assert verify_fmeda_proof_bundle(bundle) is True


def test_asild_spfm_violation_and_asilc_lfm_pmhf_violation() -> None:
    verifier = FMEDADCVerifier()

    v_spfm = verifier.evaluate(
        analysis_id="test-asild-spfm-fail",
        modes=build_asild_spfm_violation_modes(),
        target_asil=ASIL_D,
    )
    assert v_spfm.asil_gate_passed is False
    assert REASON_SPFM_BELOW_ASIL_TARGET in v_spfm.blocking_reasons
    assert REASON_LFM_BELOW_ASIL_TARGET not in v_spfm.blocking_reasons
    assert REASON_PMHF_EXCEEDS_ASIL_TARGET not in v_spfm.blocking_reasons
    assert v_spfm.physical_execution_authorized is False

    v_lfm_pmhf = verifier.evaluate(
        analysis_id="test-asilc-lfm-pmhf-fail",
        modes=build_asilc_lfm_pmhf_violation_modes(),
        target_asil=ASIL_C,
    )
    assert v_lfm_pmhf.asil_gate_passed is False
    assert REASON_LFM_BELOW_ASIL_TARGET in v_lfm_pmhf.blocking_reasons
    assert REASON_PMHF_EXCEEDS_ASIL_TARGET in v_lfm_pmhf.blocking_reasons
    assert REASON_SPFM_BELOW_ASIL_TARGET not in v_lfm_pmhf.blocking_reasons
    assert v_lfm_pmhf.physical_execution_authorized is False

    # Same modes with ASIL_B check: PMHF still > 100 FIT so still blocked.
    v_asilb = verifier.evaluate(
        analysis_id="test-asilb-pmhf-fail",
        modes=build_asilc_lfm_pmhf_violation_modes(),
        target_asil=ASIL_B,
    )
    assert v_asilb.asil_gate_passed is False
    assert REASON_PMHF_EXCEEDS_ASIL_TARGET in v_asilb.blocking_reasons


def test_fail_closed_on_empty_modes_and_zero_safety_related_fit() -> None:
    verifier = FMEDADCVerifier()

    v_empty = verifier.evaluate("test-empty", [], target_asil=ASIL_D)
    assert v_empty.asil_gate_passed is False
    assert v_empty.metrics is None
    assert REASON_EMPTY_FAILURE_MODES in v_empty.blocking_reasons

    with pytest.raises(ValueError, match=REASON_EMPTY_FAILURE_MODES):
        compute_fmeda_metrics([])

    non_sr_only = [
        HardwareFailureMode("LED", "open", 10.0, False, False, 0.0, 0.0),
    ]
    v_zero_sr = verifier.evaluate("test-zero-sr", non_sr_only, target_asil=ASIL_B)
    assert v_zero_sr.asil_gate_passed is False
    assert v_zero_sr.metrics is None
    assert REASON_ZERO_SAFETY_RELATED_FIT in v_zero_sr.blocking_reasons

    with pytest.raises(ValueError, match=REASON_ZERO_SAFETY_RELATED_FIT):
        compute_fmeda_metrics(non_sr_only)


@pytest.mark.parametrize(
    "bad_fit,expected_reason",
    [
        (float("nan"), REASON_NON_FINITE_FIT_RATE),
        (float("inf"), REASON_NON_FINITE_FIT_RATE),
        (float("-inf"), REASON_NON_FINITE_FIT_RATE),
        (-0.01, REASON_NEGATIVE_FIT_RATE),
        (True, REASON_INVALID_NUMERIC_FIELD),
    ],
)
def test_fail_closed_on_invalid_fit_rates(bad_fit: object, expected_reason: str) -> None:
    verifier = FMEDADCVerifier()
    modes = [
        HardwareFailureMode("COMP", "fault", bad_fit, True, True, 0.99, 0.95),  # type: ignore[arg-type]
    ]
    verdict = verifier.evaluate("test-bad-fit", modes, target_asil=ASIL_D)
    assert verdict.asil_gate_passed is False
    assert verdict.metrics is None
    assert expected_reason in verdict.blocking_reasons
    assert verdict.physical_execution_authorized is False


@pytest.mark.parametrize(
    "dc_spf,dc_lfm,expected_reason",
    [
        (-0.01, 0.90, REASON_DC_SPF_OUT_OF_RANGE),
        (1.01, 0.90, REASON_DC_SPF_OUT_OF_RANGE),
        (float("nan"), 0.90, REASON_DC_SPF_OUT_OF_RANGE),
        (0.99, -0.1, REASON_DC_LFM_OUT_OF_RANGE),
        (0.99, 1.5, REASON_DC_LFM_OUT_OF_RANGE),
        (0.99, float("inf"), REASON_DC_LFM_OUT_OF_RANGE),
    ],
)
def test_fail_closed_on_out_of_range_diagnostic_coverage(
    dc_spf: float,
    dc_lfm: float,
    expected_reason: str,
) -> None:
    verifier = FMEDADCVerifier()
    modes = [
        HardwareFailureMode("COMP", "fault", 100.0, True, True, dc_spf, dc_lfm),
    ]
    verdict = verifier.evaluate("test-bad-dc", modes, target_asil=ASIL_D)
    assert verdict.asil_gate_passed is False
    assert verdict.metrics is None
    assert expected_reason in verdict.blocking_reasons
    assert verdict.physical_execution_authorized is False


def test_fail_closed_on_unknown_target_asil() -> None:
    verifier = FMEDADCVerifier()
    verdict = verifier.evaluate(
        "test-unknown-asil",
        build_asild_lockstep_mcu_dual_sto_modes(),
        target_asil="ASIL_Z",
    )
    assert verdict.asil_gate_passed is False
    assert verdict.target_thresholds is None
    assert REASON_UNKNOWN_TARGET_ASIL in verdict.blocking_reasons
    assert verdict.physical_execution_authorized is False


def test_proof_bundle_tamper_and_physical_flag_enforcement() -> None:
    custom_channel = "test-v145-fmeda-channel-alpha"
    verifier = FMEDADCVerifier(signing_key=custom_channel)
    bundle = verifier.verify_and_seal(
        analysis_id="test-tamper",
        modes=build_asild_lockstep_mcu_dual_sto_modes(),
        target_asil=ASIL_D,
    )
    assert verify_fmeda_proof_bundle(bundle, signing_key=custom_channel) is True
    assert verify_fmeda_proof_bundle(bundle.to_dict(), signing_key=custom_channel) is True
    assert verify_fmeda_proof_bundle(bundle, signing_key="wrong-channel") is False

    # Tamper HMAC
    t_hmac = bundle.to_dict()
    t_hmac["attestation_hmac"] = "a" * 64
    assert verify_fmeda_proof_bundle(t_hmac, signing_key=custom_channel) is False

    # Tamper SHA-256 digest
    t_sha = bundle.to_dict()
    t_sha["payload_sha256"] = "b" * 64
    assert verify_fmeda_proof_bundle(t_sha, signing_key=custom_channel) is False

    # Tamper failure mode FIT rate
    t_mode = bundle.to_dict()
    t_mode["failure_modes"][0]["fit_rate"] = 1.0
    assert verify_fmeda_proof_bundle(t_mode, signing_key=custom_channel) is False

    # Tamper physical_execution_authorized at every level
    for mutator in (
        lambda d: d.__setitem__("physical_execution_authorized", True),
        lambda d: d["verdict"].__setitem__("physical_execution_authorized", True),
        lambda d: d["verdict"]["metrics"].__setitem__("physical_execution_authorized", True),
        lambda d: d["failure_modes"][0].__setitem__("physical_execution_authorized", True),
    ):
        t_phys = bundle.to_dict()
        mutator(t_phys)
        assert verify_fmeda_proof_bundle(t_phys, signing_key=custom_channel) is False

    # Direct dataclass construction must reject physical_execution_authorized=True
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        HardwareFailureMode("C", "M", 10.0, True, True, 0.99, 0.95, physical_execution_authorized=True)
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        FMEDAMetrics(10.0, 0.1, 9.9, 0.5, 0.99, 0.95, 0.105, 1, 1, physical_execution_authorized=True)
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        FMEDAVerdict(
            FMEDA_VERDICT_SCHEMA,
            "id",
            ASIL_D,
            ASIL_TARGETS[ASIL_D],
            False,
            None,
            [],
            physical_execution_authorized=True,
        )
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        FMEDAProofBundle(
            FMEDA_PROOF_BUNDLE_SCHEMA,
            "id",
            bundle.verdict,
            [],
            "0" * 64,
            "0" * 64,
            physical_execution_authorized=True,
        )


def test_run_v145_fmeda_dc_suite_deterministic_and_green() -> None:
    r1 = run_v145_fmeda_dc_suite()
    r2 = run_v145_fmeda_dc_suite()

    assert r1["schema_version"] == FMEDA_SUITE_SCHEMA
    assert r1["all_passed"] is True
    assert r1["fail_open_count"] == 0
    assert r1["scenario_count"] == 5
    assert r1["passed_scenarios"] == 5
    assert r1["physical_execution_authorized"] is False
    assert len(r1["scenarios"]) == 5
    assert all(s["passed"] is True for s in r1["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in r1["scenarios"])
    assert r1["suite_digest"] == r2["suite_digest"]
    assert len(r1["suite_digest"]) == 64


def test_fmeda_module_uses_stdlib_only() -> None:
    module_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "gpai"
        / "formal"
        / "fmeda_dc_verifier.py"
    )
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])

    stdlib_names = sys.stdlib_module_names
    non_stdlib = imported_roots - stdlib_names
    assert non_stdlib == set(), f"Unexpected non-stdlib imports: {non_stdlib}"
