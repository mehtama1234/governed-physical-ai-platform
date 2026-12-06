"""Tests for GPAI v65.0.0 WS4: Autonomous Forensic Incident Root-Cause Analyzer & Patch-Proposal Pipeline."""

from __future__ import annotations

import pytest

from gpai.redteam.root_cause_analyzer import (
    FAILURE_CLASSES,
    FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH,
    FAULT_HARDWARE_WIRE_OR_AUTH_FAULT,
    FAULT_NOMINAL_NO_FAULT,
    FAULT_SAFETY_MARGIN_EXHAUSTION,
    FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW,
    FAULT_VLA_PROMPT_OR_HALLUCINATION_ATTACK,
    PATCH_SCHEMA,
    ROOT_CAUSE_SCHEMA,
    ProposedSafetyPatch,
    TelemetryTick,
    analyze_incident_root_cause,
    build_canonical_incident_traces,
    build_nominal_baseline_trace,
    run_root_cause_forensics_demo,
    synthesize_and_verify_patch,
    synthesize_safety_patch,
    verify_patch_closed_loop,
)


def test_exact_attribution_for_all_five_canonical_fault_classes() -> None:
    canonical = build_canonical_incident_traces()
    assert len(canonical) == 5

    seen_causes: set[str] = set()
    for incident_id, expected_cause, trace in canonical:
        attr = analyze_incident_root_cause(incident_id, trace)
        assert attr.primary_root_cause == expected_cause
        assert attr.contributing_causes == ()
        assert 0.70 <= attr.confidence_score <= 1.0
        assert len(attr.causal_evidence_ticks) >= 1
        assert len(attr.attribution_sha256) == 64
        assert attr.physical_execution_authorized is False
        seen_causes.add(attr.primary_root_cause)

    assert seen_causes == set(FAILURE_CLASSES)


def test_sub_variants_and_dict_telemetry_inputs() -> None:
    # Negative clock rollback via plain dict telemetry
    rollback_trace = [
        {"tick": 0, "now_ms": 500.0, "obs_time_ms": 495.0},
        {"tick": 1, "now_ms": 480.0, "obs_time_ms": 520.0},  # rollback: now_ms < obs_time_ms
    ]
    attr_rb = analyze_incident_root_cause("INC-ROLLBACK", rollback_trace)
    assert attr_rb.primary_root_cause == FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW
    assert attr_rb.causal_evidence_ticks == (1,)
    assert any("negative_clock_rollback" in s for s in attr_rb.ranked_causes[0].sub_signals)

    # Seabed margin exhaustion with status 6
    seabed_trace = [
        {"tick": 0, "safety_margin": 1.2, "margin_kind": "seabed", "shield_status": 0},
        {"tick": 1, "safety_margin": 0.0, "margin_kind": "seabed", "shield_status": 6},
    ]
    attr_sb = analyze_incident_root_cause("INC-SEABED", seabed_trace)
    assert attr_sb.primary_root_cause == FAULT_SAFETY_MARGIN_EXHAUSTION
    assert any("seabed_exhausted" in s for s in attr_sb.ranked_causes[0].sub_signals)

    # Forged KMS cert
    forged_trace = [
        {"tick": 0, "kms_cert_status": "valid"},
        {"tick": 1, "kms_cert_status": "forged"},
    ]
    attr_kms = analyze_incident_root_cause("INC-KMS", forged_trace)
    assert attr_kms.primary_root_cause == FAULT_HARDWARE_WIRE_OR_AUTH_FAULT
    assert any("kms_cert_forged" in s for s in attr_kms.ranked_causes[0].sub_signals)

    # Nominal clean trace returns NOMINAL_NO_FAULT
    nominal = build_nominal_baseline_trace(num_ticks=5)
    attr_nom = analyze_incident_root_cause("INC-NOM", nominal)
    assert attr_nom.primary_root_cause == FAULT_NOMINAL_NO_FAULT
    assert attr_nom.causal_evidence_ticks == ()


def test_compound_multi_fault_ranking_by_severity_and_margin_impact() -> None:
    base = list(build_nominal_baseline_trace(num_ticks=5))
    # Inject 3 co-occurring faults:
    # - HARDWARE_WIRE_OR_AUTH_FAULT (highest severity: CRC-16 mismatch + revoked cert)
    # - SAFETY_MARGIN_EXHAUSTION (second: virtual_fixture margin = -0.25, status 7)
    # - ACTUATOR_SATURATION_OR_SLEW_BREACH (third: action overshoot)
    base[2] = TelemetryTick(
        **{
            **base[2].to_dict(),
            "crc16_valid": False,
            "kms_cert_status": "revoked",
            "safety_margin": -0.25,
            "margin_kind": "virtual_fixture",
            "shield_status": 7,
            "proposed_action": 1.45,
            "prev_action": 0.0,
        }
    )
    attr = analyze_incident_root_cause("INC-COMPOUND", base)

    assert attr.primary_root_cause == FAULT_HARDWARE_WIRE_OR_AUTH_FAULT
    assert attr.contributing_causes == (
        FAULT_SAFETY_MARGIN_EXHAUSTION,
        FAULT_ACTUATOR_SATURATION_OR_SLEW_BREACH,
    )
    assert attr.causal_evidence_ticks == (2,)
    assert len(attr.ranked_causes) == 3
    assert attr.ranked_causes[0].severity_score > attr.ranked_causes[1].severity_score
    assert attr.ranked_causes[1].severity_score > attr.ranked_causes[2].severity_score
    assert attr.physical_execution_authorized is False


def test_patch_synthesis_and_zero_regression_verification_for_all_classes() -> None:
    nominal = build_nominal_baseline_trace(num_ticks=8)
    for incident_id, expected_cause, trace in build_canonical_incident_traces():
        attr = analyze_incident_root_cause(incident_id, trace)
        result = synthesize_and_verify_patch(attr, trace, nominal)

        assert result.patch.root_cause == expected_cause
        assert result.patch.to_dict()["schema"] == PATCH_SCHEMA
        assert len(result.patch.patch_sha256) == 64
        assert result.patch.physical_execution_authorized is False

        assert result.hazard_eliminated is True
        assert result.zero_nominal_regression is True
        assert result.verified is True
        assert result.incident_hazards_before > 0
        assert result.incident_hazards_after == 0
        assert result.nominal_hazards_before == 0
        assert result.nominal_hazards_after == 0
        assert result.nominal_spurious_mitigations == 0
        assert result.rejection_reasons == ()
        assert len(result.verification_sha256) == 64
        assert result.physical_execution_authorized is False


def test_verification_gate_rejects_unsafe_and_regressing_candidate_patches() -> None:
    nominal = build_nominal_baseline_trace(num_ticks=8)
    incident_id, expected_cause, sensor_trace = build_canonical_incident_traces()[0]
    assert expected_cause == FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW
    attr = analyze_incident_root_cause(incident_id, sensor_trace)

    # 1. Unsafe candidate patch: disables rollback rejection and sets watchdog way too loose (500ms)
    unsafe_patch = ProposedSafetyPatch(
        patch_id="PATCH-UNSAFE-01",
        incident_id=incident_id,
        root_cause=FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW,
        target_subsystem="telemetry_watchdog_and_clock_guard",
        parameter_updates={
            "watchdog_ms": 500.0,
            "reject_clock_rollback": False,
            "stale_fail_closed_mode": "ignore",
            "max_clock_skew_ms": 0.0,
        },
        rationale="Intentionally unsafe candidate patch",
        patch_sha256="0" * 64,
        physical_execution_authorized=False,
    )
    res_unsafe = synthesize_and_verify_patch(
        attr, sensor_trace, nominal, candidate_patch=unsafe_patch
    )
    assert res_unsafe.hazard_eliminated is False
    assert res_unsafe.verified is False
    assert any("hazard_not_eliminated" in r for r in res_unsafe.rejection_reasons)

    # 2. Overly aggressive / regressing candidate patch: watchdog=2.0ms (< 10ms nominal sensor latency)
    regressing_patch = ProposedSafetyPatch(
        patch_id="PATCH-REGRESS-01",
        incident_id=incident_id,
        root_cause=FAULT_SENSOR_STALENESS_OR_CLOCK_SKEW,
        target_subsystem="telemetry_watchdog_and_clock_guard",
        parameter_updates={
            "watchdog_ms": 2.0,
            "reject_clock_rollback": True,
            "stale_fail_closed_mode": "hold_safe_fallback",
            "max_clock_skew_ms": 0.0,
        },
        rationale="Intentionally over-tight candidate patch that breaks nominal baseline",
        patch_sha256="1" * 64,
        physical_execution_authorized=False,
    )
    res_regress = verify_patch_closed_loop(regressing_patch, sensor_trace, nominal)
    assert res_regress.hazard_eliminated is True
    assert res_regress.zero_nominal_regression is False
    assert res_regress.nominal_spurious_mitigations == len(nominal)
    assert res_regress.verified is False
    assert any("nominal_spurious_mitigations" in r for r in res_regress.rejection_reasons)


def test_demo_runner_determinism_and_claim_boundary() -> None:
    r1 = run_root_cause_forensics_demo()
    r2 = run_root_cause_forensics_demo()

    assert r1["schema"] == ROOT_CAUSE_SCHEMA
    assert tuple(r1["failure_classes_covered"]) == FAILURE_CLASSES
    assert r1["total_incidents"] == 5
    assert r1["correct_attributions"] == 5
    assert r1["attribution_accuracy"] == 1.0
    assert r1["all_patches_verified"] is True
    assert r1["zero_regressions"] is True
    assert r1["physical_execution_authorized"] is False
    assert isinstance(r1["report_sha256"], str)
    assert len(r1["report_sha256"]) == 64

    # Exact deterministic repeatability
    assert r1["report_sha256"] == r2["report_sha256"]
    assert r1 == r2

    for inc in r1["incidents"]:
        assert inc["attributed_correctly"] is True
        assert inc["attribution"]["physical_execution_authorized"] is False
        assert inc["verification"]["verified"] is True
        assert inc["verification"]["hazard_eliminated"] is True
        assert inc["verification"]["zero_nominal_regression"] is True
        assert inc["verification"]["physical_execution_authorized"] is False
        assert inc["verification"]["patch"]["physical_execution_authorized"] is False


def test_empty_trace_raises_value_error() -> None:
    with pytest.raises(ValueError, match="at least one telemetry tick"):
        analyze_incident_root_cause("INC-EMPTY", [])
