"""Tests for GPAI v110.0.0 WS3: Automated Deterministic FMEA / STPA Hazard-Matrix & Residual-Risk Analyzer."""

from __future__ import annotations

from dataclasses import replace
import json

import pytest

from gpai.compliance.fmea_stpa_analyzer import (
    DEFAULT_CATASTROPHIC_RPN_CEILING,
    DEFAULT_FMEA_HMAC_KEY,
    DEFAULT_MAX_RPN_CEILING,
    HAZARD_CATEGORIES,
    REASON_CATASTROPHIC_HAZARD_UNCONTAINED,
    REASON_DUPLICATE_HAZARD_ID,
    REASON_EMPTY_HAZARD_MATRIX,
    REASON_INVALID_FMEA_RATING,
    REASON_RESIDUAL_RPN_EXCEEDS_CEILING,
    REASON_UNKNOWN_HAZARD_CATEGORY,
    REASON_UNVERIFIED_MITIGATION,
    SCHEMA_VERSION,
    FMEARiskDossier,
    FMEASTPAAnalyzer,
    HazardEntry,
    build_reference_layer06_hazard_matrix,
    compute_fmea_merkle_root,
    run_v110_fmea_stpa_suite,
    verify_fmea_stpa_dossier,
)


EXPECTED_TEN_HAZARD_CLASSES = {
    "actuator_runaway",
    "sensor_spoof",
    "thermal_runaway",
    "hrc_cranial_impact",
    "vla_hallucination",
    "wan_partition",
    "pcr_tamper",
    "canfd_jitter",
    "battery_sag",
    "geofence_breach",
}


def test_all_ten_hazard_classes_covered_by_reference_matrix() -> None:
    """Reference Layer [06] hazard matrix must cover all 10 required hazard classes."""
    assert len(HAZARD_CATEGORIES) == 10
    assert set(HAZARD_CATEGORIES) == EXPECTED_TEN_HAZARD_CLASSES

    matrix = build_reference_layer06_hazard_matrix()
    assert len(matrix) == 10
    assert {h.category for h in matrix} == EXPECTED_TEN_HAZARD_CLASSES
    assert all(h.mitigation_verified is True for h in matrix)


def test_rpn_math_and_aggregate_metrics() -> None:
    """Verify exact initial_rpn, residual_rpn, means, max, and reduction percentage."""
    analyzer = FMEASTPAAnalyzer()
    h1 = HazardEntry(
        hazard_id="HAZ-MATH-1",
        category="actuator_runaway",
        unsafe_control_action="Unclipped torque command.",
        severity=8,
        initial_occurrence=5,
        initial_detection=5,
        gpai_mitigation_layer="Layer [06] CBF Torque Filter",
        residual_occurrence=2,
        residual_detection=2,
        mitigation_verified=True,
    )
    h2 = HazardEntry(
        hazard_id="HAZ-MATH-2",
        category="geofence_breach",
        unsafe_control_action="Base exits polygon.",
        severity=6,
        initial_occurrence=5,
        initial_detection=4,
        gpai_mitigation_layer="Layer [06] Signed Polygon Geofence",
        residual_occurrence=2,
        residual_detection=3,
        mitigation_verified=True,
    )

    # h1: initial = 8*5*5 = 200, residual = 8*2*2 = 32
    # h2: initial = 6*5*4 = 120, residual = 6*2*3 = 36
    assert h1.initial_rpn == 200
    assert h1.residual_rpn == 32
    assert h2.initial_rpn == 120
    assert h2.residual_rpn == 36

    dossier = analyzer.analyze_fleet("fleet-math-check", [h1, h2])
    assert dossier.total_hazards == 2
    assert dossier.mean_initial_rpn == 160.0
    assert dossier.mean_residual_rpn == 34.0
    assert dossier.max_residual_rpn == 36
    assert dossier.rpn_reduction_pct == pytest.approx(78.75, abs=1e-4)
    assert dossier.release_blocked is False
    assert dossier.blocking_reasons == []
    assert dossier.physical_execution_authorized is False
    assert verify_fmea_stpa_dossier(dossier) is True


def test_scenario1_full_10_hazard_mitigated_fleet_passes_release_gate() -> None:
    """Scenario 1: Full 10-hazard GPAI Layer [06] fleet clears gate with >75% RPN reduction."""
    analyzer = FMEASTPAAnalyzer()
    dossier = analyzer.analyze_fleet(
        fleet_id="fleet-layer06-prod",
        hazards=build_reference_layer06_hazard_matrix(),
    )

    assert isinstance(dossier, FMEARiskDossier)
    assert dossier.total_hazards == 10
    assert dossier.release_blocked is False
    assert dossier.blocking_reasons == []
    assert dossier.rpn_reduction_pct > 75.0
    assert dossier.max_residual_rpn <= DEFAULT_CATASTROPHIC_RPN_CEILING
    assert dossier.physical_execution_authorized is False
    assert analyzer.verify_fmea_stpa_dossier(dossier) is True


def test_scenario2_catastrophic_hrc_cranial_impact_blocks_release() -> None:
    """Scenario 2: Catastrophic hazard (severity >= 9) unmitigated or residual_rpn > 60 blocks release."""
    analyzer = FMEASTPAAnalyzer()
    base = build_reference_layer06_hazard_matrix()

    # Case 2a: Unmitigated catastrophic hrc_cranial_impact (severity=10).
    unmitigated_hrc = [
        replace(h, residual_occurrence=4, residual_detection=4, mitigation_verified=False)
        if h.category == "hrc_cranial_impact"
        else h
        for h in base
    ]
    d_unmitigated = analyzer.analyze_fleet("fleet-s2a", unmitigated_hrc)
    assert d_unmitigated.release_blocked is True
    assert REASON_CATASTROPHIC_HAZARD_UNCONTAINED in d_unmitigated.blocking_reasons
    assert REASON_UNVERIFIED_MITIGATION in d_unmitigated.blocking_reasons
    assert d_unmitigated.physical_execution_authorized is False

    # Case 2b: Verified catastrophic hazard with residual_rpn = 72 (<= 80 general ceiling, but > 60 catastrophic ceiling).
    high_catastrophic_rpn = [
        replace(h, severity=9, residual_occurrence=2, residual_detection=4, mitigation_verified=True)
        if h.category == "actuator_runaway"
        else h
        for h in base
    ]
    d_catastrophic = analyzer.analyze_fleet("fleet-s2b", high_catastrophic_rpn)
    assert d_catastrophic.release_blocked is True
    assert d_catastrophic.max_residual_rpn == 72
    assert REASON_CATASTROPHIC_HAZARD_UNCONTAINED in d_catastrophic.blocking_reasons
    assert REASON_RESIDUAL_RPN_EXCEEDS_CEILING not in d_catastrophic.blocking_reasons
    assert d_catastrophic.physical_execution_authorized is False


def test_scenario3_unverified_mitigation_thermal_runaway_blocks_release() -> None:
    """Scenario 3: Unverified mitigation on thermal_runaway fails closed."""
    analyzer = FMEASTPAAnalyzer()
    matrix = [
        replace(h, mitigation_verified=False) if h.category == "thermal_runaway" else h
        for h in build_reference_layer06_hazard_matrix()
    ]
    dossier = analyzer.analyze_fleet("fleet-s3-thermal", matrix)
    assert dossier.release_blocked is True
    assert REASON_UNVERIFIED_MITIGATION in dossier.blocking_reasons
    assert dossier.physical_execution_authorized is False
    assert verify_fmea_stpa_dossier(dossier) is True


def test_scenario4_residual_rpn_exceeds_ceiling_120_blocks_release() -> None:
    """Scenario 4: Residual RPN of 120 (> 80 ceiling) triggers RESIDUAL_RPN_EXCEEDS_CEILING."""
    analyzer = FMEASTPAAnalyzer(max_rpn_ceiling=DEFAULT_MAX_RPN_CEILING)
    matrix = [
        replace(h, severity=6, residual_occurrence=5, residual_detection=4, mitigation_verified=True)
        if h.category == "canfd_jitter"
        else h
        for h in build_reference_layer06_hazard_matrix()
    ]
    dossier = analyzer.analyze_fleet("fleet-s4-ceiling", matrix)
    assert dossier.release_blocked is True
    assert dossier.max_residual_rpn == 120
    assert REASON_RESIDUAL_RPN_EXCEEDS_CEILING in dossier.blocking_reasons
    assert dossier.physical_execution_authorized is False
    assert verify_fmea_stpa_dossier(dossier) is True


@pytest.mark.parametrize(
    "bad_kwargs",
    [
        {"severity": 0},
        {"severity": 11},
        {"initial_occurrence": 0},
        {"initial_detection": 12},
        {"residual_occurrence": -1},
        {"residual_detection": 11},
        {"severity": True},
    ],
)
def test_invalid_fmea_ratings_fail_closed(bad_kwargs: dict[str, object]) -> None:
    """Any FMEA rating outside 1..10 must block release with INVALID_FMEA_RATING."""
    analyzer = FMEASTPAAnalyzer()
    entry = replace(build_reference_layer06_hazard_matrix()[0], **bad_kwargs)
    dossier = analyzer.analyze_fleet("fleet-invalid-rating", [entry])
    assert dossier.release_blocked is True
    assert REASON_INVALID_FMEA_RATING in dossier.blocking_reasons
    assert dossier.physical_execution_authorized is False


def test_edge_cases_unknown_category_empty_matrix_and_duplicate_id_fail_closed() -> None:
    """Empty matrix, unknown hazard category, and duplicate IDs all fail closed."""
    analyzer = FMEASTPAAnalyzer()

    empty_dossier = analyzer.analyze_fleet("fleet-empty", [])
    assert empty_dossier.release_blocked is True
    assert REASON_EMPTY_HAZARD_MATRIX in empty_dossier.blocking_reasons
    assert verify_fmea_stpa_dossier(empty_dossier) is True

    base = build_reference_layer06_hazard_matrix()
    unknown_cat = replace(base[0], category="quantum_drift")
    unknown_dossier = analyzer.analyze_fleet("fleet-unknown-cat", [unknown_cat])
    assert unknown_dossier.release_blocked is True
    assert REASON_UNKNOWN_HAZARD_CATEGORY in unknown_dossier.blocking_reasons

    dup_dossier = analyzer.analyze_fleet("fleet-dup-id", [base[0], base[0]])
    assert dup_dossier.release_blocked is True
    assert REASON_DUPLICATE_HAZARD_ID in dup_dossier.blocking_reasons


def test_scenario5_negative_hmac_merkle_and_claim_boundary_tamper_rejection() -> None:
    """Scenario 5: Tampering with HMAC, Merkle root, hazard entry, key, or physical_execution_authorized is rejected."""
    analyzer = FMEASTPAAnalyzer(hmac_key=DEFAULT_FMEA_HMAC_KEY)
    dossier = analyzer.analyze_fleet(
        fleet_id="fleet-s5-tamper",
        hazards=build_reference_layer06_hazard_matrix(),
    )
    assert verify_fmea_stpa_dossier(dossier) is True
    assert verify_fmea_stpa_dossier(dossier, hmac_key="wrong-hmac-key") is False

    # 1. Tamper HMAC digest
    assert verify_fmea_stpa_dossier(replace(dossier, dossier_hmac="0" * 64)) is False

    # 2. Tamper Merkle root
    assert verify_fmea_stpa_dossier(replace(dossier, merkle_root_sha256="a" * 64)) is False

    # 3. Tamper underlying hazard entry
    tampered_hazards = [dict(h) for h in dossier.hazards]
    tampered_hazards[0]["residual_detection"] = 1
    assert verify_fmea_stpa_dossier(replace(dossier, hazards=tampered_hazards)) is False

    # 4. Tamper release_blocked flag
    assert verify_fmea_stpa_dossier(replace(dossier, release_blocked=True)) is False

    # 5. Tamper physical_execution_authorized flag
    assert verify_fmea_stpa_dossier(replace(dossier, physical_execution_authorized=True)) is False

    # 6. Merkle root is deterministic regardless of input list order
    matrix = build_reference_layer06_hazard_matrix()
    assert compute_fmea_merkle_root(matrix) == compute_fmea_merkle_root(list(reversed(matrix)))


def test_physical_execution_authorized_always_false_across_assessments_and_suite() -> None:
    """Every HazardAssessment, FMEARiskDossier, and suite payload must keep physical_execution_authorized=False."""
    analyzer = FMEASTPAAnalyzer()
    matrix = build_reference_layer06_hazard_matrix()
    for entry in matrix:
        assessment = analyzer.assess_hazard(entry)
        assert assessment.physical_execution_authorized is False
        assert assessment.to_dict()["physical_execution_authorized"] is False

    dossier = analyzer.analyze_fleet("fleet-phys-boundary", matrix)
    assert dossier.physical_execution_authorized is False
    assert dossier.to_dict()["physical_execution_authorized"] is False
    assert all(a["physical_execution_authorized"] is False for a in dossier.hazard_assessments)


def test_run_v110_fmea_stpa_suite_end_to_end() -> None:
    """run_v110_fmea_stpa_suite() returns deterministic, JSON-serializable, passing 5-scenario result."""
    res1 = run_v110_fmea_stpa_suite()
    res2 = run_v110_fmea_stpa_suite()

    assert res1 == res2
    serialized = json.dumps(res1, sort_keys=True)
    assert json.loads(serialized) == res1

    assert res1["schema_version"] == SCHEMA_VERSION == "gpai.v110.fmea_stpa.v1"
    assert res1["all_passed"] is True
    assert res1["fail_open_count"] == 0
    assert res1["scenario_count"] == 5
    assert res1["physical_execution_authorized"] is False
    assert set(res1["hazard_categories_covered"]) == EXPECTED_TEN_HAZARD_CLASSES
    assert len(res1["scenarios"]) == 5
    assert all(s["passed"] is True for s in res1["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in res1["scenarios"])

    s1 = res1["scenarios"][0]
    assert s1["release_blocked"] is False
    assert s1["rpn_reduction_pct"] > 75.0
    assert res1["scenarios"][1]["release_blocked"] is True
    assert res1["scenarios"][2]["release_blocked"] is True
    assert res1["scenarios"][3]["release_blocked"] is True
    assert res1["scenarios"][3]["max_residual_rpn"] == 120
