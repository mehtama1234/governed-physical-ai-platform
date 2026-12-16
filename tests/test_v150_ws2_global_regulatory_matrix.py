"""Tests for GPAI v150.0.0 WS2 Global Multi-Jurisdiction Regulatory Harmonization Matrix."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json

import pytest

from gpai.compliance.global_regulatory_matrix import (
    DEFAULT_REGULATORY_MATRIX_HMAC_KEY,
    REASON_DUPLICATE_STANDARD,
    REASON_INVALID_ARTIFACT_DIGEST,
    REASON_INVALID_CLAIM_STRUCTURE,
    REASON_INVALID_DOSSIER_METADATA,
    REASON_MISSING_REQUIRED_ARTIFACT,
    REASON_MISSING_REQUIRED_STANDARD,
    REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN,
    REASON_UNKNOWN_STANDARD,
    REGULATORY_STANDARD_REQUIREMENTS,
    SCHEMA_VERSION,
    STANDARD_EU_AI_ACT_HIGH_RISK,
    STANDARD_IDS,
    STANDARD_IEC_60079_ATEX,
    STANDARD_IEC_61508_SIL3,
    STANDARD_ISO_10218_2025,
    STANDARD_ISO_26262_ASIL_D,
    STANDARD_ISO_TS_15066,
    STATUS_HARMONIZATION_BLOCKED,
    STATUS_HARMONIZED_APPROVED,
    GlobalRegulatoryDossier,
    GlobalRegulatoryMatrixCompiler,
    StandardComplianceResult,
    StandardEvidenceClaim,
    run_v150_global_reg_matrix_suite,
    verify_global_regulatory_dossier,
)


def _digest(tag: str) -> str:
    return hashlib.sha256(f"test-v150-ws2|{tag}".encode("utf-8")).hexdigest()


def _make_full_claims() -> list[StandardEvidenceClaim]:
    claims: list[StandardEvidenceClaim] = []
    for std_id in STANDARD_IDS:
        claims.append(
            StandardEvidenceClaim(
                standard_id=std_id,
                artifacts={
                    key: _digest(f"{std_id}:{key}")
                    for key in REGULATORY_STANDARD_REQUIREMENTS[std_id]
                },
                physical_execution_authorized=False,
            )
        )
    return claims


def test_six_standards_and_mandatory_artifacts_registered() -> None:
    expected_standards = {
        STANDARD_EU_AI_ACT_HIGH_RISK,
        STANDARD_ISO_10218_2025,
        STANDARD_ISO_TS_15066,
        STANDARD_IEC_61508_SIL3,
        STANDARD_ISO_26262_ASIL_D,
        STANDARD_IEC_60079_ATEX,
    }
    assert len(STANDARD_IDS) == 6
    assert set(STANDARD_IDS) == expected_standards
    assert set(REGULATORY_STANDARD_REQUIREMENTS.keys()) == expected_standards

    assert set(REGULATORY_STANDARD_REQUIREMENTS[STANDARD_EU_AI_ACT_HIGH_RISK]) == {
        "residency_redaction_digest",
        "sbom_merkle_root",
        "blackbox_hash_chain",
        "safety_case_diff_digest",
    }
    assert set(REGULATORY_STANDARD_REQUIREMENTS[STANDARD_IEC_61508_SIL3]) == {
        "fta_proof_digest",
        "fmeda_proof_digest",
        "rv_monitor_digest",
    }
    assert set(REGULATORY_STANDARD_REQUIREMENTS[STANDARD_ISO_26262_ASIL_D]) == {
        "fmeda_proof_digest",
        "fta_proof_digest",
        "go_envelope_digest",
    }
    assert set(REGULATORY_STANDARD_REQUIREMENTS[STANDARD_ISO_10218_2025]) == {
        "tactile_grasp_digest",
        "coop_load_digest",
        "building_interlock_digest",
    }
    assert set(REGULATORY_STANDARD_REQUIREMENTS[STANDARD_ISO_TS_15066]) == {
        "hrc_force_digest",
        "acoustic_shield_digest",
        "tactile_grasp_digest",
    }
    assert set(REGULATORY_STANDARD_REQUIREMENTS[STANDARD_IEC_60079_ATEX]) == {
        "atex_shield_digest",
        "thermal_shield_digest",
        "go_envelope_digest",
    }


def test_all_six_standards_compliant_approved_and_verified() -> None:
    compiler = GlobalRegulatoryMatrixCompiler()
    dossier = compiler.compile(_make_full_claims())

    assert isinstance(dossier, GlobalRegulatoryDossier)
    assert dossier.schema_version == SCHEMA_VERSION
    assert dossier.approved is True
    assert dossier.status == STATUS_HARMONIZED_APPROVED
    assert dossier.standard_count == 6
    assert dossier.compliant_standard_count == 6
    assert dossier.overall_coverage_ratio == 1.0
    assert dossier.missing_standards == []
    assert dossier.unknown_standards == []
    assert dossier.duplicate_standards == []
    assert dossier.rejection_reasons == []
    assert dossier.physical_execution_authorized is False
    assert len(dossier.matrix_digest_sha256) == 64
    assert len(dossier.attestation_hmac_sha256) == 64

    for std_id in STANDARD_IDS:
        res = dossier.standard_results[std_id]
        assert isinstance(res, StandardComplianceResult)
        assert res.compliant is True
        assert res.coverage_ratio == 1.0
        assert res.missing_artifacts == []
        assert res.invalid_artifacts == []
        assert res.physical_execution_authorized is False

    assert compiler.verify(dossier) is True
    assert verify_global_regulatory_dossier(dossier) is True

    # Verify deterministic JSON serialization via to_dict()
    as_dict = dossier.to_dict()
    assert as_dict["schema_version"] == SCHEMA_VERSION
    assert as_dict["physical_execution_authorized"] is False
    assert as_dict["approved"] is True
    serialized = json.dumps(as_dict, sort_keys=True)
    assert '"physical_execution_authorized": false' in serialized


def test_missing_standard_blocked_fail_closed() -> None:
    compiler = GlobalRegulatoryMatrixCompiler()
    claims = [c for c in _make_full_claims() if c.standard_id != STANDARD_ISO_26262_ASIL_D]
    dossier = compiler.compile(claims)

    assert dossier.approved is False
    assert dossier.status == STATUS_HARMONIZATION_BLOCKED
    assert dossier.missing_standards == [STANDARD_ISO_26262_ASIL_D]
    assert REASON_MISSING_REQUIRED_STANDARD in dossier.rejection_reasons
    assert dossier.compliant_standard_count == 5
    assert dossier.overall_coverage_ratio < 1.0
    assert dossier.standard_results[STANDARD_ISO_26262_ASIL_D].compliant is False
    assert dossier.standard_results[STANDARD_ISO_26262_ASIL_D].coverage_ratio == 0.0
    assert dossier.physical_execution_authorized is False
    assert verify_global_regulatory_dossier(dossier) is True


def test_missing_required_artifacts_in_atex_and_eu_ai_act_blocked() -> None:
    compiler = GlobalRegulatoryMatrixCompiler()
    claims: list[StandardEvidenceClaim] = []
    for claim in _make_full_claims():
        if claim.standard_id == STANDARD_EU_AI_ACT_HIGH_RISK:
            claims.append(
                StandardEvidenceClaim(
                    standard_id=claim.standard_id,
                    artifacts={
                        k: v
                        for k, v in claim.artifacts.items()
                        if k != "sbom_merkle_root"
                    },
                )
            )
        elif claim.standard_id == STANDARD_IEC_60079_ATEX:
            claims.append(
                StandardEvidenceClaim(
                    standard_id=claim.standard_id,
                    artifacts={
                        k: v
                        for k, v in claim.artifacts.items()
                        if k != "atex_shield_digest"
                    },
                )
            )
        else:
            claims.append(claim)

    dossier = compiler.compile(claims)
    assert dossier.approved is False
    assert dossier.status == STATUS_HARMONIZATION_BLOCKED
    assert REASON_MISSING_REQUIRED_ARTIFACT in dossier.rejection_reasons
    assert dossier.standard_results[STANDARD_EU_AI_ACT_HIGH_RISK].coverage_ratio == 0.75
    assert dossier.standard_results[STANDARD_EU_AI_ACT_HIGH_RISK].missing_artifacts == [
        "sbom_merkle_root"
    ]
    assert dossier.standard_results[STANDARD_IEC_60079_ATEX].coverage_ratio == round(
        2 / 3, 6
    )
    assert dossier.standard_results[STANDARD_IEC_60079_ATEX].missing_artifacts == [
        "atex_shield_digest"
    ]
    assert dossier.physical_execution_authorized is False
    assert verify_global_regulatory_dossier(dossier) is True


@pytest.mark.parametrize(
    "bad_digest",
    [
        "",
        "short-hex",
        "g" * 64,
        "A" * 64,  # uppercase rejected; must be lowercase 64-hex
        "0" * 63,
        "0" * 65,
        None,
        123456789,
    ],
)
def test_invalid_artifact_digest_rejected_fail_closed(bad_digest: object) -> None:
    compiler = GlobalRegulatoryMatrixCompiler()
    claims = _make_full_claims()
    bad_artifacts = dict(claims[0].artifacts)
    bad_artifacts["residency_redaction_digest"] = bad_digest  # type: ignore[assignment]
    claims[0] = StandardEvidenceClaim(
        standard_id=claims[0].standard_id,
        artifacts=bad_artifacts,
    )

    dossier = compiler.compile(claims)
    assert dossier.approved is False
    assert dossier.status == STATUS_HARMONIZATION_BLOCKED
    assert REASON_INVALID_ARTIFACT_DIGEST in dossier.rejection_reasons
    eu_res = dossier.standard_results[STANDARD_EU_AI_ACT_HIGH_RISK]
    assert eu_res.compliant is False
    assert eu_res.invalid_artifacts == ["residency_redaction_digest"]
    assert eu_res.coverage_ratio == 0.75
    assert dossier.physical_execution_authorized is False
    assert verify_global_regulatory_dossier(dossier) is True


def test_unknown_and_duplicate_standards_blocked_fail_closed() -> None:
    compiler = GlobalRegulatoryMatrixCompiler()
    claims = _make_full_claims()
    claims.append(
        StandardEvidenceClaim(
            standard_id="UNKNOWN_JURISDICTION_9999",
            artifacts={"some_digest": _digest("unknown")},
        )
    )
    claims.append(claims[0])  # duplicate EU_AI_ACT_HIGH_RISK

    dossier = compiler.compile(claims)
    assert dossier.approved is False
    assert dossier.status == STATUS_HARMONIZATION_BLOCKED
    assert dossier.unknown_standards == ["UNKNOWN_JURISDICTION_9999"]
    assert dossier.duplicate_standards == [STANDARD_EU_AI_ACT_HIGH_RISK]
    assert REASON_UNKNOWN_STANDARD in dossier.rejection_reasons
    assert REASON_DUPLICATE_STANDARD in dossier.rejection_reasons
    assert dossier.physical_execution_authorized is False
    assert verify_global_regulatory_dossier(dossier) is True


def test_physical_execution_authorized_true_rejected_on_claim_and_compile_call() -> None:
    compiler = GlobalRegulatoryMatrixCompiler()

    # Case A: claim asserts physical_execution_authorized=True
    claims = _make_full_claims()
    claims[2] = replace(claims[2], physical_execution_authorized=True)
    dossier_a = compiler.compile(claims)
    assert dossier_a.approved is False
    assert dossier_a.status == STATUS_HARMONIZATION_BLOCKED
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN in dossier_a.rejection_reasons
    assert dossier_a.physical_execution_authorized is False
    assert all(
        r.physical_execution_authorized is False
        for r in dossier_a.standard_results.values()
    )
    assert verify_global_regulatory_dossier(dossier_a) is True

    # Case B: compile() called with physical_execution_authorized=True
    dossier_b = compiler.compile(
        _make_full_claims(),
        physical_execution_authorized=True,
    )
    assert dossier_b.approved is False
    assert dossier_b.status == STATUS_HARMONIZATION_BLOCKED
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN in dossier_b.rejection_reasons
    assert dossier_b.physical_execution_authorized is False
    assert verify_global_regulatory_dossier(dossier_b) is True


def test_hmac_digest_status_and_key_tamper_rejected() -> None:
    compiler = GlobalRegulatoryMatrixCompiler()
    dossier = compiler.compile(_make_full_claims())
    assert verify_global_regulatory_dossier(dossier) is True

    # Wrong HMAC key
    assert (
        verify_global_regulatory_dossier(dossier, hmac_key="different-hmac-key")
        is False
    )
    # Tampered attestation HMAC
    assert (
        verify_global_regulatory_dossier(
            replace(dossier, attestation_hmac_sha256="a" * 64)
        )
        is False
    )
    # Tampered matrix digest
    assert (
        verify_global_regulatory_dossier(
            replace(dossier, matrix_digest_sha256="b" * 64)
        )
        is False
    )
    # Tampered physical_execution_authorized flag
    assert (
        verify_global_regulatory_dossier(
            replace(dossier, physical_execution_authorized=True)
        )
        is False
    )
    # Tampered nested StandardComplianceResult
    tampered_results = dict(dossier.standard_results)
    tampered_results[STANDARD_ISO_TS_15066] = replace(
        tampered_results[STANDARD_ISO_TS_15066],
        physical_execution_authorized=True,
    )
    assert (
        verify_global_regulatory_dossier(
            replace(dossier, standard_results=tampered_results)
        )
        is False
    )
    # Non-dossier object
    assert verify_global_regulatory_dossier({"approved": True}) is False  # type: ignore[arg-type]


def test_deterministic_digest_and_hmac_invariant_to_claim_order() -> None:
    compiler = GlobalRegulatoryMatrixCompiler(
        hmac_key=DEFAULT_REGULATORY_MATRIX_HMAC_KEY
    )
    claims_forward = _make_full_claims()
    claims_reversed = list(reversed(claims_forward))

    d_fwd = compiler.compile(claims_forward)
    d_rev = compiler.compile(claims_reversed)

    assert d_fwd.matrix_digest_sha256 == d_rev.matrix_digest_sha256
    assert d_fwd.attestation_hmac_sha256 == d_rev.attestation_hmac_sha256
    assert d_fwd.to_dict() == d_rev.to_dict()


def test_invalid_metadata_and_malformed_claims_fail_closed() -> None:
    compiler = GlobalRegulatoryMatrixCompiler()
    dossier_bad_meta = compiler.compile(_make_full_claims(), dossier_id="   ")
    assert dossier_bad_meta.approved is False
    assert REASON_INVALID_DOSSIER_METADATA in dossier_bad_meta.rejection_reasons
    assert dossier_bad_meta.physical_execution_authorized is False
    assert verify_global_regulatory_dossier(dossier_bad_meta) is True

    dossier_bad_claims = compiler.compile("not-a-sequence-of-claims")  # type: ignore[arg-type]
    assert dossier_bad_claims.approved is False
    assert REASON_INVALID_CLAIM_STRUCTURE in dossier_bad_claims.rejection_reasons
    assert dossier_bad_claims.physical_execution_authorized is False
    assert verify_global_regulatory_dossier(dossier_bad_claims) is True


def test_run_v150_global_reg_matrix_suite_all_five_scenarios_pass() -> None:
    result = run_v150_global_reg_matrix_suite()

    assert result["schema_version"] == "gpai.v150.global_reg_matrix.v1"
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["scenario_count"] == 5
    assert result["standard_count"] == 6
    assert result["physical_execution_authorized"] is False
    assert len(result["scenarios"]) == 5
    for scenario in result["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False
