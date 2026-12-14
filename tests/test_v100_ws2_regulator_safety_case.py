"""Tests for GPAI v100.0.0 WS2 Sovereign Multi-Region Regulator Safety-Case Compiler."""

from __future__ import annotations

from dataclasses import replace
import json

from gpai.compliance.regulator_safety_case import (
    REGULATORY_FRAMEWORKS,
    SCHEMA_VERSION,
    GSNClaim,
    GSNDefeater,
    GSNEvidence,
    RegulatorSafetyCaseCompiler,
    build_reference_governed_fleet_safety_case,
    compute_gsn_merkle_root,
    generate_redacted_regulator_view,
    run_v100_regulator_export_suite,
    verify_regulator_submission_package,
)


def test_complete_five_jurisdiction_safety_case_submission_ready() -> None:
    compiler = RegulatorSafetyCaseCompiler()
    safety_case = build_reference_governed_fleet_safety_case()
    package = compiler.compile_safety_case(safety_case)

    assert package.schema_version == SCHEMA_VERSION
    assert package.submission_ready is True
    assert package.overall_compliance_pct == 100.0
    assert package.blocking_reasons == []
    assert set(package.framework_compliance.keys()) == set(REGULATORY_FRAMEWORKS)
    for fw in REGULATORY_FRAMEWORKS:
        assert package.framework_compliance[fw] == 100.0

    summaries = {s.framework: s for s in package.framework_summaries}
    for fw in REGULATORY_FRAMEWORKS:
        assert summaries[fw].status == "COMPLIANT"
        assert summaries[fw].total_claims >= 1
        assert summaries[fw].satisfied_claims == summaries[fw].total_claims
        assert summaries[fw].finding_codes == []

    assert len(package.gsn_merkle_root) == 64
    assert len(package.package_digest_sha256) == 64
    assert len(package.hmac_signature) == 64
    assert package.physical_execution_authorized is False
    assert compiler.verify_regulator_submission_package(package) is True
    assert verify_regulator_submission_package(package) is True


def test_fail_closed_on_missing_or_unverified_evidence() -> None:
    compiler = RegulatorSafetyCaseCompiler()
    base = build_reference_governed_fleet_safety_case()

    # Case A: Unverified evidence on ISO 10218 claim.
    unverified_ev = [
        replace(ev, verified=False) if ev.evidence_id == "EV-SMT-002" else ev
        for ev in base.evidence
    ]
    pkg_unverified = compiler.compile_safety_case(replace(base, evidence=unverified_ev))
    assert pkg_unverified.submission_ready is False
    assert "UNSUPPORTED_CLAIM" in pkg_unverified.blocking_reasons
    assert pkg_unverified.framework_compliance["ISO 10218-1:2025"] == 0.0
    assert pkg_unverified.physical_execution_authorized is False
    assert compiler.verify_regulator_submission_package(pkg_unverified) is True

    # Case B: Claim with empty evidence_ids.
    empty_ev_claims = [
        replace(c, evidence_ids=[]) if c.claim_id == "CLM-ISO10218-01" else c
        for c in base.claims
    ]
    pkg_empty = compiler.compile_safety_case(replace(base, claims=empty_ev_claims))
    assert pkg_empty.submission_ready is False
    assert "UNSUPPORTED_CLAIM" in pkg_empty.blocking_reasons
    assert pkg_empty.physical_execution_authorized is False

    # Case C: Malformed SHA-256 digest (not 64 lowercase hex chars).
    bad_digest_ev = [
        replace(ev, sha256_digest="not-a-valid-sha256") if ev.evidence_id == "EV-SMT-002" else ev
        for ev in base.evidence
    ]
    pkg_bad_digest = compiler.compile_safety_case(replace(base, evidence=bad_digest_ev))
    assert pkg_bad_digest.submission_ready is False
    assert "INVALID_EVIDENCE_DIGEST" in pkg_bad_digest.blocking_reasons
    assert "UNSUPPORTED_CLAIM" in pkg_bad_digest.blocking_reasons
    assert pkg_bad_digest.physical_execution_authorized is False


def test_fail_closed_on_unmitigated_defeater() -> None:
    compiler = RegulatorSafetyCaseCompiler()
    base = build_reference_governed_fleet_safety_case()

    # Case A: mitigated=False and mitigation_evidence_id=None.
    claims_unmitigated = [
        replace(
            c,
            defeaters=[
                GSNDefeater(
                    defeater_id="DEF-EU-UNMIT",
                    description="Residual covariate shift hazard.",
                    mitigated=False,
                    mitigation_evidence_id=None,
                )
            ],
        )
        if c.claim_id == "CLM-EU-01"
        else c
        for c in base.claims
    ]
    pkg_unmit = compiler.compile_safety_case(replace(base, claims=claims_unmitigated))
    assert pkg_unmit.submission_ready is False
    assert "UNMITIGATED_DEFEATER" in pkg_unmit.blocking_reasons
    assert pkg_unmit.framework_compliance["EU AI Act Annex IV"] == 0.0
    assert pkg_unmit.physical_execution_authorized is False
    assert compiler.verify_regulator_submission_package(pkg_unmit) is True

    # Case B: mitigated=True but mitigation_evidence_id points to an unverified artifact.
    unverified_mit_ev = [
        replace(ev, verified=False) if ev.evidence_id == "EV-MIT-006" else ev
        for ev in base.evidence
    ]
    pkg_bad_mit = compiler.compile_safety_case(replace(base, evidence=unverified_mit_ev))
    assert pkg_bad_mit.submission_ready is False
    assert "UNMITIGATED_DEFEATER" in pkg_bad_mit.blocking_reasons
    assert pkg_bad_mit.framework_compliance["EU AI Act Annex IV"] == 0.0
    assert pkg_bad_mit.physical_execution_authorized is False


def test_fail_closed_on_missing_framework_coverage() -> None:
    compiler = RegulatorSafetyCaseCompiler()
    base = build_reference_governed_fleet_safety_case()

    # Drop DO-178C claim so only 4 of 5 frameworks are covered.
    partial_claims = [c for c in base.claims if c.claim_id != "CLM-DO178C-01"]
    pkg = compiler.compile_safety_case(replace(base, claims=partial_claims))

    assert pkg.submission_ready is False
    assert "MISSING_FRAMEWORK_COVERAGE" in pkg.blocking_reasons
    assert pkg.framework_compliance["DO-178C DAL-A"] == 0.0
    assert pkg.overall_compliance_pct == 80.0
    assert pkg.physical_execution_authorized is False
    assert compiler.verify_regulator_submission_package(pkg) is True


def test_redacted_regulator_view_strips_proprietary_and_preserves_merkle_and_hmac() -> None:
    compiler = RegulatorSafetyCaseCompiler()
    base = build_reference_governed_fleet_safety_case()
    full_pkg = compiler.compile_safety_case(base)

    # Full package contains proprietary notes prior to redaction.
    full_serialized = json.dumps(full_pkg.to_dict(), sort_keys=True)
    assert "PROPRIETARY_BOARD_BRIEFING_SECRET_PROJECT_ORION" in full_serialized
    assert "PROPRIETARY_INTERNAL_CALIBRATION_WEIGHTS_ALPHA_991" in full_serialized
    assert "PROPRIETARY_LEGAL_COUNSEL_MEMO_EU_44" in full_serialized

    redacted = generate_redacted_regulator_view(full_pkg)
    redacted_serialized = json.dumps(redacted.to_dict(), sort_keys=True)

    assert redacted.redacted is True
    assert redacted.internal_notes == ""
    assert redacted.proprietary_metadata == {}
    assert "PROPRIETARY_" not in redacted_serialized
    assert "SECRET_MARGIN_TIER_4" not in redacted_serialized
    assert "s3://proprietary-internal-fleet-logs" not in redacted_serialized

    # Verifiable cryptographic commitments are preserved identically.
    assert redacted.gsn_merkle_root == full_pkg.gsn_merkle_root
    assert redacted.evidence_digests == full_pkg.evidence_digests
    assert redacted.package_digest_sha256 == full_pkg.package_digest_sha256
    assert redacted.hmac_signature == full_pkg.hmac_signature
    assert redacted.physical_execution_authorized is False
    assert verify_regulator_submission_package(redacted) is True


def test_negative_hmac_and_merkle_digest_tamper_rejection() -> None:
    compiler = RegulatorSafetyCaseCompiler(hmac_key="sovereign-test-key-v100")
    pkg = compiler.compile_safety_case(build_reference_governed_fleet_safety_case())
    assert compiler.verify_regulator_submission_package(pkg) is True

    # 1. Wrong HMAC verification key.
    assert verify_regulator_submission_package(pkg, hmac_key="wrong-key") is False

    # 2. Tampered HMAC signature.
    assert compiler.verify_regulator_submission_package(replace(pkg, hmac_signature="a" * 64)) is False

    # 3. Tampered GSN Merkle root.
    assert compiler.verify_regulator_submission_package(replace(pkg, gsn_merkle_root="b" * 64)) is False

    # 4. Tampered evidence SHA-256 digest.
    tampered_ev = [dict(e) for e in pkg.evidence]
    tampered_ev[0]["sha256_digest"] = "c" * 64
    tampered_pkg = replace(
        pkg,
        evidence=tampered_ev,
        evidence_digests={**pkg.evidence_digests, tampered_ev[0]["evidence_id"]: "c" * 64},
    )
    assert compiler.verify_regulator_submission_package(tampered_pkg) is False

    # 5. Tampered submission_ready on a non-ready package.
    unverified_ev = [
        replace(ev, verified=False) if ev.evidence_id == "EV-SMT-002" else ev
        for ev in build_reference_governed_fleet_safety_case().evidence
    ]
    blocked_pkg = compiler.compile_safety_case(
        replace(build_reference_governed_fleet_safety_case(), evidence=unverified_ev)
    )
    assert blocked_pkg.submission_ready is False
    assert compiler.verify_regulator_submission_package(replace(blocked_pkg, submission_ready=True)) is False


def test_physical_execution_authorized_unconditionally_false() -> None:
    compiler = RegulatorSafetyCaseCompiler()
    base = build_reference_governed_fleet_safety_case()

    # Input attempting to authorize physical actuation must fail closed and force False.
    unauthorized_case = replace(base, physical_execution_authorized=True)
    pkg = compiler.compile_safety_case(unauthorized_case)
    assert pkg.submission_ready is False
    assert "UNAUTHORIZED_PHYSICAL_ACTUATION_ASSERTED" in pkg.blocking_reasons
    assert pkg.physical_execution_authorized is False
    assert compiler.verify_regulator_submission_package(pkg) is True

    # Tampering physical_execution_authorized=True on any sealed package must fail verification.
    valid_pkg = compiler.compile_safety_case(base)
    assert compiler.verify_regulator_submission_package(
        replace(valid_pkg, physical_execution_authorized=True)
    ) is False


def test_deterministic_merkle_root_independent_of_input_ordering() -> None:
    compiler = RegulatorSafetyCaseCompiler()
    base = build_reference_governed_fleet_safety_case()
    reversed_case = replace(
        base,
        claims=list(reversed(base.claims)),
        evidence=list(reversed(base.evidence)),
    )

    pkg_a = compiler.compile_safety_case(base)
    pkg_b = compiler.compile_safety_case(reversed_case)

    assert pkg_a.gsn_merkle_root == pkg_b.gsn_merkle_root
    assert pkg_a.package_id == pkg_b.package_id
    assert pkg_a.evidence_digests == pkg_b.evidence_digests
    assert compute_gsn_merkle_root(pkg_a.claims, pkg_a.evidence) == pkg_a.gsn_merkle_root


def test_unknown_jurisdiction_clause_fails_closed() -> None:
    compiler = RegulatorSafetyCaseCompiler()
    base = build_reference_governed_fleet_safety_case()
    unknown_claim = GSNClaim(
        claim_id="CLM-UNKNOWN-99",
        jurisdiction_clause="CUSTOM-UNMAPPED-STD-1.0",
        statement="Unmapped jurisdiction claim.",
        strategy="Test unknown clause rejection.",
        evidence_ids=["EV-OIF-001"],
    )
    pkg = compiler.compile_safety_case(replace(base, claims=[*base.claims, unknown_claim]))
    assert pkg.submission_ready is False
    assert "UNKNOWN_JURISDICTION_CLAUSE" in pkg.blocking_reasons
    assert pkg.physical_execution_authorized is False


def test_run_v100_regulator_export_suite_contract() -> None:
    report = run_v100_regulator_export_suite()

    assert report["schema_version"] == SCHEMA_VERSION
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["scenario_count"] == 5
    assert set(report["frameworks_covered"]) == set(REGULATORY_FRAMEWORKS)
    assert len(report["scenarios"]) == 5
    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False

    # Verify strict JSON serializability.
    round_trip = json.loads(json.dumps(report, allow_nan=False))
    assert round_trip == report
