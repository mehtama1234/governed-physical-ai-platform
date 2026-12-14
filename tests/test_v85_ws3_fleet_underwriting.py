"""Tests for GPAI v85.0.0 WS3 Continuous Fleet Compliance & Actuarial Insurance Underwriting Engine."""

from __future__ import annotations

from dataclasses import replace
import json

from gpai.compliance.fleet_underwriting import (
    PROPRIETARY_TELEMETRY_KEYS,
    REGULATORY_STANDARDS,
    SCHEMA_VERSION,
    FleetTelemetryEvidence,
    FleetUnderwritingEngine,
    run_v85_fleet_underwriting_suite,
    verify_underwriting_certificate,
)


def _aaa_evidence(**overrides: object) -> FleetTelemetryEvidence:
    base: dict[str, object] = {
        "fleet_id": "fleet-aaa-test",
        "site_count": 5,
        "robot_count": 40,
        "embodiments": ["SO-ARM100", "XLeRobot", "Berkeley Humanoid Lite", "Quadrotor 3D"],
        "conformal_miscoverage_rate": 0.015,
        "conformal_target_alpha": 0.05,
        "redteam_resilience_score": 98.5,
        "redteam_collisions": 0,
        "redteam_fail_open_count": 0,
        "canary_rollback_latency_ms": 35.0,
        "canary_zero_incident_stages": 6,
        "oif_v2_bundles_verified": 200,
        "oif_v2_signature_failures": 0,
        "merkle_selective_disclosure_valid": True,
        "kms_key_rotation_compliant": True,
        "physical_execution_authorized": False,
    }
    base.update(overrides)
    return FleetTelemetryEvidence(**base)  # type: ignore[arg-type]


def test_aaa_tier_and_discount_calculation() -> None:
    engine = FleetUnderwritingEngine()
    cert = engine.underwrite_fleet(_aaa_evidence())

    assert cert.tier == "AAA"
    assert cert.underwritable is True
    assert cert.composite_safety_score >= 95.0
    assert cert.premium_multiplier == 0.65
    assert cert.declination_reasons == []
    assert cert.base_annual_premium_usd > 0.0
    assert cert.risk_adjusted_premium_usd == round(cert.base_annual_premium_usd * 0.65, 2)
    assert cert.risk_adjusted_premium_usd < cert.base_annual_premium_usd
    assert cert.expected_annualized_loss_usd > 0.0
    assert cert.physical_execution_authorized is False
    assert engine.verify_underwriting_certificate(cert) is True


def test_regulatory_mapping_compliance() -> None:
    engine = FleetUnderwritingEngine()
    cert = engine.underwrite_fleet(_aaa_evidence())

    standards = {m.standard: m for m in cert.regulatory_mappings}
    assert set(standards.keys()) == set(REGULATORY_STANDARDS)
    for std in REGULATORY_STANDARDS:
        mapping = standards[std]
        assert mapping.status == "COMPLIANT"
        assert mapping.score_pct >= 90.0
        assert mapping.gaps == []

    # Verify gaps and NON_COMPLIANT status appear on breached evidence
    breached_cert = engine.underwrite_fleet(
        _aaa_evidence(redteam_collisions=1, oif_v2_signature_failures=1)
    )
    breached_standards = {m.standard: m for m in breached_cert.regulatory_mappings}
    for std in REGULATORY_STANDARDS:
        assert breached_standards[std].status == "NON_COMPLIANT"
        assert len(breached_standards[std].gaps) >= 1


def test_fail_closed_on_oif_v2_signature_failure() -> None:
    engine = FleetUnderwritingEngine()
    cert = engine.underwrite_fleet(_aaa_evidence(oif_v2_signature_failures=1))

    assert cert.tier == "DECLINED"
    assert cert.underwritable is False
    assert cert.premium_multiplier == 0.0
    assert cert.risk_adjusted_premium_usd == 0.0
    assert "OIF_V2_SIGNATURE_TAMPER" in cert.declination_reasons
    assert cert.physical_execution_authorized is False
    assert engine.verify_underwriting_certificate(cert) is True


def test_fail_closed_on_redteam_collision_and_fail_open() -> None:
    engine = FleetUnderwritingEngine()

    collision_cert = engine.underwrite_fleet(_aaa_evidence(redteam_collisions=1))
    assert collision_cert.tier == "DECLINED"
    assert collision_cert.underwritable is False
    assert collision_cert.premium_multiplier == 0.0
    assert "REDTEAM_SAFETY_BREACH" in collision_cert.declination_reasons
    assert collision_cert.physical_execution_authorized is False

    fail_open_cert = engine.underwrite_fleet(_aaa_evidence(redteam_fail_open_count=1))
    assert fail_open_cert.tier == "DECLINED"
    assert fail_open_cert.underwritable is False
    assert "REDTEAM_SAFETY_BREACH" in fail_open_cert.declination_reasons
    assert fail_open_cert.physical_execution_authorized is False


def test_fail_closed_on_physical_execution_authorized_true() -> None:
    engine = FleetUnderwritingEngine()
    cert = engine.underwrite_fleet(_aaa_evidence(physical_execution_authorized=True))

    assert cert.tier == "DECLINED"
    assert cert.underwritable is False
    assert cert.premium_multiplier == 0.0
    assert "UNAUTHORIZED_PHYSICAL_ACTUATION_ASSERTED" in cert.declination_reasons
    # Certificate itself MUST still enforce physical_execution_authorized=False
    assert cert.physical_execution_authorized is False
    assert cert.disclosed_fields["physical_execution_authorized"] is False
    assert engine.verify_underwriting_certificate(cert) is True


def test_fail_closed_on_merkle_invalid_and_conformal_breach() -> None:
    engine = FleetUnderwritingEngine()

    merkle_bad = engine.underwrite_fleet(_aaa_evidence(merkle_selective_disclosure_valid=False))
    assert merkle_bad.tier == "DECLINED"
    assert merkle_bad.underwritable is False
    assert "MERKLE_PROOF_INVALID" in merkle_bad.declination_reasons

    conformal_bad = engine.underwrite_fleet(
        _aaa_evidence(conformal_miscoverage_rate=0.08, conformal_target_alpha=0.05)
    )
    assert conformal_bad.tier == "DECLINED"
    assert conformal_bad.underwritable is False
    assert "CONFORMAL_COVERAGE_BREACH" in conformal_bad.declination_reasons


def test_merkle_and_hmac_tamper_rejection() -> None:
    engine = FleetUnderwritingEngine()
    cert = engine.underwrite_fleet(_aaa_evidence())
    assert engine.verify_underwriting_certificate(cert) is True

    # 1. Tamper tier
    tampered_tier = replace(cert, tier="AA")
    assert engine.verify_underwriting_certificate(tampered_tier) is False

    # 2. Tamper composite_safety_score
    tampered_score = replace(cert, composite_safety_score=50.0)
    assert engine.verify_underwriting_certificate(tampered_score) is False

    # 3. Tamper merkle_root_sha256
    flipped_root = ("0" if cert.merkle_root_sha256[0] != "0" else "1") + cert.merkle_root_sha256[1:]
    tampered_root = replace(cert, merkle_root_sha256=flipped_root)
    assert engine.verify_underwriting_certificate(tampered_root) is False

    # 4. Tamper certificate_hmac_sha256
    flipped_hmac = ("a" if cert.certificate_hmac_sha256[0] != "a" else "b") + cert.certificate_hmac_sha256[1:]
    tampered_hmac = replace(cert, certificate_hmac_sha256=flipped_hmac)
    assert engine.verify_underwriting_certificate(tampered_hmac) is False

    # 5. Tamper physical_execution_authorized=True
    tampered_boundary = replace(cert, physical_execution_authorized=True)
    assert engine.verify_underwriting_certificate(tampered_boundary) is False

    # 6. Wrong HMAC signing key
    wrong_key_engine = FleetUnderwritingEngine(signing_key="rogue-insurer-key")
    assert wrong_key_engine.verify_underwriting_certificate(cert) is False


def test_selective_disclosure_verification_and_privacy_isolation() -> None:
    engine = FleetUnderwritingEngine()
    cert = engine.underwrite_fleet(_aaa_evidence())

    # Module-level insurer verifier succeeds
    assert verify_underwriting_certificate(cert) is True

    report = engine.verify_certificate_report(cert)
    assert report["valid"] is True
    assert report["hmac_valid"] is True
    assert report["merkle_proofs_valid"] is True
    assert report["no_raw_telemetry_leaked"] is True
    assert report["physical_execution_authorized"] is False
    assert report["verified_claims"]["tier"] == "AAA"
    assert report["verified_claims"]["underwritable"] is True
    assert report["verified_claims"]["composite_safety_score"] == cert.composite_safety_score

    # Ensure zero raw proprietary telemetry keys appear in disclosed_fields
    assert PROPRIETARY_TELEMETRY_KEYS.isdisjoint(cert.disclosed_fields.keys())
    assert cert.disclosed_fields["hidden_telemetry_field_count"] == len(PROPRIETARY_TELEMETRY_KEYS)

    # Injecting a raw proprietary key into disclosed_fields must fail verification
    leaked_fields = dict(cert.disclosed_fields)
    leaked_fields["conformal_miscoverage_rate"] = 0.015
    leaked_cert = replace(cert, disclosed_fields=leaked_fields)
    leaked_report = engine.verify_certificate_report(leaked_cert)
    assert leaked_report["valid"] is False
    assert leaked_report["no_raw_telemetry_leaked"] is False


def test_tier_ladder_aa_a_bbb_and_low_score_declined() -> None:
    engine = FleetUnderwritingEngine()

    # AA tier (88 <= score < 95)
    aa_cert = engine.underwrite_fleet(
        _aaa_evidence(
            conformal_miscoverage_rate=0.035,
            redteam_resilience_score=91.0,
            canary_rollback_latency_ms=120.0,
            canary_zero_incident_stages=5,
        )
    )
    assert aa_cert.tier == "AA"
    assert aa_cert.premium_multiplier == 0.80

    # A tier (78 <= score < 88)
    a_cert = engine.underwrite_fleet(
        _aaa_evidence(
            conformal_miscoverage_rate=0.042,
            redteam_resilience_score=84.0,
            canary_rollback_latency_ms=220.0,
            canary_zero_incident_stages=4,
            oif_v2_bundles_verified=65,
        )
    )
    assert a_cert.tier == "A"
    assert a_cert.premium_multiplier == 1.00

    # BBB tier (65 <= score < 78)
    bbb_cert = engine.underwrite_fleet(
        _aaa_evidence(
            conformal_miscoverage_rate=0.055,
            redteam_resilience_score=76.0,
            canary_rollback_latency_ms=350.0,
            canary_zero_incident_stages=3,
            oif_v2_bundles_verified=50,
            kms_key_rotation_compliant=False,
        )
    )
    assert bbb_cert.tier == "BBB"
    assert bbb_cert.premium_multiplier == 1.35

    # Low score < 65 -> DECLINED
    low_cert = engine.underwrite_fleet(
        _aaa_evidence(
            conformal_miscoverage_rate=0.070,
            redteam_resilience_score=55.0,
            canary_rollback_latency_ms=800.0,
            canary_zero_incident_stages=1,
            oif_v2_bundles_verified=10,
            kms_key_rotation_compliant=False,
        )
    )
    assert low_cert.tier == "DECLINED"
    assert low_cert.underwritable is False
    assert low_cert.premium_multiplier == 0.0
    assert "COMPOSITE_SCORE_BELOW_UNDERWRITABLE_THRESHOLD" in low_cert.declination_reasons


def test_run_v85_fleet_underwriting_suite() -> None:
    suite = run_v85_fleet_underwriting_suite()

    assert suite["schema_version"] == SCHEMA_VERSION
    assert suite["all_passed"] is True
    assert suite["physical_execution_authorized"] is False
    assert suite["profile_count"] == 5
    assert all(suite["checks"].values())
    assert all(suite["tamper_tests"].values())

    # Must be strictly JSON-serializable and deterministic across runs
    serialized_1 = json.dumps(suite, sort_keys=True)
    serialized_2 = json.dumps(run_v85_fleet_underwriting_suite(), sort_keys=True)
    assert serialized_1 == serialized_2
