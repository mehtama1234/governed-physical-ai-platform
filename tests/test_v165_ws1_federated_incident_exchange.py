"""Tests for GPAI v165.0.0 WS1 Cross-Organization Federated Safety-Incident Exchange."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import math
import pytest

from gpai.mesh.federated_incident_exchange import (
    DEFAULT_BULLETIN_HMAC_KEY,
    FEDERATED_EXCHANGE_SUITE_SCHEMA,
    FORBIDDEN_PII_KEYS,
    REASON_INVALID_MITIGATION_DIGEST,
    REASON_INVALID_ORG_SIGNATURE,
    REASON_K_ANONYMITY_THRESHOLD_NOT_MET,
    REASON_NON_FINITE_THRESHOLD_DELTA,
    REASON_PHYSICAL_EXECUTION_NOT_AUTHORIZED,
    REASON_PII_LEAK_BLOCKED,
    REASON_UNKNOWN_SEVERITY,
    VALID_SEVERITIES,
    FederatedAdvisoryBulletin,
    FederatedIncidentExchange,
    RedactedIncidentSubmission,
    run_v165_federated_exchange_suite,
    sign_submission,
    verify_federated_bulletin,
)

ORG_KEYS = {
    "org_alpha": b"test-v165-org-alpha-hmac-material",
    "org_beta": b"test-v165-org-beta-hmac-material",
    "org_gamma": b"test-v165-org-gamma-hmac-material",
    "org_delta": b"test-v165-org-delta-hmac-material",
}

DIGEST_A = hashlib.sha256(b"mitigation:rule-a").hexdigest()
DIGEST_B = hashlib.sha256(b"mitigation:rule-b").hexdigest()


def _signed_submission(
    *,
    submission_id: str = "sub-001",
    org_id: str = "org_alpha",
    embodiment: str = "amr_pallet_mover",
    incident_class: str = "wet_floor_slip",
    severity: str = "HIGH",
    threshold_delta: float = -0.15,
    mitigation_rule_digest: str = DIGEST_A,
    metadata: dict | None = None,
    physical_execution_authorized: bool = False,
    org_key: bytes | None = None,
) -> RedactedIncidentSubmission:
    unsigned = RedactedIncidentSubmission(
        submission_id=submission_id,
        org_id=org_id,
        embodiment=embodiment,
        incident_class=incident_class,
        severity=severity,
        threshold_delta=threshold_delta,
        mitigation_rule_digest=mitigation_rule_digest,
        metadata={} if metadata is None else metadata,
        org_signature_hmac="",
        physical_execution_authorized=physical_execution_authorized,
    )
    key = ORG_KEYS[org_id] if org_key is None else org_key
    return replace(unsigned, org_signature_hmac=sign_submission(unsigned, key))


def test_three_unique_orgs_satisfy_k_anonymity_and_publish_approved_bulletin() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    for idx, org_id in enumerate(("org_alpha", "org_beta", "org_gamma"), start=1):
        verdict = exchange.submit_incident(
            _signed_submission(
                submission_id=f"sub-{idx}",
                org_id=org_id,
                metadata={"region": f"zone-{idx}"},
            )
        )
        assert verdict.accepted is True
        assert verdict.deduplicated is False
        assert verdict.rejection_reasons == ()
        assert verdict.physical_execution_authorized is False

    bulletin = exchange.publish_bulletin("wet_floor_slip", bulletin_id="fab-001")
    assert isinstance(bulletin, FederatedAdvisoryBulletin)
    assert bulletin.bulletin_id == "fab-001"
    assert bulletin.incident_class == "wet_floor_slip"
    assert bulletin.contributing_org_count == 3
    assert bulletin.k_anonymity_satisfied is True
    assert bulletin.approved is True
    assert bulletin.rejection_reasons == ()
    assert bulletin.physical_execution_authorized is False
    assert exchange.verify_bulletin(bulletin) is True
    assert verify_federated_bulletin(bulletin.to_dict(), DEFAULT_BULLETIN_HMAC_KEY) is True


def test_forged_and_missing_org_signatures_fail_closed() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    valid_sub = _signed_submission(submission_id="sub-forged")
    forged_sub = replace(valid_sub, org_signature_hmac="a" * 64)
    missing_sub = replace(valid_sub, submission_id="sub-missing", org_signature_hmac="")
    wrong_key_sub = _signed_submission(
        submission_id="sub-wrong-key",
        org_id="org_alpha",
        org_key=b"wrong-org-key-material",
    )

    for candidate in (forged_sub, missing_sub, wrong_key_sub):
        verdict = exchange.submit_incident(candidate)
        assert verdict.accepted is False
        assert REASON_INVALID_ORG_SIGNATURE in verdict.rejection_reasons
        assert verdict.physical_execution_authorized is False

    assert exchange.contributing_org_count("wet_floor_slip") == 0


def test_unregistered_org_is_rejected_with_invalid_org_signature() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    unknown_org_sub = _signed_submission(
        submission_id="sub-unknown-org",
        org_id="org_unregistered",
        org_key=b"ephemeral-unregistered-key",
    )
    verdict = exchange.submit_incident(unknown_org_sub)
    assert verdict.accepted is False
    assert REASON_INVALID_ORG_SIGNATURE in verdict.rejection_reasons


@pytest.mark.parametrize("forbidden_key", sorted(FORBIDDEN_PII_KEYS))
def test_recursive_forbidden_pii_keys_blocked(forbidden_key: str) -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    nested_meta = {
        "telemetry": {
            "frames": [
                {"deep": {forbidden_key: "synthetic-redacted-value"}},
            ]
        }
    }
    sub = _signed_submission(submission_id=f"sub-pii-{forbidden_key}", metadata=nested_meta)
    verdict = exchange.submit_incident(sub)
    assert verdict.accepted is False
    assert REASON_PII_LEAK_BLOCKED in verdict.rejection_reasons
    assert exchange.contributing_org_count("wet_floor_slip") == 0


def test_embedded_email_and_secret_tokens_blocked_recursively() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    dyn_email = "ops.user" + "@" + "warehouse.invalid"
    dyn_openai = "sk" + "-" + "test" + "1234567890abcdef"
    dyn_ghp = "ghp" + "_" + "test" + "1234567890abcdef"

    for idx, payload in enumerate((dyn_email, dyn_openai, dyn_ghp), start=1):
        sub = _signed_submission(
            submission_id=f"sub-embed-{idx}",
            metadata={"audit": [{"note": f"prefix {payload} suffix"}]},
        )
        verdict = exchange.submit_incident(sub)
        assert verdict.accepted is False
        assert REASON_PII_LEAK_BLOCKED in verdict.rejection_reasons


def test_non_finite_threshold_delta_rejected() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    for bad_delta in (math.nan, math.inf, -math.inf):
        sub = RedactedIncidentSubmission(
            submission_id="sub-bad-delta",
            org_id="org_alpha",
            embodiment="amr_pallet_mover",
            incident_class="wet_floor_slip",
            severity="HIGH",
            threshold_delta=bad_delta,
            mitigation_rule_digest=DIGEST_A,
            metadata={},
            org_signature_hmac="0" * 64,
            physical_execution_authorized=False,
        )
        verdict = exchange.submit_incident(sub)
        assert verdict.accepted is False
        assert REASON_NON_FINITE_THRESHOLD_DELTA in verdict.rejection_reasons


def test_invalid_mitigation_digest_rejected() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    for bad_digest in ("", "abc123", "z" * 64, DIGEST_A.upper(), DIGEST_A + "0"):
        sub = _signed_submission(
            submission_id="sub-bad-digest",
            mitigation_rule_digest=bad_digest,
        )
        verdict = exchange.submit_incident(sub)
        assert verdict.accepted is False
        assert REASON_INVALID_MITIGATION_DIGEST in verdict.rejection_reasons


def test_unknown_severity_rejected_and_all_valid_severities_accepted() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    bad_sub = _signed_submission(submission_id="sub-bad-sev", severity="SEVERE")
    bad_verdict = exchange.submit_incident(bad_sub)
    assert bad_verdict.accepted is False
    assert REASON_UNKNOWN_SEVERITY in bad_verdict.rejection_reasons

    for idx, sev in enumerate(sorted(VALID_SEVERITIES), start=1):
        sub = _signed_submission(
            submission_id=f"sub-sev-{idx}",
            org_id="org_alpha",
            incident_class=f"class_{sev.lower()}",
            severity=sev,
        )
        verdict = exchange.submit_incident(sub)
        assert verdict.accepted is True


def test_physical_execution_authorized_true_rejected_fail_closed() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    sub = _signed_submission(
        submission_id="sub-phys-true",
        physical_execution_authorized=True,
    )
    verdict = exchange.submit_incident(sub)
    assert verdict.accepted is False
    assert REASON_PHYSICAL_EXECUTION_NOT_AUTHORIZED in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_deduplication_and_anti_sybil_prevent_single_org_k_anonymity_inflation() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)

    # Same (org_id, incident_class, mitigation_rule_digest) repeated 3 times.
    v1 = exchange.submit_incident(_signed_submission(submission_id="dup-1", org_id="org_alpha"))
    v2 = exchange.submit_incident(_signed_submission(submission_id="dup-2", org_id="org_alpha"))
    v3 = exchange.submit_incident(_signed_submission(submission_id="dup-3", org_id="org_alpha"))
    assert v1.accepted is True and v1.deduplicated is False
    assert v2.accepted is True and v2.deduplicated is True
    assert v3.accepted is True and v3.deduplicated is True
    assert exchange.accepted_submission_count("wet_floor_slip") == 1

    # Even with a second mitigation digest from the same org, unique org count remains 1.
    v4 = exchange.submit_incident(
        _signed_submission(
            submission_id="diff-digest",
            org_id="org_alpha",
            mitigation_rule_digest=DIGEST_B,
        )
    )
    assert v4.accepted is True and v4.deduplicated is False
    assert exchange.accepted_submission_count("wet_floor_slip") == 2
    assert exchange.contributing_org_count("wet_floor_slip") == 1

    bulletin = exchange.publish_bulletin("wet_floor_slip")
    assert bulletin.contributing_org_count == 1
    assert bulletin.k_anonymity_satisfied is False
    assert bulletin.approved is False
    assert REASON_K_ANONYMITY_THRESHOLD_NOT_MET in bulletin.rejection_reasons
    assert bulletin.physical_execution_authorized is False
    assert exchange.verify_bulletin(bulletin) is True


def test_two_orgs_still_below_k_anonymity_threshold() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    exchange.submit_incident(_signed_submission(submission_id="s1", org_id="org_alpha"))
    exchange.submit_incident(_signed_submission(submission_id="s2", org_id="org_beta"))
    bulletin = exchange.publish_bulletin("wet_floor_slip")
    assert bulletin.contributing_org_count == 2
    assert bulletin.k_anonymity_satisfied is False
    assert bulletin.approved is False
    assert bulletin.rejection_reasons == (REASON_K_ANONYMITY_THRESHOLD_NOT_MET,)


def test_bulletin_hmac_tamper_detection() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    for idx, org_id in enumerate(("org_alpha", "org_beta", "org_gamma"), start=1):
        exchange.submit_incident(_signed_submission(submission_id=f"s-{idx}", org_id=org_id))

    bulletin = exchange.publish_bulletin("wet_floor_slip", bulletin_id="fab-tamper")
    assert exchange.verify_bulletin(bulletin) is True

    # Mutate each critical field and confirm verification fails closed.
    assert exchange.verify_bulletin(replace(bulletin, contributing_org_count=4)) is False
    assert exchange.verify_bulletin(replace(bulletin, approved=False)) is False
    assert exchange.verify_bulletin(replace(bulletin, physical_execution_authorized=True)) is False
    assert exchange.verify_bulletin(replace(bulletin, canonical_fingerprint="0" * 64)) is False
    assert exchange.verify_bulletin(replace(bulletin, attestation_hmac="f" * 64)) is False
    assert verify_federated_bulletin(bulletin, hmac_key=b"wrong-hmac-key") is False


def test_k_anonymity_floor_cannot_be_lowered_below_three() -> None:
    with pytest.raises(ValueError):
        FederatedIncidentExchange(org_keys=ORG_KEYS, k_anonymity_min=2)


def test_bulletin_to_dict_is_json_serializable_and_deterministic() -> None:
    exchange = FederatedIncidentExchange(org_keys=ORG_KEYS)
    for idx, org_id in enumerate(("org_alpha", "org_beta", "org_gamma"), start=1):
        exchange.submit_incident(_signed_submission(submission_id=f"s-{idx}", org_id=org_id))

    b1 = exchange.publish_bulletin("wet_floor_slip", bulletin_id="fab-det")
    b2 = exchange.publish_bulletin("wet_floor_slip", bulletin_id="fab-det")
    assert b1 == b2
    serialized = json.dumps(b1.to_dict(), sort_keys=True)
    deserialized = json.loads(serialized)
    assert deserialized["physical_execution_authorized"] is False
    assert verify_federated_bulletin(deserialized, DEFAULT_BULLETIN_HMAC_KEY) is True


def test_run_v165_federated_exchange_suite_passes_all_six_scenarios() -> None:
    report = run_v165_federated_exchange_suite()
    assert report["schema_version"] == FEDERATED_EXCHANGE_SUITE_SCHEMA
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert len(report["scenarios"]) == 6
    assert report["physical_execution_authorized"] is False
    assert all(
        s["passed"] is True and s["physical_execution_authorized"] is False
        for s in report["scenarios"]
    )
    # Confirm report is cleanly JSON-serializable.
    json.dumps(report)
