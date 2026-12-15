"""Tests for GPAI v130.0.0 WS3: M-of-N Quorum Key-Custody & HSM Signing Ceremony Engine."""

from __future__ import annotations

import json

import pytest

from gpai.attestation.quorum_hsm_ceremony import (
    CustodianApprovalShare,
    DEFAULT_CUSTODIANS,
    QuorumCeremonyCertificate,
    QuorumHSMCeremonyEngine,
    REASON_CEREMONY_BINDING_MISMATCH,
    REASON_CEREMONY_NONCE_REPLAY,
    REASON_CERTIFICATE_HMAC_INVALID,
    REASON_CUSTODIAN_UNKNOWN_OR_REVOKED,
    REASON_DUPLICATE_CUSTODIAN_SYBIL,
    REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION,
    REASON_SHARE_EXPIRED,
    REASON_SHARE_HMAC_INVALID,
    SUITE_SCHEMA_VERSION,
    compute_payload_sha256,
    run_v130_quorum_ceremony_suite,
    verify_quorum_certificate,
)


CUSTODIAN_IDS = list(DEFAULT_CUSTODIANS.keys())
BASE_TIME_S = 1_765_836_000
PAYLOAD_SHA = compute_payload_sha256(
    {"policy": "gpai-v130-quorum-test", "physical_execution_authorized": False}
)


def _make_shares(
    engine: QuorumHSMCeremonyEngine,
    custodians: list[str],
    *,
    ceremony_id: str,
    nonce: str,
    payload_sha256: str = PAYLOAD_SHA,
    signed_at_s: int = BASE_TIME_S - 10,
) -> list[CustodianApprovalShare]:
    return [
        engine.sign_approval_share(
            ceremony_id=ceremony_id,
            custodian_id=cid,
            nonce=nonce,
            payload_sha256=payload_sha256,
            signed_at_s=signed_at_s,
        )
        for cid in custodians
    ]


def test_valid_3_of_5_quorum_approved_and_verified() -> None:
    engine = QuorumHSMCeremonyEngine()
    shares = _make_shares(
        engine,
        CUSTODIAN_IDS[:3],
        ceremony_id="ceremony-001",
        nonce="nonce-001",
    )
    assert all(s.physical_execution_authorized is False for s in shares)

    cert = engine.execute_ceremony(
        ceremony_id="ceremony-001",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-001",
        shares=shares,
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert.approved is True
    assert cert.threshold_m == 3
    assert cert.total_custodians_n == 5
    assert cert.valid_custodian_ids == CUSTODIAN_IDS[:3]
    assert cert.rejected_shares == []
    assert cert.physical_execution_authorized is False

    verdict = verify_quorum_certificate(
        engine,
        cert,
        expected_payload_sha256=PAYLOAD_SHA,
        expected_ceremony_id="ceremony-001",
    )
    assert verdict["valid"] is True
    assert verdict["approved"] is True
    assert verdict["physical_execution_authorized"] is False


def test_insufficient_2_of_5_quorum_rejected() -> None:
    engine = QuorumHSMCeremonyEngine()
    shares = _make_shares(
        engine,
        CUSTODIAN_IDS[:2],
        ceremony_id="ceremony-002",
        nonce="nonce-002",
    )
    cert = engine.execute_ceremony(
        ceremony_id="ceremony-002",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-002",
        shares=shares,
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert.approved is False
    assert len(cert.valid_custodian_ids) == 2
    assert cert.physical_execution_authorized is False

    verdict = verify_quorum_certificate(engine, cert)
    assert verdict["valid"] is True
    assert verdict["approved"] is False


def test_duplicate_custodian_sybil_rejected() -> None:
    engine = QuorumHSMCeremonyEngine()
    shares = [
        engine.sign_approval_share(
            ceremony_id="ceremony-003",
            custodian_id=CUSTODIAN_IDS[0],
            nonce="nonce-003",
            payload_sha256=PAYLOAD_SHA,
            signed_at_s=BASE_TIME_S - 10,
        ),
        engine.sign_approval_share(
            ceremony_id="ceremony-003",
            custodian_id=CUSTODIAN_IDS[0],
            nonce="nonce-003",
            payload_sha256=PAYLOAD_SHA,
            signed_at_s=BASE_TIME_S - 5,
        ),
        engine.sign_approval_share(
            ceremony_id="ceremony-003",
            custodian_id=CUSTODIAN_IDS[1],
            nonce="nonce-003",
            payload_sha256=PAYLOAD_SHA,
            signed_at_s=BASE_TIME_S - 3,
        ),
    ]
    cert = engine.execute_ceremony(
        ceremony_id="ceremony-003",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-003",
        shares=shares,
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert.approved is False
    assert len(cert.valid_custodian_ids) == 2
    reasons = [item["reason"] for item in cert.rejected_shares]
    assert REASON_DUPLICATE_CUSTODIAN_SYBIL in reasons
    assert cert.physical_execution_authorized is False


def test_revoked_and_unknown_custodian_shares_rejected() -> None:
    engine = QuorumHSMCeremonyEngine()
    shares = _make_shares(
        engine,
        CUSTODIAN_IDS[:3],
        ceremony_id="ceremony-004",
        nonce="nonce-004",
    )
    unknown_share = CustodianApprovalShare(
        ceremony_id="ceremony-004",
        custodian_id="custodian-rogue-99",
        role="safety_officer",
        nonce="nonce-004",
        payload_sha256=PAYLOAD_SHA,
        signed_at_s=BASE_TIME_S - 5,
        share_hmac="a" * 64,
        physical_execution_authorized=False,
    )
    engine.revoke_custodian(CUSTODIAN_IDS[2])
    assert engine.is_custodian_active(CUSTODIAN_IDS[2]) is False

    cert = engine.execute_ceremony(
        ceremony_id="ceremony-004",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-004",
        shares=[*shares, unknown_share],
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert.approved is False
    assert len(cert.valid_custodian_ids) == 2
    reasons = [item["reason"] for item in cert.rejected_shares]
    assert reasons.count(REASON_CUSTODIAN_UNKNOWN_OR_REVOKED) == 2
    assert cert.physical_execution_authorized is False


def test_replayed_ceremony_nonce_rejected() -> None:
    engine = QuorumHSMCeremonyEngine()
    shares = _make_shares(
        engine,
        CUSTODIAN_IDS[:3],
        ceremony_id="ceremony-005",
        nonce="nonce-replay-005",
    )
    cert_first = engine.execute_ceremony(
        ceremony_id="ceremony-005",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-replay-005",
        shares=shares,
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert_first.approved is True

    cert_replay = engine.execute_ceremony(
        ceremony_id="ceremony-005",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-replay-005",
        shares=shares,
        ceremony_time_s=BASE_TIME_S + 1,
    )
    assert cert_replay.approved is False
    assert cert_replay.valid_custodian_ids == []
    reasons = [item["reason"] for item in cert_replay.rejected_shares]
    assert REASON_CEREMONY_NONCE_REPLAY in reasons
    assert cert_replay.physical_execution_authorized is False


def test_forged_share_hmac_and_certificate_tamper_rejected() -> None:
    engine = QuorumHSMCeremonyEngine()
    shares = _make_shares(
        engine,
        CUSTODIAN_IDS[:3],
        ceremony_id="ceremony-006",
        nonce="nonce-006",
    )
    shares[2].share_hmac = "0" * 64

    cert_forged = engine.execute_ceremony(
        ceremony_id="ceremony-006",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-006",
        shares=shares,
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert_forged.approved is False
    reasons = [item["reason"] for item in cert_forged.rejected_shares]
    assert REASON_SHARE_HMAC_INVALID in reasons

    # Now mint a valid cert and tamper with it
    valid_shares = _make_shares(
        engine,
        CUSTODIAN_IDS[:3],
        ceremony_id="ceremony-006-valid",
        nonce="nonce-006-valid",
    )
    valid_cert = engine.execute_ceremony(
        ceremony_id="ceremony-006-valid",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-006-valid",
        shares=valid_shares,
        ceremony_time_s=BASE_TIME_S,
    )
    tampered_cert = QuorumCeremonyCertificate(
        ceremony_id=valid_cert.ceremony_id,
        threshold_m=valid_cert.threshold_m,
        total_custodians_n=valid_cert.total_custodians_n,
        approved=valid_cert.approved,
        valid_custodian_ids=list(valid_cert.valid_custodian_ids),
        rejected_shares=list(valid_cert.rejected_shares),
        payload_sha256="e" * 64,
        ceremony_nonce=valid_cert.ceremony_nonce,
        certificate_hmac=valid_cert.certificate_hmac,
        physical_execution_authorized=False,
    )
    verdict = verify_quorum_certificate(engine, tampered_cert)
    assert verdict["valid"] is False
    assert verdict["approved"] is False
    assert REASON_CERTIFICATE_HMAC_INVALID in verdict["failure_reasons"]
    assert verdict["physical_execution_authorized"] is False


def test_expired_and_future_shares_rejected() -> None:
    engine = QuorumHSMCeremonyEngine(validity_window_s=60)
    stale_share = engine.sign_approval_share(
        ceremony_id="ceremony-007",
        custodian_id=CUSTODIAN_IDS[0],
        nonce="nonce-007",
        payload_sha256=PAYLOAD_SHA,
        signed_at_s=BASE_TIME_S - 61,
    )
    future_share = engine.sign_approval_share(
        ceremony_id="ceremony-007",
        custodian_id=CUSTODIAN_IDS[1],
        nonce="nonce-007",
        payload_sha256=PAYLOAD_SHA,
        signed_at_s=BASE_TIME_S + 5,
    )
    fresh_share = engine.sign_approval_share(
        ceremony_id="ceremony-007",
        custodian_id=CUSTODIAN_IDS[2],
        nonce="nonce-007",
        payload_sha256=PAYLOAD_SHA,
        signed_at_s=BASE_TIME_S - 30,
    )
    cert = engine.execute_ceremony(
        ceremony_id="ceremony-007",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-007",
        shares=[stale_share, future_share, fresh_share],
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert.approved is False
    assert cert.valid_custodian_ids == [CUSTODIAN_IDS[2]]
    reasons = [item["reason"] for item in cert.rejected_shares]
    assert reasons.count(REASON_SHARE_EXPIRED) == 2
    assert cert.physical_execution_authorized is False


def test_ceremony_binding_mismatch_rejected() -> None:
    engine = QuorumHSMCeremonyEngine()
    wrong_payload_share = engine.sign_approval_share(
        ceremony_id="ceremony-008",
        custodian_id=CUSTODIAN_IDS[0],
        nonce="nonce-008",
        payload_sha256=compute_payload_sha256("other-payload"),
        signed_at_s=BASE_TIME_S - 5,
    )
    wrong_nonce_share = engine.sign_approval_share(
        ceremony_id="ceremony-008",
        custodian_id=CUSTODIAN_IDS[1],
        nonce="nonce-other",
        payload_sha256=PAYLOAD_SHA,
        signed_at_s=BASE_TIME_S - 5,
    )
    valid_share = engine.sign_approval_share(
        ceremony_id="ceremony-008",
        custodian_id=CUSTODIAN_IDS[2],
        nonce="nonce-008",
        payload_sha256=PAYLOAD_SHA,
        signed_at_s=BASE_TIME_S - 5,
    )
    cert = engine.execute_ceremony(
        ceremony_id="ceremony-008",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-008",
        shares=[wrong_payload_share, wrong_nonce_share, valid_share],
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert.approved is False
    assert cert.valid_custodian_ids == [CUSTODIAN_IDS[2]]
    reasons = [item["reason"] for item in cert.rejected_shares]
    assert reasons.count(REASON_CEREMONY_BINDING_MISMATCH) == 2


def test_physical_execution_authorized_true_rejected_fail_closed() -> None:
    engine = QuorumHSMCeremonyEngine()
    shares = _make_shares(
        engine,
        CUSTODIAN_IDS[:3],
        ceremony_id="ceremony-009",
        nonce="nonce-009",
    )
    shares[0].physical_execution_authorized = True

    cert = engine.execute_ceremony(
        ceremony_id="ceremony-009",
        payload_sha256=PAYLOAD_SHA,
        ceremony_nonce="nonce-009",
        shares=shares,
        ceremony_time_s=BASE_TIME_S,
    )
    assert cert.approved is False
    assert cert.physical_execution_authorized is False
    reasons = [item["reason"] for item in cert.rejected_shares]
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION in reasons

    # Also ensure certificate verification rejects physical_execution_authorized=True
    tampered_cert = QuorumCeremonyCertificate(
        ceremony_id=cert.ceremony_id,
        threshold_m=cert.threshold_m,
        total_custodians_n=cert.total_custodians_n,
        approved=cert.approved,
        valid_custodian_ids=list(cert.valid_custodian_ids),
        rejected_shares=list(cert.rejected_shares),
        payload_sha256=cert.payload_sha256,
        ceremony_nonce=cert.ceremony_nonce,
        certificate_hmac=cert.certificate_hmac,
        physical_execution_authorized=True,
    )
    verdict = verify_quorum_certificate(engine, tampered_cert)
    assert verdict["valid"] is False
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION in verdict["failure_reasons"]
    assert verdict["physical_execution_authorized"] is False


def test_run_v130_quorum_ceremony_suite() -> None:
    result = run_v130_quorum_ceremony_suite()
    assert result["schema_version"] == SUITE_SCHEMA_VERSION
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["total_scenarios"] == 6
    assert result["passed_scenarios"] == 6
    assert result["physical_execution_authorized"] is False
    assert all(s["passed"] is True for s in result["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in result["scenarios"])

    # Verify JSON-serializable and deterministic across runs
    encoded_a = json.dumps(result, sort_keys=True)
    encoded_b = json.dumps(run_v130_quorum_ceremony_suite(), sort_keys=True)
    assert encoded_a == encoded_b
