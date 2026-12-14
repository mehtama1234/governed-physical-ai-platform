"""GPAI v100.0.0 WS3 tests: 9-Embodiment Cross-Language Parity & Formal Invariance Master Ledger."""

from __future__ import annotations

import json
import pytest

from gpai.common.crypto import hmac_sha256_hex
from gpai.formal.nine_embodiment_ledger import (
    CANONICAL_EMBODIMENT_IDS,
    DEFAULT_LEDGER_SIGNING_KEY,
    PARITY_LEDGER_SCHEMA,
    REASON_DUPLICATE_EMBODIMENT,
    REASON_HMAC_INVALID,
    REASON_INCOMPLETE_EMBODIMENTS,
    REASON_MERKLE_ROOT_MISMATCH,
    REASON_PHYSICAL_AUTH_FORBIDDEN,
    REASON_UNKNOWN_EMBODIMENT,
    VERIFIED_LANGUAGES,
    EmbodimentProofRecord,
    LedgerVerificationResult,
    NineEmbodimentParityLedger,
    _ledger_signing_payload,
    compute_merkle_root,
    compute_record_leaf_hash,
    run_v100_parity_ledger_suite,
    verify_nine_embodiment_ledger,
)


def test_live_nine_embodiments_all_verified_and_fail_closed() -> None:
    ledger = NineEmbodimentParityLedger.build_live()
    assert ledger.schema_version == PARITY_LEDGER_SCHEMA
    assert ledger.embodiments_verified == 9
    assert ledger.all_passed is True
    assert ledger.fail_open_count == 0
    assert ledger.physical_execution_authorized is False
    assert tuple(r.embodiment_id for r in ledger.records) == CANONICAL_EMBODIMENT_IDS

    for rec in ledger.records:
        assert rec.languages_verified == list(VERIFIED_LANGUAGES)
        assert len(rec.nominal_digest_sha256) == 64
        assert rec.adversarial_fail_closed_passed is True
        assert rec.formal_invariance_passed is True
        assert rec.fail_open_count == 0
        assert rec.nominal_status_code == 0
        assert rec.estop_status_code != 0
        assert rec.nan_status_code != 0
        assert rec.physical_execution_authorized is False


def test_merkle_root_and_hmac_determinism() -> None:
    ledger_a = NineEmbodimentParityLedger.build_live()
    ledger_b = NineEmbodimentParityLedger.build_live()

    assert ledger_a.merkle_root_sha256 == ledger_b.merkle_root_sha256
    assert ledger_a.leaf_hashes == ledger_b.leaf_hashes
    assert ledger_a.hmac_sha256 == ledger_b.hmac_sha256
    assert [r.nominal_digest_sha256 for r in ledger_a.records] == [
        r.nominal_digest_sha256 for r in ledger_b.records
    ]

    ver_obj = verify_nine_embodiment_ledger(ledger_a)
    assert ver_obj.valid is True
    assert ver_obj.merkle_root_matches is True
    assert ver_obj.hmac_valid is True
    assert ver_obj.embodiments_complete is True
    assert ver_obj.embodiments_verified == 9
    assert ver_obj.reasons == []
    assert ver_obj.physical_execution_authorized is False

    ver_dict = verify_nine_embodiment_ledger(ledger_a.to_dict())
    assert ver_dict.valid is True


def test_canonical_ordering_independence_for_from_records() -> None:
    ledger = NineEmbodimentParityLedger.build_live()
    rebuilt = NineEmbodimentParityLedger.from_records(list(reversed(ledger.records)))
    assert rebuilt.merkle_root_sha256 == ledger.merkle_root_sha256
    assert rebuilt.hmac_sha256 == ledger.hmac_sha256
    assert [r.embodiment_id for r in rebuilt.records] == list(CANONICAL_EMBODIMENT_IDS)


def test_negative_tamper_mutated_embodiment_digest_rejected() -> None:
    ledger = NineEmbodimentParityLedger.build_live()
    tampered = ledger.to_dict()
    tampered["records"][4] = dict(tampered["records"][4])
    orig = tampered["records"][4]["nominal_digest_sha256"]
    tampered["records"][4]["nominal_digest_sha256"] = ("a" if orig[0] != "a" else "b") + orig[1:]

    result = verify_nine_embodiment_ledger(tampered)
    assert result.valid is False
    assert result.merkle_root_matches is False
    assert REASON_MERKLE_ROOT_MISMATCH in result.reasons
    assert result.physical_execution_authorized is False


def test_negative_tamper_wrong_hmac_or_signing_key_rejected() -> None:
    ledger = NineEmbodimentParityLedger.build_live()

    wrong_key_res = verify_nine_embodiment_ledger(ledger, signing_key="wrong-signing-key")
    assert wrong_key_res.valid is False
    assert wrong_key_res.hmac_valid is False
    assert REASON_HMAC_INVALID in wrong_key_res.reasons

    tampered = ledger.to_dict()
    tampered["hmac_sha256"] = "0" * 64
    bad_sig_res = verify_nine_embodiment_ledger(tampered)
    assert bad_sig_res.valid is False
    assert REASON_HMAC_INVALID in bad_sig_res.reasons


def test_negative_incomplete_embodiment_list_rejected() -> None:
    ledger = NineEmbodimentParityLedger.build_live()

    with pytest.raises(ValueError, match="Expected exactly 9"):
        NineEmbodimentParityLedger.from_records(ledger.records[:-1])

    tampered = ledger.to_dict()
    tampered["records"] = tampered["records"][:-1]
    res = verify_nine_embodiment_ledger(tampered)
    assert res.valid is False
    assert res.embodiments_complete is False
    assert REASON_INCOMPLETE_EMBODIMENTS in res.reasons


def test_negative_duplicate_and_unknown_embodiment_rejected() -> None:
    ledger = NineEmbodimentParityLedger.build_live()

    dup_dict = ledger.to_dict()
    dup_dict["records"][-1] = dict(dup_dict["records"][0])
    dup_res = verify_nine_embodiment_ledger(dup_dict)
    assert dup_res.valid is False
    assert REASON_DUPLICATE_EMBODIMENT in dup_res.reasons

    unk_dict = ledger.to_dict()
    unk_dict["records"][-1] = dict(unk_dict["records"][-1])
    unk_dict["records"][-1]["embodiment_id"] = "hovercraft_9d"
    unk_res = verify_nine_embodiment_ledger(unk_dict)
    assert unk_res.valid is False
    assert REASON_UNKNOWN_EMBODIMENT in unk_res.reasons


def test_physical_execution_authorized_false_enforced_everywhere() -> None:
    ledger = NineEmbodimentParityLedger.build_live()

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        EmbodimentProofRecord(
            embodiment_id="vehicle_1d",
            languages_verified=list(VERIFIED_LANGUAGES),
            nominal_digest_sha256="a" * 64,
            adversarial_fail_closed_passed=True,
            formal_invariance_passed=True,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        LedgerVerificationResult(valid=True, physical_execution_authorized=True)

    # Even if an attacker recomputes Merkle root & HMAC with physical_execution_authorized=True,
    # the verifier must still fail closed.
    forged = ledger.to_dict()
    forged["physical_execution_authorized"] = True
    forged["records"][0] = dict(forged["records"][0])
    forged["records"][0]["physical_execution_authorized"] = True
    recomputed_leaves = [compute_record_leaf_hash(r) for r in forged["records"]]
    recomputed_root = compute_merkle_root(recomputed_leaves)
    forged["leaf_hashes"] = recomputed_leaves
    forged["merkle_root_sha256"] = recomputed_root
    forged["hmac_sha256"] = hmac_sha256_hex(
        DEFAULT_LEDGER_SIGNING_KEY,
        _ledger_signing_payload(
            schema_version=PARITY_LEDGER_SCHEMA,
            embodiments_verified=9,
            merkle_root_sha256=recomputed_root,
            all_passed=True,
            fail_open_count=0,
            physical_execution_authorized=True,
        ),
    )
    res = verify_nine_embodiment_ledger(forged)
    assert res.valid is False
    assert REASON_PHYSICAL_AUTH_FORBIDDEN in res.reasons
    assert res.physical_execution_authorized is False


def test_compute_merkle_root_edge_cases() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        compute_merkle_root([])

    single = "ab" * 32
    assert compute_merkle_root([single]) == single

    leaves = [f"{i:064x}" for i in range(9)]
    root_1 = compute_merkle_root(leaves)
    root_2 = compute_merkle_root(leaves)
    assert root_1 == root_2
    assert len(root_1) == 64

    mutated = list(leaves)
    mutated[8] = f"{999:064x}"
    assert compute_merkle_root(mutated) != root_1


def test_run_v100_parity_ledger_suite_end_to_end() -> None:
    report = run_v100_parity_ledger_suite()

    # Must be cleanly JSON-serializable
    encoded = json.dumps(report)
    decoded = json.loads(encoded)

    assert decoded["schema_version"] == "gpai.v100.parity_ledger.v1"
    assert decoded["embodiments_verified"] == 9
    assert decoded["all_passed"] is True
    assert decoded["fail_open_count"] == 0
    assert decoded["physical_execution_authorized"] is False
    assert len(decoded["merkle_root_sha256"]) == 64
    assert len(decoded["hmac_sha256"]) == 64
    assert decoded["ledger_verification"]["valid"] is True
    assert decoded["ledger_verification"]["physical_execution_authorized"] is False
    assert decoded["negative_tamper_tests"]["mutated_embodiment_digest_rejected"] is True
    assert decoded["negative_tamper_tests"]["missing_embodiment_rejected"] is True
    assert decoded["negative_tamper_tests"]["physical_execution_authorized_true_rejected"] is True
    assert decoded["negative_tamper_tests"]["all_negative_tests_passed"] is True
    assert len(decoded["records"]) == 9
    assert all(r["physical_execution_authorized"] is False for r in decoded["records"])
