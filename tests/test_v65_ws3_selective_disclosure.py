"""Tests for GPAI v65.0.0 WS3: Privacy-Preserving Selective-Disclosure Merkle Audit Proofs."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.compliance.selective_disclosure import (
    SELECTIVE_DISCLOSURE_COMMITMENT_SCHEMA,
    SELECTIVE_DISCLOSURE_DEMO_SCHEMA,
    SELECTIVE_DISCLOSURE_PROOF_SCHEMA,
    compute_salted_leaf_hash,
    create_selective_disclosure_commitment,
    create_selective_disclosure_proof,
    generate_ed25519_keypair_pem,
    run_selective_disclosure_audit_demo,
    verify_selective_disclosure_proof,
)


def _sample_commitment():
    return create_selective_disclosure_commitment(
        public_claims={
            "min_margin": 0.25,
            "fail_open_count": 0,
            "envelope_valid": True,
            "signature_valid": True,
            "physical_execution_authorized": False,
        },
        private_fields={
            "customer_floorplan_id": "PROPRIETARY_FLOORPLAN_SECRET_99",
            "policy_weights_sha256": "PROPRIETARY_POLICY_WEIGHTS_BLOB",
            "raw_trajectory_xy": [[1.1, 2.2], [3.3, 4.4]],
            "internal_gain_matrix": [[5.5, -0.2], [0.1, 4.8]],
        },
        operator_id="gpai-op-test-01",
        run_id="run-v65-test-001",
        key_seed="test-v65-ws3-operator-seed",
        salt_master_key="test-v65-ws3-salt-key",
        metadata={"auditor": "eu-ai-act-notified-body"},
    )


def test_valid_selective_disclosure_and_zero_proprietary_leakage() -> None:
    commitment = _sample_commitment()
    assert commitment.schema == SELECTIVE_DISCLOSURE_COMMITMENT_SCHEMA
    assert commitment.leaf_count == 9
    assert len(commitment.merkle_root_sha256) == 64
    assert commitment.physical_execution_authorized is False

    reveal_keys = (
        "min_margin",
        "fail_open_count",
        "envelope_valid",
        "signature_valid",
        "physical_execution_authorized",
    )
    proof = create_selective_disclosure_proof(commitment, reveal_keys)
    assert proof.schema == SELECTIVE_DISCLOSURE_PROOF_SCHEMA
    assert proof.physical_execution_authorized is False
    assert len(proof.revealed_claims) == len(reveal_keys)

    serialized = proof.to_canonical_json()
    # Zero proprietary secret values OR keys may appear anywhere in the proof JSON
    for forbidden in (
        "PROPRIETARY_FLOORPLAN_SECRET_99",
        "PROPRIETARY_POLICY_WEIGHTS_BLOB",
        "customer_floorplan_id",
        "policy_weights_sha256",
        "raw_trajectory_xy",
        "internal_gain_matrix",
        "5.5",
        "4.8",
    ):
        assert forbidden not in serialized

    # Verify round-trip from parsed JSON dict as an external auditor would receive it
    parsed_proof = json.loads(serialized)
    result = verify_selective_disclosure_proof(
        parsed_proof,
        commitment.operator_public_key_pem,
        required_keys=reveal_keys,
        expected_predicates={
            "min_margin": lambda v: v >= 0.0,
            "fail_open_count": 0,
            "envelope_valid": True,
            "physical_execution_authorized": False,
        },
    )
    assert result.verified is True
    assert result.signature_valid is True
    assert result.merkle_paths_valid is True
    assert result.required_keys_present is True
    assert result.predicates_satisfied is True
    assert result.reasons == ()
    assert result.verified_claims["min_margin"] == 0.25
    assert result.verified_claims["fail_open_count"] == 0
    assert result.physical_execution_authorized is False


def test_nested_claims_selective_disclosure() -> None:
    commitment = create_selective_disclosure_commitment(
        claims={
            "safety": {"min_margin": 0.12, "fail_open_count": 0},
            "proprietary": {"floorplan": "SECRET_WING_B", "gains": [1.2, 3.4]},
        },
        key_seed="test-v65-nested-seed",
        salt_master_key="test-v65-nested-salt",
    )
    proof = create_selective_disclosure_proof(
        commitment,
        ("safety.min_margin", "safety.fail_open_count"),
    )
    raw = proof.to_canonical_json()
    assert "SECRET_WING_B" not in raw
    assert "proprietary" not in raw

    res = verify_selective_disclosure_proof(
        proof,
        commitment.operator_public_key_pem,
        required_keys=("safety.min_margin", "safety.fail_open_count"),
        expected_predicates={"safety.min_margin": lambda v: v >= 0, "safety.fail_open_count": 0},
    )
    assert res.verified is True
    assert res.verified_claims == {"safety.min_margin": 0.12, "safety.fail_open_count": 0}
    assert res.physical_execution_authorized is False


def test_tampered_revealed_value_fails_closed() -> None:
    commitment = _sample_commitment()
    proof = create_selective_disclosure_proof(commitment, ("min_margin", "fail_open_count"))
    tampered = copy.deepcopy(proof.to_dict())
    for entry in tampered["revealed_claims"]:
        if entry["field_key"] == "min_margin":
            entry["value"] = 0.99

    res = verify_selective_disclosure_proof(tampered, commitment.operator_public_key_pem)
    assert res.verified is False
    assert res.merkle_paths_valid is False
    assert res.verified_claims == {}
    assert any("leaf_hash_mismatch:min_margin" in r for r in res.reasons)
    assert res.physical_execution_authorized is False


def test_tampered_salt_fails_closed() -> None:
    commitment = _sample_commitment()
    proof = create_selective_disclosure_proof(commitment, ("min_margin", "fail_open_count"))
    tampered = copy.deepcopy(proof.to_dict())
    tampered["revealed_claims"][0]["salt_hex"] = "a" * 64

    res = verify_selective_disclosure_proof(tampered, commitment.operator_public_key_pem)
    assert res.verified is False
    assert res.merkle_paths_valid is False
    assert res.verified_claims == {}
    assert res.physical_execution_authorized is False


def test_corrupted_merkle_sibling_and_recomputed_leaf_fails_closed() -> None:
    commitment = _sample_commitment()
    proof = create_selective_disclosure_proof(commitment, ("min_margin",))
    tampered = copy.deepcopy(proof.to_dict())
    tampered["revealed_claims"][0]["audit_path"][0]["sibling_sha256"] = "0" * 64

    res = verify_selective_disclosure_proof(tampered, commitment.operator_public_key_pem)
    assert res.verified is False
    assert res.merkle_paths_valid is False
    assert any("merkle_root_mismatch:min_margin" in r for r in res.reasons)
    assert res.verified_claims == {}
    assert res.physical_execution_authorized is False

    # Even if attacker recomputes leaf_sha256 for a forged value, Merkle root must still fail
    forged = copy.deepcopy(proof.to_dict())
    forged_entry = forged["revealed_claims"][0]
    forged_entry["value"] = 999.0
    forged_entry["leaf_sha256"] = compute_salted_leaf_hash(
        forged_entry["field_key"], forged_entry["value"], forged_entry["salt_hex"]
    )
    res_forged = verify_selective_disclosure_proof(forged, commitment.operator_public_key_pem)
    assert res_forged.verified is False
    assert res_forged.merkle_paths_valid is False
    assert any("merkle_root_mismatch:min_margin" in r for r in res_forged.reasons)
    assert res_forged.physical_execution_authorized is False


def test_missing_required_key_fails_closed() -> None:
    commitment = _sample_commitment()
    proof = create_selective_disclosure_proof(commitment, ("min_margin",))
    res = verify_selective_disclosure_proof(
        proof,
        commitment.operator_public_key_pem,
        required_keys=("min_margin", "fail_open_count"),
    )
    assert res.verified is False
    assert res.required_keys_present is False
    assert any("missing_required_keys:fail_open_count" in r for r in res.reasons)
    assert res.verified_claims == {}
    assert res.physical_execution_authorized is False


def test_predicate_failure_fails_closed() -> None:
    commitment = _sample_commitment()
    proof = create_selective_disclosure_proof(commitment, ("min_margin", "fail_open_count"))

    # Margin below threshold predicate
    res = verify_selective_disclosure_proof(
        proof,
        commitment.operator_public_key_pem,
        expected_predicates={"min_margin": lambda v: v >= 0.50},
    )
    assert res.verified is False
    assert res.predicates_satisfied is False
    assert any("predicate_failed:min_margin" in r for r in res.reasons)
    assert res.verified_claims == {}
    assert res.physical_execution_authorized is False

    # Bool vs int strict equality check (fail_open_count=0 must NOT match False)
    res_bool = verify_selective_disclosure_proof(
        proof,
        commitment.operator_public_key_pem,
        expected_predicates={"fail_open_count": False},
    )
    assert res_bool.verified is False
    assert res_bool.predicates_satisfied is False
    assert res_bool.physical_execution_authorized is False


def test_rogue_ed25519_key_and_metadata_tamper_fail_closed() -> None:
    commitment = _sample_commitment()
    proof = create_selective_disclosure_proof(commitment, ("min_margin", "fail_open_count"))

    # Untrusted / rogue public key
    _, rogue_pub_pem = generate_ed25519_keypair_pem(seed="rogue-key-seed")
    res_rogue = verify_selective_disclosure_proof(proof, rogue_pub_pem)
    assert res_rogue.verified is False
    assert res_rogue.signature_valid is False
    assert any("ed25519_signature_invalid_or_untrusted_key" in r for r in res_rogue.reasons)
    assert res_rogue.verified_claims == {}
    assert res_rogue.physical_execution_authorized is False

    # Tampered commitment metadata invalidates Ed25519 signature
    tampered_meta = copy.deepcopy(proof.to_dict())
    tampered_meta["metadata"]["auditor"] = "forged-auditor"
    res_meta = verify_selective_disclosure_proof(tampered_meta, commitment.operator_public_key_pem)
    assert res_meta.verified is False
    assert res_meta.signature_valid is False
    assert res_meta.physical_execution_authorized is False

    # Tampered claim-boundary flag fails closed
    tampered_boundary = copy.deepcopy(proof.to_dict())
    tampered_boundary["physical_execution_authorized"] = True
    res_boundary = verify_selective_disclosure_proof(tampered_boundary, commitment.operator_public_key_pem)
    assert res_boundary.verified is False
    assert res_boundary.physical_execution_authorized is False


def test_single_leaf_commitment_and_input_validation() -> None:
    single = create_selective_disclosure_commitment(
        claims={"fail_open_count": 0},
        key_seed="single-leaf-seed",
        salt_master_key="single-leaf-salt",
    )
    proof = create_selective_disclosure_proof(single, ("fail_open_count",))
    assert proof.revealed_claims[0].audit_path == ()
    res = verify_selective_disclosure_proof(
        proof,
        single.operator_public_key_pem,
        required_keys=("fail_open_count",),
        expected_predicates={"fail_open_count": 0},
    )
    assert res.verified is True
    assert res.physical_execution_authorized is False

    with pytest.raises(ValueError):
        create_selective_disclosure_commitment(claims={})
    with pytest.raises(ValueError):
        create_selective_disclosure_proof(single, ())
    with pytest.raises(KeyError):
        create_selective_disclosure_proof(single, ("nonexistent_key",))


def test_run_selective_disclosure_audit_demo_deterministic_and_passing() -> None:
    report1 = run_selective_disclosure_audit_demo()
    report2 = run_selective_disclosure_audit_demo()

    assert report1["schema"] == SELECTIVE_DISCLOSURE_DEMO_SCHEMA
    assert report1["all_checks_passed"] is True
    assert report1["zero_proprietary_leakage"] is True
    assert report1["leaked_substrings"] == []
    assert report1["proof_verified"] is True
    assert report1["tamper_rejection_passed"] is True
    assert report1["fail_open_count"] == 0
    assert report1["physical_execution_authorized"] is False
    assert report1["redacted_field_count"] == 4
    assert report1["revealed_field_count"] == 9
    assert report1["total_committed_fields"] == 13
    assert len(report1["merkle_root_sha256"]) == 64
    assert len(report1["report_sha256"]) == 64

    # 100% deterministic across repeated invocations
    assert report1["report_sha256"] == report2["report_sha256"]
    assert report1["merkle_root_sha256"] == report2["merkle_root_sha256"]
    assert report1["proof_sha256"] == report2["proof_sha256"]
