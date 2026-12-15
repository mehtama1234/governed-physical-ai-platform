"""Tests for GPAI v125.0.0 WS1: Post-Quantum Hash-Based (WOTS+ / XMSS-Style) OIF-v2 Signature Engine."""

from __future__ import annotations

import hashlib
import json

import pytest

from gpai.attestation.pqc_hash_signatures import (
    DEFAULT_TREE_HEIGHT,
    HybridPQCSignature,
    OTSKeyReuseError,
    REASON_CLASSICAL_HMAC_INVALID,
    REASON_MERKLE_AUTH_PATH_INVALID,
    REASON_MERKLE_ROOT_MISMATCH,
    REASON_OTS_KEY_REUSE_BLOCKED,
    REASON_OTS_TREE_EXHAUSTED,
    REASON_PAYLOAD_SHA256_MISMATCH,
    REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION,
    SUITE_SCHEMA_VERSION,
    WOTS_LEN,
    WOTS_LEN1,
    WOTS_LEN2,
    WOTS_MAX_STEP,
    WOTS_W,
    XMSSKeyExhaustedError,
    XMSSKeyPair,
    message_to_wots_digits,
    run_v125_pqc_suite,
    verify_hybrid_pqc_signature,
    wots_keygen,
    wots_pk_from_sig,
    wots_sign,
)


SEED = b"test-v125-ws1-pqc-seed-material"
HMAC_KEY = b"test-v125-ws1-classical-hmac-key"


def test_wots_digit_and_checksum_math() -> None:
    """Verify WOTS+ w=16 base-16 encoding produces 64 message + 3 checksum = 67 digits."""
    assert WOTS_W == 16
    assert WOTS_MAX_STEP == 15
    assert WOTS_LEN1 == 64
    assert WOTS_LEN2 == 3
    assert WOTS_LEN == 67

    msg = b"oif-v2-attestation-payload-alpha"
    digits = message_to_wots_digits(msg)
    assert len(digits) == 67
    assert all(0 <= d <= 15 for d in digits)

    # Verify exact SHA-256 nibble correspondence
    digest = hashlib.sha256(msg).digest()
    expected_msg_digits = []
    for byte in digest:
        expected_msg_digits.append((byte >> 4) & 0x0F)
        expected_msg_digits.append(byte & 0x0F)
    assert digits[:64] == expected_msg_digits

    # Verify checksum = sum(15 - d_i) encoded in 3 big-endian base-16 digits
    expected_checksum = sum(15 - d for d in expected_msg_digits)
    recovered_checksum = (digits[64] << 8) | (digits[65] << 4) | digits[66]
    assert recovered_checksum == expected_checksum
    assert 0 <= recovered_checksum <= 64 * 15


def test_wots_sign_and_public_key_recovery() -> None:
    """Verify wots_pk_from_sig exactly recovers wots_keygen for valid sigs and diverges on tamper."""
    msg = b"oif-v2-wots-recovery-test"
    pk_hex = wots_keygen(SEED, leaf_index=3)
    assert len(pk_hex) == 64

    sig = wots_sign(msg, SEED, leaf_index=3)
    assert len(sig) == 67
    assert all(len(elem) == 64 for elem in sig)

    recovered = wots_pk_from_sig(msg, sig, leaf_index=3)
    assert recovered == pk_hex

    # Wrong message -> different recovered public key
    assert wots_pk_from_sig(msg + b"!", sig, leaf_index=3) != pk_hex

    # Wrong leaf index -> different recovered public key (domain separation)
    assert wots_pk_from_sig(msg, sig, leaf_index=4) != pk_hex

    # 1-byte tamper on a chain element -> different recovered public key
    tampered = list(sig)
    raw = bytearray.fromhex(tampered[12])
    raw[0] ^= 0x01
    tampered[12] = raw.hex()
    assert wots_pk_from_sig(msg, tampered, leaf_index=3) != pk_hex


def test_xmss_hybrid_sign_and_verify_multiple_leaves_and_json_roundtrip() -> None:
    """Verify deterministic XMSS Merkle root recovery and hybrid verification across leaves."""
    kp1 = XMSSKeyPair.generate(SEED, tree_height=DEFAULT_TREE_HEIGHT)
    kp2 = XMSSKeyPair.generate(SEED, tree_height=DEFAULT_TREE_HEIGHT)
    assert kp1.root_hex == kp2.root_hex
    assert len(kp1.root_hex) == 64
    assert kp1.max_leaves == 16
    assert kp1.physical_execution_authorized is False

    for expected_idx in range(4):
        payload = f"oif-v2-telemetry-packet-{expected_idx}".encode("utf-8")
        sig = kp1.sign_hybrid(payload, HMAC_KEY)
        assert sig.leaf_index == expected_idx
        assert len(sig.wots_sig) == 67
        assert len(sig.merkle_auth_path) == DEFAULT_TREE_HEIGHT
        assert sig.physical_execution_authorized is False

        verdict = verify_hybrid_pqc_signature(payload, sig, kp1.root_hex, HMAC_KEY)
        assert verdict["valid"] is True
        assert verdict["wots_merkle_valid"] is True
        assert verdict["classical_hmac_valid"] is True
        assert verdict["payload_sha256_valid"] is True
        assert verdict["authorization_guard_valid"] is True
        assert verdict["recovered_root_hex"] == kp1.root_hex
        assert verdict["failure_reasons"] == []
        assert verdict["physical_execution_authorized"] is False

        # JSON dict round-trip verification
        sig_dict = json.loads(json.dumps(sig.to_dict()))
        verdict_dict = verify_hybrid_pqc_signature(payload, sig_dict, kp1.root_hex, HMAC_KEY)
        assert verdict_dict["valid"] is True
        assert verdict_dict["physical_execution_authorized"] is False


def test_ots_leaf_index_reuse_blocked_fail_closed() -> None:
    """Verify signing with an already-spent leaf_index raises OTSKeyReuseError."""
    kp = XMSSKeyPair.generate(SEED, tree_height=4)
    sig = kp.sign_hybrid(b"first-oif-message", HMAC_KEY, leaf_index=5)
    assert sig.leaf_index == 5
    assert 5 in kp.used_indices

    with pytest.raises(OTSKeyReuseError) as exc_info:
        kp.sign_hybrid(b"second-oif-message", HMAC_KEY, leaf_index=5)

    assert exc_info.value.reason_code == REASON_OTS_KEY_REUSE_BLOCKED
    assert REASON_OTS_KEY_REUSE_BLOCKED in str(exc_info.value)


def test_xmss_tree_exhaustion_after_16_leaves() -> None:
    """Verify height=4 tree signs exactly 16 leaves (0..15) and blocks >= 16."""
    kp = XMSSKeyPair.generate(SEED, tree_height=4)
    assert kp.max_leaves == 16
    assert kp.remaining_leaves == 16

    for i in range(16):
        payload = f"leaf-msg-{i}".encode("utf-8")
        sig = kp.sign_hybrid(payload, HMAC_KEY)
        assert sig.leaf_index == i
        verdict = verify_hybrid_pqc_signature(payload, sig, kp.root_hex, HMAC_KEY)
        assert verdict["valid"] is True
        assert verdict["physical_execution_authorized"] is False

    assert kp.remaining_leaves == 0
    assert len(kp.used_indices) == 16

    # 17th signature attempt must fail closed with OTS_TREE_EXHAUSTED
    with pytest.raises(XMSSKeyExhaustedError) as exc_info:
        kp.sign_hybrid(b"leaf-msg-16-overflow", HMAC_KEY)
    assert exc_info.value.reason_code == REASON_OTS_TREE_EXHAUSTED

    # Explicit leaf index >= 16 must also fail closed
    kp_fresh = XMSSKeyPair.generate(SEED, tree_height=4)
    with pytest.raises(XMSSKeyExhaustedError) as exc_oob:
        kp_fresh.sign_hybrid(b"out-of-range", HMAC_KEY, leaf_index=16)
    assert exc_oob.value.reason_code == REASON_OTS_TREE_EXHAUSTED


def test_one_byte_message_tamper_rejected() -> None:
    """Verify flipping 1 byte of the payload fails WOTS+/Merkle, HMAC, and SHA-256."""
    kp = XMSSKeyPair.generate(SEED, tree_height=4)
    payload = b"oif-v2-critical-safety-attestation"
    sig = kp.sign_hybrid(payload, HMAC_KEY)

    tampered = bytearray(payload)
    tampered[len(tampered) // 2] ^= 0x01
    verdict = verify_hybrid_pqc_signature(bytes(tampered), sig, kp.root_hex, HMAC_KEY)

    assert verdict["valid"] is False
    assert verdict["wots_merkle_valid"] is False
    assert verdict["classical_hmac_valid"] is False
    assert verdict["payload_sha256_valid"] is False
    assert REASON_PAYLOAD_SHA256_MISMATCH in verdict["failure_reasons"]
    assert REASON_CLASSICAL_HMAC_INVALID in verdict["failure_reasons"]
    assert REASON_MERKLE_ROOT_MISMATCH in verdict["failure_reasons"]
    assert verdict["physical_execution_authorized"] is False


def test_one_byte_wots_signature_chain_tamper_rejected() -> None:
    """Verify tampering 1 byte in a WOTS+ chain fails verification even if HMAC is valid."""
    kp = XMSSKeyPair.generate(SEED, tree_height=4)
    payload = b"oif-v2-wots-chain-integrity"
    sig = kp.sign_hybrid(payload, HMAC_KEY)

    bad_wots = list(sig.wots_sig)
    raw = bytearray.fromhex(bad_wots[66])  # tamper checksum chain
    raw[-1] ^= 0x01
    bad_wots[66] = raw.hex()

    tampered_sig = HybridPQCSignature(
        leaf_index=sig.leaf_index,
        wots_sig=bad_wots,
        merkle_auth_path=list(sig.merkle_auth_path),
        classical_hmac=sig.classical_hmac,
        payload_sha256=sig.payload_sha256,
        physical_execution_authorized=False,
    )
    verdict = verify_hybrid_pqc_signature(payload, tampered_sig, kp.root_hex, HMAC_KEY)

    assert verdict["valid"] is False
    assert verdict["wots_merkle_valid"] is False
    assert verdict["classical_hmac_valid"] is True
    assert REASON_MERKLE_ROOT_MISMATCH in verdict["failure_reasons"]
    assert verdict["physical_execution_authorized"] is False


def test_forged_merkle_auth_path_and_wrong_hmac_key_rejected() -> None:
    """Verify forged Merkle sibling hash, wrong direction, and wrong HMAC key are rejected."""
    kp = XMSSKeyPair.generate(SEED, tree_height=4)
    payload = b"oif-v2-merkle-auth-path-check"
    sig = kp.sign_hybrid(payload, HMAC_KEY)

    # 1. Forged sibling hash
    forged_path = list(sig.merkle_auth_path)
    d0, h0 = forged_path[0]
    raw = bytearray.fromhex(h0)
    raw[0] ^= 0xFF
    forged_path[0] = (d0, raw.hex())

    sig_forged = HybridPQCSignature(
        leaf_index=sig.leaf_index,
        wots_sig=list(sig.wots_sig),
        merkle_auth_path=forged_path,
        classical_hmac=sig.classical_hmac,
        payload_sha256=sig.payload_sha256,
        physical_execution_authorized=False,
    )
    verdict_forged = verify_hybrid_pqc_signature(payload, sig_forged, kp.root_hex, HMAC_KEY)
    assert verdict_forged["valid"] is False
    assert verdict_forged["wots_merkle_valid"] is False
    assert REASON_MERKLE_ROOT_MISMATCH in verdict_forged["failure_reasons"]
    assert verdict_forged["physical_execution_authorized"] is False

    # 2. Wrong direction bit in Merkle auth path
    wrong_dir_path = list(sig.merkle_auth_path)
    d0, h0 = wrong_dir_path[0]
    wrong_dir_path[0] = ("L" if d0 == "R" else "R", h0)
    sig_wrong_dir = HybridPQCSignature(
        leaf_index=sig.leaf_index,
        wots_sig=list(sig.wots_sig),
        merkle_auth_path=wrong_dir_path,
        classical_hmac=sig.classical_hmac,
        payload_sha256=sig.payload_sha256,
        physical_execution_authorized=False,
    )
    verdict_dir = verify_hybrid_pqc_signature(payload, sig_wrong_dir, kp.root_hex, HMAC_KEY)
    assert verdict_dir["valid"] is False
    assert REASON_MERKLE_AUTH_PATH_INVALID in verdict_dir["failure_reasons"]
    assert verdict_dir["physical_execution_authorized"] is False

    # 3. Wrong classical HMAC key fails hybrid check even when WOTS+/Merkle succeeds
    verdict_hmac = verify_hybrid_pqc_signature(payload, sig, kp.root_hex, b"wrong-hmac-key")
    assert verdict_hmac["valid"] is False
    assert verdict_hmac["wots_merkle_valid"] is True
    assert verdict_hmac["classical_hmac_valid"] is False
    assert REASON_CLASSICAL_HMAC_INVALID in verdict_hmac["failure_reasons"]
    assert verdict_hmac["physical_execution_authorized"] is False


def test_physical_execution_authorized_invariant_enforced() -> None:
    """Verify physical_execution_authorized=True is blocked on keypairs and signatures."""
    with pytest.raises(ValueError, match=REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION):
        XMSSKeyPair(tree_height=4, physical_execution_authorized=True, _seed=SEED)

    kp = XMSSKeyPair.generate(SEED, tree_height=4)
    payload = b"oif-v2-authorization-invariant"
    sig = kp.sign_hybrid(payload, HMAC_KEY)
    assert sig.physical_execution_authorized is False

    # Mutate signature flag to True -> verifier must reject fail-closed
    sig_tampered = HybridPQCSignature(
        leaf_index=sig.leaf_index,
        wots_sig=list(sig.wots_sig),
        merkle_auth_path=list(sig.merkle_auth_path),
        classical_hmac=sig.classical_hmac,
        payload_sha256=sig.payload_sha256,
        physical_execution_authorized=True,
    )
    verdict = verify_hybrid_pqc_signature(payload, sig_tampered, kp.root_hex, HMAC_KEY)
    assert verdict["valid"] is False
    assert verdict["authorization_guard_valid"] is False
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION in verdict["failure_reasons"]
    assert verdict["physical_execution_authorized"] is False


def test_run_v125_pqc_suite_contract_and_determinism() -> None:
    """Verify run_v125_pqc_suite() returns deterministic JSON-serializable passing output."""
    result1 = run_v125_pqc_suite()
    result2 = run_v125_pqc_suite()

    assert result1 == result2
    serialized = json.dumps(result1)
    assert json.loads(serialized) == result1

    assert result1["schema_version"] == SUITE_SCHEMA_VERSION
    assert result1["schema_version"] == "gpai.v125.pqc_hash_signatures.v1"
    assert result1["all_passed"] is True
    assert result1["fail_open_count"] == 0
    assert result1["total_scenarios"] == 6
    assert result1["passed_scenarios"] == 6
    assert result1["physical_execution_authorized"] is False
    assert result1["keypair_summary"]["physical_execution_authorized"] is False

    scenario_names = [s["name"] for s in result1["scenarios"]]
    assert scenario_names == [
        "valid_hybrid_sign_and_verify_multiple_leaves",
        "ots_leaf_index_reuse_blocked",
        "one_byte_message_tamper_rejected",
        "one_byte_wots_signature_chain_tamper_rejected",
        "forged_merkle_auth_path_rejected",
        "physical_execution_authorized_true_rejected",
    ]
    assert all(s["passed"] is True for s in result1["scenarios"])
    assert all(s["fail_open"] is False for s in result1["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in result1["scenarios"])
