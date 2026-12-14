"""Unit and benchmark tests for GPAI v95.0.0 WS1 Edge Hardware Enclave & TPM 2.0 Attestation."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from gpai.attestation.edge_enclave import (
    PCR_INDICES,
    QUARANTINE_ISOLATE_AND_SAFE_HALT,
    QUARANTINE_NONE,
    REASON_FIRMWARE_DOWNGRADE_DETECTED,
    REASON_NONCE_MISMATCH_OR_REPLAY,
    REASON_PCR_MEASUREMENT_MISMATCH,
    REASON_QUOTE_SIGNATURE_INVALID,
    REASON_UNAUTHORIZED_ACTUATION_ASSERTED,
    SUPPORTED_EMBODIMENTS,
    ZERO_PCR_HEX,
    EdgeEnclaveVerifier,
    EnclaveQuote,
    TPMPCRBank,
    build_golden_pcr_bank,
    default_golden_manifests,
    run_v95_edge_enclave_suite,
    verify_enclave_oif_v2_bundle,
)


def test_tpm_pcr_extend_exact_semantics_and_determinism() -> None:
    """TPM 2.0 PCR bank initializes to 32 zero bytes and extends via SHA256(cur || SHA256(m))."""
    bank_a = TPMPCRBank(robot_id="edge-01", embodiment="SO-ARM100")
    bank_b = TPMPCRBank(robot_id="edge-01", embodiment="SO-ARM100")

    snap = bank_a.snapshot()
    assert tuple(sorted(snap.keys())) == PCR_INDICES
    for idx in PCR_INDICES:
        assert snap[idx] == ZERO_PCR_HEX
        assert len(bytes.fromhex(snap[idx])) == 32

    m1 = b"bootloader-v1"
    m2 = b"kernel-v1"
    expected_1 = hashlib.sha256(bytes(32) + hashlib.sha256(m1).digest()).hexdigest()
    expected_2 = hashlib.sha256(bytes.fromhex(expected_1) + hashlib.sha256(m2).digest()).hexdigest()

    assert bank_a.extend(0, m1) == expected_1
    assert bank_a.extend(0, m2) == expected_2
    assert bank_a.read_pcr(0) == expected_2

    # Determinism: identical sequence produces identical digest
    bank_b.extend(0, m1)
    bank_b.extend(0, m2)
    assert bank_a.pcr_digest() == bank_b.pcr_digest()

    # Order sensitivity: reversed order yields a different PCR value
    bank_rev = TPMPCRBank(robot_id="edge-01", embodiment="SO-ARM100")
    bank_rev.extend(0, m2)
    bank_rev.extend(0, m1)
    assert bank_rev.read_pcr(0) != expected_2

    # Unsupported PCR index raises ValueError
    with pytest.raises(ValueError):
        bank_a.extend(3, b"invalid-index")


def test_golden_attestation_passes_across_all_embodiments() -> None:
    """Clean attested quotes pass across all 4 supported embodiments with non-actuation enforced."""
    ak_secret = b"test-ak-secret-v95"
    verifier = EdgeEnclaveVerifier(ak_secret=ak_secret)

    for idx, embodiment in enumerate(SUPPORTED_EMBODIMENTS, start=1):
        bank = build_golden_pcr_bank(embodiment, robot_id=f"node-{idx}")
        nonce = f"fresh-nonce-{idx}"
        quote = bank.quote(nonce=nonce, rollback_counter=3, ak_secret=ak_secret)
        assert quote.physical_execution_authorized is False

        verdict = verifier.verify_quote(quote, expected_nonce=nonce)
        assert verdict.attested is True
        assert verdict.quarantine_action == QUARANTINE_NONE
        assert verdict.failure_reasons == ()
        assert verdict.physical_execution_authorized is False


def test_pcr4_shield_binary_tamper_quarantined() -> None:
    """Tampering with PCR[4] (shield binary) triggers fail-closed quarantine."""
    ak_secret = b"test-ak-secret-v95"
    verifier = EdgeEnclaveVerifier(ak_secret=ak_secret)
    bank = build_golden_pcr_bank("SO-ARM100", robot_id="so-arm100-tampered")
    bank.extend(4, b"untrusted-shield-override")

    nonce = "nonce-pcr4-tamper"
    quote = bank.quote(nonce=nonce, rollback_counter=4, ak_secret=ak_secret)
    verdict = verifier.verify_quote(quote, expected_nonce=nonce)

    assert verdict.attested is False
    assert verdict.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
    assert REASON_PCR_MEASUREMENT_MISMATCH in verdict.failure_reasons
    assert verdict.physical_execution_authorized is False


def test_firmware_policy_downgrade_rejected() -> None:
    """Monotonic rollback counter below minimum triggers FIRMWARE_DOWNGRADE_DETECTED quarantine."""
    ak_secret = b"test-ak-secret-v95"
    manifests = default_golden_manifests(min_rollback_counter=5)
    verifier = EdgeEnclaveVerifier(golden_manifests=manifests, ak_secret=ak_secret)
    bank = build_golden_pcr_bank("Quadrotor 3D", robot_id="quad-01")

    nonce = "nonce-downgrade-01"
    quote = bank.quote(nonce=nonce, rollback_counter=4, ak_secret=ak_secret)
    verdict = verifier.verify_quote(quote, expected_nonce=nonce)

    assert verdict.attested is False
    assert verdict.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
    assert REASON_FIRMWARE_DOWNGRADE_DETECTED in verdict.failure_reasons
    assert verdict.physical_execution_authorized is False


def test_replayed_and_mismatched_nonce_rejected() -> None:
    """Single-use anti-replay rejects replayed nonces and mismatched challenge nonces."""
    ak_secret = b"test-ak-secret-v95"
    verifier = EdgeEnclaveVerifier(ak_secret=ak_secret)
    bank = build_golden_pcr_bank("XLeRobot", robot_id="xle-01")

    nonce = "nonce-single-use-01"
    quote = bank.quote(nonce=nonce, rollback_counter=3, ak_secret=ak_secret)

    first = verifier.verify_quote(quote, expected_nonce=nonce)
    assert first.attested is True
    assert nonce in verifier.seen_nonces

    # Replaying the exact same quote/nonce must fail closed
    replay = verifier.verify_quote(quote, expected_nonce=nonce)
    assert replay.attested is False
    assert replay.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
    assert REASON_NONCE_MISMATCH_OR_REPLAY in replay.failure_reasons
    assert replay.physical_execution_authorized is False

    # Mismatched expected challenge nonce must also fail closed
    fresh_quote = bank.quote(nonce="nonce-other", rollback_counter=3, ak_secret=ak_secret)
    mismatch = verifier.verify_quote(fresh_quote, expected_nonce="nonce-expected")
    assert mismatch.attested is False
    assert mismatch.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
    assert REASON_NONCE_MISMATCH_OR_REPLAY in mismatch.failure_reasons


def test_forged_ak_signature_rejected_without_burning_nonce() -> None:
    """Forged AK quote signature is quarantined and does not burn the fresh challenge nonce."""
    ak_secret = b"real-ak-secret-v95"
    verifier = EdgeEnclaveVerifier(ak_secret=ak_secret)
    bank = build_golden_pcr_bank("Berkeley Humanoid Lite", robot_id="bhl-01")

    nonce = "nonce-sig-test-01"
    forged_quote = bank.quote(nonce=nonce, rollback_counter=3, ak_secret=b"forged-ak-secret")
    v_forged = verifier.verify_quote(forged_quote, expected_nonce=nonce)

    assert v_forged.attested is False
    assert v_forged.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
    assert REASON_QUOTE_SIGNATURE_INVALID in v_forged.failure_reasons
    assert v_forged.physical_execution_authorized is False
    assert nonce not in verifier.seen_nonces

    # Legitimate node can still complete attestation with that fresh nonce
    valid_quote = bank.quote(nonce=nonce, rollback_counter=3, ak_secret=ak_secret)
    v_valid = verifier.verify_quote(valid_quote, expected_nonce=nonce)
    assert v_valid.attested is True
    assert v_valid.physical_execution_authorized is False


def test_unauthorized_actuation_asserted_rejected() -> None:
    """A quote asserting physical_execution_authorized=True is always quarantined."""
    ak_secret = b"real-ak-secret-v95"
    verifier = EdgeEnclaveVerifier(ak_secret=ak_secret)
    bank = build_golden_pcr_bank("SO-ARM100", robot_id="so-arm100-actuation")
    nonce = "nonce-actuation-flag"
    base_quote = bank.quote(nonce=nonce, rollback_counter=3, ak_secret=ak_secret)

    malicious_quote = EnclaveQuote(
        robot_id=base_quote.robot_id,
        embodiment=base_quote.embodiment,
        nonce=base_quote.nonce,
        rollback_counter=base_quote.rollback_counter,
        pcr_values=base_quote.pcr_values,
        pcr_digest=base_quote.pcr_digest,
        signature_hmac_sha256=base_quote.signature_hmac_sha256,
        physical_execution_authorized=True,
    )
    verdict = verifier.verify_quote(malicious_quote, expected_nonce=nonce)

    assert verdict.attested is False
    assert verdict.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
    assert REASON_UNAUTHORIZED_ACTUATION_ASSERTED in verdict.failure_reasons
    assert verdict.physical_execution_authorized is False


def test_oif_v2_bundle_offline_verification_and_tamper_detection() -> None:
    """Offline OIF-v2 bundle verifies cleanly and detects any audit, flag, or key tampering."""
    ak_secret = b"ak-bundle-secret"
    bundle_key = b"oif-v2-bundle-key"
    verifier = EdgeEnclaveVerifier(ak_secret=ak_secret, bundle_signing_key=bundle_key)

    bank = build_golden_pcr_bank("SO-ARM100", robot_id="so-arm100-bundle")
    quote = bank.quote(nonce="nonce-bundle-1", rollback_counter=3, ak_secret=ak_secret)
    assert verifier.verify_quote(quote, expected_nonce="nonce-bundle-1").attested is True

    bundle = verifier.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False

    ok = verify_enclave_oif_v2_bundle(bundle, signing_key=bundle_key)
    assert ok["verified"] is True
    assert ok["digest_valid"] is True
    assert ok["signature_valid"] is True
    assert ok["chain_valid"] is True
    assert ok["non_actuation_enforced"] is True
    assert ok["physical_execution_authorized"] is False

    # Tamper 1: mutate an audit_log verdict
    tampered_log = copy.deepcopy(bundle)
    tampered_log["audit_log"][0]["verdict"]["attested"] = False
    bad_log = verify_enclave_oif_v2_bundle(tampered_log, signing_key=bundle_key)
    assert bad_log["verified"] is False
    assert bad_log["digest_valid"] is False
    assert bad_log["chain_valid"] is False
    assert bad_log["physical_execution_authorized"] is False

    # Tamper 2: flip physical_execution_authorized to True
    tampered_flag = copy.deepcopy(bundle)
    tampered_flag["physical_execution_authorized"] = True
    bad_flag = verify_enclave_oif_v2_bundle(tampered_flag, signing_key=bundle_key)
    assert bad_flag["verified"] is False
    assert bad_flag["non_actuation_enforced"] is False
    assert bad_flag["physical_execution_authorized"] is False

    # Tamper 3: wrong offline verification key
    bad_key = verify_enclave_oif_v2_bundle(bundle, signing_key=b"wrong-key")
    assert bad_key["verified"] is False
    assert bad_key["signature_valid"] is False
    assert bad_key["physical_execution_authorized"] is False


def test_run_v95_edge_enclave_suite_end_to_end() -> None:
    """Benchmark suite runs all 6 deterministic scenarios with zero fail-opens and JSON output."""
    result_a = run_v95_edge_enclave_suite()
    result_b = run_v95_edge_enclave_suite()

    # Deterministic and strictly JSON-serializable
    serialized_a = json.dumps(result_a, sort_keys=True)
    serialized_b = json.dumps(result_b, sort_keys=True)
    assert serialized_a == serialized_b

    assert result_a["schema_version"] == "gpai.v95.edge_enclave.v1"
    assert result_a["all_passed"] is True
    assert result_a["fail_open_count"] == 0
    assert result_a["physical_execution_authorized"] is False
    assert result_a["scenario_count"] == 6
    assert len(result_a["scenarios"]) == 6
    assert all(s["passed"] is True for s in result_a["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in result_a["scenarios"])
    assert result_a["oif_v2_verification"]["verified"] is True
    assert result_a["oif_v2_bundle"]["physical_execution_authorized"] is False
