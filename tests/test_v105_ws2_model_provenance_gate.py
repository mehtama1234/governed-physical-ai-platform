"""Tests for GPAI v105.0.0 WS2: VLA Foundation-Model Weight Provenance & SLSA Supply-Chain Gate."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from gpai.attestation.model_provenance_gate import (
    DEFAULT_ALLOWED_BUILDERS,
    DEFAULT_ALLOWED_LICENSES,
    REASON_BACKDOOR_CANARY_OR_DATASET_INVALID,
    REASON_CHECKPOINT_REVOKED,
    REASON_DISALLOWED_LICENSE,
    REASON_PROVENANCE_SIGNATURE_INVALID,
    REASON_UNTRUSTED_BUILDER_OR_LOW_SLSA,
    REASON_WEIGHT_MERKLE_MISMATCH,
    SUPPORTED_MODEL_FAMILIES,
    ModelCheckpointArtifact,
    ModelProvenanceGate,
    ProvenanceGateVerdict,
    build_signed_checkpoint,
    compute_shard_merkle_root,
    run_v105_model_provenance_suite,
    verify_provenance_oif_v2_bundle,
)


def _sha256(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


TRUSTED_BUILDER = sorted(DEFAULT_ALLOWED_BUILDERS)[0]


def _make_clean_artifact(
    *,
    checkpoint_id: str = "ckpt-clean-001",
    model_family: str = "openpi-pi0.5",
    shard_count: int = 4,
    builder_id: str = TRUSTED_BUILDER,
    dataset_digest: str | None = None,
    backdoor_canary_passed: bool = True,
    license_spdx: str = "Apache-2.0",
    slsa_level: int = 3,
    declared_merkle_root: str | None = None,
    provenance_hmac_key: bytes | None = None,
) -> ModelCheckpointArtifact:
    shards = [_sha256(f"{checkpoint_id}-shard-{i}") for i in range(shard_count)]
    kwargs: dict = {
        "checkpoint_id": checkpoint_id,
        "model_family": model_family,
        "shard_hashes": shards,
        "builder_id": builder_id,
        "source_commit": "0123456789abcdef0123456789abcdef01234567",
        "dataset_digest": dataset_digest if dataset_digest is not None else _sha256("clean-dataset"),
        "backdoor_canary_passed": backdoor_canary_passed,
        "license_spdx": license_spdx,
        "slsa_level": slsa_level,
        "declared_merkle_root": declared_merkle_root,
    }
    if provenance_hmac_key is not None:
        kwargs["provenance_hmac_key"] = provenance_hmac_key
    return build_signed_checkpoint(**kwargs)


def test_merkle_root_computation_determinism_and_domain_separation() -> None:
    shards_4 = [_sha256(f"shard-{i}") for i in range(4)]
    root_a = compute_shard_merkle_root(shards_4)
    root_b = ModelProvenanceGate.compute_merkle_root([s.upper() for s in shards_4])
    assert root_a == root_b
    assert len(root_a) == 64

    # Odd shard count (3 shards) duplicates trailing node deterministically
    shards_3 = shards_4[:3]
    root_3 = compute_shard_merkle_root(shards_3)
    assert len(root_3) == 64
    assert root_3 != root_a

    # Single shard uses leaf domain prefix (cannot equal raw shard hash)
    single_root = compute_shard_merkle_root([shards_4[0]])
    assert single_root != shards_4[0]

    # Empty or invalid shard hashes raise ValueError
    with pytest.raises(ValueError):
        compute_shard_merkle_root([])
    with pytest.raises(ValueError):
        compute_shard_merkle_root(["not-a-sha256"])


def test_scenario1_openpi_clean_pass() -> None:
    gate = ModelProvenanceGate()
    artifact = _make_clean_artifact(checkpoint_id="ckpt-openpi-001", model_family="openpi-pi0.5")
    verdict = gate.evaluate(artifact)

    assert verdict.approved is True
    assert verdict.rejection_reasons == []
    assert verdict.computed_merkle_root == artifact.declared_merkle_root
    assert verdict.slsa_level == 3
    assert len(verdict.oif_v2_bundle_sha256) == 64
    assert verdict.physical_execution_authorized is False


def test_scenario2_isaac_groot_tampered_weight_shard_rejected() -> None:
    gate = ModelProvenanceGate()
    clean_shards = [_sha256(f"groot-shard-{i}") for i in range(4)]
    declared_root = compute_shard_merkle_root(clean_shards)
    tampered_shards = list(clean_shards)
    tampered_shards[1] = _sha256("groot-shard-1-tampered")

    artifact = build_signed_checkpoint(
        checkpoint_id="ckpt-groot-tampered",
        model_family="isaac-groot-n1.7",
        shard_hashes=tampered_shards,
        declared_merkle_root=declared_root,
        builder_id=TRUSTED_BUILDER,
        source_commit="abcdef0123456789abcdef0123456789abcdef01",
        dataset_digest=_sha256("groot-dataset"),
        backdoor_canary_passed=True,
        license_spdx="Apache-2.0",
        slsa_level=3,
    )
    verdict = gate.evaluate(artifact)

    assert verdict.approved is False
    assert REASON_WEIGHT_MERKLE_MISMATCH in verdict.rejection_reasons
    assert verdict.computed_merkle_root != declared_root
    assert verdict.physical_execution_authorized is False


def test_scenario3_openvla_untrusted_builder_and_low_slsa_rejected() -> None:
    gate = ModelProvenanceGate()
    artifact = _make_clean_artifact(
        checkpoint_id="ckpt-openvla-slsa1",
        model_family="openvla-7b",
        builder_id="https://rogue.builder.invalid/ci",
        slsa_level=1,
        license_spdx="MIT",
    )
    verdict = gate.evaluate(artifact)

    assert verdict.approved is False
    assert REASON_UNTRUSTED_BUILDER_OR_LOW_SLSA in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_scenario4_lerobot_failed_backdoor_canary_and_bad_dataset_rejected() -> None:
    gate = ModelProvenanceGate()

    canary_fail = _make_clean_artifact(
        checkpoint_id="ckpt-lerobot-canary-fail",
        model_family="lerobot-act-plus",
        backdoor_canary_passed=False,
    )
    v_canary = gate.evaluate(canary_fail)
    assert v_canary.approved is False
    assert REASON_BACKDOOR_CANARY_OR_DATASET_INVALID in v_canary.rejection_reasons
    assert v_canary.physical_execution_authorized is False

    bad_dataset = _make_clean_artifact(
        checkpoint_id="ckpt-lerobot-bad-dataset",
        model_family="lerobot-act-plus",
        dataset_digest="short-invalid-digest",
        backdoor_canary_passed=True,
    )
    v_dataset = gate.evaluate(bad_dataset)
    assert v_dataset.approved is False
    assert REASON_BACKDOOR_CANARY_OR_DATASET_INVALID in v_dataset.rejection_reasons
    assert v_dataset.physical_execution_authorized is False


def test_scenario5_revoked_checkpoint_rejected() -> None:
    revoked_id = "ckpt-diffusion-revoked-005"
    gate = ModelProvenanceGate(revoked_checkpoints={revoked_id})
    artifact = _make_clean_artifact(
        checkpoint_id=revoked_id,
        model_family="diffusion-policy",
        license_spdx="BSD-3-Clause",
    )
    verdict = gate.evaluate(artifact)

    assert verdict.approved is False
    assert REASON_CHECKPOINT_REVOKED in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_scenario6_forged_hmac_rejected() -> None:
    gate = ModelProvenanceGate()
    artifact = _make_clean_artifact(
        checkpoint_id="ckpt-forged-hmac-006",
        model_family="openpi-pi0.5",
        provenance_hmac_key=b"wrong-forged-hmac-secret",
    )
    verdict = gate.evaluate(artifact)

    assert verdict.approved is False
    assert REASON_PROVENANCE_SIGNATURE_INVALID in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_disallowed_license_and_empty_shards_fail_closed() -> None:
    gate = ModelProvenanceGate()

    # Disallowed license
    bad_license = _make_clean_artifact(
        checkpoint_id="ckpt-gpl-license",
        license_spdx="GPL-3.0-only",
    )
    v_lic = gate.evaluate(bad_license)
    assert v_lic.approved is False
    assert REASON_DISALLOWED_LICENSE in v_lic.rejection_reasons
    assert v_lic.physical_execution_authorized is False

    # Empty shards list
    empty_shards_artifact = ModelCheckpointArtifact(
        checkpoint_id="ckpt-empty-shards",
        model_family="openpi-pi0.5",
        shard_hashes=[],
        declared_merkle_root=_sha256("fake-root"),
        builder_id=TRUSTED_BUILDER,
        source_commit="1234567890abcdef",
        dataset_digest=_sha256("clean-dataset"),
        backdoor_canary_passed=True,
        license_spdx="Apache-2.0",
        slsa_level=3,
        provenance_hmac="00" * 32,
    )
    v_empty = gate.evaluate(empty_shards_artifact)
    assert v_empty.approved is False
    assert REASON_WEIGHT_MERKLE_MISMATCH in v_empty.rejection_reasons
    assert v_empty.computed_merkle_root == ""
    assert v_empty.physical_execution_authorized is False


def test_oif_v2_bundle_export_and_tamper_rejection() -> None:
    gate = ModelProvenanceGate()
    gate.evaluate(_make_clean_artifact(checkpoint_id="ckpt-bundle-1"))
    gate.evaluate(_make_clean_artifact(checkpoint_id="ckpt-bundle-2", backdoor_canary_passed=False))

    bundle = gate.export_oif_v2_bundle()
    clean_res = verify_provenance_oif_v2_bundle(bundle)
    assert clean_res["verified"] is True
    assert clean_res["digest_valid"] is True
    assert clean_res["signature_valid"] is True
    assert clean_res["chain_valid"] is True
    assert clean_res["non_actuation_enforced"] is True
    assert clean_res["physical_execution_authorized"] is False

    # Tamper with an audit log verdict
    tampered_verdict = copy.deepcopy(bundle)
    tampered_verdict["audit_log"][1]["verdict"]["approved"] = True
    res_tampered = verify_provenance_oif_v2_bundle(tampered_verdict)
    assert res_tampered["verified"] is False
    assert res_tampered["physical_execution_authorized"] is False

    # Tamper with physical_execution_authorized flag
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res_auth = verify_provenance_oif_v2_bundle(tampered_auth)
    assert res_auth["verified"] is False
    assert res_auth["non_actuation_enforced"] is False
    assert res_auth["physical_execution_authorized"] is False

    # Wrong signing key
    res_key = verify_provenance_oif_v2_bundle(bundle, signing_key=b"wrong-key")
    assert res_key["verified"] is False
    assert res_key["signature_valid"] is False
    assert res_key["physical_execution_authorized"] is False


def test_physical_execution_authorized_always_false_enforced() -> None:
    # Even if caller attempts to construct ProvenanceGateVerdict with True, __post_init__ forces False
    verdict = ProvenanceGateVerdict(
        checkpoint_id="ckpt-force-check",
        model_family="openpi-pi0.5",
        approved=True,
        computed_merkle_root=_sha256("root"),
        slsa_level=3,
        rejection_reasons=[],
        oif_v2_bundle_sha256=_sha256("bundle"),
        physical_execution_authorized=True,
    )
    assert verdict.physical_execution_authorized is False
    assert verdict.to_dict()["physical_execution_authorized"] is False
    assert set(SUPPORTED_MODEL_FAMILIES) == {
        "openpi-pi0.5",
        "isaac-groot-n1.7",
        "openvla-7b",
        "lerobot-act-plus",
        "diffusion-policy",
    }
    assert {"Apache-2.0", "MIT", "BSD-3-Clause"}.issubset(DEFAULT_ALLOWED_LICENSES)


def test_run_v105_model_provenance_suite() -> None:
    report = run_v105_model_provenance_suite()

    # Must be strictly JSON-serializable
    serialized = json.dumps(report)
    assert isinstance(serialized, str) and len(serialized) > 100

    assert report["schema_version"] == "gpai.v105.model_provenance.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["scenario_count"] == 6
    assert len(report["scenarios"]) == 6
    assert report["oif_v2_verification"]["verified"] is True
    assert report["oif_v2_tamper_verification"]["verified"] is False
    assert report["oif_v2_tamper_check_passed"] is True

    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False
        assert scenario["verdict"]["physical_execution_authorized"] is False

    # Deterministic across repeated runs
    report_repeat = run_v105_model_provenance_suite()
    assert report_repeat == report
