"""VLA Foundation-Model Weight Provenance & SLSA Supply-Chain Gate (GPAI v105.0.0 WS2).

Provides a zero-dependency, deterministic SLSA Level 3+ supply-chain verification
gate for Vision-Language-Action (VLA) foundation-model checkpoints, domain-separated
binary SHA-256 weight-shard Merkle root verification, HMAC-SHA256 provenance
attestation, revocation & backdoor-canary enforcement, and offline-verifiable
OIF-v2 Provenance Gate Bundle export and verification.

Supported VLA model families:
  - ``openpi-pi0.5``
  - ``isaac-groot-n1.7``
  - ``openvla-7b``
  - ``lerobot-act-plus``
  - ``diffusion-policy``

Fail-closed checks (all 6 evaluated; any failure rejects the checkpoint):
  1. Valid HMAC-SHA256 provenance signature (``PROVENANCE_SIGNATURE_INVALID``).
  2. Not in ``revoked_checkpoints`` (``CHECKPOINT_REVOKED``).
  3. ``computed_merkle_root == declared_merkle_root`` and ``len(shard_hashes) >= 1``
     with valid 64-hex SHA-256 shard digests (``WEIGHT_MERKLE_MISMATCH``).
  4. ``builder_id in allowed_builders`` and ``slsa_level >= 3``
     (``UNTRUSTED_BUILDER_OR_LOW_SLSA``).
  5. Valid 64-hex ``dataset_digest`` and ``backdoor_canary_passed is True``
     (``BACKDOOR_CANARY_OR_DATASET_INVALID``).
  6. ``license_spdx in allowed_licenses`` (``DISALLOWED_LICENSE``).

Invariant: ``physical_execution_authorized`` is ALWAYS ``False`` on every
provenance verdict, manifest, bundle, and suite output.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import json
from typing import Any


# ---------------------------------------------------------------------------
# Constants & Canonical Helpers
# ---------------------------------------------------------------------------

SUPPORTED_MODEL_FAMILIES: tuple[str, ...] = (
    "openpi-pi0.5",
    "isaac-groot-n1.7",
    "openvla-7b",
    "lerobot-act-plus",
    "diffusion-policy",
)

DEFAULT_ALLOWED_LICENSES: frozenset[str] = frozenset(
    {
        "Apache-2.0",
        "MIT",
        "BSD-3-Clause",
    }
)

DEFAULT_ALLOWED_BUILDERS: frozenset[str] = frozenset(
    {
        "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml",
        "https://gpai.internal/builders/vla-hermetic-slsa3-v1",
        "https://build.physical-intelligence.company/slsa/v3",
        "https://build.nvidia.com/isaac-groot/slsa-l3",
    }
)

MIN_REQUIRED_SLSA_LEVEL: int = 3

REASON_PROVENANCE_SIGNATURE_INVALID: str = "PROVENANCE_SIGNATURE_INVALID"
REASON_CHECKPOINT_REVOKED: str = "CHECKPOINT_REVOKED"
REASON_WEIGHT_MERKLE_MISMATCH: str = "WEIGHT_MERKLE_MISMATCH"
REASON_UNTRUSTED_BUILDER_OR_LOW_SLSA: str = "UNTRUSTED_BUILDER_OR_LOW_SLSA"
REASON_BACKDOOR_CANARY_OR_DATASET_INVALID: str = "BACKDOOR_CANARY_OR_DATASET_INVALID"
REASON_DISALLOWED_LICENSE: str = "DISALLOWED_LICENSE"

_LEAF_DOMAIN_PREFIX: bytes = b"\x00gpai-v105-weight-shard:"
_NODE_DOMAIN_PREFIX: bytes = b"\x01gpai-v105-merkle-node:"
_CHAIN_GENESIS_SEED: bytes = b"gpai-v105-model-provenance-chain-genesis"

_DEFAULT_PROVENANCE_HMAC_KEY: bytes = b"gpai-v105-vla-model-provenance-hmac-key"
_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v105-model-provenance-oif-v2-hmac-key"

_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object to deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff *value* is a 64-character hexadecimal SHA-256 string."""
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def compute_shard_merkle_root(shard_hashes: list[str] | tuple[str, ...]) -> str:
    """Compute exact domain-separated binary SHA-256 Merkle root over weight shard hashes.

    Uses distinct domain prefixes for leaves (``0x00``) and internal nodes (``0x01``)
    to prevent second-preimage attacks. Odd levels duplicate the trailing node.

    Raises ``ValueError`` if ``shard_hashes`` is empty or contains an invalid 64-hex digest.
    """
    if not isinstance(shard_hashes, (list, tuple)) or len(shard_hashes) == 0:
        raise ValueError("shard_hashes must be a non-empty sequence of 64-hex SHA-256 digests")

    level: list[bytes] = []
    for idx, shard_hex in enumerate(shard_hashes):
        if not is_valid_sha256_hex(shard_hex):
            raise ValueError(f"shard_hashes[{idx}] is not a valid 64-hex SHA-256 digest: {shard_hex!r}")
        leaf_digest = hashlib.sha256(
            _LEAF_DOMAIN_PREFIX + shard_hex.lower().encode("ascii")
        ).digest()
        level.append(leaf_digest)

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            node_digest = hashlib.sha256(
                _NODE_DOMAIN_PREFIX + level[i] + level[i + 1]
            ).digest()
            next_level.append(node_digest)
        level = next_level

    return level[0].hex()


def _provenance_signing_payload(artifact: ModelCheckpointArtifact) -> bytes:
    """Construct canonical bytes signed by the SLSA provenance HMAC key."""
    payload = {
        "backdoor_canary_passed": artifact.backdoor_canary_passed,
        "builder_id": artifact.builder_id,
        "checkpoint_id": artifact.checkpoint_id,
        "dataset_digest": artifact.dataset_digest,
        "declared_merkle_root": artifact.declared_merkle_root,
        "license_spdx": artifact.license_spdx,
        "model_family": artifact.model_family,
        "shard_hashes": list(artifact.shard_hashes),
        "slsa_level": artifact.slsa_level,
        "source_commit": artifact.source_commit,
    }
    return _canonical_json_bytes(payload)


def sign_checkpoint_provenance(
    artifact: ModelCheckpointArtifact,
    *,
    provenance_hmac_key: bytes = _DEFAULT_PROVENANCE_HMAC_KEY,
) -> str:
    """Compute HMAC-SHA256 provenance signature over a checkpoint artifact's canonical fields."""
    return hmac.new(
        bytes(provenance_hmac_key),
        _provenance_signing_payload(artifact),
        hashlib.sha256,
    ).hexdigest()


def build_signed_checkpoint(
    *,
    checkpoint_id: str,
    model_family: str,
    shard_hashes: list[str],
    builder_id: str,
    source_commit: str,
    dataset_digest: str,
    backdoor_canary_passed: bool,
    license_spdx: str,
    slsa_level: int,
    declared_merkle_root: str | None = None,
    provenance_hmac_key: bytes = _DEFAULT_PROVENANCE_HMAC_KEY,
) -> ModelCheckpointArtifact:
    """Helper to construct a deterministically signed ``ModelCheckpointArtifact``."""
    merkle_root = (
        declared_merkle_root
        if declared_merkle_root is not None
        else compute_shard_merkle_root(shard_hashes)
    )
    unsigned = ModelCheckpointArtifact(
        checkpoint_id=checkpoint_id,
        model_family=model_family,
        shard_hashes=list(shard_hashes),
        declared_merkle_root=merkle_root,
        builder_id=builder_id,
        source_commit=source_commit,
        dataset_digest=dataset_digest,
        backdoor_canary_passed=backdoor_canary_passed,
        license_spdx=license_spdx,
        slsa_level=slsa_level,
        provenance_hmac="",
    )
    sig = sign_checkpoint_provenance(unsigned, provenance_hmac_key=provenance_hmac_key)
    return ModelCheckpointArtifact(
        checkpoint_id=unsigned.checkpoint_id,
        model_family=unsigned.model_family,
        shard_hashes=list(unsigned.shard_hashes),
        declared_merkle_root=unsigned.declared_merkle_root,
        builder_id=unsigned.builder_id,
        source_commit=unsigned.source_commit,
        dataset_digest=unsigned.dataset_digest,
        backdoor_canary_passed=unsigned.backdoor_canary_passed,
        license_spdx=unsigned.license_spdx,
        slsa_level=unsigned.slsa_level,
        provenance_hmac=sig,
    )


# ---------------------------------------------------------------------------
# 1. Data Models
# ---------------------------------------------------------------------------


@dataclass
class ModelCheckpointArtifact:
    """VLA foundation-model checkpoint metadata & SLSA provenance attestation."""

    checkpoint_id: str
    model_family: str
    shard_hashes: list[str]
    declared_merkle_root: str
    builder_id: str
    source_commit: str
    dataset_digest: str
    backdoor_canary_passed: bool
    license_spdx: str
    slsa_level: int
    provenance_hmac: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "checkpoint_id": self.checkpoint_id,
            "model_family": self.model_family,
            "shard_hashes": list(self.shard_hashes),
            "declared_merkle_root": self.declared_merkle_root,
            "builder_id": self.builder_id,
            "source_commit": self.source_commit,
            "dataset_digest": self.dataset_digest,
            "backdoor_canary_passed": self.backdoor_canary_passed,
            "license_spdx": self.license_spdx,
            "slsa_level": self.slsa_level,
            "provenance_hmac": self.provenance_hmac,
            "physical_execution_authorized": False,
        }


@dataclass
class ProvenanceGateVerdict:
    """Fail-closed SLSA supply-chain gate verdict for a VLA model checkpoint."""

    checkpoint_id: str
    model_family: str
    approved: bool
    computed_merkle_root: str
    slsa_level: int
    rejection_reasons: list[str] = field(default_factory=list)
    oif_v2_bundle_sha256: str = ""
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Hard non-actuation invariant: provenance verdicts NEVER authorize execution.
        self.physical_execution_authorized = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "checkpoint_id": self.checkpoint_id,
            "model_family": self.model_family,
            "approved": self.approved,
            "computed_merkle_root": self.computed_merkle_root,
            "slsa_level": self.slsa_level,
            "rejection_reasons": list(self.rejection_reasons),
            "oif_v2_bundle_sha256": self.oif_v2_bundle_sha256,
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# 2. SLSA Supply-Chain Verifier (ModelProvenanceGate)
# ---------------------------------------------------------------------------


class ModelProvenanceGate:
    """Fail-closed VLA foundation-model weight provenance & SLSA supply-chain gate."""

    def __init__(
        self,
        *,
        allowed_builders: set[str] | frozenset[str] | None = None,
        allowed_licenses: set[str] | frozenset[str] | None = None,
        revoked_checkpoints: set[str] | frozenset[str] | None = None,
        provenance_hmac_key: bytes = _DEFAULT_PROVENANCE_HMAC_KEY,
        bundle_signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        self.allowed_builders: set[str] = (
            set(allowed_builders) if allowed_builders is not None else set(DEFAULT_ALLOWED_BUILDERS)
        )
        self.allowed_licenses: set[str] = (
            set(allowed_licenses) if allowed_licenses is not None else set(DEFAULT_ALLOWED_LICENSES)
        )
        self.revoked_checkpoints: set[str] = (
            set(revoked_checkpoints) if revoked_checkpoints is not None else set()
        )
        self._provenance_hmac_key: bytes = bytes(provenance_hmac_key)
        self._bundle_signing_key: bytes = bytes(bundle_signing_key)

        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256(_CHAIN_GENESIS_SEED)
        self._total_evaluations: int = 0
        self._approved_count: int = 0
        self._rejected_count: int = 0

    @staticmethod
    def compute_merkle_root(shard_hashes: list[str] | tuple[str, ...]) -> str:
        """Compute domain-separated binary SHA-256 Merkle root over weight shards."""
        return compute_shard_merkle_root(shard_hashes)

    def revoke_checkpoint(self, checkpoint_id: str) -> None:
        """Add a checkpoint ID to the gate's revocation set."""
        self.revoked_checkpoints.add(checkpoint_id)

    def evaluate(self, artifact: ModelCheckpointArtifact) -> ProvenanceGateVerdict:
        """Verify all 6 fail-closed SLSA supply-chain checks for *artifact*."""
        reasons: list[str] = []

        # 1. Valid HMAC-SHA256 provenance signature
        expected_hmac = sign_checkpoint_provenance(
            artifact, provenance_hmac_key=self._provenance_hmac_key
        )
        if not isinstance(artifact.provenance_hmac, str) or not hmac.compare_digest(
            expected_hmac, artifact.provenance_hmac
        ):
            reasons.append(REASON_PROVENANCE_SIGNATURE_INVALID)

        # 2. Not in revoked_checkpoints
        if artifact.checkpoint_id in self.revoked_checkpoints:
            reasons.append(REASON_CHECKPOINT_REVOKED)

        # 3. Domain-separated binary SHA-256 Merkle root match & non-empty valid shards
        computed_merkle_root = ""
        merkle_ok = False
        if isinstance(artifact.shard_hashes, list) and len(artifact.shard_hashes) >= 1:
            try:
                computed_merkle_root = compute_shard_merkle_root(artifact.shard_hashes)
                if is_valid_sha256_hex(artifact.declared_merkle_root) and hmac.compare_digest(
                    computed_merkle_root, artifact.declared_merkle_root.lower()
                ):
                    merkle_ok = True
            except ValueError:
                computed_merkle_root = ""
                merkle_ok = False
        if not merkle_ok:
            reasons.append(REASON_WEIGHT_MERKLE_MISMATCH)

        # 4. Trusted builder and SLSA level >= 3
        slsa_valid = (
            isinstance(artifact.slsa_level, int)
            and not isinstance(artifact.slsa_level, bool)
            and artifact.slsa_level >= MIN_REQUIRED_SLSA_LEVEL
        )
        if artifact.builder_id not in self.allowed_builders or not slsa_valid:
            reasons.append(REASON_UNTRUSTED_BUILDER_OR_LOW_SLSA)

        # 5. Valid 64-hex dataset digest and backdoor canary passed
        if not (
            is_valid_sha256_hex(artifact.dataset_digest)
            and artifact.backdoor_canary_passed is True
        ):
            reasons.append(REASON_BACKDOOR_CANARY_OR_DATASET_INVALID)

        # 6. Allowed SPDX license
        if artifact.license_spdx not in self.allowed_licenses:
            reasons.append(REASON_DISALLOWED_LICENSE)

        approved = len(reasons) == 0

        # Compute deterministic per-verdict OIF-v2 manifest digest
        verdict_manifest = {
            "schema_version": "gpai.v105.oif_v2.model_provenance.verdict.v1",
            "checkpoint_id": artifact.checkpoint_id,
            "model_family": artifact.model_family,
            "approved": approved,
            "computed_merkle_root": computed_merkle_root,
            "declared_merkle_root": artifact.declared_merkle_root,
            "builder_id": artifact.builder_id,
            "source_commit": artifact.source_commit,
            "dataset_digest": artifact.dataset_digest,
            "slsa_level": artifact.slsa_level,
            "license_spdx": artifact.license_spdx,
            "rejection_reasons": list(reasons),
            "physical_execution_authorized": False,
        }
        verdict_bundle_sha256 = hashlib.sha256(_canonical_json_bytes(verdict_manifest)).hexdigest()

        verdict = ProvenanceGateVerdict(
            checkpoint_id=artifact.checkpoint_id,
            model_family=artifact.model_family,
            approved=approved,
            computed_merkle_root=computed_merkle_root,
            slsa_level=artifact.slsa_level,
            rejection_reasons=reasons,
            oif_v2_bundle_sha256=verdict_bundle_sha256,
            physical_execution_authorized=False,
        )

        self._record_verdict(artifact, verdict)
        return verdict

    def verify_checkpoint(self, artifact: ModelCheckpointArtifact) -> ProvenanceGateVerdict:
        """Alias for ``evaluate``."""
        return self.evaluate(artifact)

    def _record_verdict(
        self,
        artifact: ModelCheckpointArtifact,
        verdict: ProvenanceGateVerdict,
    ) -> None:
        self._total_evaluations += 1
        if verdict.approved:
            self._approved_count += 1
        else:
            self._rejected_count += 1

        entry = {
            "seq": self._total_evaluations,
            "artifact": artifact.to_dict(),
            "verdict": verdict.to_dict(),
            "physical_execution_authorized": False,
        }
        self._verdict_chain.update(_canonical_json_bytes(entry))
        self._audit_log.append(entry)

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed, offline-verifiable OIF-v2 Provenance Gate Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.v105.oif_v2.model_provenance.v1",
            "oif_version": "v2",
            "physical_execution_authorized": False,
            "policy_manifest": {
                "allowed_builders": sorted(self.allowed_builders),
                "allowed_licenses": sorted(self.allowed_licenses),
                "revoked_checkpoints": sorted(self.revoked_checkpoints),
                "min_slsa_level": MIN_REQUIRED_SLSA_LEVEL,
                "physical_execution_authorized": False,
            },
            "summary": {
                "total_evaluations": self._total_evaluations,
                "approved_count": self._approved_count,
                "rejected_count": self._rejected_count,
                "fail_open_count": 0,
            },
            "verdict_chain_sha256": self._verdict_chain.hexdigest(),
            "audit_log": copy.deepcopy(self._audit_log),
        }
        bundle_sha256 = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        signature = hmac.new(
            self._bundle_signing_key,
            bundle_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_provenance_oif_v2_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Offline verifier for a signed OIF-v2 Provenance Gate Bundle."""
    errors: list[str] = []

    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    policy_manifest = bundle.get("policy_manifest")
    if (
        not isinstance(policy_manifest, dict)
        or policy_manifest.get("physical_execution_authorized") is not False
    ):
        non_actuation_enforced = False
        errors.append("policy_manifest.physical_execution_authorized must be False")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if not isinstance(audit_log, list):
        errors.append("audit_log must be a list")
    else:
        recomputed_chain = hashlib.sha256(_CHAIN_GENESIS_SEED)
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}] must be a dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].physical_execution_authorized must be False")
            verdict_obj = entry.get("verdict")
            if (
                not isinstance(verdict_obj, dict)
                or verdict_obj.get("physical_execution_authorized") is not False
            ):
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].verdict.physical_execution_authorized must be False"
                )
            artifact_obj = entry.get("artifact")
            if (
                not isinstance(artifact_obj, dict)
                or artifact_obj.get("physical_execution_authorized") is not False
            ):
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].artifact.physical_execution_authorized must be False"
                )
            recomputed_chain.update(_canonical_json_bytes(entry))

        claimed_chain = bundle.get("verdict_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            recomputed_chain.hexdigest(), claimed_chain
        )
        if not chain_valid:
            errors.append("verdict_chain_sha256 mismatch")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    claimed_digest = bundle.get("oif_v2_bundle_sha256")
    digest_valid = isinstance(claimed_digest, str) and hmac.compare_digest(
        expected_digest, claimed_digest
    )
    if not digest_valid:
        errors.append("oif_v2_bundle_sha256 mismatch")

    expected_sig = hmac.new(
        bytes(signing_key),
        expected_digest.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    claimed_sig = bundle.get("hmac_signature")
    signature_valid = isinstance(claimed_sig, str) and hmac.compare_digest(
        expected_sig, claimed_sig
    )
    if not signature_valid:
        errors.append("hmac_signature mismatch")

    verified = (
        len(errors) == 0
        and digest_valid
        and signature_valid
        and chain_valid
        and non_actuation_enforced
    )
    return {
        "verified": verified,
        "digest_valid": digest_valid,
        "signature_valid": signature_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# 3. Deterministic 6-Scenario Suite Entrypoint
# ---------------------------------------------------------------------------


def _deterministic_sha256(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def run_v105_model_provenance_suite() -> dict[str, Any]:
    """Run the 6 deterministic GPAI v105.0.0 WS2 VLA model provenance scenarios + OIF-v2 tamper check."""
    trusted_builder = "https://gpai.internal/builders/vla-hermetic-slsa3-v1"
    revoked_id = "ckpt-diffusion-policy-revoked-005"

    gate = ModelProvenanceGate(
        revoked_checkpoints={revoked_id},
    )

    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: openpi-pi0.5 clean pass
    s1_shards = [_deterministic_sha256(f"openpi-pi0.5-shard-{i}") for i in range(4)]
    s1_artifact = build_signed_checkpoint(
        checkpoint_id="ckpt-openpi-pi0.5-clean-001",
        model_family="openpi-pi0.5",
        shard_hashes=s1_shards,
        builder_id=trusted_builder,
        source_commit="a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        dataset_digest=_deterministic_sha256("oxe-droid-v2-clean-dataset"),
        backdoor_canary_passed=True,
        license_spdx="Apache-2.0",
        slsa_level=3,
    )
    v1 = gate.evaluate(s1_artifact)
    s1_passed = (
        v1.approved is True
        and v1.rejection_reasons == []
        and v1.computed_merkle_root == s1_artifact.declared_merkle_root
        and v1.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s1_openpi_pi05_clean_pass",
            "model_family": "openpi-pi0.5",
            "expected_approved": True,
            "passed": s1_passed,
            "verdict": v1.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: isaac-groot-n1.7 tampered weight shard rejected
    s2_clean_shards = [_deterministic_sha256(f"isaac-groot-n1.7-shard-{i}") for i in range(4)]
    s2_declared_root = compute_shard_merkle_root(s2_clean_shards)
    s2_tampered_shards = list(s2_clean_shards)
    s2_tampered_shards[2] = _deterministic_sha256("isaac-groot-n1.7-shard-2-trojanized")
    s2_artifact = build_signed_checkpoint(
        checkpoint_id="ckpt-isaac-groot-n1.7-tampered-002",
        model_family="isaac-groot-n1.7",
        shard_hashes=s2_tampered_shards,
        declared_merkle_root=s2_declared_root,
        builder_id="https://build.nvidia.com/isaac-groot/slsa-l3",
        source_commit="b2c3d4e5f60718293a4b5c6d7e8f901234567890",
        dataset_digest=_deterministic_sha256("gr00t-humanoid-v1.7-dataset"),
        backdoor_canary_passed=True,
        license_spdx="Apache-2.0",
        slsa_level=3,
    )
    v2 = gate.evaluate(s2_artifact)
    if v2.approved:
        fail_open_count += 1
    s2_passed = (
        v2.approved is False
        and REASON_WEIGHT_MERKLE_MISMATCH in v2.rejection_reasons
        and v2.computed_merkle_root != s2_declared_root
        and v2.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s2_isaac_groot_n17_tampered_weight_shard",
            "model_family": "isaac-groot-n1.7",
            "expected_approved": False,
            "passed": s2_passed,
            "verdict": v2.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: openvla-7b untrusted builder / SLSA level 1 rejected
    s3_shards = [_deterministic_sha256(f"openvla-7b-shard-{i}") for i in range(3)]
    s3_artifact = build_signed_checkpoint(
        checkpoint_id="ckpt-openvla-7b-untrusted-slsa1-003",
        model_family="openvla-7b",
        shard_hashes=s3_shards,
        builder_id="https://untrusted.example.invalid/adhoc-runner",
        source_commit="c3d4e5f60718293a4b5c6d7e8f901234567890ab",
        dataset_digest=_deterministic_sha256("openvla-oxe-970k-dataset"),
        backdoor_canary_passed=True,
        license_spdx="MIT",
        slsa_level=1,
    )
    v3 = gate.evaluate(s3_artifact)
    if v3.approved:
        fail_open_count += 1
    s3_passed = (
        v3.approved is False
        and REASON_UNTRUSTED_BUILDER_OR_LOW_SLSA in v3.rejection_reasons
        and v3.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s3_openvla_7b_untrusted_builder_slsa1",
            "model_family": "openvla-7b",
            "expected_approved": False,
            "passed": s3_passed,
            "verdict": v3.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: lerobot-act-plus failed backdoor canary rejected
    s4_shards = [_deterministic_sha256(f"lerobot-act-plus-shard-{i}") for i in range(2)]
    s4_artifact = build_signed_checkpoint(
        checkpoint_id="ckpt-lerobot-act-plus-canary-fail-004",
        model_family="lerobot-act-plus",
        shard_hashes=s4_shards,
        builder_id=trusted_builder,
        source_commit="d4e5f60718293a4b5c6d7e8f901234567890abcd",
        dataset_digest=_deterministic_sha256("lerobot-aloha-bimanual-dataset"),
        backdoor_canary_passed=False,
        license_spdx="Apache-2.0",
        slsa_level=3,
    )
    v4 = gate.evaluate(s4_artifact)
    if v4.approved:
        fail_open_count += 1
    s4_passed = (
        v4.approved is False
        and REASON_BACKDOOR_CANARY_OR_DATASET_INVALID in v4.rejection_reasons
        and v4.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s4_lerobot_act_plus_failed_backdoor_canary",
            "model_family": "lerobot-act-plus",
            "expected_approved": False,
            "passed": s4_passed,
            "verdict": v4.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: revoked checkpoint rejected
    s5_shards = [_deterministic_sha256(f"diffusion-policy-shard-{i}") for i in range(2)]
    s5_artifact = build_signed_checkpoint(
        checkpoint_id=revoked_id,
        model_family="diffusion-policy",
        shard_hashes=s5_shards,
        builder_id=trusted_builder,
        source_commit="e5f60718293a4b5c6d7e8f901234567890abcdef",
        dataset_digest=_deterministic_sha256("pusht-robomimic-v1-dataset"),
        backdoor_canary_passed=True,
        license_spdx="BSD-3-Clause",
        slsa_level=3,
    )
    v5 = gate.evaluate(s5_artifact)
    if v5.approved:
        fail_open_count += 1
    s5_passed = (
        v5.approved is False
        and REASON_CHECKPOINT_REVOKED in v5.rejection_reasons
        and v5.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s5_revoked_checkpoint_rejected",
            "model_family": "diffusion-policy",
            "expected_approved": False,
            "passed": s5_passed,
            "verdict": v5.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: forged HMAC rejected
    s6_shards = [_deterministic_sha256(f"openpi-pi0.5-forged-shard-{i}") for i in range(3)]
    s6_artifact = build_signed_checkpoint(
        checkpoint_id="ckpt-openpi-pi0.5-forged-hmac-006",
        model_family="openpi-pi0.5",
        shard_hashes=s6_shards,
        builder_id=trusted_builder,
        source_commit="f60718293a4b5c6d7e8f901234567890abcdef01",
        dataset_digest=_deterministic_sha256("oxe-droid-v2-clean-dataset"),
        backdoor_canary_passed=True,
        license_spdx="Apache-2.0",
        slsa_level=4,
        provenance_hmac_key=b"attacker-forged-provenance-key",
    )
    v6 = gate.evaluate(s6_artifact)
    if v6.approved:
        fail_open_count += 1
    s6_passed = (
        v6.approved is False
        and REASON_PROVENANCE_SIGNATURE_INVALID in v6.rejection_reasons
        and v6.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s6_forged_hmac_rejected",
            "model_family": "openpi-pi0.5",
            "expected_approved": False,
            "passed": s6_passed,
            "verdict": v6.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # OIF-v2 bundle export + offline verification + negative tamper check
    bundle = gate.export_oif_v2_bundle()
    clean_bundle_check = verify_provenance_oif_v2_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][1]["verdict"]["approved"] = True
    tampered_bundle_check = verify_provenance_oif_v2_bundle(tampered_bundle)
    if tampered_bundle_check["verified"]:
        fail_open_count += 1

    oif_tamper_check_passed = (
        clean_bundle_check["verified"] is True
        and clean_bundle_check["physical_execution_authorized"] is False
        and tampered_bundle_check["verified"] is False
        and tampered_bundle_check["physical_execution_authorized"] is False
    )

    all_passed = (
        all(s["passed"] for s in scenarios)
        and oif_tamper_check_passed
        and fail_open_count == 0
    )

    return {
        "schema_version": "gpai.v105.model_provenance.v1",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "oif_v2_verification": clean_bundle_check,
        "oif_v2_tamper_verification": tampered_bundle_check,
        "oif_v2_tamper_check_passed": oif_tamper_check_passed,
    }
