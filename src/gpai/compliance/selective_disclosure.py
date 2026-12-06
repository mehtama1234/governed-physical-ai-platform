"""Privacy-Preserving Selective-Disclosure Merkle Audit Proofs (GPAI v65.0.0 WS3).

Enables a robotics operator to prove to an external regulator, auditor, or insurer
that a fleet execution run satisfied every safety invariant (e.g., ``min_margin >= 0``,
``fail_open_count == 0``, valid safety envelope and OIF signature) **without**
disclosing proprietary intellectual property or customer-confidential telemetry
(e.g., ``policy_weights_sha256``, ``customer_floorplan_id``, ``raw_trajectory_xy``,
``internal_gain_matrix``).

Cryptographic construction (pure Python stdlib + system OpenSSL Ed25519 + RFC-8785):
  1. Salted RFC-8785 Leaf Commitments:
       leaf_hash = SHA256("gpai.sd.leaf.v1|" + field_key + "|" + canonical_json(value) + "|" + salt_hex)
     Per-field 256-bit salts prevent dictionary/brute-force guessing of low-entropy
     hidden fields (booleans, small integers, floorplan IDs) from sibling hashes.
  2. Domain-Separated Binary SHA-256 Merkle Tree:
       parent_hash = SHA256("gpai.sd.node.v1|" + left_hex + "|" + right_hex)
     Leaves are ordered deterministically by canonical key order; odd levels duplicate
     the trailing node.
  3. Ed25519 Operator Signature:
     Signs the canonical RFC-8785 commitment header (including ``merkle_root_sha256``,
     ``leaf_count``, ``operator_id``, ``run_id``, ``metadata``, and
     ``physical_execution_authorized: false``).
  4. Strict Fail-Closed Verification:
     Rejects any tampered revealed value, altered salt, corrupted Merkle sibling,
     missing required key, violated safety predicate, or untrusted/rogue Ed25519 key.

Zero third-party Python dependencies.
Claim boundary: ``physical_execution_authorized`` is unconditionally ``False``.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
import hashlib
import hmac
import math
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
from typing import Any

from gpai.common.crypto import canonical_json_bytes, hmac_sha256_hex, sha256_bytes

SELECTIVE_DISCLOSURE_COMMITMENT_SCHEMA = "gpai.sd.commitment.v1"
SELECTIVE_DISCLOSURE_PROOF_SCHEMA = "gpai.sd.proof.v1"
SELECTIVE_DISCLOSURE_DEMO_SCHEMA = "gpai.sd.audit_demo_report.v1"

_LEAF_DOMAIN_PREFIX = "gpai.sd.leaf.v1|"
_NODE_DOMAIN_PREFIX = "gpai.sd.node.v1|"
_SALT_DOMAIN_PREFIX = "gpai.sd.salt.v1|"

# RFC 8410 Ed25519 PrivateKeyInfo PKCS#8 ASN.1 DER prefix (16 bytes before 32-byte seed)
_ED25519_PKCS8_DER_PREFIX = bytes.fromhex("302e020100300506032b657004220420")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_SALT_RE = re.compile(r"^[0-9a-f]{16,128}$")


# ---------------------------------------------------------------------------
# Pure-Stdlib + OpenSSL Ed25519 Helpers
# ---------------------------------------------------------------------------


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _is_valid_salt_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX_SALT_RE.match(value))


def generate_ed25519_keypair_pem(*, seed: bytes | str | None = None) -> tuple[str, str]:
    """Generate an Ed25519 (private_pem, public_pem) pair using system OpenSSL.

    When ``seed`` is provided, derives a deterministic 32-byte RFC 8410 Ed25519 key
    via SHA-256(seed) so audit demos and regression vectors are 100% reproducible.
    When ``seed`` is None, generates a fresh OS-entropy Ed25519 keypair.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        priv_pem_path = tmp_dir / "operator_priv.pem"
        pub_pem_path = tmp_dir / "operator_pub.pem"
        if seed is not None:
            seed_bytes = seed.encode("utf-8") if isinstance(seed, str) else bytes(seed)
            if not seed_bytes:
                raise ValueError("seed must be non-empty when provided")
            key_material = hashlib.sha256(seed_bytes).digest()
            der_path = tmp_dir / "operator_priv.der"
            der_path.write_bytes(_ED25519_PKCS8_DER_PREFIX + key_material)
            subprocess.run(
                ["openssl", "pkey", "-inform", "DER", "-in", str(der_path), "-out", str(priv_pem_path)],
                check=True,
                capture_output=True,
            )
        else:
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv_pem_path)],
                check=True,
                capture_output=True,
            )
        subprocess.run(
            ["openssl", "pkey", "-in", str(priv_pem_path), "-pubout", "-out", str(pub_pem_path)],
            check=True,
            capture_output=True,
        )
        return (
            priv_pem_path.read_text(encoding="utf-8"),
            pub_pem_path.read_text(encoding="utf-8"),
        )


def _derive_public_pem_from_private_pem(private_pem: str) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        priv_path = tmp_dir / "priv.pem"
        pub_path = tmp_dir / "pub.pem"
        priv_path.write_text(private_pem, encoding="utf-8")
        subprocess.run(
            ["openssl", "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)],
            check=True,
            capture_output=True,
        )
        return pub_path.read_text(encoding="utf-8")


def _sign_ed25519_pem(payload: bytes, private_pem: str) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        priv_path = tmp_dir / "priv.pem"
        msg_path = tmp_dir / "msg.bin"
        sig_path = tmp_dir / "msg.sig"
        priv_path.write_text(private_pem, encoding="utf-8")
        msg_path.write_bytes(payload)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(sig_path.read_bytes()).decode("ascii")


def _verify_ed25519_pem(payload: bytes, signature_b64: str, public_pem: str) -> bool:
    if not isinstance(signature_b64, str) or not signature_b64.strip():
        return False
    if not isinstance(public_pem, str) or not public_pem.strip():
        return False
    try:
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
    except Exception:
        return False
    if len(sig_bytes) != 64:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pub_path = tmp_dir / "pub.pem"
        msg_path = tmp_dir / "msg.bin"
        sig_path = tmp_dir / "msg.sig"
        pub_path.write_text(public_pem, encoding="utf-8")
        msg_path.write_bytes(payload)
        sig_path.write_bytes(sig_bytes)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ],
            capture_output=True,
        )
        return proc.returncode == 0


# ---------------------------------------------------------------------------
# Salted RFC-8785 Leaf & Binary Merkle Tree Primitives
# ---------------------------------------------------------------------------


def flatten_claim_fields(
    claims: Mapping[str, Any],
    *,
    prefix: str = "",
) -> dict[str, Any]:
    """Flatten nested claim dicts into dotted canonical leaf keys.

    Non-dict values (scalars, lists, tuples, None) and empty dicts are preserved
    as leaf values. Keys must be non-empty strings.
    """
    out: dict[str, Any] = {}
    for raw_key in sorted(claims.keys()):
        if not isinstance(raw_key, str) or not raw_key:
            raise ValueError(f"Claim field key must be a non-empty string, got {raw_key!r}")
        full_key = f"{prefix}.{raw_key}" if prefix else raw_key
        val = claims[raw_key]
        if isinstance(val, Mapping) and len(val) > 0:
            nested = flatten_claim_fields(val, prefix=full_key)
            for nk, nv in nested.items():
                if nk in out:
                    raise ValueError(f"Duplicate flattened claim key: {nk!r}")
                out[nk] = nv
        else:
            if full_key in out:
                raise ValueError(f"Duplicate flattened claim key: {full_key!r}")
            out[full_key] = dict(val) if isinstance(val, Mapping) else val
    return out


def derive_field_salt(
    salt_master_key: bytes | str,
    field_key: str,
    *,
    run_id: str = "",
) -> str:
    """Deterministically derive a 256-bit hex per-field salt via HMAC-SHA256."""
    if not field_key:
        raise ValueError("field_key must be non-empty")
    msg = f"{_SALT_DOMAIN_PREFIX}{run_id}|{field_key}".encode("utf-8")
    return hmac_sha256_hex(salt_master_key, msg)


def compute_salted_leaf_hash(field_key: str, value: Any, salt_hex: str) -> str:
    """Compute domain-separated salted RFC-8785 leaf hash.

    Formula:
      SHA256("gpai.sd.leaf.v1|" + field_key + "|" + canonical_json(value) + "|" + salt_hex)
    """
    if not isinstance(field_key, str) or not field_key:
        raise ValueError("field_key must be a non-empty string")
    if not _is_valid_salt_hex(salt_hex):
        raise ValueError("salt_hex must be a lowercase hex string of length 16..128")
    canonical_value_str = canonical_json_bytes(value).decode("utf-8")
    preimage = f"{_LEAF_DOMAIN_PREFIX}{field_key}|{canonical_value_str}|{salt_hex}".encode("utf-8")
    return sha256_bytes(preimage)


def _merkle_parent_hash(left_hex: str, right_hex: str) -> str:
    preimage = f"{_NODE_DOMAIN_PREFIX}{left_hex}|{right_hex}".encode("utf-8")
    return sha256_bytes(preimage)


def _build_merkle_levels(leaf_hashes: list[str]) -> list[tuple[str, ...]]:
    if not leaf_hashes:
        raise ValueError("Cannot build Merkle tree with zero leaves")
    levels: list[tuple[str, ...]] = [tuple(leaf_hashes)]
    current = list(leaf_hashes)
    while len(current) > 1:
        next_level: list[str] = []
        for idx in range(0, len(current), 2):
            left = current[idx]
            right = current[idx + 1] if idx + 1 < len(current) else current[idx]
            next_level.append(_merkle_parent_hash(left, right))
        levels.append(tuple(next_level))
        current = next_level
    return levels


def _expected_tree_depth(leaf_count: int) -> int:
    if leaf_count <= 1:
        return 0
    return math.ceil(math.log2(leaf_count))


def _commitment_signing_payload(
    *,
    operator_id: str,
    run_id: str,
    leaf_count: int,
    merkle_root_sha256: str,
    metadata: Mapping[str, Any],
) -> bytes:
    body = {
        "schema": SELECTIVE_DISCLOSURE_COMMITMENT_SCHEMA,
        "algorithm": "Ed25519",
        "hash_algorithm": "SHA-256",
        "operator_id": operator_id,
        "run_id": run_id,
        "leaf_count": leaf_count,
        "merkle_root_sha256": merkle_root_sha256,
        "metadata": dict(metadata),
        "physical_execution_authorized": False,
    }
    return canonical_json_bytes(body)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MerkleProofStep:
    """Single sibling step along a binary SHA-256 Merkle inclusion path."""

    position: str  # "left" or "right" (side occupied by sibling_sha256)
    sibling_sha256: str

    def to_dict(self) -> dict[str, str]:
        return {
            "position": self.position,
            "sibling_sha256": self.sibling_sha256,
        }


@dataclass(frozen=True)
class RevealedClaim:
    """Single selectively disclosed field with its salt and Merkle audit path."""

    field_key: str
    value: Any
    salt_hex: str
    leaf_index: int
    leaf_sha256: str
    audit_path: tuple[MerkleProofStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "field_key": self.field_key,
            "value": self.value,
            "salt_hex": self.salt_hex,
            "leaf_index": self.leaf_index,
            "leaf_sha256": self.leaf_sha256,
            "audit_path": [step.to_dict() for step in self.audit_path],
        }


@dataclass(frozen=True)
class SelectiveDisclosureCommitment:
    """Operator-side salted RFC-8785 Merkle commitment over public + private fields.

    Retained internally by the operator; never sent directly to external auditors.
    Use :func:`create_selective_disclosure_proof` to emit a zero-leakage proof
    containing only the requested ``reveal_keys``.
    """

    schema: str
    algorithm: str
    hash_algorithm: str
    operator_id: str
    run_id: str
    leaf_keys: tuple[str, ...]
    leaf_count: int
    merkle_root_sha256: str
    operator_signature_b64: str
    operator_public_key_pem: str
    metadata: dict[str, Any] = field(default_factory=dict)
    physical_execution_authorized: bool = False
    _claims: dict[str, Any] = field(default_factory=dict, repr=False)
    _salts: dict[str, str] = field(default_factory=dict, repr=False)
    _levels: tuple[tuple[str, ...], ...] = field(default_factory=tuple, repr=False)

    def public_header(self) -> dict[str, Any]:
        """Return only the non-sensitive signed commitment header (zero private fields)."""
        return {
            "schema": self.schema,
            "algorithm": self.algorithm,
            "hash_algorithm": self.hash_algorithm,
            "operator_id": self.operator_id,
            "run_id": self.run_id,
            "leaf_count": self.leaf_count,
            "merkle_root_sha256": self.merkle_root_sha256,
            "operator_signature_b64": self.operator_signature_b64,
            "metadata": dict(self.metadata),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class SelectiveDisclosureProof:
    """External-auditor-facing selective-disclosure proof (zero hidden-field leakage)."""

    schema: str
    commitment_schema: str
    algorithm: str
    hash_algorithm: str
    operator_id: str
    run_id: str
    leaf_count: int
    merkle_root_sha256: str
    operator_signature_b64: str
    revealed_claims: tuple[RevealedClaim, ...]
    metadata: dict[str, Any] = field(default_factory=dict)
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "commitment_schema": self.commitment_schema,
            "algorithm": self.algorithm,
            "hash_algorithm": self.hash_algorithm,
            "operator_id": self.operator_id,
            "run_id": self.run_id,
            "leaf_count": self.leaf_count,
            "merkle_root_sha256": self.merkle_root_sha256,
            "operator_signature_b64": self.operator_signature_b64,
            "metadata": dict(self.metadata),
            "revealed_claims": [claim.to_dict() for claim in self.revealed_claims],
            "physical_execution_authorized": self.physical_execution_authorized,
        }

    def to_canonical_json(self) -> str:
        return canonical_json_bytes(self.to_dict()).decode("utf-8")

    def proof_sha256(self) -> str:
        return sha256_bytes(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True)
class SelectiveDisclosureVerification:
    """Fail-closed result from verifying a :class:`SelectiveDisclosureProof`."""

    verified: bool
    signature_valid: bool
    merkle_paths_valid: bool
    required_keys_present: bool
    predicates_satisfied: bool
    verified_claims: dict[str, Any]
    reasons: tuple[str, ...]
    merkle_root_sha256: str
    physical_execution_authorized: bool = False


# ---------------------------------------------------------------------------
# Commitment & Selective-Disclosure Proof Builders
# ---------------------------------------------------------------------------


def create_selective_disclosure_commitment(
    claims: Mapping[str, Any] | None = None,
    *,
    public_claims: Mapping[str, Any] | None = None,
    private_fields: Mapping[str, Any] | None = None,
    operator_id: str = "gpai-fleet-operator-01",
    run_id: str = "fleet-run-001",
    private_key_pem: str | None = None,
    public_key_pem: str | None = None,
    private_key_path: Path | None = None,
    public_key_path: Path | None = None,
    key_seed: bytes | str | None = None,
    salt_master_key: bytes | str | None = None,
    explicit_salts: Mapping[str, str] | None = None,
    flatten_nested: bool = True,
    metadata: Mapping[str, Any] | None = None,
) -> SelectiveDisclosureCommitment:
    """Commit public + private fields into an Ed25519-signed salted Merkle tree."""
    merged_raw: dict[str, Any] = {}
    for source_name, mapping in (
        ("claims", claims),
        ("public_claims", public_claims),
        ("private_fields", private_fields),
    ):
        if mapping is None:
            continue
        source_fields = flatten_claim_fields(mapping) if flatten_nested else dict(mapping)
        for key, value in source_fields.items():
            if not isinstance(key, str) or not key:
                raise ValueError(f"Invalid key {key!r} in {source_name}")
            if key in merged_raw:
                raise ValueError(f"Duplicate claim key {key!r} across input mappings")
            merged_raw[key] = value

    if not merged_raw:
        raise ValueError("At least one claim field is required to build a commitment")

    sorted_keys = tuple(sorted(merged_raw.keys()))
    salts: dict[str, str] = {}
    leaf_hashes: list[str] = []

    for key in sorted_keys:
        if explicit_salts is not None and key in explicit_salts:
            salt_hex = explicit_salts[key]
        elif salt_master_key is not None:
            salt_hex = derive_field_salt(salt_master_key, key, run_id=run_id)
        else:
            salt_hex = secrets.token_hex(32)
        if not _is_valid_salt_hex(salt_hex):
            raise ValueError(f"Invalid salt_hex for key {key!r}")
        salts[key] = salt_hex
        leaf_hashes.append(compute_salted_leaf_hash(key, merged_raw[key], salt_hex))

    levels = _build_merkle_levels(leaf_hashes)
    merkle_root = levels[-1][0]
    meta_dict = dict(metadata) if metadata is not None else {}

    # Resolve Ed25519 signing key material
    if private_key_path is not None:
        priv_pem = Path(private_key_path).read_text(encoding="utf-8")
        pub_pem = (
            Path(public_key_path).read_text(encoding="utf-8")
            if public_key_path is not None
            else _derive_public_pem_from_private_pem(priv_pem)
        )
    elif private_key_pem is not None:
        priv_pem = private_key_pem
        pub_pem = (
            public_key_pem
            if public_key_pem is not None
            else _derive_public_pem_from_private_pem(priv_pem)
        )
    else:
        priv_pem, pub_pem = generate_ed25519_keypair_pem(seed=key_seed)

    signing_payload = _commitment_signing_payload(
        operator_id=operator_id,
        run_id=run_id,
        leaf_count=len(sorted_keys),
        merkle_root_sha256=merkle_root,
        metadata=meta_dict,
    )
    signature_b64 = _sign_ed25519_pem(signing_payload, priv_pem)

    return SelectiveDisclosureCommitment(
        schema=SELECTIVE_DISCLOSURE_COMMITMENT_SCHEMA,
        algorithm="Ed25519",
        hash_algorithm="SHA-256",
        operator_id=operator_id,
        run_id=run_id,
        leaf_keys=sorted_keys,
        leaf_count=len(sorted_keys),
        merkle_root_sha256=merkle_root,
        operator_signature_b64=signature_b64,
        operator_public_key_pem=pub_pem,
        metadata=meta_dict,
        physical_execution_authorized=False,
        _claims=merged_raw,
        _salts=salts,
        _levels=tuple(levels),
    )


def _extract_audit_path(
    levels: tuple[tuple[str, ...], ...],
    leaf_index: int,
) -> tuple[MerkleProofStep, ...]:
    steps: list[MerkleProofStep] = []
    idx = leaf_index
    for level in levels[:-1]:
        if idx % 2 == 0:
            sibling_idx = idx + 1 if idx + 1 < len(level) else idx
            steps.append(MerkleProofStep(position="right", sibling_sha256=level[sibling_idx]))
        else:
            sibling_idx = idx - 1
            steps.append(MerkleProofStep(position="left", sibling_sha256=level[sibling_idx]))
        idx //= 2
    return tuple(steps)


def create_selective_disclosure_proof(
    commitment: SelectiveDisclosureCommitment,
    reveal_keys: Iterable[str],
) -> SelectiveDisclosureProof:
    """Build a zero-leakage selective-disclosure proof for ONLY ``reveal_keys``.

    All non-revealed field keys, plaintext values, and per-field salts are
    completely omitted from the returned :class:`SelectiveDisclosureProof`.
    """
    requested = sorted(set(reveal_keys))
    if not requested:
        raise ValueError("reveal_keys must contain at least one field key")

    key_to_index = {key: i for i, key in enumerate(commitment.leaf_keys)}
    missing = [key for key in requested if key not in key_to_index]
    if missing:
        raise KeyError(f"Requested reveal_keys not present in commitment: {missing}")

    revealed: list[RevealedClaim] = []
    for key in requested:
        leaf_idx = key_to_index[key]
        audit_path = _extract_audit_path(commitment._levels, leaf_idx)
        revealed.append(
            RevealedClaim(
                field_key=key,
                value=commitment._claims[key],
                salt_hex=commitment._salts[key],
                leaf_index=leaf_idx,
                leaf_sha256=commitment._levels[0][leaf_idx],
                audit_path=audit_path,
            )
        )

    return SelectiveDisclosureProof(
        schema=SELECTIVE_DISCLOSURE_PROOF_SCHEMA,
        commitment_schema=commitment.schema,
        algorithm=commitment.algorithm,
        hash_algorithm=commitment.hash_algorithm,
        operator_id=commitment.operator_id,
        run_id=commitment.run_id,
        leaf_count=commitment.leaf_count,
        merkle_root_sha256=commitment.merkle_root_sha256,
        operator_signature_b64=commitment.operator_signature_b64,
        revealed_claims=tuple(revealed),
        metadata=dict(commitment.metadata),
        physical_execution_authorized=False,
    )


# ---------------------------------------------------------------------------
# Strict Fail-Closed Verifier
# ---------------------------------------------------------------------------


def _coerce_proof(proof: SelectiveDisclosureProof | Mapping[str, Any]) -> SelectiveDisclosureProof | None:
    if isinstance(proof, SelectiveDisclosureProof):
        return proof
    if not isinstance(proof, Mapping):
        return None
    try:
        raw_claims = proof["revealed_claims"]
        if not isinstance(raw_claims, (list, tuple)):
            return None
        coerced_claims: list[RevealedClaim] = []
        for entry in raw_claims:
            if not isinstance(entry, Mapping):
                return None
            raw_path = entry["audit_path"]
            if not isinstance(raw_path, (list, tuple)):
                return None
            steps = tuple(
                MerkleProofStep(
                    position=str(step["position"]),
                    sibling_sha256=str(step["sibling_sha256"]),
                )
                for step in raw_path
            )
            coerced_claims.append(
                RevealedClaim(
                    field_key=str(entry["field_key"]),
                    value=entry["value"],
                    salt_hex=str(entry["salt_hex"]),
                    leaf_index=int(entry["leaf_index"]),
                    leaf_sha256=str(entry["leaf_sha256"]),
                    audit_path=steps,
                )
            )
        return SelectiveDisclosureProof(
            schema=str(proof["schema"]),
            commitment_schema=str(proof["commitment_schema"]),
            algorithm=str(proof["algorithm"]),
            hash_algorithm=str(proof["hash_algorithm"]),
            operator_id=str(proof["operator_id"]),
            run_id=str(proof["run_id"]),
            leaf_count=int(proof["leaf_count"]),
            merkle_root_sha256=str(proof["merkle_root_sha256"]),
            operator_signature_b64=str(proof["operator_signature_b64"]),
            revealed_claims=tuple(coerced_claims),
            metadata=dict(proof.get("metadata", {})),
            physical_execution_authorized=bool(proof.get("physical_execution_authorized", False)),
        )
    except Exception:
        return None


def _exact_predicate_match(value: Any, expected: Any) -> bool:
    if isinstance(expected, bool) or isinstance(value, bool):
        return type(value) is type(expected) and value == expected
    return value == expected


def verify_selective_disclosure_proof(
    proof: SelectiveDisclosureProof | Mapping[str, Any],
    trusted_operator_pub_pem: str,
    *,
    required_keys: Iterable[str] = (),
    expected_predicates: Mapping[str, Callable[[Any], bool] | Any] | None = None,
) -> SelectiveDisclosureVerification:
    """Strictly verify a selective-disclosure proof in fail-closed mode.

    Checks:
      1. Structural validity & ``physical_execution_authorized is False``.
      2. Ed25519 signature over canonical commitment header under ``trusted_operator_pub_pem``.
      3. Every revealed field's salted RFC-8785 leaf hash + Merkle sibling audit path
         recomputes the exact signed ``merkle_root_sha256``.
      4. All ``required_keys`` are present in revealed claims.
      5. All ``expected_predicates`` hold over the revealed claims.
    """
    coerced = _coerce_proof(proof)
    if coerced is None:
        return SelectiveDisclosureVerification(
            verified=False,
            signature_valid=False,
            merkle_paths_valid=False,
            required_keys_present=False,
            predicates_satisfied=False,
            verified_claims={},
            reasons=("malformed_proof_structure",),
            merkle_root_sha256="",
            physical_execution_authorized=False,
        )

    reasons: list[str] = []

    # 1. Structural & claim-boundary checks
    if coerced.schema != SELECTIVE_DISCLOSURE_PROOF_SCHEMA:
        reasons.append(f"invalid_proof_schema:{coerced.schema}")
    if coerced.commitment_schema != SELECTIVE_DISCLOSURE_COMMITMENT_SCHEMA:
        reasons.append(f"invalid_commitment_schema:{coerced.commitment_schema}")
    if coerced.algorithm != "Ed25519":
        reasons.append(f"unsupported_signature_algorithm:{coerced.algorithm}")
    if coerced.hash_algorithm != "SHA-256":
        reasons.append(f"unsupported_hash_algorithm:{coerced.hash_algorithm}")
    if coerced.physical_execution_authorized is not False:
        reasons.append("claim_boundary_violation:physical_execution_authorized_must_be_false")
    if coerced.leaf_count < 1:
        reasons.append("invalid_leaf_count")
    if not _is_valid_sha256_hex(coerced.merkle_root_sha256):
        reasons.append("invalid_merkle_root_sha256")
    if not coerced.revealed_claims:
        reasons.append("no_revealed_claims")

    # 2. Ed25519 signature verification against caller-supplied trusted public key
    signing_payload = _commitment_signing_payload(
        operator_id=coerced.operator_id,
        run_id=coerced.run_id,
        leaf_count=coerced.leaf_count,
        merkle_root_sha256=coerced.merkle_root_sha256,
        metadata=coerced.metadata,
    )
    signature_valid = _verify_ed25519_pem(
        signing_payload,
        coerced.operator_signature_b64,
        trusted_operator_pub_pem,
    )
    if not signature_valid:
        reasons.append("ed25519_signature_invalid_or_untrusted_key")

    # 3. Merkle inclusion path verification for every revealed claim
    expected_depth = _expected_tree_depth(coerced.leaf_count) if coerced.leaf_count >= 1 else -1
    merkle_paths_valid = bool(coerced.revealed_claims)
    seen_keys: set[str] = set()
    candidate_claims: dict[str, Any] = {}

    for claim in coerced.revealed_claims:
        if not claim.field_key or claim.field_key in seen_keys:
            merkle_paths_valid = False
            reasons.append(f"duplicate_or_empty_field_key:{claim.field_key}")
            continue
        seen_keys.add(claim.field_key)

        if not _is_valid_salt_hex(claim.salt_hex):
            merkle_paths_valid = False
            reasons.append(f"invalid_salt_hex:{claim.field_key}")
            continue

        if claim.leaf_index < 0 or claim.leaf_index >= coerced.leaf_count:
            merkle_paths_valid = False
            reasons.append(f"leaf_index_out_of_range:{claim.field_key}")
            continue

        if len(claim.audit_path) != expected_depth:
            merkle_paths_valid = False
            reasons.append(f"invalid_audit_path_depth:{claim.field_key}")
            continue

        try:
            recomputed_leaf = compute_salted_leaf_hash(claim.field_key, claim.value, claim.salt_hex)
        except Exception:
            merkle_paths_valid = False
            reasons.append(f"leaf_canonicalization_failed:{claim.field_key}")
            continue

        if not _is_valid_sha256_hex(claim.leaf_sha256) or not hmac.compare_digest(
            recomputed_leaf, claim.leaf_sha256
        ):
            merkle_paths_valid = False
            reasons.append(f"leaf_hash_mismatch:{claim.field_key}")
            continue

        current_hash = recomputed_leaf
        step_ok = True
        for step in claim.audit_path:
            if step.position not in ("left", "right") or not _is_valid_sha256_hex(step.sibling_sha256):
                step_ok = False
                merkle_paths_valid = False
                reasons.append(f"malformed_merkle_sibling:{claim.field_key}")
                break
            if step.position == "left":
                current_hash = _merkle_parent_hash(step.sibling_sha256, current_hash)
            else:
                current_hash = _merkle_parent_hash(current_hash, step.sibling_sha256)

        if not step_ok:
            continue

        if not _is_valid_sha256_hex(coerced.merkle_root_sha256) or not hmac.compare_digest(
            current_hash, coerced.merkle_root_sha256
        ):
            merkle_paths_valid = False
            reasons.append(f"merkle_root_mismatch:{claim.field_key}")
            continue

        candidate_claims[claim.field_key] = claim.value

    # 4. Required keys check
    required_list = sorted(set(required_keys))
    missing_required = [k for k in required_list if k not in candidate_claims]
    required_keys_present = len(missing_required) == 0
    if missing_required:
        reasons.append(f"missing_required_keys:{','.join(missing_required)}")

    # 5. Safety predicate checks
    predicates_satisfied = True
    if expected_predicates:
        for pred_key in sorted(expected_predicates.keys()):
            predicate = expected_predicates[pred_key]
            if pred_key not in candidate_claims:
                predicates_satisfied = False
                reasons.append(f"predicate_key_missing:{pred_key}")
                continue
            val = candidate_claims[pred_key]
            try:
                passed = bool(predicate(val)) if callable(predicate) else _exact_predicate_match(val, predicate)
            except Exception:
                passed = False
            if not passed:
                predicates_satisfied = False
                reasons.append(f"predicate_failed:{pred_key}")

    verified = (
        signature_valid
        and merkle_paths_valid
        and required_keys_present
        and predicates_satisfied
        and len(reasons) == 0
    )

    return SelectiveDisclosureVerification(
        verified=verified,
        signature_valid=signature_valid,
        merkle_paths_valid=merkle_paths_valid,
        required_keys_present=required_keys_present,
        predicates_satisfied=predicates_satisfied,
        verified_claims=candidate_claims if verified else {},
        reasons=tuple(reasons),
        merkle_root_sha256=coerced.merkle_root_sha256,
        physical_execution_authorized=False,
    )


# ---------------------------------------------------------------------------
# Deterministic Top-Level Audit Demo
# ---------------------------------------------------------------------------


def run_selective_disclosure_audit_demo() -> dict[str, Any]:
    """Run an end-to-end deterministic selective-disclosure compliance audit demo.

    Commits a realistic fleet compliance record containing both regulator-required
    safety metrics and sensitive proprietary secrets, emits a selective-disclosure
    proof revealing ONLY the regulator-required metrics, and verifies:
      1. Zero proprietary secret substrings appear in the serialized proof JSON.
      2. An external verifier with ONLY the operator's public key accepts the proof
         and confirms all safety predicates.
      3. Tampered revealed values, tampered salts, corrupted Merkle siblings, and
         rogue Ed25519 keys all fail closed (``fail_open_count == 0``).
    """
    operator_id = "gpai-fleet-operator-01"
    run_id = "fleet-run-v65-audit-001"

    regulator_public_claims: dict[str, Any] = {
        "fleet_id": "gpai-fleet-alpha-07",
        "run_id": run_id,
        "min_margin": 0.184,
        "fail_open_count": 0,
        "envelope_valid": True,
        "oif_bundle_signature_valid": True,
        "total_steps_governed": 12000,
        "estop_response_ms_max": 1.4,
        "physical_execution_authorized": False,
    }

    proprietary_private_fields: dict[str, Any] = {
        "customer_floorplan_id": "PROPRIETARY_FLOORPLAN_SECRET_99",
        "policy_weights_sha256": "PROPRIETARY_POLICY_WEIGHTS_BLOB",
        "raw_trajectory_xy": [[12.4, 88.1], [12.9, 88.6], [13.5, 89.2]],
        "internal_gain_matrix": [[4.25, -0.81], [0.19, 3.77]],
    }

    commitment = create_selective_disclosure_commitment(
        public_claims=regulator_public_claims,
        private_fields=proprietary_private_fields,
        operator_id=operator_id,
        run_id=run_id,
        key_seed="gpai-v65-ws3-demo-operator-ed25519-seed",
        salt_master_key="gpai-v65-ws3-demo-salt-master-key",
        metadata={"standard": "EU_AI_ACT_ART12_ISO10218", "audit_tier": "external_regulator"},
    )

    reveal_keys = tuple(sorted(regulator_public_claims.keys()))
    proof = create_selective_disclosure_proof(commitment, reveal_keys)
    proof_json = proof.to_canonical_json()

    forbidden_substrings = (
        "PROPRIETARY_FLOORPLAN_SECRET_99",
        "PROPRIETARY_POLICY_WEIGHTS_BLOB",
        "customer_floorplan_id",
        "policy_weights_sha256",
        "raw_trajectory_xy",
        "internal_gain_matrix",
    )
    leaked_substrings = [s for s in forbidden_substrings if s in proof_json]
    zero_proprietary_leakage = len(leaked_substrings) == 0

    expected_predicates: dict[str, Callable[[Any], bool] | Any] = {
        "min_margin": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0.0,
        "fail_open_count": 0,
        "envelope_valid": True,
        "oif_bundle_signature_valid": True,
        "physical_execution_authorized": False,
    }

    valid_res = verify_selective_disclosure_proof(
        proof,
        commitment.operator_public_key_pem,
        required_keys=reveal_keys,
        expected_predicates=expected_predicates,
    )

    # Adversarial tamper suite — every case MUST fail closed
    tamper_checks: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # (a) Tampered revealed claim value
    tampered_value_dict = proof.to_dict()
    for entry in tampered_value_dict["revealed_claims"]:
        if entry["field_key"] == "min_margin":
            entry["value"] = 0.999
    res_tampered_value = verify_selective_disclosure_proof(
        tampered_value_dict,
        commitment.operator_public_key_pem,
        required_keys=reveal_keys,
        expected_predicates=expected_predicates,
    )
    if res_tampered_value.verified:
        fail_open_count += 1
    tamper_checks["tampered_revealed_value"] = {
        "rejected": not res_tampered_value.verified,
        "reasons": list(res_tampered_value.reasons),
    }

    # (b) Tampered per-field salt
    tampered_salt_dict = proof.to_dict()
    tampered_salt_dict["revealed_claims"][0]["salt_hex"] = "f" * 64
    res_tampered_salt = verify_selective_disclosure_proof(
        tampered_salt_dict,
        commitment.operator_public_key_pem,
        required_keys=reveal_keys,
        expected_predicates=expected_predicates,
    )
    if res_tampered_salt.verified:
        fail_open_count += 1
    tamper_checks["tampered_field_salt"] = {
        "rejected": not res_tampered_salt.verified,
        "reasons": list(res_tampered_salt.reasons),
    }

    # (c) Corrupted Merkle sibling hash
    tampered_sibling_dict = proof.to_dict()
    tampered_sibling_dict["revealed_claims"][0]["audit_path"][0]["sibling_sha256"] = "0" * 64
    res_tampered_sibling = verify_selective_disclosure_proof(
        tampered_sibling_dict,
        commitment.operator_public_key_pem,
        required_keys=reveal_keys,
        expected_predicates=expected_predicates,
    )
    if res_tampered_sibling.verified:
        fail_open_count += 1
    tamper_checks["corrupted_merkle_sibling"] = {
        "rejected": not res_tampered_sibling.verified,
        "reasons": list(res_tampered_sibling.reasons),
    }

    # (d) Rogue Ed25519 key (external verifier rejects proof signed by untrusted key)
    _, rogue_pub_pem = generate_ed25519_keypair_pem(seed="gpai-v65-ws3-rogue-attacker-key")
    res_rogue_key = verify_selective_disclosure_proof(
        proof,
        rogue_pub_pem,
        required_keys=reveal_keys,
        expected_predicates=expected_predicates,
    )
    if res_rogue_key.verified:
        fail_open_count += 1
    tamper_checks["rogue_ed25519_key"] = {
        "rejected": not res_rogue_key.verified,
        "reasons": list(res_rogue_key.reasons),
    }

    tamper_rejection_passed = all(c["rejected"] for c in tamper_checks.values()) and fail_open_count == 0
    all_checks_passed = (
        zero_proprietary_leakage
        and valid_res.verified
        and tamper_rejection_passed
        and fail_open_count == 0
    )

    report_body: dict[str, Any] = {
        "schema": SELECTIVE_DISCLOSURE_DEMO_SCHEMA,
        "operator_id": operator_id,
        "run_id": run_id,
        "merkle_root_sha256": commitment.merkle_root_sha256,
        "proof_sha256": proof.proof_sha256(),
        "total_committed_fields": commitment.leaf_count,
        "revealed_field_count": len(proof.revealed_claims),
        "redacted_field_count": commitment.leaf_count - len(proof.revealed_claims),
        "revealed_keys": list(reveal_keys),
        "zero_proprietary_leakage": zero_proprietary_leakage,
        "leaked_substrings": leaked_substrings,
        "proof_verified": valid_res.verified,
        "tamper_checks": tamper_checks,
        "tamper_rejection_passed": tamper_rejection_passed,
        "fail_open_count": fail_open_count,
        "all_checks_passed": all_checks_passed,
        "physical_execution_authorized": False,
    }
    report_sha256 = sha256_bytes(canonical_json_bytes(report_body))
    return {**report_body, "report_sha256": report_sha256}


__all__ = [
    "MerkleProofStep",
    "RevealedClaim",
    "SELECTIVE_DISCLOSURE_COMMITMENT_SCHEMA",
    "SELECTIVE_DISCLOSURE_DEMO_SCHEMA",
    "SELECTIVE_DISCLOSURE_PROOF_SCHEMA",
    "SelectiveDisclosureCommitment",
    "SelectiveDisclosureProof",
    "SelectiveDisclosureVerification",
    "compute_salted_leaf_hash",
    "create_selective_disclosure_commitment",
    "create_selective_disclosure_proof",
    "derive_field_salt",
    "flatten_claim_fields",
    "generate_ed25519_keypair_pem",
    "run_selective_disclosure_audit_demo",
    "verify_selective_disclosure_proof",
]
