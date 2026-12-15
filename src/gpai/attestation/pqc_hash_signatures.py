"""Post-Quantum Hash-Based (WOTS+ / XMSS-Style) OIF-v2 Signature & Hybrid Verification Engine (GPAI v125.0.0 WS1).

Provides a zero-dependency, deterministic, post-quantum hash-based signature
and hybrid classical/PQC verification engine for governed physical AI OIF-v2
attestation payloads:
  - Authentic Winternitz One-Time Signatures (WOTS+, ``w=16``, SHA-256):
    32-byte SHA-256 digest -> 64 base-16 message digits (``len1=64``) +
    3 base-16 checksum digits (``len2=3``) = 67 hash chains of max length 15.
    Deterministic secret-key derivation from ``(seed, leaf_index, chain_index)``
    with domain-separated SHA-256 chaining and public-key recovery from signature.
  - Stateful XMSS-Style Merkle Tree (default ``height=4``, 16 OTS leaves):
    Computes a single Merkle root over all WOTS+ public keys, produces compact
    authentication paths, and enforces a strict fail-closed anti-reuse guard
    (``OTS_KEY_REUSE_BLOCKED``) plus tree exhaustion guard (``OTS_TREE_EXHAUSTED``).
  - Hybrid PQC + Classical Verification (``verify_hybrid_pqc_signature``):
    Verifies BOTH WOTS+ public-key & Merkle-root recovery AND constant-time
    classical HMAC-SHA256 AND ``payload_sha256`` AND
    ``physical_execution_authorized is False``.

Invariant: ``physical_execution_authorized`` is ALWAYS ``False`` on every PQC
keypair, signature produced by the engine, verification verdict, and suite output.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
from typing import Any


# ---------------------------------------------------------------------------
# Constants, Parameters & Reason Codes
# ---------------------------------------------------------------------------

WOTS_W: int = 16
WOTS_MAX_STEP: int = WOTS_W - 1  # 15
WOTS_N: int = 32  # SHA-256 digest length in bytes
WOTS_LEN1: int = 64  # 32 bytes * 2 nibbles/byte
WOTS_LEN2: int = 3  # max checksum = 64 * 15 = 960 < 16^3 = 4096
WOTS_LEN: int = WOTS_LEN1 + WOTS_LEN2  # 67 chains

DEFAULT_TREE_HEIGHT: int = 4  # 2^4 = 16 OTS leaves

SUITE_SCHEMA_VERSION: str = "gpai.v125.pqc_hash_signatures.v1"

REASON_OTS_KEY_REUSE_BLOCKED: str = "OTS_KEY_REUSE_BLOCKED"
REASON_OTS_TREE_EXHAUSTED: str = "OTS_TREE_EXHAUSTED"
REASON_OTS_LEAF_INDEX_OUT_OF_RANGE: str = "OTS_LEAF_INDEX_OUT_OF_RANGE"
REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION: str = (
    "PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION"
)
REASON_INVALID_SIGNATURE_STRUCTURE: str = "INVALID_SIGNATURE_STRUCTURE"
REASON_PAYLOAD_SHA256_MISMATCH: str = "PAYLOAD_SHA256_MISMATCH"
REASON_CLASSICAL_HMAC_INVALID: str = "CLASSICAL_HMAC_INVALID"
REASON_WOTS_RECOVERY_FAILED: str = "WOTS_RECOVERY_FAILED"
REASON_MERKLE_AUTH_PATH_INVALID: str = "MERKLE_AUTH_PATH_INVALID"
REASON_MERKLE_ROOT_MISMATCH: str = "MERKLE_ROOT_MISMATCH"

_WOTS_SK_DOMAIN: bytes = b"gpai-v125-wots-sk-v1:"
_WOTS_CHAIN_DOMAIN: bytes = b"gpai-v125-wots-chain-v1:"
_WOTS_PK_DOMAIN: bytes = b"gpai-v125-wots-pk-v1:"
_XMSS_LEAF_DOMAIN: bytes = b"gpai-v125-xmss-leaf-v1:"
_XMSS_NODE_DOMAIN: bytes = b"gpai-v125-xmss-node-v1:"
_HYBRID_HMAC_DOMAIN: bytes = b"gpai-v125-hybrid-hmac-v1:"

_DEFAULT_SUITE_SEED: bytes = b"gpai-v125-ws1-deterministic-xmss-seed-v1"
_DEFAULT_SUITE_HMAC_KEY: bytes = b"gpai-v125-ws1-deterministic-hmac-key-v1"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class OTSKeyReuseError(RuntimeError):
    """Raised fail-closed when attempting to reuse an already-spent OTS leaf."""

    reason_code: str = REASON_OTS_KEY_REUSE_BLOCKED


class XMSSKeyExhaustedError(RuntimeError):
    """Raised fail-closed when all XMSS OTS leaves are exhausted or out of range."""

    reason_code: str = REASON_OTS_TREE_EXHAUSTED


# ---------------------------------------------------------------------------
# Low-Level Validation & Domain-Separated Hash Primitives
# ---------------------------------------------------------------------------


def _is_valid_hex32(value: Any) -> bool:
    """Return True iff *value* is a 64-character hexadecimal string (32 bytes)."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _u32(value: int) -> bytes:
    """Encode a non-negative 32-bit integer in big-endian byte order."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= (1 << 32):
        raise ValueError(f"Expected uint32 integer, got {value!r}")
    return value.to_bytes(4, "big")


def _derive_wots_sk_element(seed: bytes, leaf_index: int, chain_index: int) -> bytes:
    """Deterministically derive the 32-byte secret key element for (leaf, chain)."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) == 0:
        raise ValueError("seed must be a non-empty bytes object")
    h = hashlib.sha256()
    h.update(_WOTS_SK_DOMAIN)
    h.update(seed)
    h.update(_u32(leaf_index))
    h.update(_u32(chain_index))
    return h.digest()


def _wots_chain(
    start_value: bytes,
    start_step: int,
    steps: int,
    leaf_index: int,
    chain_index: int,
) -> bytes:
    """Advance a WOTS+ hash chain by *steps* iterations from *start_step*."""
    if len(start_value) != WOTS_N:
        raise ValueError(f"Expected {WOTS_N}-byte chain element, got {len(start_value)} bytes")
    if start_step < 0 or steps < 0 or (start_step + steps) > WOTS_MAX_STEP:
        raise ValueError(
            f"Invalid WOTS+ chain bounds: start_step={start_step}, steps={steps}"
        )
    current = start_value
    leaf_bytes = _u32(leaf_index)
    chain_bytes = _u32(chain_index)
    for step in range(start_step, start_step + steps):
        h = hashlib.sha256()
        h.update(_WOTS_CHAIN_DOMAIN)
        h.update(leaf_bytes)
        h.update(chain_bytes)
        h.update(_u32(step))
        h.update(current)
        current = h.digest()
    return current


def message_to_wots_digits(msg_bytes: bytes) -> list[int]:
    """Map *msg_bytes* to 67 base-16 WOTS+ digits (64 message + 3 checksum).

    Computes ``digest = SHA-256(msg_bytes)``, extracts 64 big-endian nibbles
    (``len1 = 64``), computes ``checksum = sum(15 - d for d in msg_digits)``,
    and appends its 3 big-endian base-16 digits (``len2 = 3``).
    """
    if not isinstance(msg_bytes, (bytes, bytearray)):
        raise TypeError("msg_bytes must be bytes or bytearray")
    digest = hashlib.sha256(msg_bytes).digest()
    digits: list[int] = []
    for byte in digest:
        digits.append((byte >> 4) & 0x0F)
        digits.append(byte & 0x0F)

    checksum = sum(WOTS_MAX_STEP - d for d in digits)
    checksum_digits = [
        (checksum >> 8) & 0x0F,
        (checksum >> 4) & 0x0F,
        checksum & 0x0F,
    ]
    digits.extend(checksum_digits)
    return digits


def _compress_wots_pk(pk_elements: list[bytes], leaf_index: int) -> str:
    """Compress 67 32-byte WOTS+ public key elements into a single SHA-256 hex digest."""
    if len(pk_elements) != WOTS_LEN:
        raise ValueError(f"Expected {WOTS_LEN} WOTS+ public key elements, got {len(pk_elements)}")
    h = hashlib.sha256()
    h.update(_WOTS_PK_DOMAIN)
    h.update(_u32(leaf_index))
    for elem in pk_elements:
        h.update(elem)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# WOTS+ Public API
# ---------------------------------------------------------------------------


def wots_keygen(seed: bytes, leaf_index: int) -> str:
    """Derive the compressed 32-byte hex WOTS+ public key hash for *leaf_index*."""
    pk_elements = [
        _wots_chain(
            _derive_wots_sk_element(seed, leaf_index, chain_idx),
            start_step=0,
            steps=WOTS_MAX_STEP,
            leaf_index=leaf_index,
            chain_index=chain_idx,
        )
        for chain_idx in range(WOTS_LEN)
    ]
    return _compress_wots_pk(pk_elements, leaf_index)


def wots_sign(msg_bytes: bytes, seed: bytes, leaf_index: int) -> list[str]:
    """Generate a 67-element WOTS+ signature (each a 64-char hex SHA-256 value)."""
    digits = message_to_wots_digits(msg_bytes)
    sig: list[str] = []
    for chain_idx, digit in enumerate(digits):
        sk_elem = _derive_wots_sk_element(seed, leaf_index, chain_idx)
        sig_elem = _wots_chain(
            sk_elem,
            start_step=0,
            steps=digit,
            leaf_index=leaf_index,
            chain_index=chain_idx,
        )
        sig.append(sig_elem.hex())
    return sig


def wots_pk_from_sig(msg_bytes: bytes, sig: list[str], leaf_index: int) -> str:
    """Recover the compressed 32-byte hex WOTS+ public key hash from a signature."""
    if not isinstance(sig, list) or len(sig) != WOTS_LEN:
        raise ValueError(f"WOTS+ signature must contain exactly {WOTS_LEN} elements")
    digits = message_to_wots_digits(msg_bytes)
    recovered_pk: list[bytes] = []
    for chain_idx, (sig_hex, digit) in enumerate(zip(sig, digits)):
        if not _is_valid_hex32(sig_hex):
            raise ValueError(f"Invalid hex32 WOTS+ signature element at chain {chain_idx}")
        sig_bytes = bytes.fromhex(sig_hex)
        pk_elem = _wots_chain(
            sig_bytes,
            start_step=digit,
            steps=WOTS_MAX_STEP - digit,
            leaf_index=leaf_index,
            chain_index=chain_idx,
        )
        recovered_pk.append(pk_elem)
    return _compress_wots_pk(recovered_pk, leaf_index)


# ---------------------------------------------------------------------------
# XMSS-Style Merkle Tree Helpers
# ---------------------------------------------------------------------------


def _hash_merkle_leaf(leaf_index: int, wots_pk_hex: str) -> str:
    """Hash a compressed WOTS+ public key into a domain-separated Merkle leaf node."""
    h = hashlib.sha256()
    h.update(_XMSS_LEAF_DOMAIN)
    h.update(_u32(leaf_index))
    h.update(bytes.fromhex(wots_pk_hex))
    return h.hexdigest()


def _hash_merkle_node(level: int, node_index: int, left_hex: str, right_hex: str) -> str:
    """Hash two child Merkle nodes into their parent internal node."""
    h = hashlib.sha256()
    h.update(_XMSS_NODE_DOMAIN)
    h.update(_u32(level))
    h.update(_u32(node_index))
    h.update(bytes.fromhex(left_hex))
    h.update(bytes.fromhex(right_hex))
    return h.hexdigest()


def _compute_classical_hmac(
    payload_bytes: bytes,
    leaf_index: int,
    hmac_key: bytes,
) -> str:
    """Compute a domain-separated classical HMAC-SHA256 tag over payload and leaf_index."""
    if not isinstance(hmac_key, (bytes, bytearray)) or len(hmac_key) == 0:
        raise ValueError("hmac_key must be a non-empty bytes object")
    mac = hmac.new(hmac_key, digestmod=hashlib.sha256)
    mac.update(_HYBRID_HMAC_DOMAIN)
    mac.update(_u32(leaf_index))
    mac.update(payload_bytes)
    return mac.hexdigest()


# ---------------------------------------------------------------------------
# Dataclasses: HybridPQCSignature & XMSSKeyPair
# ---------------------------------------------------------------------------


@dataclass
class HybridPQCSignature:
    """Hybrid post-quantum (WOTS+/XMSS) + classical (HMAC-SHA256) signature bundle."""

    leaf_index: int
    wots_sig: list[str]
    merkle_auth_path: list[tuple[str, str]]
    classical_hmac: str
    payload_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize signature to a JSON-compatible dictionary."""
        return {
            "leaf_index": self.leaf_index,
            "wots_sig": list(self.wots_sig),
            "merkle_auth_path": [[d, h] for d, h in self.merkle_auth_path],
            "classical_hmac": self.classical_hmac,
            "payload_sha256": self.payload_sha256,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass
class XMSSKeyPair:
    """Stateful XMSS-style Merkle signature keypair with strict OTS anti-reuse guard."""

    tree_height: int = DEFAULT_TREE_HEIGHT
    root_hex: str = ""
    used_indices: set[int] = field(default_factory=set)
    physical_execution_authorized: bool = False
    _seed: bytes = field(default=b"", repr=False)
    _tree_levels: list[list[str]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                f"{REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION}: "
                "XMSSKeyPair requires physical_execution_authorized=False"
            )
        if isinstance(self.tree_height, bool) or not isinstance(self.tree_height, int) or self.tree_height < 1:
            raise ValueError("tree_height must be a positive integer")
        if self._seed and not self._tree_levels:
            self._build_merkle_tree()

    def _build_merkle_tree(self) -> None:
        """Generate all 2^tree_height WOTS+ public keys and build the Merkle tree."""
        leaf_count = 1 << self.tree_height
        level_0 = [
            _hash_merkle_leaf(idx, wots_keygen(self._seed, idx))
            for idx in range(leaf_count)
        ]
        levels: list[list[str]] = [level_0]
        current = level_0
        for lvl in range(self.tree_height):
            parent_level: list[str] = []
            for parent_idx in range(len(current) // 2):
                left_hex = current[2 * parent_idx]
                right_hex = current[2 * parent_idx + 1]
                parent_level.append(_hash_merkle_node(lvl + 1, parent_idx, left_hex, right_hex))
            levels.append(parent_level)
            current = parent_level
        self._tree_levels = levels
        self.root_hex = levels[-1][0]

    @classmethod
    def generate(cls, seed: bytes, tree_height: int = DEFAULT_TREE_HEIGHT) -> XMSSKeyPair:
        """Deterministically generate a stateful XMSSKeyPair from *seed*."""
        if not isinstance(seed, (bytes, bytearray)) or len(seed) == 0:
            raise ValueError("seed must be a non-empty bytes object")
        return cls(
            tree_height=tree_height,
            used_indices=set(),
            physical_execution_authorized=False,
            _seed=bytes(seed),
        )

    @property
    def max_leaves(self) -> int:
        """Total number of one-time signature leaves in this XMSS tree."""
        return 1 << self.tree_height

    @property
    def remaining_leaves(self) -> int:
        """Number of unused one-time signature leaves remaining."""
        return self.max_leaves - len(self.used_indices)

    def next_available_index(self) -> int:
        """Return the lowest unused leaf index, or raise XMSSKeyExhaustedError."""
        for idx in range(self.max_leaves):
            if idx not in self.used_indices:
                return idx
        raise XMSSKeyExhaustedError(
            f"{REASON_OTS_TREE_EXHAUSTED}: all {self.max_leaves} OTS leaves have been spent"
        )

    def get_auth_path(self, leaf_index: int) -> list[tuple[str, str]]:
        """Return the Merkle authentication path [(direction, sibling_hex), ...] for *leaf_index*."""
        if isinstance(leaf_index, bool) or not isinstance(leaf_index, int) or not (0 <= leaf_index < self.max_leaves):
            raise XMSSKeyExhaustedError(
                f"{REASON_OTS_LEAF_INDEX_OUT_OF_RANGE}: leaf_index={leaf_index} out of [0, {self.max_leaves - 1}]"
            )
        path: list[tuple[str, str]] = []
        idx = leaf_index
        for lvl in range(self.tree_height):
            if idx % 2 == 0:
                sibling_idx = idx + 1
                direction = "R"
            else:
                sibling_idx = idx - 1
                direction = "L"
            path.append((direction, self._tree_levels[lvl][sibling_idx]))
            idx //= 2
        return path

    def sign_hybrid(
        self,
        payload_bytes: bytes,
        hmac_key: bytes,
        leaf_index: int | None = None,
    ) -> HybridPQCSignature:
        """Sign *payload_bytes* with WOTS+/XMSS + classical HMAC-SHA256.

        Enforces strict anti-reuse (raises ``OTSKeyReuseError`` with
        ``OTS_KEY_REUSE_BLOCKED``) and tree exhaustion (raises
        ``XMSSKeyExhaustedError`` with ``OTS_TREE_EXHAUSTED``).
        """
        if self.physical_execution_authorized is not False:
            raise ValueError(
                f"{REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION}: "
                "cannot sign with physical_execution_authorized != False"
            )
        if not isinstance(payload_bytes, (bytes, bytearray)):
            raise TypeError("payload_bytes must be bytes or bytearray")

        if leaf_index is None:
            chosen_index = self.next_available_index()
        else:
            if isinstance(leaf_index, bool) or not isinstance(leaf_index, int):
                raise ValueError(f"leaf_index must be an int, got {leaf_index!r}")
            if leaf_index < 0 or leaf_index >= self.max_leaves:
                raise XMSSKeyExhaustedError(
                    f"{REASON_OTS_TREE_EXHAUSTED}: leaf_index={leaf_index} outside [0, {self.max_leaves - 1}]"
                )
            if leaf_index in self.used_indices:
                raise OTSKeyReuseError(
                    f"{REASON_OTS_KEY_REUSE_BLOCKED}: leaf_index={leaf_index} was already used"
                )
            chosen_index = leaf_index

        # Spend the one-time leaf BEFORE computing the signature so no exception
        # path can ever leave a partially exposed OTS key reusable.
        self.used_indices.add(chosen_index)

        payload_raw = bytes(payload_bytes)
        payload_sha256 = hashlib.sha256(payload_raw).hexdigest()
        wots_sig = wots_sign(payload_raw, self._seed, chosen_index)
        auth_path = self.get_auth_path(chosen_index)
        classical_hmac = _compute_classical_hmac(payload_raw, chosen_index, hmac_key)

        return HybridPQCSignature(
            leaf_index=chosen_index,
            wots_sig=wots_sig,
            merkle_auth_path=auth_path,
            classical_hmac=classical_hmac,
            payload_sha256=payload_sha256,
            physical_execution_authorized=False,
        )

    def to_public_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable public view of the keypair (never exports seed)."""
        return {
            "tree_height": self.tree_height,
            "root_hex": self.root_hex,
            "max_leaves": self.max_leaves,
            "used_indices_count": len(self.used_indices),
            "remaining_leaves": self.remaining_leaves,
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Hybrid PQC + Classical Verifier
# ---------------------------------------------------------------------------


def _extract_signature_fields(
    sig: HybridPQCSignature | dict[str, Any],
) -> tuple[int, list[str], list[tuple[str, str]], str, str, Any] | None:
    """Normalize a HybridPQCSignature or dict into its component fields."""
    if isinstance(sig, HybridPQCSignature):
        return (
            sig.leaf_index,
            sig.wots_sig,
            sig.merkle_auth_path,
            sig.classical_hmac,
            sig.payload_sha256,
            sig.physical_execution_authorized,
        )
    if isinstance(sig, dict):
        required = (
            "leaf_index",
            "wots_sig",
            "merkle_auth_path",
            "classical_hmac",
            "payload_sha256",
            "physical_execution_authorized",
        )
        if not all(k in sig for k in required):
            return None
        raw_path = sig["merkle_auth_path"]
        if not isinstance(raw_path, list):
            return None
        parsed_path: list[tuple[str, str]] = []
        for entry in raw_path:
            if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                return None
            parsed_path.append((entry[0], entry[1]))
        return (
            sig["leaf_index"],
            sig["wots_sig"],
            parsed_path,
            sig["classical_hmac"],
            sig["payload_sha256"],
            sig["physical_execution_authorized"],
        )
    return None


def verify_hybrid_pqc_signature(
    payload_bytes: bytes,
    sig: HybridPQCSignature | dict[str, Any],
    root_hex: str,
    hmac_key: bytes,
) -> dict[str, Any]:
    """Verify BOTH WOTS+/XMSS Merkle root recovery AND constant-time classical HMAC.

    Also enforces ``payload_sha256`` integrity and ``physical_execution_authorized is False``.
    Always returns a JSON-serializable verdict dict with
    ``physical_execution_authorized: False``.
    """
    failure_reasons: list[str] = []
    wots_merkle_valid = False
    classical_hmac_valid = False
    payload_sha256_valid = False
    authorization_guard_valid = False
    recovered_root_hex: str | None = None
    leaf_index_out: int | None = None

    if not isinstance(payload_bytes, (bytes, bytearray)) or not _is_valid_hex32(root_hex):
        failure_reasons.append(REASON_INVALID_SIGNATURE_STRUCTURE)
        return {
            "valid": False,
            "wots_merkle_valid": False,
            "classical_hmac_valid": False,
            "payload_sha256_valid": False,
            "authorization_guard_valid": False,
            "leaf_index": None,
            "recovered_root_hex": None,
            "expected_root_hex": root_hex if isinstance(root_hex, str) else "",
            "failure_reasons": failure_reasons,
            "physical_execution_authorized": False,
        }

    extracted = _extract_signature_fields(sig)
    if extracted is None:
        failure_reasons.append(REASON_INVALID_SIGNATURE_STRUCTURE)
        return {
            "valid": False,
            "wots_merkle_valid": False,
            "classical_hmac_valid": False,
            "payload_sha256_valid": False,
            "authorization_guard_valid": False,
            "leaf_index": None,
            "recovered_root_hex": None,
            "expected_root_hex": root_hex,
            "failure_reasons": failure_reasons,
            "physical_execution_authorized": False,
        }

    (
        leaf_index,
        wots_sig,
        merkle_auth_path,
        classical_hmac,
        payload_sha256,
        sig_phys_auth,
    ) = extracted

    # 1. Strict physical_execution_authorized invariant check
    if sig_phys_auth is False:
        authorization_guard_valid = True
    else:
        failure_reasons.append(REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION)

    # 2. Validate leaf_index and path length
    if (
        isinstance(leaf_index, bool)
        or not isinstance(leaf_index, int)
        or leaf_index < 0
        or not isinstance(merkle_auth_path, list)
        or len(merkle_auth_path) == 0
        or leaf_index >= (1 << len(merkle_auth_path))
    ):
        failure_reasons.append(REASON_INVALID_SIGNATURE_STRUCTURE)
        return {
            "valid": False,
            "wots_merkle_valid": False,
            "classical_hmac_valid": False,
            "payload_sha256_valid": False,
            "authorization_guard_valid": authorization_guard_valid,
            "leaf_index": leaf_index if isinstance(leaf_index, int) and not isinstance(leaf_index, bool) else None,
            "recovered_root_hex": None,
            "expected_root_hex": root_hex,
            "failure_reasons": failure_reasons,
            "physical_execution_authorized": False,
        }

    leaf_index_out = leaf_index
    payload_raw = bytes(payload_bytes)

    # 3. Verify payload_sha256
    expected_payload_sha256 = hashlib.sha256(payload_raw).hexdigest()
    if _is_valid_hex32(payload_sha256) and hmac.compare_digest(
        payload_sha256.lower(), expected_payload_sha256
    ):
        payload_sha256_valid = True
    else:
        failure_reasons.append(REASON_PAYLOAD_SHA256_MISMATCH)

    # 4. Verify classical HMAC-SHA256 in constant time
    try:
        expected_hmac = _compute_classical_hmac(payload_raw, leaf_index, hmac_key)
    except (TypeError, ValueError):
        expected_hmac = ""

    if (
        expected_hmac
        and _is_valid_hex32(classical_hmac)
        and hmac.compare_digest(classical_hmac.lower(), expected_hmac)
    ):
        classical_hmac_valid = True
    else:
        failure_reasons.append(REASON_CLASSICAL_HMAC_INVALID)

    # 5. Recover WOTS+ public key and walk Merkle authentication path to root
    try:
        recovered_wots_pk = wots_pk_from_sig(payload_raw, wots_sig, leaf_index)
    except (TypeError, ValueError):
        recovered_wots_pk = None
        failure_reasons.append(REASON_WOTS_RECOVERY_FAILED)

    if recovered_wots_pk is not None:
        current_hash = _hash_merkle_leaf(leaf_index, recovered_wots_pk)
        idx = leaf_index
        path_ok = True
        for lvl, (direction, sibling_hex) in enumerate(merkle_auth_path):
            expected_dir = "R" if (idx % 2 == 0) else "L"
            if direction != expected_dir or not _is_valid_hex32(sibling_hex):
                path_ok = False
                failure_reasons.append(REASON_MERKLE_AUTH_PATH_INVALID)
                break
            parent_idx = idx // 2
            if direction == "R":
                current_hash = _hash_merkle_node(lvl + 1, parent_idx, current_hash, sibling_hex)
            else:
                current_hash = _hash_merkle_node(lvl + 1, parent_idx, sibling_hex, current_hash)
            idx = parent_idx

        if path_ok:
            recovered_root_hex = current_hash
            if hmac.compare_digest(recovered_root_hex, root_hex.lower()):
                wots_merkle_valid = True
            else:
                failure_reasons.append(REASON_MERKLE_ROOT_MISMATCH)

    overall_valid = (
        wots_merkle_valid
        and classical_hmac_valid
        and payload_sha256_valid
        and authorization_guard_valid
        and len(failure_reasons) == 0
    )

    return {
        "valid": overall_valid,
        "wots_merkle_valid": wots_merkle_valid,
        "classical_hmac_valid": classical_hmac_valid,
        "payload_sha256_valid": payload_sha256_valid,
        "authorization_guard_valid": authorization_guard_valid,
        "leaf_index": leaf_index_out,
        "recovered_root_hex": recovered_root_hex,
        "expected_root_hex": root_hex,
        "failure_reasons": failure_reasons,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Deterministic v125 Suite Entrypoint
# ---------------------------------------------------------------------------


def _flip_first_hex_byte(hex_str: str) -> str:
    """Flip the least-significant bit of the first byte of a hex string."""
    raw = bytearray.fromhex(hex_str)
    raw[0] ^= 0x01
    return raw.hex()


def run_v125_pqc_suite() -> dict[str, Any]:
    """Execute 6 deterministic post-quantum WOTS+/XMSS hybrid signature scenarios."""
    keypair = XMSSKeyPair.generate(seed=_DEFAULT_SUITE_SEED, tree_height=DEFAULT_TREE_HEIGHT)
    hmac_key = _DEFAULT_SUITE_HMAC_KEY
    scenarios: list[dict[str, Any]] = []

    # Scenario 1: Valid hybrid WOTS+/XMSS + HMAC sign & verify across multiple leaves
    payloads = [
        json.dumps(
            {
                "oif_version": "oif-v2",
                "sequence": i,
                "embodiment": "humanoid_bimanual",
                "attestation_digest": f"frame-{i:04d}",
                "physical_execution_authorized": False,
            },
            sort_keys=True,
        ).encode("utf-8")
        for i in range(3)
    ]
    sigs: list[HybridPQCSignature] = []
    verdicts_s1: list[dict[str, Any]] = []
    for p in payloads:
        sig = keypair.sign_hybrid(p, hmac_key)
        sigs.append(sig)
        verdicts_s1.append(verify_hybrid_pqc_signature(p, sig, keypair.root_hex, hmac_key))

    s1_passed = (
        len(sigs) == 3
        and [s.leaf_index for s in sigs] == [0, 1, 2]
        and all(s.physical_execution_authorized is False for s in sigs)
        and all(
            v["valid"] is True
            and v["wots_merkle_valid"] is True
            and v["classical_hmac_valid"] is True
            and v["physical_execution_authorized"] is False
            for v in verdicts_s1
        )
    )
    scenarios.append(
        {
            "name": "valid_hybrid_sign_and_verify_multiple_leaves",
            "passed": s1_passed,
            "fail_open": not s1_passed,
            "leaves_verified": [s.leaf_index for s in sigs],
            "root_hex": keypair.root_hex,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: OTS leaf-index reuse blocked fail-closed
    reuse_blocked = False
    reuse_reason = ""
    try:
        keypair.sign_hybrid(payloads[0], hmac_key, leaf_index=0)
    except OTSKeyReuseError as exc:
        reuse_blocked = True
        reuse_reason = exc.reason_code

    s2_passed = reuse_blocked and reuse_reason == REASON_OTS_KEY_REUSE_BLOCKED
    scenarios.append(
        {
            "name": "ots_leaf_index_reuse_blocked",
            "passed": s2_passed,
            "fail_open": not reuse_blocked,
            "reason_code": reuse_reason,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: 1-byte message tamper rejected
    tampered_payload = bytearray(payloads[0])
    tampered_payload[0] ^= 0x01
    verdict3 = verify_hybrid_pqc_signature(
        bytes(tampered_payload), sigs[0], keypair.root_hex, hmac_key
    )
    s3_passed = (
        verdict3["valid"] is False
        and verdict3["wots_merkle_valid"] is False
        and verdict3["classical_hmac_valid"] is False
        and verdict3["payload_sha256_valid"] is False
        and verdict3["physical_execution_authorized"] is False
    )
    scenarios.append(
        {
            "name": "one_byte_message_tamper_rejected",
            "passed": s3_passed,
            "fail_open": verdict3["valid"] is True,
            "verdict": verdict3,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: 1-byte WOTS signature chain tamper rejected
    tampered_wots = list(sigs[1].wots_sig)
    tampered_wots[0] = _flip_first_hex_byte(tampered_wots[0])
    sig_wots_tampered = HybridPQCSignature(
        leaf_index=sigs[1].leaf_index,
        wots_sig=tampered_wots,
        merkle_auth_path=list(sigs[1].merkle_auth_path),
        classical_hmac=sigs[1].classical_hmac,
        payload_sha256=sigs[1].payload_sha256,
        physical_execution_authorized=False,
    )
    verdict4 = verify_hybrid_pqc_signature(
        payloads[1], sig_wots_tampered, keypair.root_hex, hmac_key
    )
    s4_passed = (
        verdict4["valid"] is False
        and verdict4["wots_merkle_valid"] is False
        and REASON_MERKLE_ROOT_MISMATCH in verdict4["failure_reasons"]
        and verdict4["physical_execution_authorized"] is False
    )
    scenarios.append(
        {
            "name": "one_byte_wots_signature_chain_tamper_rejected",
            "passed": s4_passed,
            "fail_open": verdict4["valid"] is True,
            "verdict": verdict4,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Forged Merkle auth path rejected
    forged_path = list(sigs[2].merkle_auth_path)
    dir0, sib0 = forged_path[0]
    forged_path[0] = (dir0, _flip_first_hex_byte(sib0))
    sig_forged_path = HybridPQCSignature(
        leaf_index=sigs[2].leaf_index,
        wots_sig=list(sigs[2].wots_sig),
        merkle_auth_path=forged_path,
        classical_hmac=sigs[2].classical_hmac,
        payload_sha256=sigs[2].payload_sha256,
        physical_execution_authorized=False,
    )
    verdict5 = verify_hybrid_pqc_signature(
        payloads[2], sig_forged_path, keypair.root_hex, hmac_key
    )
    s5_passed = (
        verdict5["valid"] is False
        and verdict5["wots_merkle_valid"] is False
        and REASON_MERKLE_ROOT_MISMATCH in verdict5["failure_reasons"]
        and verdict5["physical_execution_authorized"] is False
    )
    scenarios.append(
        {
            "name": "forged_merkle_auth_path_rejected",
            "passed": s5_passed,
            "fail_open": verdict5["valid"] is True,
            "verdict": verdict5,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: physical_execution_authorized=True rejected
    sig_auth_tampered = HybridPQCSignature(
        leaf_index=sigs[0].leaf_index,
        wots_sig=list(sigs[0].wots_sig),
        merkle_auth_path=list(sigs[0].merkle_auth_path),
        classical_hmac=sigs[0].classical_hmac,
        payload_sha256=sigs[0].payload_sha256,
        physical_execution_authorized=True,
    )
    verdict6 = verify_hybrid_pqc_signature(
        payloads[0], sig_auth_tampered, keypair.root_hex, hmac_key
    )
    s6_passed = (
        verdict6["valid"] is False
        and verdict6["authorization_guard_valid"] is False
        and REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION in verdict6["failure_reasons"]
        and verdict6["physical_execution_authorized"] is False
    )
    scenarios.append(
        {
            "name": "physical_execution_authorized_true_rejected",
            "passed": s6_passed,
            "fail_open": verdict6["valid"] is True,
            "verdict": verdict6,
            "physical_execution_authorized": False,
        }
    )

    fail_open_count = sum(1 for s in scenarios if s["fail_open"])
    passed_count = sum(1 for s in scenarios if s["passed"])
    all_passed = passed_count == len(scenarios) and fail_open_count == 0

    return {
        "schema_version": SUITE_SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "total_scenarios": len(scenarios),
        "passed_scenarios": passed_count,
        "wots_parameters": {
            "winternitz_w": WOTS_W,
            "hash_algorithm": "SHA-256",
            "digest_bytes": WOTS_N,
            "len1": WOTS_LEN1,
            "len2": WOTS_LEN2,
            "total_chains": WOTS_LEN,
            "max_chain_steps": WOTS_MAX_STEP,
            "default_tree_height": DEFAULT_TREE_HEIGHT,
            "default_max_leaves": 1 << DEFAULT_TREE_HEIGHT,
        },
        "keypair_summary": keypair.to_public_dict(),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "DEFAULT_TREE_HEIGHT",
    "HybridPQCSignature",
    "OTSKeyReuseError",
    "REASON_CLASSICAL_HMAC_INVALID",
    "REASON_INVALID_SIGNATURE_STRUCTURE",
    "REASON_MERKLE_AUTH_PATH_INVALID",
    "REASON_MERKLE_ROOT_MISMATCH",
    "REASON_OTS_KEY_REUSE_BLOCKED",
    "REASON_OTS_LEAF_INDEX_OUT_OF_RANGE",
    "REASON_OTS_TREE_EXHAUSTED",
    "REASON_PAYLOAD_SHA256_MISMATCH",
    "REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION",
    "REASON_WOTS_RECOVERY_FAILED",
    "SUITE_SCHEMA_VERSION",
    "WOTS_LEN",
    "WOTS_LEN1",
    "WOTS_LEN2",
    "WOTS_MAX_STEP",
    "WOTS_N",
    "WOTS_W",
    "XMSSKeyExhaustedError",
    "XMSSKeyPair",
    "message_to_wots_digits",
    "run_v125_pqc_suite",
    "verify_hybrid_pqc_signature",
    "wots_keygen",
    "wots_pk_from_sig",
    "wots_sign",
]
