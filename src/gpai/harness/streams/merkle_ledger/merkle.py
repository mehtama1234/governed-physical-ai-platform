"""Domain-separated SHA-256 Merkle-tree checkpointing and inclusion proofs for AuditLedger."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
from pathlib import Path
import time
from typing import Any, Literal, Mapping, Sequence

from gpai.harness.audit_ledger import AuditLedger, LedgerEntry

LEAF_DOMAIN_PREFIX = b"\x00"
INTERNAL_DOMAIN_PREFIX = b"\x01"
HASH_ALGORITHM = "sha256-domain-separated-v1"

ProofSide = Literal["left", "right"]


def hash_leaf(data: str | bytes) -> str:
    """Compute domain-separated SHA-256 leaf digest: SHA-256(0x00 || leaf)."""
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return hashlib.sha256(LEAF_DOMAIN_PREFIX + raw).hexdigest()


def hash_internal(left_hex: str, right_hex: str) -> str:
    """Compute domain-separated SHA-256 internal node digest: SHA-256(0x01 || left || right)."""
    left_bytes = _parse_digest_hex(left_hex)
    right_bytes = _parse_digest_hex(right_hex)
    return hashlib.sha256(INTERNAL_DOMAIN_PREFIX + left_bytes + right_bytes).hexdigest()


def _parse_digest_hex(digest_hex: str) -> bytes:
    if not isinstance(digest_hex, str) or len(digest_hex) != 64:
        raise ValueError("SHA-256 digest must be a 64-character hex string")
    return bytes.fromhex(digest_hex)


@dataclass(frozen=True)
class ProofStep:
    """Single sibling step along a Merkle inclusion path."""

    position: ProofSide
    sibling_hash: str

    def to_dict(self) -> dict[str, str]:
        return {
            "position": self.position,
            "sibling_hash": self.sibling_hash,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProofStep:
        position = data["position"]
        if position not in ("left", "right"):
            raise ValueError(f"invalid proof step position: {position!r}")
        return cls(
            position=position,
            sibling_hash=str(data["sibling_hash"]),
        )


@dataclass(frozen=True)
class MerkleProof:
    """O(log N) inclusion proof for a single leaf in a MerkleTree."""

    leaf_index: int
    leaf_count: int
    leaf_value: str
    leaf_hash: str
    steps: tuple[ProofStep, ...]
    root_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "leaf_count": self.leaf_count,
            "leaf_value": self.leaf_value,
            "leaf_hash": self.leaf_hash,
            "steps": [step.to_dict() for step in self.steps],
            "root_hash": self.root_hash,
        }

    def to_json(self, *, indent: int | None = None) -> str:
        if indent is None:
            return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MerkleProof:
        return cls(
            leaf_index=int(data["leaf_index"]),
            leaf_count=int(data["leaf_count"]),
            leaf_value=str(data["leaf_value"]),
            leaf_hash=str(data["leaf_hash"]),
            steps=tuple(ProofStep.from_dict(step) for step in data["steps"]),
            root_hash=str(data["root_hash"]),
        )

    @classmethod
    def from_json(cls, raw: str) -> MerkleProof:
        return cls.from_dict(json.loads(raw))


@dataclass(frozen=True)
class MerkleTree:
    """Immutable binary Merkle tree using odd-node promotion (no duplicate-leaf malleability)."""

    leaves: tuple[str, ...]
    levels: tuple[tuple[str, ...], ...]

    @property
    def root_hash(self) -> str:
        return self.levels[-1][0]

    @property
    def leaf_count(self) -> int:
        return len(self.leaves)

    @property
    def height(self) -> int:
        return len(self.levels)

    def proof_for(self, index: int) -> MerkleProof:
        """Generate an O(log N) inclusion proof for leaf at `index`."""
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("leaf index must be an integer")
        if index < 0 or index >= self.leaf_count:
            raise IndexError(f"leaf index {index} out of range for {self.leaf_count} leaves")

        steps: list[ProofStep] = []
        cursor = index
        for level in self.levels[:-1]:
            level_len = len(level)
            if cursor % 2 == 0:
                sibling_idx = cursor + 1
                if sibling_idx < level_len:
                    steps.append(ProofStep(position="right", sibling_hash=level[sibling_idx]))
            else:
                sibling_idx = cursor - 1
                steps.append(ProofStep(position="left", sibling_hash=level[sibling_idx]))
            cursor //= 2

        return MerkleProof(
            leaf_index=index,
            leaf_count=self.leaf_count,
            leaf_value=self.leaves[index],
            leaf_hash=self.levels[0][index],
            steps=tuple(steps),
            root_hash=self.root_hash,
        )


def build_merkle_tree(leaves: Sequence[str]) -> MerkleTree:
    """Build a domain-separated SHA-256 Merkle tree over a non-empty sequence of leaf strings.

    Odd levels promote the trailing unpaired node directly to the next level rather than
    duplicating it, preventing duplicate-tail malleability while preserving O(log N) proofs.
    """
    if not leaves:
        raise ValueError("cannot build Merkle tree from empty leaf sequence")

    leaf_tuple = tuple(leaves)
    for idx, item in enumerate(leaf_tuple):
        if not isinstance(item, str) or not item:
            raise ValueError(f"leaf at index {idx} must be a non-empty string")

    current_level: tuple[str, ...] = tuple(hash_leaf(item) for item in leaf_tuple)
    levels: list[tuple[str, ...]] = [current_level]

    while len(current_level) > 1:
        next_level: list[str] = []
        level_len = len(current_level)
        for i in range(0, level_len, 2):
            if i + 1 < level_len:
                next_level.append(hash_internal(current_level[i], current_level[i + 1]))
            else:
                next_level.append(current_level[i])
        current_level = tuple(next_level)
        levels.append(current_level)

    return MerkleTree(leaves=leaf_tuple, levels=tuple(levels))


def verify_merkle_proof(
    proof: MerkleProof,
    expected_root: str | None = None,
    *,
    leaf_value: str | None = None,
) -> bool:
    """Verify a MerkleProof against `expected_root` (defaults to `proof.root_hash`).

    Recomputes the domain-separated leaf hash from `leaf_value` (or `proof.leaf_value`)
    and folds every sibling step up to the root using constant-time digest comparisons.
    """
    if proof.leaf_count < 1 or proof.leaf_index < 0 or proof.leaf_index >= proof.leaf_count:
        return False

    max_steps = 0 if proof.leaf_count == 1 else math.ceil(math.log2(proof.leaf_count))
    if len(proof.steps) > max_steps:
        return False

    target_leaf = proof.leaf_value if leaf_value is None else leaf_value
    if not isinstance(target_leaf, str) or not target_leaf:
        return False

    target_root = proof.root_hash if expected_root is None else expected_root
    try:
        _parse_digest_hex(proof.leaf_hash)
        _parse_digest_hex(proof.root_hash)
        _parse_digest_hex(target_root)
    except ValueError:
        return False

    computed_leaf_hash = hash_leaf(target_leaf)
    if not hmac.compare_digest(computed_leaf_hash, proof.leaf_hash):
        return False

    current = computed_leaf_hash
    for step in proof.steps:
        if step.position not in ("left", "right"):
            return False
        try:
            if step.position == "left":
                current = hash_internal(step.sibling_hash, current)
            else:
                current = hash_internal(current, step.sibling_hash)
        except ValueError:
            return False

    return hmac.compare_digest(current, target_root) and hmac.compare_digest(current, proof.root_hash)


@dataclass(frozen=True)
class MerkleCheckpoint:
    """External-anchorable JSON snapshot of an AuditLedger Merkle root and range."""

    checkpoint_id: str
    ledger_path: str
    first_sequence: int
    last_sequence: int
    entry_count: int
    tail_event_hash: str
    merkle_root: str
    created_at_ms: float
    hash_algorithm: str = HASH_ALGORITHM

    def to_dict(self) -> dict[str, Any]:
        return {
            "checkpoint_id": self.checkpoint_id,
            "ledger_path": self.ledger_path,
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "entry_count": self.entry_count,
            "tail_event_hash": self.tail_event_hash,
            "merkle_root": self.merkle_root,
            "created_at_ms": self.created_at_ms,
            "hash_algorithm": self.hash_algorithm,
        }

    def to_json(self, *, indent: int | None = None) -> str:
        if indent is None:
            return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent)

    def write_json(self, path: Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json(indent=2) + "\n", encoding="utf-8")
        return target

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> MerkleCheckpoint:
        return cls(
            checkpoint_id=str(data["checkpoint_id"]),
            ledger_path=str(data["ledger_path"]),
            first_sequence=int(data["first_sequence"]),
            last_sequence=int(data["last_sequence"]),
            entry_count=int(data["entry_count"]),
            tail_event_hash=str(data["tail_event_hash"]),
            merkle_root=str(data["merkle_root"]),
            created_at_ms=float(data["created_at_ms"]),
            hash_algorithm=str(data.get("hash_algorithm", HASH_ALGORITHM)),
        )

    @classmethod
    def from_json(cls, raw: str) -> MerkleCheckpoint:
        return cls.from_dict(json.loads(raw))

    @classmethod
    def read_json(cls, path: Path) -> MerkleCheckpoint:
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


class MerkleLedgerAnchor:
    """Computes Merkle checkpoints and inclusion proofs over a verified AuditLedger."""

    def __init__(self, ledger: AuditLedger) -> None:
        self._ledger = ledger

    @property
    def ledger(self) -> AuditLedger:
        return self._ledger

    def build_tree(self) -> tuple[list[LedgerEntry], MerkleTree]:
        """Verify the AuditLedger hash chain and build a Merkle tree over its event hashes."""
        entries = self._ledger.verify_and_load()
        if not entries:
            raise ValueError("cannot build Merkle tree for an empty AuditLedger")
        tree = build_merkle_tree([entry.event_hash for entry in entries])
        return entries, tree

    def create_checkpoint(self, *, created_at_ms: float | None = None) -> MerkleCheckpoint:
        """Create an external-anchorable MerkleCheckpoint snapshot of the current ledger."""
        entries, tree = self.build_tree()
        first_seq = entries[0].sequence
        last_seq = entries[-1].sequence
        entry_count = len(entries)
        tail_hash = entries[-1].event_hash
        merkle_root = tree.root_hash
        ts_ms = round(time.time() * 1000.0, 3) if created_at_ms is None else float(created_at_ms)

        checkpoint_seed = json.dumps(
            {
                "entry_count": entry_count,
                "first_sequence": first_seq,
                "hash_algorithm": HASH_ALGORITHM,
                "last_sequence": last_seq,
                "merkle_root": merkle_root,
                "tail_event_hash": tail_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        checkpoint_id = hashlib.sha256(checkpoint_seed).hexdigest()

        return MerkleCheckpoint(
            checkpoint_id=checkpoint_id,
            ledger_path=str(self._ledger.path),
            first_sequence=first_seq,
            last_sequence=last_seq,
            entry_count=entry_count,
            tail_event_hash=tail_hash,
            merkle_root=merkle_root,
            created_at_ms=ts_ms,
            hash_algorithm=HASH_ALGORITHM,
        )

    def export_checkpoint(
        self,
        output_path: Path,
        *,
        created_at_ms: float | None = None,
    ) -> MerkleCheckpoint:
        """Create a MerkleCheckpoint and write it as a JSON snapshot to `output_path`."""
        checkpoint = self.create_checkpoint(created_at_ms=created_at_ms)
        checkpoint.write_json(output_path)
        return checkpoint

    def generate_proof(self, index: int) -> MerkleProof:
        """Generate an O(log N) Merkle inclusion proof for ledger entry at `index`."""
        _, tree = self.build_tree()
        return tree.proof_for(index)

    def verify_entry_inclusion(
        self,
        proof: MerkleProof,
        checkpoint: MerkleCheckpoint,
        *,
        leaf_value: str | None = None,
    ) -> bool:
        """Verify that `proof` proves inclusion in `checkpoint`."""
        if proof.leaf_count != checkpoint.entry_count:
            return False
        if checkpoint.hash_algorithm != HASH_ALGORITHM:
            return False
        return verify_merkle_proof(
            proof,
            expected_root=checkpoint.merkle_root,
            leaf_value=leaf_value,
        )
