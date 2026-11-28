"""Domain-separated SHA-256 Merkle-tree checkpointing and inclusion proofs stream."""

from gpai.harness.streams.merkle_ledger.merkle import (
    HASH_ALGORITHM,
    INTERNAL_DOMAIN_PREFIX,
    LEAF_DOMAIN_PREFIX,
    MerkleCheckpoint,
    MerkleLedgerAnchor,
    MerkleProof,
    MerkleTree,
    ProofStep,
    build_merkle_tree,
    hash_internal,
    hash_leaf,
    verify_merkle_proof,
)

__all__ = [
    "HASH_ALGORITHM",
    "INTERNAL_DOMAIN_PREFIX",
    "LEAF_DOMAIN_PREFIX",
    "MerkleCheckpoint",
    "MerkleLedgerAnchor",
    "MerkleProof",
    "MerkleTree",
    "ProofStep",
    "build_merkle_tree",
    "hash_internal",
    "hash_leaf",
    "verify_merkle_proof",
]
