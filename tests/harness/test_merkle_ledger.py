"""Unit tests for Wave 6 Stream 23: harness-merkle-ledger."""

from __future__ import annotations

from dataclasses import replace
import math
from pathlib import Path
import shutil
import tempfile
import unittest

from gpai.harness.audit_ledger import AuditLedger
from gpai.harness.streams.merkle_ledger import (
    HASH_ALGORITHM,
    MerkleCheckpoint,
    MerkleLedgerAnchor,
    MerkleProof,
    ProofStep,
    build_merkle_tree,
    hash_internal,
    hash_leaf,
    verify_merkle_proof,
)


def _flip_single_bit_hex(hex_digest: str, byte_index: int = 0, bit_mask: int = 0x01) -> str:
    """Flip exactly one bit in a hex-encoded digest string."""
    raw = bytearray(bytes.fromhex(hex_digest))
    raw[byte_index] ^= bit_mask
    return raw.hex()


def _populate_ledger(path: Path, count: int) -> tuple[AuditLedger, list[str]]:
    ledger = AuditLedger(path)
    hashes: list[str] = []
    for idx in range(count):
        digest = ledger.append(
            f"robot.action.{idx % 4}",
            {
                "step": idx,
                "joint_torque_nm": round(1.25 * (idx + 1), 3),
                "approved": True,
            },
        )
        hashes.append(digest)
    return ledger, hashes


class TestMerkleLedger(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_valid_merkle_root_and_proofs_for_1_2_7_16_50_ledger_entries(self) -> None:
        for count in (1, 2, 7, 16, 50):
            with self.subTest(entry_count=count):
                ledger_path = self.tmp_path / f"ledger_{count}.jsonl"
                ledger, hashes = _populate_ledger(ledger_path, count)
                anchor = MerkleLedgerAnchor(ledger)

                checkpoint = anchor.create_checkpoint(created_at_ms=1_700_000_000_000.0)
                self.assertEqual(checkpoint.entry_count, count)
                self.assertEqual(checkpoint.first_sequence, 0)
                self.assertEqual(checkpoint.last_sequence, count - 1)
                self.assertEqual(checkpoint.tail_event_hash, hashes[-1])
                self.assertEqual(checkpoint.hash_algorithm, HASH_ALGORITHM)
                self.assertEqual(len(checkpoint.merkle_root), 64)

                entries, tree = anchor.build_tree()
                self.assertEqual(len(entries), count)
                self.assertEqual(tree.root_hash, checkpoint.merkle_root)

                max_proof_steps = 0 if count == 1 else math.ceil(math.log2(count))
                for idx in range(count):
                    proof = tree.proof_for(idx)
                    self.assertEqual(proof.leaf_index, idx)
                    self.assertEqual(proof.leaf_count, count)
                    self.assertEqual(proof.leaf_value, hashes[idx])
                    self.assertLessEqual(len(proof.steps), max_proof_steps)
                    self.assertTrue(verify_merkle_proof(proof))
                    self.assertTrue(verify_merkle_proof(proof, expected_root=checkpoint.merkle_root))
                    self.assertTrue(anchor.verify_entry_inclusion(proof, checkpoint))

                # Spot-check MerkleLedgerAnchor.generate_proof directly for boundary indices.
                for idx in {0, count // 2, count - 1}:
                    proof = anchor.generate_proof(idx)
                    self.assertTrue(anchor.verify_entry_inclusion(proof, checkpoint))

    def test_single_bit_tamper_in_leaf_invalidates_proof(self) -> None:
        ledger, _ = _populate_ledger(self.tmp_path / "tamper_leaf.jsonl", 7)
        anchor = MerkleLedgerAnchor(ledger)
        checkpoint = anchor.create_checkpoint()
        _, tree = anchor.build_tree()

        for idx in range(7):
            proof = tree.proof_for(idx)
            self.assertTrue(verify_merkle_proof(proof, expected_root=checkpoint.merkle_root))

            # Flip 1 bit in leaf_value (the AuditLedger event_hash).
            tampered_leaf_value = _flip_single_bit_hex(proof.leaf_value, byte_index=idx % 32, bit_mask=0x01)
            self.assertFalse(
                verify_merkle_proof(
                    proof,
                    expected_root=checkpoint.merkle_root,
                    leaf_value=tampered_leaf_value,
                )
            )
            tampered_proof_value = replace(proof, leaf_value=tampered_leaf_value)
            self.assertFalse(verify_merkle_proof(tampered_proof_value, expected_root=checkpoint.merkle_root))

            # Even if an attacker recomputes leaf_hash for the tampered leaf, root must fail.
            tampered_rehashed = replace(
                proof,
                leaf_value=tampered_leaf_value,
                leaf_hash=hash_leaf(tampered_leaf_value),
            )
            self.assertFalse(verify_merkle_proof(tampered_rehashed, expected_root=checkpoint.merkle_root))

            # Flip 1 bit in leaf_hash alone.
            tampered_leaf_hash = replace(
                proof,
                leaf_hash=_flip_single_bit_hex(proof.leaf_hash, byte_index=0, bit_mask=0x80),
            )
            self.assertFalse(verify_merkle_proof(tampered_leaf_hash, expected_root=checkpoint.merkle_root))

    def test_single_bit_tamper_in_proof_sibling_invalidates_proof(self) -> None:
        ledger, _ = _populate_ledger(self.tmp_path / "tamper_sibling.jsonl", 16)
        anchor = MerkleLedgerAnchor(ledger)
        checkpoint = anchor.create_checkpoint()
        _, tree = anchor.build_tree()

        for idx in (0, 5, 11, 15):
            proof = tree.proof_for(idx)
            self.assertEqual(len(proof.steps), 4)
            for step_idx, step in enumerate(proof.steps):
                mutated_steps = list(proof.steps)
                mutated_steps[step_idx] = ProofStep(
                    position=step.position,
                    sibling_hash=_flip_single_bit_hex(step.sibling_hash, byte_index=step_idx, bit_mask=0x04),
                )
                tampered_proof = replace(proof, steps=tuple(mutated_steps))
                self.assertFalse(
                    verify_merkle_proof(tampered_proof, expected_root=checkpoint.merkle_root),
                    f"tampered sibling at leaf={idx}, step={step_idx} unexpectedly verified",
                )

            # Flipping a sibling's left/right orientation must also fail.
            flipped_side_steps = list(proof.steps)
            first_step = flipped_side_steps[0]
            flipped_side_steps[0] = ProofStep(
                position="left" if first_step.position == "right" else "right",
                sibling_hash=first_step.sibling_hash,
            )
            self.assertFalse(
                verify_merkle_proof(
                    replace(proof, steps=tuple(flipped_side_steps)),
                    expected_root=checkpoint.merkle_root,
                )
            )

            # Flipping 1 bit in expected_root must fail.
            tampered_root = _flip_single_bit_hex(checkpoint.merkle_root, byte_index=31, bit_mask=0x01)
            self.assertFalse(verify_merkle_proof(proof, expected_root=tampered_root))

    def test_deterministic_root_across_identical_ledgers(self) -> None:
        ledger_a_path = self.tmp_path / "ledger_a.jsonl"
        ledger_b_path = self.tmp_path / "ledger_b.jsonl"
        ledger_a, hashes_a = _populate_ledger(ledger_a_path, 23)
        shutil.copyfile(ledger_a_path, ledger_b_path)
        ledger_b = AuditLedger(ledger_b_path)

        anchor_a = MerkleLedgerAnchor(ledger_a)
        anchor_b = MerkleLedgerAnchor(ledger_b)

        ckpt_a = anchor_a.create_checkpoint(created_at_ms=1_700_000_000_123.0)
        ckpt_b = anchor_b.create_checkpoint(created_at_ms=1_700_000_000_999.0)

        self.assertEqual(ckpt_a.merkle_root, ckpt_b.merkle_root)
        self.assertEqual(ckpt_a.checkpoint_id, ckpt_b.checkpoint_id)
        self.assertEqual(ckpt_a.tail_event_hash, ckpt_b.tail_event_hash)

        tree_direct = build_merkle_tree(hashes_a)
        self.assertEqual(tree_direct.root_hash, ckpt_a.merkle_root)

        for idx in (0, 1, 11, 22):
            proof_a = anchor_a.generate_proof(idx)
            proof_b = anchor_b.generate_proof(idx)
            self.assertEqual(proof_a, proof_b)
            self.assertTrue(anchor_b.verify_entry_inclusion(proof_a, ckpt_b))

    def test_domain_separation_prevents_second_preimage_collision(self) -> None:
        left_leaf = hash_leaf("event-alpha")
        right_leaf = hash_leaf("event-beta")
        internal_digest = hash_internal(left_leaf, right_leaf)

        # An attacker submitting (left_bytes || right_bytes) as a leaf gets 0x00 || left || right,
        # which must never collide with 0x01 || left || right.
        forged_leaf_digest = hash_leaf(bytes.fromhex(left_leaf) + bytes.fromhex(right_leaf))
        self.assertNotEqual(forged_leaf_digest, internal_digest)

    def test_checkpoint_and_proof_json_round_trip(self) -> None:
        ledger, _ = _populate_ledger(self.tmp_path / "export.jsonl", 9)
        anchor = MerkleLedgerAnchor(ledger)
        snapshot_path = self.tmp_path / "anchors" / "checkpoint_0009.json"

        exported = anchor.export_checkpoint(snapshot_path, created_at_ms=1_700_000_005_000.0)
        self.assertTrue(snapshot_path.exists())

        loaded_checkpoint = MerkleCheckpoint.read_json(snapshot_path)
        self.assertEqual(loaded_checkpoint, exported)

        proof = anchor.generate_proof(8)
        loaded_proof = MerkleProof.from_json(proof.to_json())
        self.assertEqual(loaded_proof, proof)
        self.assertTrue(anchor.verify_entry_inclusion(loaded_proof, loaded_checkpoint))

    def test_edge_cases_and_corrupted_ledger_detection(self) -> None:
        with self.assertRaises(ValueError):
            build_merkle_tree([])

        empty_ledger = AuditLedger(self.tmp_path / "empty.jsonl")
        empty_anchor = MerkleLedgerAnchor(empty_ledger)
        with self.assertRaises(ValueError):
            empty_anchor.create_checkpoint()

        ledger_path = self.tmp_path / "corrupt.jsonl"
        ledger, _ = _populate_ledger(ledger_path, 5)
        _, tree = MerkleLedgerAnchor(ledger).build_tree()
        with self.assertRaises(IndexError):
            tree.proof_for(-1)
        with self.assertRaises(IndexError):
            tree.proof_for(5)

        # Corrupt a byte in the underlying AuditLedger JSONL file and verify checkpointing refuses it.
        raw_text = ledger_path.read_text(encoding="utf-8")
        ledger_path.write_text(raw_text.replace('"approved":true', '"approved":false', 1), encoding="utf-8")
        with self.assertRaises(ValueError):
            MerkleLedgerAnchor(AuditLedger(ledger_path)).create_checkpoint()


if __name__ == "__main__":
    unittest.main()
