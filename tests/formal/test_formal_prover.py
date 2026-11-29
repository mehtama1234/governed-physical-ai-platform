"""Tests for Symbolic Interval-Arithmetic Reachability Prover (ADR-009)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gpai.formal import FormalProverConfig, Interval, prove_invariant_set_reachability


class TestFormalProver(unittest.TestCase):
    def test_sound_interval_arithmetic(self) -> None:
        a = Interval(-1.0, 2.0)
        b = Interval(0.5, 1.5)
        s = a + b
        self.assertTrue(s.contains(-0.5))
        self.assertTrue(s.contains(3.5))
        sq = a.square()
        self.assertEqual(sq.lo, 0.0)
        self.assertGreaterEqual(sq.hi, 4.0)

    def test_continuous_state_space_forward_invariance_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "formal_certificate.json"
            cert = prove_invariant_set_reachability(
                config=FormalProverConfig(grid_pos_cells=40, grid_vel_cells=40),
                output_path=out,
            )
            self.assertTrue(out.is_file())
            self.assertTrue(cert.certified, f"Formal proof failed: {cert}")
            self.assertEqual(cert.escape_cells, 0)
            self.assertGreater(cert.safe_invariant_cells, 500)
            self.assertEqual(cert.verified_forward_invariant_cells, cert.safe_invariant_cells)
            self.assertFalse(cert.claim_boundary_physical_authorized)
            self.assertEqual(len(cert.evidence_sha256), 64)


if __name__ == "__main__":
    unittest.main()
