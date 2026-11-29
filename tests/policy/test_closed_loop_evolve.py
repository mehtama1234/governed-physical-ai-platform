"""Tests for Closed-Loop Non-Compensatory Self-Improvement Pipeline (ADR-015)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gpai.policy.evolve import ClosedLoopEvolutionEngine


class TestClosedLoopEvolution(unittest.TestCase):
    def test_safe_candidate_promoted_and_unsafe_candidate_quarantined(self) -> None:
        engine = ClosedLoopEvolutionEngine()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "evolution_report.json"
            rep = engine.run_evolution_cycle(num_dr_seeds=20, output_path=out)
            self.assertTrue(out.is_file())
            self.assertTrue(rep.passed, f"Evolution cycle failed: {rep}")
            self.assertEqual(rep.promoted_policy, "evolved-safe-v2")
            self.assertIn("evolved-unsafe-v2", rep.quarantined_policies)
            self.assertEqual(rep.formal_escape_cells, 0)
            self.assertFalse(rep.physical_execution_authorized)


if __name__ == "__main__":
    unittest.main()
