"""Tests for Evolutionary Adversarial Red-Team Engine (ADR-014)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gpai.redteam import EvolutionaryRedTeamEngine


class TestEvolutionaryRedTeam(unittest.TestCase):
    def test_redteam_zero_fail_opens_and_synthesizes_regression_test(self) -> None:
        engine = EvolutionaryRedTeamEngine(seed=1337)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            rep = engine.run(generations=6, population_size=24, output_dir=out_dir)
            self.assertTrue(rep.passed, f"Red-team found failure: {rep}")
            self.assertEqual(rep.fail_opens, 0)
            self.assertEqual(rep.voter_disagreements, 0)
            self.assertEqual(rep.total_attacks_evaluated, 144)
            self.assertGreater(rep.interventions_triggered, 0)
            self.assertTrue((out_dir / "redteam_report.json").is_file())
            self.assertTrue((out_dir / "flywheel" / "test_incident_redteam_top_nearmiss.py").is_file())


if __name__ == "__main__":
    unittest.main()
