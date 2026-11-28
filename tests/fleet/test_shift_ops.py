"""Tests for Multi-Workcell Shift Orchestrator & Handover Report (V4 Epic 12)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gpai.fleet.shift_ops import ShiftOrchestrator


class TestShiftOrchestrator(unittest.TestCase):
    def test_shift_orchestrator_runs_cleanly_and_emits_signed_handover(self) -> None:
        orch = ShiftOrchestrator()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            rep = orch.run_shift(shift_id="shift_test_01", steps=25, output_dir=out_dir)
            self.assertTrue(rep.passed)
            self.assertEqual(rep.fail_opens, 0)
            self.assertEqual(rep.fleet_spatial_overlaps, 0)
            self.assertEqual(rep.fleet_estop_revocations, 4)
            self.assertEqual(rep.regression_tests_emitted, 1)
            self.assertEqual(rep.dagger_samples_emitted, 1)
            self.assertFalse(rep.physical_execution_authorized)
            self.assertEqual(len(rep.evidence_sha256), 64)
            self.assertTrue((out_dir / "shift_test_01_handover.json").is_file())


if __name__ == "__main__":
    unittest.main()
