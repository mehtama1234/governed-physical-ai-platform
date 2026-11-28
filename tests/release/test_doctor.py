"""Tests for `gpai doctor` Pre-Flight Systems Diagnostics (V5 Epic 14)."""

from __future__ import annotations

from pathlib import Path
import unittest

from gpai.release.doctor import run_preflight_doctor


REPO_ROOT = Path(__file__).resolve().parents[2]


class TestPreflightDoctor(unittest.TestCase):
    def test_preflight_doctor_reports_healthy_platform(self) -> None:
        rep = run_preflight_doctor(repo_root=REPO_ROOT)
        self.assertTrue(rep.healthy, f"Doctor unhealthy: {rep.checks}")
        self.assertEqual(rep.passed_count, rep.total_count)
        self.assertFalse(rep.physical_execution_authorized)
        self.assertGreaterEqual(rep.total_count, 8)


if __name__ == "__main__":
    unittest.main()
