"""Tests for Federated Fleet Lease Coordinator & Incident-to-Regression Flywheel (ADR-006)."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from gpai.fleet import (
    FleetLeaseCoordinator,
    IncidentEvent,
    IncidentFlywheel,
)


class TestFleetAndFlywheel(unittest.TestCase):
    def test_8_robot_concurrent_zone_storm_zero_spatial_overlaps(self) -> None:
        zones = ("aisle-north", "aisle-south", "loading-bay-1", "loading-bay-2")
        coord = FleetLeaseCoordinator(zone_ids=zones)
        active_holders: dict[str, str] = {}
        overlap_errors: list[str] = []
        guard = threading.Lock()

        def worker(robot_idx: int) -> None:
            asset = f"amr-{robot_idx:02d}"
            for step in range(40):
                z = zones[(robot_idx + step) % len(zones)]
                now_ms = 1000.0 + step * 5.0
                dec = coord.acquire(zone_id=z, asset_id=asset, ttl_ms=10.0, now_ms=now_ms, priority=robot_idx)
                if dec.granted and dec.lease is not None:
                    with guard:
                        if z in active_holders and active_holders[z] != asset:
                            overlap_errors.append(f"Overlap on {z}: {active_holders[z]} vs {asset}")
                        active_holders[z] = asset
                    # Release immediately after simulated traversal
                    with guard:
                        if active_holders.get(z) == asset:
                            del active_holders[z]
                    coord.release(zone_id=z, asset_id=asset, fence_token=dec.lease.fence_token)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(overlap_errors, [])
        summary = coord.audit(now_ms=2000.0)
        self.assertEqual(summary.spatial_overlaps, 0)
        self.assertGreater(summary.granted_count, 0)

    def test_atomic_fleet_estop_revokes_all_leases_and_requires_sod_reset(self) -> None:
        coord = FleetLeaseCoordinator(zone_ids=("bay-1", "bay-2"))
        d1 = coord.acquire(zone_id="bay-1", asset_id="amr-01", ttl_ms=500.0, now_ms=100.0)
        d2 = coord.acquire(zone_id="bay-2", asset_id="amr-02", ttl_ms=500.0, now_ms=100.0)
        self.assertTrue(d1.granted and d2.granted)

        revoked = coord.trigger_fleet_estop(reason="light_curtain_breach")
        self.assertEqual(revoked, 2)
        self.assertEqual(len(coord.active_leases(now_ms=120.0)), 0)

        blocked = coord.acquire(zone_id="bay-1", asset_id="amr-03", ttl_ms=500.0, now_ms=130.0)
        self.assertFalse(blocked.granted)
        self.assertIn("fleet_estop_active", blocked.reason)

        # Single operator / same operator SoD reset must be rejected
        self.assertFalse(coord.reset_fleet_estop(operator_a="op-1", operator_b="op-1", reason="cleared"))
        # Distinct dual operators succeed
        self.assertTrue(coord.reset_fleet_estop(operator_a="op-1", operator_b="op-2", reason="area_verified_clear"))
        d3 = coord.acquire(zone_id="bay-1", asset_id="amr-03", ttl_ms=500.0, now_ms=150.0)
        self.assertTrue(d3.granted)

    def test_incident_flywheel_generates_executable_regression_test_and_dagger_bundle(self) -> None:
        flywheel = IncidentFlywheel()
        events = [
            IncidentEvent(
                tick=42,
                asset_id="amr-04",
                position=1.2,
                velocity=0.5,
                proposed_action=9.5,
                safe_fallback_action=0.0,
                reason="out_of_bounds_hallucination",
                ood_flagged=True,
                estop_tripped=False,
            )
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            bundle = flywheel.capture_and_emit(incident_id="inc_2026_001", events=events, output_dir=out_dir)
            self.assertEqual(len(bundle.evidence_sha256), 64)
            self.assertEqual(bundle.fuzz_seeds, (9.5,))
            self.assertEqual(len(bundle.dagger_episode["samples"]), 1)

            test_file = out_dir / "test_incident_inc_2026_001.py"
            self.assertTrue(test_file.is_file())
            env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src")}
            proc = subprocess.run(
                [sys.executable, str(test_file)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"Generated regression test failed:\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
