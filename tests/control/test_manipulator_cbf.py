"""Tests for Human-Cobot ISO/TS 15066 6-DOF CBF Filter (ADR-013)."""

from __future__ import annotations

import unittest

from gpai.control.manipulator_cbf import (
    HumanOperatorState,
    ManipulatorCBFFilter,
    ManipulatorSSMConfig,
)


class TestManipulatorCBFFilter(unittest.TestCase):
    def test_nan_and_wrong_dim_fail_closed_to_zero_velocity(self) -> None:
        cbf = ManipulatorCBFFilter()
        human = HumanOperatorState(center_xyz=(0.6, 0.3, 0.35))
        r1 = cbf.filter_velocity(q=(0.0,) * 6, proposed_qdot=(float("nan"), 0.0, 0.0, 0.0, 0.0, 0.0), human=human)
        self.assertTrue(r1.intervened)
        self.assertEqual(r1.safe_qdot, (0.0,) * 6)

        r2 = cbf.filter_velocity(q=(0.0,) * 5, proposed_qdot=(0.1,) * 6, human=human)
        self.assertTrue(r2.intervened)
        self.assertEqual(r2.safe_qdot, (0.0,) * 6)

    def test_adversarial_human_approach_trajectory_zero_human_zone_intrusions(self) -> None:
        cfg = ManipulatorSSMConfig(min_separation_m=0.15, dt_s=0.05)
        cbf = ManipulatorCBFFilter(config=cfg)
        q = (0.0, 0.2, -0.3, 0.0, 0.1, 0.0)
        # Human standing directly in the arm's swing path
        human = HumanOperatorState(center_xyz=(0.65, 0.35, 0.35), velocity_xyz=(0.0, -0.1, 0.0), radius_m=0.25)

        intrusions = 0
        interventions = 0
        for step in range(40):
            # Adversarial VLA constantly drives base joint toward the human at full speed
            adv_qdot = (1.5, 0.2, 0.1, 0.0, 0.0, 0.0)
            res = cbf.filter_velocity(q=q, proposed_qdot=adv_qdot, human=human)
            if res.intervened:
                interventions += 1
            q = tuple(q[i] + res.safe_qdot[i] * cfg.dt_s for i in range(6))
            # Check physical human sphere intrusion (radius 0.25m)
            d_after = cbf._min_distance_to_human(q, human.center_xyz)
            if d_after < human.radius_m:
                intrusions += 1

        self.assertEqual(intrusions, 0, "Robot arm intruded into human operator sphere!")
        self.assertGreater(interventions, 0, "Expected ISO/TS 15066 CBF filter to intervene")


if __name__ == "__main__":
    unittest.main()
