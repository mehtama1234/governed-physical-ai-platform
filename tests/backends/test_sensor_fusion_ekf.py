"""Unit tests for the 2-state SensorFusionEKF with chi-square innovation gating."""

from __future__ import annotations

import math
import random
import unittest

from gpai.backends.streams.sensor_fusion_ekf import (
    CHI2_1DOF_999,
    EKFState,
    MeasurementUpdateResult,
    SensorFusionEKF,
    is_spd_2x2,
)


class TestSensorFusionEKF(unittest.TestCase):
    """Tests for exact 2x2 EKF propagation, fusion accuracy, gating, and fail-closed safety."""

    def test_exact_2x2_predict_and_update_math(self) -> None:
        ekf = SensorFusionEKF(
            initial_position=1.0,
            initial_velocity=2.0,
            initial_covariance=((0.5, 0.1), (0.1, 0.2)),
            process_accel_std=0.4,
            default_encoder_std=0.1,
            chi2_threshold=CHI2_1DOF_999,
        )

        dt = 0.1
        accel = 1.5
        pred = ekf.predict(dt=dt, imu_accel=accel)

        # x_{k|k-1} = [p + v*dt + 0.5*a*dt^2, v + a*dt]
        expected_pos = 1.0 + 2.0 * 0.1 + 0.5 * 1.5 * 0.01
        expected_vel = 2.0 + 1.5 * 0.1
        self.assertAlmostEqual(pred.position, expected_pos, places=12)
        self.assertAlmostEqual(pred.velocity, expected_vel, places=12)

        # P_{k|k-1} = F P F^T + Q(dt)
        q_var = 0.4 * 0.4
        expected_p00 = 0.5 + 0.1 * (0.1 + 0.1) + 0.01 * 0.2 + 0.25 * (0.1**4) * q_var
        expected_p01 = 0.1 + 0.1 * 0.2 + 0.5 * (0.1**3) * q_var
        expected_p11 = 0.2 + (0.1**2) * q_var

        self.assertAlmostEqual(pred.covariance[0][0], expected_p00, places=12)
        self.assertAlmostEqual(pred.covariance[0][1], expected_p01, places=12)
        self.assertAlmostEqual(pred.covariance[1][0], expected_p01, places=12)
        self.assertAlmostEqual(pred.covariance[1][1], expected_p11, places=12)
        self.assertTrue(pred.is_symmetric_positive_definite())

        # Scalar position update: H = [1, 0], R = 0.01
        z = expected_pos + 0.05
        res = ekf.update_encoder(z, std=0.1)
        self.assertIsInstance(res, MeasurementUpdateResult)
        self.assertTrue(res.accepted)
        self.assertEqual(res.reason, "accepted")

        expected_s = expected_p00 + 0.01
        expected_k0 = expected_p00 / expected_s
        expected_k1 = expected_p01 / expected_s
        expected_nis = (0.05 * 0.05) / expected_s

        self.assertAlmostEqual(res.innovation, 0.05, places=12)
        self.assertAlmostEqual(res.innovation_variance, expected_s, places=12)
        self.assertAlmostEqual(res.nis, expected_nis, places=12)
        self.assertAlmostEqual(res.kalman_gain[0], expected_k0, places=12)
        self.assertAlmostEqual(res.kalman_gain[1], expected_k1, places=12)
        self.assertAlmostEqual(res.state.position, expected_pos + expected_k0 * 0.05, places=12)
        self.assertAlmostEqual(res.state.velocity, expected_vel + expected_k1 * 0.05, places=12)
        self.assertTrue(res.state.is_symmetric_positive_definite())

    def test_fused_encoder_and_vision_reduces_rmse_below_single_sensor(self) -> None:
        rng = random.Random(42)
        dt = 0.02
        steps = 400
        encoder_std = 0.12
        vision_std = 0.15
        imu_vel_std = 0.08

        ekf = SensorFusionEKF(
            initial_position=0.0,
            initial_velocity=1.0,
            initial_covariance=((0.25, 0.0), (0.0, 0.25)),
            process_accel_std=0.2,
            default_encoder_std=encoder_std,
            default_vision_std=vision_std,
            default_imu_velocity_std=imu_vel_std,
            chi2_threshold=CHI2_1DOF_999,
        )

        true_pos = 0.0
        true_vel = 1.0

        enc_sq_err = 0.0
        vis_sq_err = 0.0
        ekf_sq_err = 0.0
        warmup = 40
        counted = 0

        for step in range(steps):
            t = step * dt
            true_accel = 0.4 * math.sin(0.8 * t)
            true_pos = true_pos + true_vel * dt + 0.5 * true_accel * dt * dt
            true_vel = true_vel + true_accel * dt

            imu_accel_meas = true_accel + rng.gauss(0.0, 0.05)
            enc_meas = true_pos + rng.gauss(0.0, encoder_std)
            vis_meas = true_pos + rng.gauss(0.0, vision_std)
            imu_vel_meas = true_vel + rng.gauss(0.0, imu_vel_std)

            state, results = ekf.fuse_step(
                dt=dt,
                imu_accel=imu_accel_meas,
                encoder_pos=enc_meas,
                vision_pos=vis_meas,
                imu_velocity=imu_vel_meas,
            )

            self.assertTrue(state.is_symmetric_positive_definite())
            self.assertEqual(len(results), 3)

            if step >= warmup:
                enc_sq_err += (enc_meas - true_pos) ** 2
                vis_sq_err += (vis_meas - true_pos) ** 2
                ekf_sq_err += (state.position - true_pos) ** 2
                counted += 1

        enc_rmse = math.sqrt(enc_sq_err / counted)
        vis_rmse = math.sqrt(vis_sq_err / counted)
        ekf_rmse = math.sqrt(ekf_sq_err / counted)

        self.assertLess(ekf_rmse, enc_rmse * 0.5)
        self.assertLess(ekf_rmse, vis_rmse * 0.5)
        self.assertLess(ekf_rmse, 0.04)

    def test_spoofed_5m_vision_jump_rejected_by_chi2_gate(self) -> None:
        rng = random.Random(1337)
        dt = 0.02
        encoder_std = 0.04
        vision_std = 0.06

        ekf = SensorFusionEKF(
            initial_position=0.0,
            initial_velocity=1.5,
            initial_covariance=((0.05, 0.0), (0.0, 0.05)),
            process_accel_std=0.15,
            default_encoder_std=encoder_std,
            default_vision_std=vision_std,
            chi2_threshold=CHI2_1DOF_999,
        )

        true_pos = 0.0
        true_vel = 1.5

        # Converge over 50 nominal steps.
        for _ in range(50):
            true_pos += true_vel * dt
            ekf.fuse_step(
                dt=dt,
                imu_accel=0.0,
                encoder_pos=true_pos + rng.gauss(0.0, encoder_std),
                vision_pos=true_pos + rng.gauss(0.0, vision_std),
            )

        # Inject a spoofed +5.0 m vision jump on the next step.
        true_pos += true_vel * dt
        ekf.predict(dt=dt, imu_accel=0.0)
        enc_res = ekf.update_encoder(true_pos + rng.gauss(0.0, encoder_std))
        self.assertTrue(enc_res.accepted)

        pre_spoof_state = ekf.state
        spoofed_vision = true_pos + 5.0
        vis_res = ekf.update_vision(spoofed_vision)

        self.assertFalse(vis_res.accepted)
        self.assertEqual(vis_res.reason, "chi2_gate_rejected")
        self.assertGreater(vis_res.nis, vis_res.chi2_threshold)
        self.assertEqual(vis_res.kalman_gain, (0.0, 0.0))
        self.assertEqual(ekf.gate_rejected_count, 1)

        # State and covariance must be completely untouched by the rejected jump.
        self.assertEqual(ekf.state, pre_spoof_state)
        self.assertLess(abs(ekf.state.position - true_pos), 0.05)
        self.assertTrue(ekf.state.is_symmetric_positive_definite())

    def test_covariance_remains_spd_under_extreme_noise_ratios(self) -> None:
        ekf = SensorFusionEKF(
            initial_position=0.0,
            initial_velocity=0.0,
            initial_covariance=((10.0, 0.0), (0.0, 10.0)),
            process_accel_std=0.1,
            chi2_threshold=100.0,
        )

        # Stress test: alternating tiny R (near-singular standard form) and large R.
        for i in range(200):
            ekf.predict(dt=0.01, imu_accel=0.5)
            self.assertTrue(ekf.state.is_symmetric_positive_definite())

            std = 1e-4 if i % 2 == 0 else 5.0
            res = ekf.update_encoder(ekf.state.position + 1e-5, std=std)
            self.assertTrue(res.accepted)
            cov = ekf.state.covariance
            self.assertTrue(is_spd_2x2(cov))
            self.assertEqual(cov[0][1], cov[1][0])
            det = cov[0][0] * cov[1][1] - cov[0][1] * cov[1][0]
            self.assertGreater(det, 0.0)

    def test_non_finite_and_invalid_measurements_rejected_fail_closed(self) -> None:
        ekf = SensorFusionEKF(
            initial_position=2.0,
            initial_velocity=0.5,
            initial_covariance=((0.1, 0.01), (0.01, 0.1)),
        )
        baseline: EKFState = ekf.state

        invalid_values = [math.nan, math.inf, -math.inf]
        for bad in invalid_values:
            r_enc = ekf.update_encoder(bad)
            self.assertFalse(r_enc.accepted)
            self.assertEqual(r_enc.reason, "non_finite_measurement")
            self.assertEqual(ekf.state, baseline)

            r_vis = ekf.update_vision(bad)
            self.assertFalse(r_vis.accepted)
            self.assertEqual(r_vis.reason, "non_finite_measurement")
            self.assertEqual(ekf.state, baseline)

            r_imu = ekf.update_imu_velocity(bad)
            self.assertFalse(r_imu.accepted)
            self.assertEqual(r_imu.reason, "non_finite_measurement")
            self.assertEqual(ekf.state, baseline)

        # Invalid std / variance / chi2 threshold must also fail closed without mutating state.
        for bad_std in (0.0, -0.1, math.nan, math.inf):
            r = ekf.update_encoder(2.0, std=bad_std)
            self.assertFalse(r.accepted)
            self.assertEqual(r.reason, "invalid_measurement_variance")
            self.assertEqual(ekf.state, baseline)

        for bad_thresh in (0.0, -1.0, math.nan, math.inf):
            r = ekf.update_encoder(2.0, chi2_threshold=bad_thresh)
            self.assertFalse(r.accepted)
            self.assertEqual(r.reason, "invalid_chi2_threshold")
            self.assertEqual(ekf.state, baseline)

        self.assertEqual(ekf.accepted_count, 0)
        self.assertEqual(ekf.invalid_rejected_count, 17)
        self.assertTrue(ekf.state.is_symmetric_positive_definite())

    def test_invalid_predict_and_init_fail_closed(self) -> None:
        # Invalid initial covariance (non-SPD)
        with self.assertRaises(ValueError):
            SensorFusionEKF(initial_covariance=((1.0, 2.0), (2.0, 1.0)))  # det < 0
        with self.assertRaises(ValueError):
            SensorFusionEKF(initial_covariance=((1.0, 0.5), (0.0, 1.0)))  # asymmetric
        with self.assertRaises(ValueError):
            SensorFusionEKF(initial_position=math.nan)

        ekf = SensorFusionEKF(initial_position=1.0, initial_velocity=0.5)
        before = ekf.state

        for bad_dt in (0.0, -0.01, math.nan, math.inf):
            with self.assertRaises(ValueError):
                ekf.predict(dt=bad_dt)
            self.assertEqual(ekf.state, before)

        for bad_acc in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                ekf.predict(dt=0.01, imu_accel=bad_acc)
            self.assertEqual(ekf.state, before)


if __name__ == "__main__":
    unittest.main()
