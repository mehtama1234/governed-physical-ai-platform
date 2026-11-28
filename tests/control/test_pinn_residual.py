"""Unit tests for Wave 6 Stream 14: Physics-Informed Residual Monitor."""

from __future__ import annotations

import math
import unittest

from gpai.control.streams.pinn_residual import (
    PINNResidualMonitor,
    PhysicalSample,
    ResidualAlert,
    ResidualConfig,
    ResidualConfigError,
)


def _generate_euler_rollout(
    config: ResidualConfig,
    controls: list[float],
    dt: float = 0.01,
    v0: float = 0.5,
    t0: float = 295.0,
) -> list[PhysicalSample]:
    """Generate a physically consistent forward-Euler trajectory."""
    samples: list[PhysicalSample] = []
    v = v0
    temp = t0
    x = 0.0
    for k, u in enumerate(controls):
        samples.append(
            PhysicalSample(
                timestamp=k * dt,
                velocity=v,
                control=u,
                temperature=temp,
                position=x,
            )
        )
        dv = (u - config.damping * v) / config.mass
        dtemp = config.k_heat * abs(u) - config.k_cool * (temp - config.t_amb)
        v_next = v + dt * dv
        x = x + 0.5 * (v + v_next) * dt
        v = v_next
        temp = temp + dt * dtemp
    return samples


def _generate_rk4_rollout(
    config: ResidualConfig,
    controls: list[float],
    dt: float = 0.005,
    v0: float = 0.8,
    t0: float = 298.0,
) -> list[PhysicalSample]:
    """Generate a physically consistent RK4 continuous-time trajectory."""
    samples: list[PhysicalSample] = []
    v = v0
    temp = t0
    for k, u in enumerate(controls):
        samples.append(
            PhysicalSample(
                timestamp=k * dt,
                velocity=v,
                control=u,
                temperature=temp,
            )
        )

        def deriv(vel: float, temperature: float) -> tuple[float, float]:
            return (
                (u - config.damping * vel) / config.mass,
                config.k_heat * abs(u) - config.k_cool * (temperature - config.t_amb),
            )

        kv1, kt1 = deriv(v, temp)
        kv2, kt2 = deriv(v + 0.5 * dt * kv1, temp + 0.5 * dt * kt1)
        kv3, kt3 = deriv(v + 0.5 * dt * kv2, temp + 0.5 * dt * kt2)
        kv4, kt4 = deriv(v + dt * kv3, temp + dt * kt3)

        v = v + (dt / 6.0) * (kv1 + 2.0 * kv2 + 2.0 * kv3 + kv4)
        temp = temp + (dt / 6.0) * (kt1 + 2.0 * kt2 + 2.0 * kt3 + kt4)
    return samples


class TestPINNResidualMonitor(unittest.TestCase):
    """Tests for conservation-law, momentum, and thermal residual monitoring."""

    def setUp(self) -> None:
        self.config = ResidualConfig(
            mass=1.0,
            damping=0.25,
            k_heat=0.6,
            k_cool=0.15,
            t_amb=293.15,
            energy_tol=1e-3,
            momentum_tol=1e-2,
            thermal_tol=1e-2,
        )

    def test_physically_consistent_euler_rollout_yields_near_zero_residuals(self) -> None:
        """Requirement (1): physically consistent Euler rollout yields near-zero residuals."""
        controls = [2.0 * math.sin(0.2 * k) for k in range(60)]
        samples = _generate_euler_rollout(self.config, controls, dt=0.01)

        monitor = PINNResidualMonitor(self.config)
        alerts = monitor.monitor_rollout(samples)

        self.assertEqual(len(alerts), len(samples))
        self.assertEqual(monitor.step_count, len(samples))
        self.assertEqual(monitor.drift_count, 0)
        self.assertIsNotNone(monitor.last_alert)

        for idx, alert in enumerate(alerts):
            self.assertIsInstance(alert, ResidualAlert)
            self.assertEqual(alert.step_index, idx)
            self.assertFalse(alert.unphysical_drift)
            self.assertEqual(alert.violated_laws, ())
            self.assertLess(abs(alert.energy_residual), 1e-4)
            self.assertLess(abs(alert.momentum_residual), 1e-10)
            self.assertLess(abs(alert.thermal_residual), 1e-10)

    def test_physically_consistent_rk4_rollout_yields_near_zero_residuals(self) -> None:
        """Requirement (1): continuous-time RK4 rollout stays well within tolerances."""
        controls = [1.5 if k < 25 else (-1.0 if k < 50 else 0.0) for k in range(75)]
        samples = _generate_rk4_rollout(self.config, controls, dt=0.005)

        monitor = PINNResidualMonitor(self.config)
        alerts = monitor.monitor_rollout(samples)

        self.assertEqual(monitor.drift_count, 0)
        for alert in alerts[1:]:
            self.assertFalse(alert.unphysical_drift)
            self.assertLess(abs(alert.energy_residual), 1e-5)
            self.assertLess(abs(alert.momentum_residual), 5e-3)
            self.assertLess(abs(alert.thermal_residual), 5e-3)

    def test_unphysical_energy_creating_surrogate_flagged_immediately(self) -> None:
        """Requirement (2): energy-creating surrogate jump under zero control is flagged."""
        dt = 0.02
        monitor = PINNResidualMonitor(self.config)
        s0 = PhysicalSample(timestamp=0.0, velocity=1.0, control=0.0, temperature=295.0)
        # Physically, velocity should decay to 1.0 - 0.02 * 0.25 * 1.0 = 0.995.
        # Surrogate hallucinates spontaneous acceleration to v = 1.6 (creating kinetic energy).
        t1 = 295.0 + dt * (-self.config.k_cool * (295.0 - self.config.t_amb))
        s1_unphysical = PhysicalSample(timestamp=dt, velocity=1.6, control=0.0, temperature=t1)

        a0 = monitor.update(s0)
        self.assertFalse(a0.unphysical_drift)

        a1 = monitor.update(s1_unphysical)
        self.assertTrue(a1.unphysical_drift)
        self.assertIn("energy", a1.violated_laws)
        self.assertIn("momentum", a1.violated_laws)
        self.assertNotIn("thermal", a1.violated_laws)
        self.assertGreater(a1.energy_residual, 0.7)
        self.assertGreater(a1.momentum_residual, 20.0)
        self.assertEqual(monitor.drift_count, 1)

    def test_momentum_violating_sign_flip_flagged_immediately(self) -> None:
        """Requirement (2): pure momentum violation (energy-preserving sign flip) is flagged."""
        dt = 0.02
        monitor = PINNResidualMonitor(self.config)
        s0 = PhysicalSample(timestamp=0.0, velocity=1.2, control=0.0, temperature=293.15)
        # Velocity instantaneously reverses sign: dKE == 0 and v_mid == 0,
        # so energy_residual == 0, but momentum residual is massive.
        s1_flip = PhysicalSample(timestamp=dt, velocity=-1.2, control=0.0, temperature=293.15)

        monitor.update(s0)
        alert = monitor.update(s1_flip)

        self.assertTrue(alert.unphysical_drift)
        self.assertAlmostEqual(alert.energy_residual, 0.0, places=12)
        self.assertIn("momentum", alert.violated_laws)
        self.assertNotIn("energy", alert.violated_laws)
        self.assertGreater(abs(alert.momentum_residual), 100.0)

    def test_thermal_violating_surrogate_flagged_immediately(self) -> None:
        """Requirement (2): unphysical thermal drift is flagged even when mechanics match."""
        dt = 0.02
        monitor = PINNResidualMonitor(self.config)
        s0 = PhysicalSample(timestamp=0.0, velocity=1.0, control=2.0, temperature=293.15)
        v1 = 1.0 + dt * (2.0 - self.config.damping * 1.0) / self.config.mass
        # Surrogate hallucinates sudden cooling despite high actuator load u=2.0.
        s1_bad_thermal = PhysicalSample(timestamp=dt, velocity=v1, control=2.0, temperature=290.0)

        monitor.update(s0)
        alert = monitor.update(s1_bad_thermal)

        self.assertTrue(alert.unphysical_drift)
        self.assertEqual(alert.violated_laws, ("thermal",))
        self.assertGreater(abs(alert.thermal_residual), 100.0)

    def test_mid_rollout_surrogate_drift_onset_detected_at_exact_step(self) -> None:
        """Requirement (2): clean rollout stays clear until exact step where drift is injected."""
        controls = [1.0] * 15
        samples = _generate_euler_rollout(self.config, controls, dt=0.01)
        # Inject an unphysical velocity jump at step 10.
        orig = samples[10]
        samples[10] = PhysicalSample(
            timestamp=orig.timestamp,
            velocity=orig.velocity + 0.5,
            control=orig.control,
            temperature=orig.temperature,
        )

        monitor = PINNResidualMonitor(self.config)
        alerts = monitor.monitor_rollout(samples)

        for k in range(10):
            self.assertFalse(alerts[k].unphysical_drift, f"Unexpected drift at step {k}")
        self.assertTrue(alerts[10].unphysical_drift)
        self.assertIn("energy", alerts[10].violated_laws)
        self.assertIn("momentum", alerts[10].violated_laws)

    def test_non_finite_inputs_fail_closed(self) -> None:
        """Requirement (3): NaN and +/-inf in any sample field fail closed immediately."""
        monitor = PINNResidualMonitor(self.config)
        valid_s0 = PhysicalSample(timestamp=0.0, velocity=0.5, control=1.0, temperature=294.0)

        # Non-finite initial sample fails closed
        for bad_val in (math.nan, math.inf, -math.inf):
            monitor.reset()
            bad_init = PhysicalSample(timestamp=0.0, velocity=bad_val, control=0.0, temperature=294.0)
            alert = monitor.update(bad_init)
            self.assertTrue(alert.unphysical_drift)
            self.assertEqual(alert.violated_laws, ("non_finite",))
            self.assertTrue(math.isinf(alert.max_normalized_residual))

        # Non-finite transition samples across every field fail closed
        bad_samples = [
            PhysicalSample(timestamp=math.nan, velocity=0.5, control=1.0, temperature=294.0),
            PhysicalSample(timestamp=0.01, velocity=math.nan, control=1.0, temperature=294.0),
            PhysicalSample(timestamp=0.01, velocity=0.5, control=math.inf, temperature=294.0),
            PhysicalSample(timestamp=0.01, velocity=0.5, control=1.0, temperature=-math.inf),
            PhysicalSample(timestamp=0.01, velocity=0.5, control=1.0, temperature=294.0, position=math.nan),
        ]
        for bad_s1 in bad_samples:
            monitor.reset()
            a0 = monitor.update(valid_s0)
            self.assertFalse(a0.unphysical_drift)
            a1 = monitor.update(bad_s1)
            self.assertTrue(a1.unphysical_drift)
            self.assertEqual(a1.violated_laws, ("non_finite",))
            self.assertTrue(math.isinf(a1.max_normalized_residual))

    def test_invalid_dt_and_numerical_overflow_fail_closed(self) -> None:
        """Requirement (3): zero/negative dt and huge overflowing velocities fail closed."""
        monitor = PINNResidualMonitor(self.config)
        s0 = PhysicalSample(timestamp=1.0, velocity=0.5, control=0.0, temperature=293.15)
        monitor.update(s0)

        # Zero dt (duplicate timestamp)
        a_zero_dt = monitor.update(
            PhysicalSample(timestamp=1.0, velocity=0.5, control=0.0, temperature=293.15)
        )
        self.assertTrue(a_zero_dt.unphysical_drift)
        self.assertEqual(a_zero_dt.violated_laws, ("invalid_dt",))

        # Negative dt (backwards timestamp)
        a_neg_dt = monitor.update(
            PhysicalSample(timestamp=0.5, velocity=0.5, control=0.0, temperature=293.15)
        )
        self.assertTrue(a_neg_dt.unphysical_drift)
        self.assertEqual(a_neg_dt.violated_laws, ("invalid_dt",))

        # Numerical overflow in kinetic energy (1e200^2 -> inf)
        a_overflow = monitor.check_transition(
            PhysicalSample(timestamp=0.0, velocity=1e200, control=0.0, temperature=293.15),
            PhysicalSample(timestamp=0.01, velocity=1e200, control=0.0, temperature=293.15),
        )
        self.assertTrue(a_overflow.unphysical_drift)
        self.assertEqual(a_overflow.violated_laws, ("non_finite",))
        self.assertTrue(math.isinf(a_overflow.max_normalized_residual))

    def test_invalid_config_raises_error(self) -> None:
        """Invalid ResidualConfig parameters are rejected eagerly."""
        with self.assertRaises(ResidualConfigError):
            ResidualConfig(mass=0.0)
        with self.assertRaises(ResidualConfigError):
            ResidualConfig(damping=-0.1)
        with self.assertRaises(ResidualConfigError):
            ResidualConfig(energy_tol=0.0)
        with self.assertRaises(ResidualConfigError):
            ResidualConfig(momentum_tol=math.nan)
        with self.assertRaises(ResidualConfigError):
            ResidualConfig(t_amb=math.inf)


if __name__ == "__main__":
    unittest.main()
