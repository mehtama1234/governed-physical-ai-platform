"""Unit tests for the coupled 2-axis conveyor + diverter thermal digital twin."""

from __future__ import annotations

import math
import unittest

from gpai.backends.streams.thermal_plant import (
    CoupledConveyorThermalPlant,
    ThermalPlantConfig,
    ThermalPlantState,
)


class TestCoupledConveyorThermalPlant(unittest.TestCase):
    """Verify mechanics, coupled thermal dynamics, safety trip/reset, and energy accounting."""

    def test_sustained_high_load_heats_monotonically_and_trips_at_t_trip(self) -> None:
        cfg = ThermalPlantConfig(
            t_amb_c=25.0,
            t_derate_start_c=75.0,
            t_trip_c=100.0,
            t_reset_hysteresis_c=15.0,
        )
        plant = CoupledConveyorThermalPlant(cfg)

        prev_temp = plant.state.motor_temp_c
        saw_derating = False
        tripped_state: ThermalPlantState | None = None

        for _ in range(1000):
            state = plant.step(belt_torque_nm=22.0, diverter_torque_nm=4.0, dt=0.05)
            if not state.thermal_tripped:
                self.assertGreater(
                    state.motor_temp_c,
                    prev_temp,
                    "Motor temperature must increase monotonically under sustained high load",
                )
                if state.motor_temp_c > cfg.t_derate_start_c:
                    self.assertLess(state.derate_factor, 1.0)
                    self.assertGreater(state.derate_factor, 0.0)
                    saw_derating = True
                prev_temp = state.motor_temp_c
            else:
                tripped_state = state
                break

        self.assertTrue(saw_derating, "Plant should pass through thermal derating before tripping")
        self.assertIsNotNone(tripped_state, "Sustained high load must trigger thermal trip")
        assert tripped_state is not None
        self.assertTrue(tripped_state.thermal_tripped)
        self.assertGreaterEqual(tripped_state.peak_motor_temp_c, cfg.t_trip_c)
        self.assertEqual(tripped_state.trip_count, 1)

        # Once tripped, commanding maximum torque on both axes MUST force zero torque & current.
        for _ in range(10):
            post_trip = plant.step(belt_torque_nm=25.0, diverter_torque_nm=12.0, dt=0.05)
            self.assertTrue(post_trip.thermal_tripped)
            self.assertEqual(post_trip.derate_factor, 0.0)
            self.assertEqual(post_trip.belt_torque_applied_nm, 0.0)
            self.assertEqual(post_trip.diverter_torque_applied_nm, 0.0)
            self.assertEqual(post_trip.belt_current_a, 0.0)
            self.assertEqual(post_trip.diverter_current_a, 0.0)

        self.assertAlmostEqual(plant.state.energy_balance_residual_j, 0.0, places=8)

    def test_cooling_below_hysteresis_threshold_allows_safe_reset(self) -> None:
        cfg = ThermalPlantConfig(
            t_amb_c=25.0,
            t_derate_start_c=75.0,
            t_trip_c=100.0,
            t_reset_hysteresis_c=15.0,
        )
        plant = CoupledConveyorThermalPlant(cfg)

        # Drive until thermal trip latches.
        for _ in range(1000):
            if plant.step(belt_torque_nm=24.0, diverter_torque_nm=5.0, dt=0.05).thermal_tripped:
                break
        self.assertTrue(plant.state.thermal_tripped)
        self.assertGreaterEqual(plant.state.peak_motor_temp_c, cfg.t_trip_c)

        # Immediate reset must fail closed while hot.
        self.assertFalse(plant.can_reset_thermal_trip())
        self.assertFalse(plant.reset_thermal_trip())
        self.assertTrue(plant.state.thermal_tripped)

        # Cool partially into the hysteresis band (between t_reset_c=85 and t_trip_c=100).
        while plant.state.motor_temp_c > cfg.t_reset_c + 2.0:
            prev_t = plant.state.motor_temp_c
            s = plant.step(belt_torque_nm=20.0, diverter_torque_nm=6.0, dt=0.1)
            self.assertLess(s.motor_temp_c, prev_t)
            self.assertEqual(s.belt_torque_applied_nm, 0.0)
            self.assertEqual(s.diverter_torque_applied_nm, 0.0)

        # Still above t_reset_c -> reset must still be rejected.
        self.assertGreater(plant.state.motor_temp_c, cfg.t_reset_c)
        self.assertFalse(plant.can_reset_thermal_trip())
        self.assertFalse(plant.reset_thermal_trip())
        self.assertTrue(plant.state.thermal_tripped)

        # Continue cooling until at or below t_reset_c.
        for _ in range(500):
            if plant.can_reset_thermal_trip():
                break
            plant.step(belt_torque_nm=0.0, diverter_torque_nm=0.0, dt=0.1)

        self.assertLessEqual(plant.state.motor_temp_c, cfg.t_reset_c)
        self.assertTrue(plant.can_reset_thermal_trip())
        self.assertTrue(plant.reset_thermal_trip())
        self.assertFalse(plant.state.thermal_tripped)

        # Actuation is restored safely after reset (with appropriate derating if above t_derate_start_c).
        resumed = plant.step(belt_torque_nm=10.0, diverter_torque_nm=3.0, dt=0.05)
        self.assertFalse(resumed.thermal_tripped)
        self.assertGreater(resumed.belt_torque_applied_nm, 0.0)
        self.assertGreater(resumed.diverter_torque_applied_nm, 0.0)
        self.assertAlmostEqual(resumed.energy_balance_residual_j, 0.0, places=8)

    def test_payload_mass_and_wear_predictably_change_acceleration_and_preserve_energy(self) -> None:
        # Compare baseline vs heavy payload vs high wear under identical torque commands.
        baseline = CoupledConveyorThermalPlant(
            ThermalPlantConfig(initial_payload_mass_kg=4.0, initial_wear_factor=1.0)
        )
        heavy_payload = CoupledConveyorThermalPlant(
            ThermalPlantConfig(initial_payload_mass_kg=24.0, initial_wear_factor=1.0)
        )
        worn_plant = CoupledConveyorThermalPlant(
            ThermalPlantConfig(initial_payload_mass_kg=4.0, initial_wear_factor=2.5)
        )

        # Run 20 steps (1.0 s) of moderate torque well below thermal trip.
        for _ in range(20):
            s_base = baseline.step(belt_torque_nm=12.0, diverter_torque_nm=4.0, dt=0.05)
            s_heavy = heavy_payload.step(belt_torque_nm=12.0, diverter_torque_nm=4.0, dt=0.05)
            s_worn = worn_plant.step(belt_torque_nm=12.0, diverter_torque_nm=4.0, dt=0.05)

        # Higher payload mass lowers belt and diverter acceleration & final speed.
        self.assertLess(s_heavy.belt_velocity_mps, s_base.belt_velocity_mps)
        self.assertLess(s_heavy.diverter_velocity_radps, s_base.diverter_velocity_radps)

        # Higher wear increases friction, lowering belt and diverter acceleration & final speed.
        self.assertLess(s_worn.belt_velocity_mps, s_base.belt_velocity_mps)
        self.assertLess(s_worn.diverter_velocity_radps, s_base.diverter_velocity_radps)
        self.assertGreater(s_worn.friction_dissipated_j, s_base.friction_dissipated_j)

        # Verify exact energy conservation across all three plants.
        for label, state in (
            ("baseline", s_base),
            ("heavy_payload", s_heavy),
            ("worn_plant", s_worn),
        ):
            self.assertGreater(state.total_electrical_work_j, 0.0, label)
            self.assertGreater(state.kinetic_energy_j, 0.0, label)
            self.assertGreater(state.thermal_dissipated_j, 0.0, label)
            self.assertGreater(state.thermal_stored_j, 0.0, label)
            self.assertAlmostEqual(
                state.energy_balance_residual_j,
                0.0,
                places=8,
                msg=f"Energy balance violated for {label}",
            )

    def test_dynamic_payload_change_and_load_disturbance_preserve_energy_accounting(self) -> None:
        plant = CoupledConveyorThermalPlant()

        # Accelerate both axes.
        for _ in range(20):
            plant.step(belt_torque_nm=14.0, diverter_torque_nm=5.0, dt=0.05)
        self.assertGreater(plant.state.belt_velocity_mps, 0.5)

        # Drop a heavier payload onto the moving belt and increase wear mid-run.
        ke_before = plant.state.kinetic_energy_j
        plant.set_payload_mass(18.0)
        plant.set_wear_factor(1.8)
        self.assertGreater(plant.state.kinetic_energy_j, ke_before)
        self.assertAlmostEqual(plant.state.energy_balance_residual_j, 0.0, places=9)

        # Apply opposing external load disturbances, then reverse torque to cross zero velocity.
        for _ in range(15):
            plant.step(
                belt_torque_nm=10.0,
                diverter_torque_nm=3.0,
                belt_load_disturbance_n=25.0,
                diverter_load_disturbance_nm=1.0,
                dt=0.05,
            )
        for _ in range(30):
            plant.step(
                belt_torque_nm=-12.0,
                diverter_torque_nm=-4.0,
                belt_load_disturbance_n=0.0,
                diverter_load_disturbance_nm=0.0,
                dt=0.05,
            )

        state = plant.state
        self.assertLess(state.belt_velocity_mps, 0.0)
        self.assertLess(state.diverter_velocity_radps, 0.0)
        self.assertGreater(state.external_load_work_j, 0.0)
        self.assertAlmostEqual(state.energy_balance_residual_j, 0.0, places=8)

    def test_exact_thermal_ode_and_temperature_dependent_resistance(self) -> None:
        cfg = ThermalPlantConfig(
            r_ref_ohm=1.2,
            alpha_resistance_per_c=0.004,
            thermal_capacitance_j_per_c=100.0,
            convection_coeff_w_per_c=2.0,
            t_amb_c=25.0,
            substeps=1,
        )
        plant = CoupledConveyorThermalPlant(cfg)
        plant.reset(motor_temp_c=45.0)

        expected_r = 1.2 * (1.0 + 0.004 * (45.0 - 25.0))
        self.assertAlmostEqual(plant.effective_resistance(), expected_r, places=12)

        dt = 0.02
        tau_belt = 8.0
        tau_div = 3.0
        i_belt = tau_belt / cfg.belt_kt_nm_per_a
        i_div = tau_div / cfg.diverter_kt_nm_per_a
        expected_dt_temp = (
            ((i_belt**2 + i_div**2) * expected_r - cfg.convection_coeff_w_per_c * (45.0 - 25.0))
            * dt
            / cfg.thermal_capacitance_j_per_c
        )

        state = plant.step(belt_torque_nm=tau_belt, diverter_torque_nm=tau_div, dt=dt)
        self.assertAlmostEqual(state.motor_temp_c, 45.0 + expected_dt_temp, places=12)
        self.assertAlmostEqual(state.energy_balance_residual_j, 0.0, places=10)

    def test_coulomb_static_friction_holds_rest_while_heating_motor(self) -> None:
        cfg = ThermalPlantConfig(
            belt_coulomb_friction_n=20.0,
            diverter_coulomb_friction_nm=2.0,
            belt_pulley_radius_m=0.1,
        )
        plant = CoupledConveyorThermalPlant(cfg)

        # Drive force = 1.0 / 0.1 = 10 N < 20 N Coulomb; diverter = 1.0 Nm < 2.0 Nm Coulomb.
        state = plant.step(belt_torque_nm=1.0, diverter_torque_nm=1.0, dt=0.1)
        self.assertEqual(state.belt_position_m, 0.0)
        self.assertEqual(state.belt_velocity_mps, 0.0)
        self.assertEqual(state.diverter_angle_rad, 0.0)
        self.assertEqual(state.diverter_velocity_radps, 0.0)
        self.assertEqual(state.kinetic_energy_j, 0.0)
        self.assertEqual(state.friction_dissipated_j, 0.0)

        # Electrical current still flows and heats the motor via I^2 * R_eff.
        self.assertGreater(state.joule_heat_j, 0.0)
        self.assertGreater(state.motor_temp_c, cfg.t_amb_c)
        self.assertAlmostEqual(state.total_electrical_work_j, state.joule_heat_j, places=12)
        self.assertAlmostEqual(state.energy_balance_residual_j, 0.0, places=10)

    def test_config_and_runtime_validation(self) -> None:
        with self.assertRaises(ValueError):
            ThermalPlantConfig(t_amb_c=25.0, t_derate_start_c=105.0, t_trip_c=100.0)
        with self.assertRaises(ValueError):
            ThermalPlantConfig(t_reset_hysteresis_c=0.0)
        with self.assertRaises(ValueError):
            ThermalPlantConfig(initial_wear_factor=0.0)
        with self.assertRaises(ValueError):
            ThermalPlantConfig(belt_base_mass_kg=-1.0)

        plant = CoupledConveyorThermalPlant()
        with self.assertRaises(ValueError):
            plant.set_payload_mass(-0.5)
        with self.assertRaises(ValueError):
            plant.set_wear_factor(0.0)
        with self.assertRaises(ValueError):
            plant.step(dt=0.0)
        with self.assertRaises(ValueError):
            plant.step(belt_torque_nm=math.nan)


if __name__ == "__main__":
    unittest.main()
