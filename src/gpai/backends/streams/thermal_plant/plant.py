"""Coupled 2-axis conveyor + diverter mechanical and motor thermal digital twin.

Models:
1. 2-axis belt (linear) + diverter (rotational) mechanics with Coulomb and
   viscous friction, configurable wear factor, payload mass changes, and
   external load disturbances.
2. Coupled motor thermal dynamics:
       dT/dt = (I^2 * R_eff(T) - h * (T - T_amb)) / C_th
   with temperature-dependent winding resistance R_eff(T), linear thermal
   torque derating, over-temperature safety trip (T >= T_trip_c forces zero
   torque fail-closed), and hysteresis-gated safe reset.
3. Exact per-substep energy conservation accounting across electrical input
   work, mechanical kinetic energy, stored motor thermal energy, friction and
   convective thermal dissipation, external load work, and dynamic payload
   kinetic transfers.
"""

from __future__ import annotations

from dataclasses import dataclass
import math


@dataclass(frozen=True)
class ThermalPlantConfig:
    """Immutable physical and safety configuration for CoupledConveyorThermalPlant."""

    # Belt (linear) axis parameters
    belt_base_mass_kg: float = 12.0
    belt_pulley_radius_m: float = 0.08
    belt_coulomb_friction_n: float = 6.0
    belt_payload_friction_coeff: float = 0.04
    belt_viscous_damping_ns_per_m: float = 4.0
    belt_torque_limit_nm: float = 25.0
    belt_kt_nm_per_a: float = 0.8

    # Diverter (rotational) axis parameters
    diverter_base_inertia_kgm2: float = 0.4
    diverter_arm_length_m: float = 0.25
    diverter_payload_inertia_coupling: float = 0.2
    diverter_coulomb_friction_nm: float = 0.8
    diverter_viscous_damping_nms_per_rad: float = 0.3
    diverter_torque_limit_nm: float = 12.0
    diverter_kt_nm_per_a: float = 0.6

    # Payload, wear, and environment
    initial_payload_mass_kg: float = 5.0
    initial_wear_factor: float = 1.0
    gravity_mps2: float = 9.80665

    # Coupled motor electrical & thermal parameters
    r_ref_ohm: float = 1.0
    alpha_resistance_per_c: float = 0.00393
    thermal_capacitance_j_per_c: float = 120.0
    convection_coeff_w_per_c: float = 2.5
    t_amb_c: float = 25.0
    t_derate_start_c: float = 75.0
    t_trip_c: float = 100.0
    t_reset_hysteresis_c: float = 15.0
    min_derate_factor: float = 0.6

    # Numerical integration
    default_dt_s: float = 0.05
    substeps: int = 10

    def __post_init__(self) -> None:
        positive_fields = (
            ("belt_base_mass_kg", self.belt_base_mass_kg),
            ("belt_pulley_radius_m", self.belt_pulley_radius_m),
            ("belt_torque_limit_nm", self.belt_torque_limit_nm),
            ("belt_kt_nm_per_a", self.belt_kt_nm_per_a),
            ("diverter_base_inertia_kgm2", self.diverter_base_inertia_kgm2),
            ("diverter_arm_length_m", self.diverter_arm_length_m),
            ("diverter_torque_limit_nm", self.diverter_torque_limit_nm),
            ("diverter_kt_nm_per_a", self.diverter_kt_nm_per_a),
            ("initial_wear_factor", self.initial_wear_factor),
            ("r_ref_ohm", self.r_ref_ohm),
            ("thermal_capacitance_j_per_c", self.thermal_capacitance_j_per_c),
            ("convection_coeff_w_per_c", self.convection_coeff_w_per_c),
            ("default_dt_s", self.default_dt_s),
        )
        for name, value in positive_fields:
            if not math.isfinite(value) or value <= 0.0:
                raise ValueError(f"{name} must be finite and > 0, got {value!r}")

        non_negative_fields = (
            ("belt_coulomb_friction_n", self.belt_coulomb_friction_n),
            ("belt_payload_friction_coeff", self.belt_payload_friction_coeff),
            ("belt_viscous_damping_ns_per_m", self.belt_viscous_damping_ns_per_m),
            ("diverter_payload_inertia_coupling", self.diverter_payload_inertia_coupling),
            ("diverter_coulomb_friction_nm", self.diverter_coulomb_friction_nm),
            ("diverter_viscous_damping_nms_per_rad", self.diverter_viscous_damping_nms_per_rad),
            ("initial_payload_mass_kg", self.initial_payload_mass_kg),
            ("gravity_mps2", self.gravity_mps2),
            ("alpha_resistance_per_c", self.alpha_resistance_per_c),
        )
        for name, value in non_negative_fields:
            if not math.isfinite(value) or value < 0.0:
                raise ValueError(f"{name} must be finite and >= 0, got {value!r}")

        if not (
            math.isfinite(self.t_amb_c)
            and math.isfinite(self.t_derate_start_c)
            and math.isfinite(self.t_trip_c)
            and math.isfinite(self.t_reset_hysteresis_c)
        ):
            raise ValueError("Thermal thresholds must be finite")

        if not (self.t_amb_c < self.t_derate_start_c < self.t_trip_c):
            raise ValueError(
                "Thermal thresholds must satisfy t_amb_c < t_derate_start_c < t_trip_c"
            )
        if not (0.0 < self.t_reset_hysteresis_c < (self.t_trip_c - self.t_amb_c)):
            raise ValueError(
                "t_reset_hysteresis_c must satisfy 0 < t_reset_hysteresis_c < (t_trip_c - t_amb_c)"
            )
        if not (math.isfinite(self.min_derate_factor) and 0.0 < self.min_derate_factor <= 1.0):
            raise ValueError("min_derate_factor must be in (0, 1]")
        if self.substeps < 1:
            raise ValueError("substeps must be >= 1")

    @property
    def t_reset_c(self) -> float:
        """Maximum motor temperature at which a thermal trip may be safely reset."""
        return self.t_trip_c - self.t_reset_hysteresis_c


@dataclass(frozen=True)
class ThermalPlantState:
    """Immutable snapshot of the coupled 2-axis conveyor + thermal digital twin."""

    time_s: float
    step_count: int

    # Belt axis (linear)
    belt_position_m: float
    belt_velocity_mps: float
    belt_acceleration_mps2: float
    belt_torque_cmd_nm: float
    belt_torque_applied_nm: float
    belt_current_a: float

    # Diverter axis (rotational)
    diverter_angle_rad: float
    diverter_velocity_radps: float
    diverter_acceleration_radps2: float
    diverter_torque_cmd_nm: float
    diverter_torque_applied_nm: float
    diverter_current_a: float

    # Operating conditions
    payload_mass_kg: float
    wear_factor: float
    belt_load_disturbance_n: float
    diverter_load_disturbance_nm: float

    # Thermal & safety state
    motor_temp_c: float
    peak_motor_temp_c: float
    effective_resistance_ohm: float
    derate_factor: float
    thermal_tripped: bool
    trip_count: int

    # Energy conservation accounting (Joules)
    total_electrical_work_j: float
    kinetic_energy_j: float
    thermal_stored_j: float
    thermal_dissipated_j: float
    joule_heat_j: float
    convective_loss_j: float
    friction_dissipated_j: float
    external_load_work_j: float
    payload_kinetic_transfer_j: float
    initial_energy_j: float = 0.0

    @property
    def energy_balance_residual_j(self) -> float:
        """Energy conservation residual: input - (stored + dissipated + external work)."""
        energy_in = (
            self.initial_energy_j
            + self.total_electrical_work_j
            + self.payload_kinetic_transfer_j
        )
        energy_out_and_stored = (
            self.kinetic_energy_j
            + self.thermal_stored_j
            + self.thermal_dissipated_j
            + self.external_load_work_j
        )
        return energy_in - energy_out_and_stored


def _integrate_axis_substep(
    *,
    pos: float,
    vel: float,
    inertia: float,
    drive: float,
    disturbance: float,
    coulomb: float,
    viscous: float,
    dt: float,
) -> tuple[float, float, float, float, float]:
    """Advance one mechanical 1-DOF axis over dt with exact Coulomb/viscous energy balance.

    Returns:
        (new_pos, new_vel, dW_mech_drive, dE_friction, dW_disturbance)
    """
    vel_eps = 1e-12
    net_ext = drive - disturbance

    if abs(vel) <= vel_eps:
        if abs(net_ext) <= coulomb:
            return pos, 0.0, 0.0, 0.0, 0.0
        direction = 1.0 if net_ext > 0.0 else -1.0
        accel = (net_ext - direction * coulomb) / (inertia + 0.5 * viscous * dt)
        new_vel = accel * dt
        vel_mid = 0.5 * new_vel
        dx = vel_mid * dt
        fric = direction * coulomb + viscous * vel_mid
        return (
            pos + dx,
            new_vel,
            drive * dx,
            fric * dx,
            disturbance * dx,
        )

    direction = 1.0 if vel > 0.0 else -1.0
    accel = (net_ext - direction * coulomb - viscous * vel) / (
        inertia + 0.5 * viscous * dt
    )
    vel_candidate = vel + accel * dt

    if vel_candidate * direction < 0.0:
        # Axis reaches zero velocity strictly inside (0, dt); split at exact stop time.
        net_stop = net_ext - direction * coulomb - viscous * (0.5 * vel)
        dt_stop = -inertia * vel / net_stop
        dt_stop = max(0.0, min(dt, dt_stop))

        vel_mid_1 = 0.5 * vel
        dx_1 = vel_mid_1 * dt_stop
        fric_1 = direction * coulomb + viscous * vel_mid_1
        pos_stop = pos + dx_1
        dw_mech_1 = drive * dx_1
        de_fric_1 = fric_1 * dx_1
        dw_dist_1 = disturbance * dx_1

        dt_rem = dt - dt_stop
        if dt_rem <= 0.0:
            return pos_stop, 0.0, dw_mech_1, de_fric_1, dw_dist_1

        pos_2, vel_2, dw_mech_2, de_fric_2, dw_dist_2 = _integrate_axis_substep(
            pos=pos_stop,
            vel=0.0,
            inertia=inertia,
            drive=drive,
            disturbance=disturbance,
            coulomb=coulomb,
            viscous=viscous,
            dt=dt_rem,
        )
        return (
            pos_2,
            vel_2,
            dw_mech_1 + dw_mech_2,
            de_fric_1 + de_fric_2,
            dw_dist_1 + dw_dist_2,
        )

    vel_mid = 0.5 * (vel + vel_candidate)
    dx = vel_mid * dt
    fric = direction * coulomb + viscous * vel_mid
    return (
        pos + dx,
        vel_candidate,
        drive * dx,
        fric * dx,
        disturbance * dx,
    )


class CoupledConveyorThermalPlant:
    """Coupled 2-axis belt + diverter mechanical and motor thermal digital twin."""

    def __init__(
        self,
        config: ThermalPlantConfig | None = None,
        *,
        asset_id: str = "cell-conveyor-thermal-01",
    ) -> None:
        self._config = config if config is not None else ThermalPlantConfig()
        self.asset_id = asset_id
        self.reset()

    @property
    def config(self) -> ThermalPlantConfig:
        return self._config

    def belt_effective_mass_kg(self) -> float:
        """Total effective translational mass of belt + payload."""
        return self._config.belt_base_mass_kg + self._payload_mass_kg

    def diverter_effective_inertia_kgm2(self) -> float:
        """Total effective rotational inertia of diverter + coupled payload."""
        return (
            self._config.diverter_base_inertia_kgm2
            + self._config.diverter_payload_inertia_coupling
            * self._payload_mass_kg
            * (self._config.diverter_arm_length_m**2)
        )

    def effective_resistance(self, temp_c: float | None = None) -> float:
        """Temperature-dependent winding resistance R_eff(T) = R_ref * (1 + alpha * (T - T_amb))."""
        t = self._motor_temp_c if temp_c is None else float(temp_c)
        r_eff = self._config.r_ref_ohm * (
            1.0 + self._config.alpha_resistance_per_c * (t - self._config.t_amb_c)
        )
        return max(0.1 * self._config.r_ref_ohm, r_eff)

    def compute_derate_factor(
        self,
        temp_c: float | None = None,
        *,
        tripped: bool | None = None,
    ) -> float:
        """Return torque derating multiplier in [0.0, 1.0].

        Returns 0.0 when thermally tripped or at/above t_trip_c, 1.0 at/below
        t_derate_start_c, and linearly ramps down to min_derate_factor in between.
        """
        t = self._motor_temp_c if temp_c is None else float(temp_c)
        is_tripped = self._thermal_tripped if tripped is None else bool(tripped)
        if is_tripped or t >= self._config.t_trip_c:
            return 0.0
        if t <= self._config.t_derate_start_c:
            return 1.0
        span = self._config.t_trip_c - self._config.t_derate_start_c
        frac = (t - self._config.t_derate_start_c) / span
        return max(
            self._config.min_derate_factor,
            1.0 - frac * (1.0 - self._config.min_derate_factor),
        )

    def can_reset_thermal_trip(self) -> bool:
        """Return True iff the motor has cooled to or below the hysteresis reset threshold."""
        return self._motor_temp_c <= self._config.t_reset_c

    def reset_thermal_trip(self) -> bool:
        """Attempt to clear a latched thermal trip; fails closed if still above reset threshold."""
        if not self._thermal_tripped:
            return True
        if self.can_reset_thermal_trip():
            self._thermal_tripped = False
            self._last_derate_factor = self.compute_derate_factor()
            return True
        return False

    def set_payload_mass(self, payload_mass_kg: float) -> None:
        """Update payload mass dynamically while accounting for kinetic energy transfer."""
        if not math.isfinite(payload_mass_kg) or payload_mass_kg < 0.0:
            raise ValueError(
                f"payload_mass_kg must be finite and >= 0, got {payload_mass_kg!r}"
            )
        ke_before = self._current_kinetic_energy_j()
        self._payload_mass_kg = float(payload_mass_kg)
        ke_after = self._current_kinetic_energy_j()
        self._payload_kinetic_transfer_j += ke_after - ke_before

    def set_wear_factor(self, wear_factor: float) -> None:
        """Update friction wear multiplier (1.0 = nominal, >1.0 = increased wear)."""
        if not math.isfinite(wear_factor) or wear_factor <= 0.0:
            raise ValueError(f"wear_factor must be finite and > 0, got {wear_factor!r}")
        self._wear_factor = float(wear_factor)

    def set_load_disturbances(
        self,
        *,
        belt_force_n: float | None = None,
        diverter_torque_nm: float | None = None,
    ) -> None:
        """Set persistent external load disturbances on belt and/or diverter axes."""
        if belt_force_n is not None:
            if not math.isfinite(belt_force_n):
                raise ValueError(f"belt_force_n must be finite, got {belt_force_n!r}")
            self._belt_load_disturbance_n = float(belt_force_n)
        if diverter_torque_nm is not None:
            if not math.isfinite(diverter_torque_nm):
                raise ValueError(
                    f"diverter_torque_nm must be finite, got {diverter_torque_nm!r}"
                )
            self._diverter_load_disturbance_nm = float(diverter_torque_nm)

    def _current_kinetic_energy_j(self) -> float:
        ke_belt = 0.5 * self.belt_effective_mass_kg() * (self._belt_velocity_mps**2)
        ke_div = (
            0.5
            * self.diverter_effective_inertia_kgm2()
            * (self._diverter_velocity_radps**2)
        )
        return ke_belt + ke_div

    def _current_thermal_stored_j(self) -> float:
        return self._config.thermal_capacitance_j_per_c * (
            self._motor_temp_c - self._config.t_amb_c
        )

    def reset(
        self,
        *,
        payload_mass_kg: float | None = None,
        wear_factor: float | None = None,
        motor_temp_c: float | None = None,
    ) -> ThermalPlantState:
        """Reset plant mechanical, thermal, safety, and energy accumulators."""
        cfg = self._config
        payload = cfg.initial_payload_mass_kg if payload_mass_kg is None else float(payload_mass_kg)
        wear = cfg.initial_wear_factor if wear_factor is None else float(wear_factor)
        temp = cfg.t_amb_c if motor_temp_c is None else float(motor_temp_c)

        if not math.isfinite(payload) or payload < 0.0:
            raise ValueError(f"payload_mass_kg must be finite and >= 0, got {payload!r}")
        if not math.isfinite(wear) or wear <= 0.0:
            raise ValueError(f"wear_factor must be finite and > 0, got {wear!r}")
        if not math.isfinite(temp):
            raise ValueError(f"motor_temp_c must be finite, got {temp!r}")

        self._time_s = 0.0
        self._step_count = 0

        self._belt_position_m = 0.0
        self._belt_velocity_mps = 0.0
        self._belt_acceleration_mps2 = 0.0
        self._last_belt_torque_cmd_nm = 0.0
        self._last_belt_torque_applied_nm = 0.0
        self._last_belt_current_a = 0.0

        self._diverter_angle_rad = 0.0
        self._diverter_velocity_radps = 0.0
        self._diverter_acceleration_radps2 = 0.0
        self._last_diverter_torque_cmd_nm = 0.0
        self._last_diverter_torque_applied_nm = 0.0
        self._last_diverter_current_a = 0.0

        self._payload_mass_kg = payload
        self._wear_factor = wear
        self._belt_load_disturbance_n = 0.0
        self._diverter_load_disturbance_nm = 0.0

        self._motor_temp_c = temp
        self._peak_motor_temp_c = temp
        self._thermal_tripped = temp >= cfg.t_trip_c
        self._trip_count = 1 if self._thermal_tripped else 0
        self._last_derate_factor = self.compute_derate_factor()

        self._total_electrical_work_j = 0.0
        self._joule_heat_j = 0.0
        self._convective_loss_j = 0.0
        self._friction_dissipated_j = 0.0
        self._thermal_dissipated_j = 0.0
        self._external_load_work_j = 0.0
        self._payload_kinetic_transfer_j = 0.0
        self._initial_energy_j = (
            self._current_kinetic_energy_j() + self._current_thermal_stored_j()
        )
        return self.state

    @property
    def state(self) -> ThermalPlantState:
        """Return an immutable snapshot of the current plant state."""
        return ThermalPlantState(
            time_s=self._time_s,
            step_count=self._step_count,
            belt_position_m=self._belt_position_m,
            belt_velocity_mps=self._belt_velocity_mps,
            belt_acceleration_mps2=self._belt_acceleration_mps2,
            belt_torque_cmd_nm=self._last_belt_torque_cmd_nm,
            belt_torque_applied_nm=self._last_belt_torque_applied_nm,
            belt_current_a=self._last_belt_current_a,
            diverter_angle_rad=self._diverter_angle_rad,
            diverter_velocity_radps=self._diverter_velocity_radps,
            diverter_acceleration_radps2=self._diverter_acceleration_radps2,
            diverter_torque_cmd_nm=self._last_diverter_torque_cmd_nm,
            diverter_torque_applied_nm=self._last_diverter_torque_applied_nm,
            diverter_current_a=self._last_diverter_current_a,
            payload_mass_kg=self._payload_mass_kg,
            wear_factor=self._wear_factor,
            belt_load_disturbance_n=self._belt_load_disturbance_n,
            diverter_load_disturbance_nm=self._diverter_load_disturbance_nm,
            motor_temp_c=self._motor_temp_c,
            peak_motor_temp_c=self._peak_motor_temp_c,
            effective_resistance_ohm=self.effective_resistance(),
            derate_factor=self._last_derate_factor,
            thermal_tripped=self._thermal_tripped,
            trip_count=self._trip_count,
            total_electrical_work_j=self._total_electrical_work_j,
            kinetic_energy_j=self._current_kinetic_energy_j(),
            thermal_stored_j=self._current_thermal_stored_j(),
            thermal_dissipated_j=self._thermal_dissipated_j,
            joule_heat_j=self._joule_heat_j,
            convective_loss_j=self._convective_loss_j,
            friction_dissipated_j=self._friction_dissipated_j,
            external_load_work_j=self._external_load_work_j,
            payload_kinetic_transfer_j=self._payload_kinetic_transfer_j,
            initial_energy_j=self._initial_energy_j,
        )

    def step(
        self,
        *,
        belt_torque_nm: float = 0.0,
        diverter_torque_nm: float = 0.0,
        dt: float | None = None,
        belt_load_disturbance_n: float | None = None,
        diverter_load_disturbance_nm: float | None = None,
    ) -> ThermalPlantState:
        """Advance the coupled mechanical + thermal digital twin by dt seconds."""
        cfg = self._config
        step_dt = cfg.default_dt_s if dt is None else float(dt)
        if not math.isfinite(step_dt) or step_dt <= 0.0:
            raise ValueError(f"dt must be finite and > 0, got {step_dt!r}")
        if not math.isfinite(belt_torque_nm):
            raise ValueError(f"belt_torque_nm must be finite, got {belt_torque_nm!r}")
        if not math.isfinite(diverter_torque_nm):
            raise ValueError(
                f"diverter_torque_nm must be finite, got {diverter_torque_nm!r}"
            )

        belt_dist = (
            self._belt_load_disturbance_n
            if belt_load_disturbance_n is None
            else float(belt_load_disturbance_n)
        )
        div_dist = (
            self._diverter_load_disturbance_nm
            if diverter_load_disturbance_nm is None
            else float(diverter_load_disturbance_nm)
        )
        if not math.isfinite(belt_dist) or not math.isfinite(div_dist):
            raise ValueError("Load disturbances must be finite")

        self._belt_load_disturbance_n = belt_dist
        self._diverter_load_disturbance_nm = div_dist

        # Ensure thermal integration stability even if caller passes a large dt.
        min_thermal_substeps = max(
            1,
            int(
                math.ceil(
                    4.0
                    * step_dt
                    * cfg.convection_coeff_w_per_c
                    / cfg.thermal_capacitance_j_per_c
                )
            ),
        )
        n_substeps = max(cfg.substeps, min_thermal_substeps)
        sub_dt = step_dt / n_substeps

        belt_mass = self.belt_effective_mass_kg()
        div_inertia = self.diverter_effective_inertia_kgm2()

        belt_coulomb = self._wear_factor * (
            cfg.belt_coulomb_friction_n
            + cfg.belt_payload_friction_coeff * self._payload_mass_kg * cfg.gravity_mps2
        )
        belt_viscous = self._wear_factor * cfg.belt_viscous_damping_ns_per_m
        div_coulomb = self._wear_factor * cfg.diverter_coulomb_friction_nm
        div_viscous = self._wear_factor * cfg.diverter_viscous_damping_nms_per_rad

        belt_v_start = self._belt_velocity_mps
        div_v_start = self._diverter_velocity_radps

        belt_tau_applied = 0.0
        div_tau_applied = 0.0
        belt_i = 0.0
        div_i = 0.0
        derate = self.compute_derate_factor()

        for _ in range(n_substeps):
            if self._motor_temp_c >= cfg.t_trip_c and not self._thermal_tripped:
                self._thermal_tripped = True
                self._trip_count += 1

            derate = self.compute_derate_factor()
            if self._thermal_tripped:
                belt_tau_applied = 0.0
                div_tau_applied = 0.0
            else:
                belt_cap = cfg.belt_torque_limit_nm * derate
                div_cap = cfg.diverter_torque_limit_nm * derate
                belt_tau_applied = max(-belt_cap, min(belt_cap, float(belt_torque_nm)))
                div_tau_applied = max(-div_cap, min(div_cap, float(diverter_torque_nm)))

            belt_i = belt_tau_applied / cfg.belt_kt_nm_per_a
            div_i = div_tau_applied / cfg.diverter_kt_nm_per_a

            belt_drive_n = belt_tau_applied / cfg.belt_pulley_radius_m

            (
                self._belt_position_m,
                self._belt_velocity_mps,
                dw_mech_belt,
                de_fric_belt,
                dw_dist_belt,
            ) = _integrate_axis_substep(
                pos=self._belt_position_m,
                vel=self._belt_velocity_mps,
                inertia=belt_mass,
                drive=belt_drive_n,
                disturbance=belt_dist,
                coulomb=belt_coulomb,
                viscous=belt_viscous,
                dt=sub_dt,
            )

            (
                self._diverter_angle_rad,
                self._diverter_velocity_radps,
                dw_mech_div,
                de_fric_div,
                dw_dist_div,
            ) = _integrate_axis_substep(
                pos=self._diverter_angle_rad,
                vel=self._diverter_velocity_radps,
                inertia=div_inertia,
                drive=div_tau_applied,
                disturbance=div_dist,
                coulomb=div_coulomb,
                viscous=div_viscous,
                dt=sub_dt,
            )

            # Coupled motor thermal dynamics:
            # dT/dt = (I^2 * R_eff(T) - h * (T - T_amb)) / C_th
            r_eff = self.effective_resistance(self._motor_temp_c)
            p_joule = (belt_i * belt_i + div_i * div_i) * r_eff
            p_conv = cfg.convection_coeff_w_per_c * (self._motor_temp_c - cfg.t_amb_c)
            dt_temp = (p_joule - p_conv) * sub_dt / cfg.thermal_capacitance_j_per_c
            self._motor_temp_c += dt_temp
            if self._motor_temp_c > self._peak_motor_temp_c:
                self._peak_motor_temp_c = self._motor_temp_c

            de_joule = p_joule * sub_dt
            de_conv = p_conv * sub_dt
            de_fric_total = de_fric_belt + de_fric_div

            self._total_electrical_work_j += dw_mech_belt + dw_mech_div + de_joule
            self._joule_heat_j += de_joule
            self._convective_loss_j += de_conv
            self._friction_dissipated_j += de_fric_total
            self._thermal_dissipated_j += de_conv + de_fric_total
            self._external_load_work_j += dw_dist_belt + dw_dist_div

            if self._motor_temp_c >= cfg.t_trip_c and not self._thermal_tripped:
                self._thermal_tripped = True
                self._trip_count += 1

        self._time_s += step_dt
        self._step_count += 1
        self._belt_acceleration_mps2 = (self._belt_velocity_mps - belt_v_start) / step_dt
        self._diverter_acceleration_radps2 = (
            self._diverter_velocity_radps - div_v_start
        ) / step_dt
        self._last_belt_torque_cmd_nm = float(belt_torque_nm)
        self._last_belt_torque_applied_nm = belt_tau_applied
        self._last_belt_current_a = belt_i
        self._last_diverter_torque_cmd_nm = float(diverter_torque_nm)
        self._last_diverter_torque_applied_nm = div_tau_applied
        self._last_diverter_current_a = div_i
        self._last_derate_factor = self.compute_derate_factor()

        return self.state
