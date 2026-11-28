"""2-state (position, velocity) Extended/Linear Kalman Filter with chi-square gating.

Fuses encoder position, IMU acceleration/velocity, and vision position measurements
using exact 2x2 covariance propagation, Joseph-form covariance updates for guaranteed
symmetry and positive-definiteness, and Mahalanobis / chi-square innovation gating
to reject spoofed or outlier sensor jumps fail-closed without corrupting filter state.
"""

from __future__ import annotations

from dataclasses import dataclass
import math

Matrix2x2 = tuple[tuple[float, float], tuple[float, float]]

# 1-DOF chi-square critical values for common confidence levels.
CHI2_1DOF_95 = 3.841458820694124
CHI2_1DOF_99 = 6.634896601021214
CHI2_1DOF_997 = 9.0  # 3-sigma
CHI2_1DOF_999 = 10.827566170662733


def is_spd_2x2(matrix: Matrix2x2, sym_tol: float = 1e-12, min_det: float = 0.0) -> bool:
    """Return True iff the 2x2 matrix is finite, symmetric, and positive-definite."""
    if len(matrix) != 2 or len(matrix[0]) != 2 or len(matrix[1]) != 2:
        return False
    p00, p01 = matrix[0]
    p10, p11 = matrix[1]
    if not (
        math.isfinite(p00)
        and math.isfinite(p01)
        and math.isfinite(p10)
        and math.isfinite(p11)
    ):
        return False
    if abs(p01 - p10) > sym_tol:
        return False
    if p00 <= 0.0 or p11 <= 0.0:
        return False
    det = p00 * p11 - p01 * p10
    return det > min_det


def _symmetrize_2x2(p00: float, p01: float, p10: float, p11: float) -> Matrix2x2:
    off = 0.5 * (p01 + p10)
    return ((p00, off), (off, p11))


def _matmul_2x2(a: Matrix2x2, b: Matrix2x2) -> Matrix2x2:
    return (
        (
            a[0][0] * b[0][0] + a[0][1] * b[1][0],
            a[0][0] * b[0][1] + a[0][1] * b[1][1],
        ),
        (
            a[1][0] * b[0][0] + a[1][1] * b[1][0],
            a[1][0] * b[0][1] + a[1][1] * b[1][1],
        ),
    )


def _transpose_2x2(a: Matrix2x2) -> Matrix2x2:
    return ((a[0][0], a[1][0]), (a[0][1], a[1][1]))


@dataclass(frozen=True)
class EKFState:
    """Immutable snapshot of the 2-state (position, velocity) EKF estimate."""

    position: float
    velocity: float
    covariance: Matrix2x2
    timestamp: float = 0.0
    step_count: int = 0

    @property
    def position_variance(self) -> float:
        return self.covariance[0][0]

    @property
    def velocity_variance(self) -> float:
        return self.covariance[1][1]

    @property
    def position_std(self) -> float:
        return math.sqrt(max(0.0, self.covariance[0][0]))

    @property
    def velocity_std(self) -> float:
        return math.sqrt(max(0.0, self.covariance[1][1]))

    def is_symmetric_positive_definite(self, sym_tol: float = 1e-12) -> bool:
        return is_spd_2x2(self.covariance, sym_tol=sym_tol)


@dataclass(frozen=True)
class MeasurementUpdateResult:
    """Outcome of a single gated sensor measurement update."""

    sensor: str
    accepted: bool
    reason: str
    measurement: float
    innovation: float
    innovation_variance: float
    nis: float
    mahalanobis_distance: float
    chi2_threshold: float
    kalman_gain: tuple[float, float]
    state: EKFState


class SensorFusionEKF:
    """2-state (position, velocity) Kalman filter with chi-square innovation gating.

    State vector:
        x = [position, velocity]^T

    Process model (constant-acceleration kinematics with IMU acceleration input u):
        F(dt) = [[1, dt],
                 [0,  1]]
        B(dt) = [0.5 * dt^2, dt]^T
        Q(dt) = sigma_a^2 * [[0.25 * dt^4, 0.5 * dt^3],
                             [0.5  * dt^3,       dt^2]]

    Measurement models:
        - Encoder position:  H = [1, 0]
        - Vision position:   H = [1, 0]
        - IMU velocity:      H = [0, 1]

    Gating:
        Computes Normalized Innovation Squared (NIS):
            nis = y^T S^-1 y
        Rejects measurements with nis > chi2_threshold or non-finite inputs fail-closed
        without mutating filter state or covariance.
    """

    def __init__(
        self,
        *,
        initial_position: float = 0.0,
        initial_velocity: float = 0.0,
        initial_covariance: Matrix2x2 = ((1.0, 0.0), (0.0, 1.0)),
        process_accel_std: float = 0.5,
        default_encoder_std: float = 0.05,
        default_vision_std: float = 0.08,
        default_imu_velocity_std: float = 0.05,
        chi2_threshold: float = CHI2_1DOF_999,
        timestamp: float = 0.0,
    ) -> None:
        if not (math.isfinite(initial_position) and math.isfinite(initial_velocity)):
            raise ValueError("Initial position and velocity must be finite.")
        if not math.isfinite(timestamp):
            raise ValueError("Initial timestamp must be finite.")
        if not is_spd_2x2(initial_covariance):
            raise ValueError(
                "initial_covariance must be a finite 2x2 symmetric positive-definite matrix."
            )
        if not (math.isfinite(process_accel_std) and process_accel_std >= 0.0):
            raise ValueError("process_accel_std must be finite and >= 0.")
        for name, val in (
            ("default_encoder_std", default_encoder_std),
            ("default_vision_std", default_vision_std),
            ("default_imu_velocity_std", default_imu_velocity_std),
            ("chi2_threshold", chi2_threshold),
        ):
            if not (math.isfinite(val) and val > 0.0):
                raise ValueError(f"{name} must be finite and > 0.")

        self._pos = float(initial_position)
        self._vel = float(initial_velocity)
        self._cov: Matrix2x2 = _symmetrize_2x2(
            float(initial_covariance[0][0]),
            float(initial_covariance[0][1]),
            float(initial_covariance[1][0]),
            float(initial_covariance[1][1]),
        )
        self._process_accel_std = float(process_accel_std)
        self._default_encoder_std = float(default_encoder_std)
        self._default_vision_std = float(default_vision_std)
        self._default_imu_velocity_std = float(default_imu_velocity_std)
        self._chi2_threshold = float(chi2_threshold)
        self._timestamp = float(timestamp)
        self._step_count = 0

        self._accepted_count = 0
        self._gate_rejected_count = 0
        self._invalid_rejected_count = 0

    @property
    def state(self) -> EKFState:
        """Return an immutable snapshot of the current filter state."""
        return EKFState(
            position=self._pos,
            velocity=self._vel,
            covariance=self._cov,
            timestamp=self._timestamp,
            step_count=self._step_count,
        )

    @property
    def accepted_count(self) -> int:
        return self._accepted_count

    @property
    def gate_rejected_count(self) -> int:
        return self._gate_rejected_count

    @property
    def invalid_rejected_count(self) -> int:
        return self._invalid_rejected_count

    @property
    def rejected_count(self) -> int:
        return self._gate_rejected_count + self._invalid_rejected_count

    def predict(
        self,
        dt: float,
        imu_accel: float = 0.0,
        accel_std: float | None = None,
    ) -> EKFState:
        """Propagate state and 2x2 covariance forward by `dt` seconds.

        Raises ValueError fail-closed (without mutating state) if `dt <= 0` or
        any input is non-finite.
        """
        if not (math.isfinite(dt) and dt > 0.0):
            raise ValueError(f"dt must be finite and > 0, got {dt!r}.")
        if not math.isfinite(imu_accel):
            raise ValueError(f"imu_accel must be finite, got {imu_accel!r}.")
        sigma_a = self._process_accel_std if accel_std is None else float(accel_std)
        if not (math.isfinite(sigma_a) and sigma_a >= 0.0):
            raise ValueError(f"accel_std must be finite and >= 0, got {sigma_a!r}.")

        dt_f = float(dt)
        acc_f = float(imu_accel)
        dt2 = dt_f * dt_f
        dt3 = dt2 * dt_f
        dt4 = dt2 * dt2

        # State propagation: x_{k|k-1} = F x_{k-1} + B u_k
        new_pos = self._pos + self._vel * dt_f + 0.5 * acc_f * dt2
        new_vel = self._vel + acc_f * dt_f

        # Exact 2x2 covariance propagation: P_{k|k-1} = F P F^T + Q(dt)
        p00, p01 = self._cov[0]
        p10, p11 = self._cov[1]

        q_var = sigma_a * sigma_a
        q00 = 0.25 * dt4 * q_var
        q01 = 0.5 * dt3 * q_var
        q11 = dt2 * q_var

        pred_p00 = p00 + dt_f * (p01 + p10) + dt2 * p11 + q00
        pred_p01 = p01 + dt_f * p11 + q01
        pred_p10 = p10 + dt_f * p11 + q01
        pred_p11 = p11 + q11

        new_cov = _symmetrize_2x2(pred_p00, pred_p01, pred_p10, pred_p11)

        if not (
            math.isfinite(new_pos)
            and math.isfinite(new_vel)
            and is_spd_2x2(new_cov)
        ):
            raise ValueError("Predicted EKF state or covariance became non-finite or non-SPD.")

        self._pos = new_pos
        self._vel = new_vel
        self._cov = new_cov
        self._timestamp += dt_f
        self._step_count += 1
        return self.state

    def _reject_invalid(
        self,
        *,
        sensor: str,
        reason: str,
        measurement: float,
        chi2_threshold: float,
    ) -> MeasurementUpdateResult:
        self._invalid_rejected_count += 1
        return MeasurementUpdateResult(
            sensor=sensor,
            accepted=False,
            reason=reason,
            measurement=measurement,
            innovation=math.nan,
            innovation_variance=math.nan,
            nis=math.nan,
            mahalanobis_distance=math.nan,
            chi2_threshold=chi2_threshold,
            kalman_gain=(0.0, 0.0),
            state=self.state,
        )

    def update_scalar(
        self,
        *,
        sensor: str,
        measurement: float,
        h: tuple[float, float],
        measurement_var: float,
        chi2_threshold: float | None = None,
    ) -> MeasurementUpdateResult:
        """Apply a gated 1D linear measurement update z = H x + v, v ~ N(0, R).

        Fail-closed: non-finite measurements, invalid variances, or innovation
        chi-square gate violations return `accepted=False` without mutating state.
        """
        threshold = self._chi2_threshold if chi2_threshold is None else float(chi2_threshold)
        if not (math.isfinite(threshold) and threshold > 0.0):
            return self._reject_invalid(
                sensor=sensor,
                reason="invalid_chi2_threshold",
                measurement=measurement,
                chi2_threshold=threshold,
            )

        if not (isinstance(measurement, (int, float)) and math.isfinite(measurement)):
            return self._reject_invalid(
                sensor=sensor,
                reason="non_finite_measurement",
                measurement=float(measurement) if isinstance(measurement, (int, float)) else math.nan,
                chi2_threshold=threshold,
            )

        h0, h1 = float(h[0]), float(h[1])
        if not (math.isfinite(h0) and math.isfinite(h1)) or (h0 == 0.0 and h1 == 0.0):
            return self._reject_invalid(
                sensor=sensor,
                reason="invalid_observation_matrix",
                measurement=float(measurement),
                chi2_threshold=threshold,
            )

        if not (isinstance(measurement_var, (int, float)) and math.isfinite(measurement_var) and measurement_var > 0.0):
            return self._reject_invalid(
                sensor=sensor,
                reason="invalid_measurement_variance",
                measurement=float(measurement),
                chi2_threshold=threshold,
            )

        z = float(measurement)
        r = float(measurement_var)
        p00, p01 = self._cov[0]
        p10, p11 = self._cov[1]

        # Innovation y = z - H x
        y = z - (h0 * self._pos + h1 * self._vel)

        # Innovation variance S = H P H^T + R
        ph0 = p00 * h0 + p01 * h1
        ph1 = p10 * h0 + p11 * h1
        s = h0 * ph0 + h1 * ph1 + r

        if not (math.isfinite(s) and s > 0.0):
            return self._reject_invalid(
                sensor=sensor,
                reason="non_positive_innovation_variance",
                measurement=z,
                chi2_threshold=threshold,
            )

        # Normalized Innovation Squared (Mahalanobis distance squared)
        nis = (y * y) / s
        if not math.isfinite(nis):
            return self._reject_invalid(
                sensor=sensor,
                reason="non_finite_nis",
                measurement=z,
                chi2_threshold=threshold,
            )

        mahal = math.sqrt(nis)

        # Chi-square innovation gate
        if nis > threshold:
            self._gate_rejected_count += 1
            return MeasurementUpdateResult(
                sensor=sensor,
                accepted=False,
                reason="chi2_gate_rejected",
                measurement=z,
                innovation=y,
                innovation_variance=s,
                nis=nis,
                mahalanobis_distance=mahal,
                chi2_threshold=threshold,
                kalman_gain=(0.0, 0.0),
                state=self.state,
            )

        # Kalman gain K = P H^T S^-1
        k0 = ph0 / s
        k1 = ph1 / s

        new_pos = self._pos + k0 * y
        new_vel = self._vel + k1 * y

        # Joseph-form covariance update: P = (I - K H) P (I - K H)^T + K R K^T
        ikh: Matrix2x2 = (
            (1.0 - k0 * h0, -k0 * h1),
            (-k1 * h0, 1.0 - k1 * h1),
        )
        ikh_p = _matmul_2x2(ikh, self._cov)
        ikh_p_ikht = _matmul_2x2(ikh_p, _transpose_2x2(ikh))

        krkt_00 = k0 * k0 * r
        krkt_01 = k0 * k1 * r
        krkt_11 = k1 * k1 * r

        new_cov = _symmetrize_2x2(
            ikh_p_ikht[0][0] + krkt_00,
            ikh_p_ikht[0][1] + krkt_01,
            ikh_p_ikht[1][0] + krkt_01,
            ikh_p_ikht[1][1] + krkt_11,
        )

        if not (
            math.isfinite(new_pos)
            and math.isfinite(new_vel)
            and is_spd_2x2(new_cov)
        ):
            return self._reject_invalid(
                sensor=sensor,
                reason="non_spd_posterior",
                measurement=z,
                chi2_threshold=threshold,
            )

        self._pos = new_pos
        self._vel = new_vel
        self._cov = new_cov
        self._accepted_count += 1

        return MeasurementUpdateResult(
            sensor=sensor,
            accepted=True,
            reason="accepted",
            measurement=z,
            innovation=y,
            innovation_variance=s,
            nis=nis,
            mahalanobis_distance=mahal,
            chi2_threshold=threshold,
            kalman_gain=(k0, k1),
            state=self.state,
        )

    @staticmethod
    def _resolve_variance(
        std: float | None,
        variance: float | None,
        default_std: float,
    ) -> float:
        if variance is not None:
            return float(variance)
        if std is not None:
            if not (isinstance(std, (int, float)) and math.isfinite(std) and std > 0.0):
                return math.nan
            return float(std) * float(std)
        return default_std * default_std

    def update_encoder(
        self,
        position: float,
        *,
        std: float | None = None,
        variance: float | None = None,
        chi2_threshold: float | None = None,
    ) -> MeasurementUpdateResult:
        """Fuse an encoder position measurement (H = [1, 0])."""
        r = self._resolve_variance(std, variance, self._default_encoder_std)
        return self.update_scalar(
            sensor="encoder",
            measurement=position,
            h=(1.0, 0.0),
            measurement_var=r,
            chi2_threshold=chi2_threshold,
        )

    def update_vision(
        self,
        position: float,
        *,
        std: float | None = None,
        variance: float | None = None,
        chi2_threshold: float | None = None,
    ) -> MeasurementUpdateResult:
        """Fuse a vision position measurement (H = [1, 0])."""
        r = self._resolve_variance(std, variance, self._default_vision_std)
        return self.update_scalar(
            sensor="vision",
            measurement=position,
            h=(1.0, 0.0),
            measurement_var=r,
            chi2_threshold=chi2_threshold,
        )

    def update_imu_velocity(
        self,
        velocity: float,
        *,
        std: float | None = None,
        variance: float | None = None,
        chi2_threshold: float | None = None,
    ) -> MeasurementUpdateResult:
        """Fuse an IMU-derived velocity measurement (H = [0, 1])."""
        r = self._resolve_variance(std, variance, self._default_imu_velocity_std)
        return self.update_scalar(
            sensor="imu_velocity",
            measurement=velocity,
            h=(0.0, 1.0),
            measurement_var=r,
            chi2_threshold=chi2_threshold,
        )

    def fuse_step(
        self,
        *,
        dt: float,
        imu_accel: float = 0.0,
        encoder_pos: float | None = None,
        vision_pos: float | None = None,
        imu_velocity: float | None = None,
        encoder_std: float | None = None,
        vision_std: float | None = None,
        imu_velocity_std: float | None = None,
        chi2_threshold: float | None = None,
    ) -> tuple[EKFState, list[MeasurementUpdateResult]]:
        """Execute one predict + multi-sensor gated fusion cycle."""
        self.predict(dt=dt, imu_accel=imu_accel)
        results: list[MeasurementUpdateResult] = []
        if encoder_pos is not None:
            results.append(
                self.update_encoder(
                    encoder_pos,
                    std=encoder_std,
                    chi2_threshold=chi2_threshold,
                )
            )
        if imu_velocity is not None:
            results.append(
                self.update_imu_velocity(
                    imu_velocity,
                    std=imu_velocity_std,
                    chi2_threshold=chi2_threshold,
                )
            )
        if vision_pos is not None:
            results.append(
                self.update_vision(
                    vision_pos,
                    std=vision_std,
                    chi2_threshold=chi2_threshold,
                )
            )
        return self.state, results
