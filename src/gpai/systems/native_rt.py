"""Native Real-Time C99 Hot-Path Core & Bit-Exact Python Fallback Bridge (ADR-005).

Loads native/gpai_rt_core/libgpai_rt.so via stdlib ctypes when compiled; otherwise
falls back transparently to a bit-exact IEEE-754 pure-Python reference implementation.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
import math
from pathlib import Path
import time


GPAI_RT_ACCEPTED = 0
GPAI_RT_FILTERED = 1
GPAI_RT_FALLBACK_ESTOP = 2
GPAI_RT_FALLBACK_NON_FINITE = 3
GPAI_RT_FALLBACK_STALE = 4
GPAI_RT_FALLBACK_BOUNDS = 5
GPAI_RT_FALLBACK_RATE = 6
GPAI_RT_RECOVERY_UNACHIEVABLE = 7

STATUS_REASONS: dict[int, str] = {
    GPAI_RT_ACCEPTED: "accepted",
    GPAI_RT_FILTERED: "cbf_stopping_distance_filtered",
    GPAI_RT_FALLBACK_ESTOP: "estop_tripped",
    GPAI_RT_FALLBACK_NON_FINITE: "non_finite_input",
    GPAI_RT_FALLBACK_STALE: "stale_or_future_observation",
    GPAI_RT_FALLBACK_BOUNDS: "action_out_of_bounds",
    GPAI_RT_FALLBACK_RATE: "slew_rate_exceeded",
    GPAI_RT_RECOVERY_UNACHIEVABLE: "recovery_unachievable",
}


class _CConfig(ctypes.Structure):
    _fields_ = [
        ("action_low", ctypes.c_double),
        ("action_high", ctypes.c_double),
        ("max_step_delta", ctypes.c_double),
        ("pos_min", ctypes.c_double),
        ("pos_max", ctypes.c_double),
        ("max_vel", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
        ("fallback_action", ctypes.c_double),
    ]


class _CStepIn(ctypes.Structure):
    _fields_ = [
        ("position", ctypes.c_double),
        ("velocity", ctypes.c_double),
        ("proposed_action", ctypes.c_double),
        ("prev_action", ctypes.c_double),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CStepOut(ctypes.Structure):
    _fields_ = [
        ("safe_action", ctypes.c_double),
        ("predicted_next_pos", ctypes.c_double),
        ("predicted_next_vel", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
    ]


class _CBenchOut(ctypes.Structure):
    _fields_ = [
        ("ticks", ctypes.c_int32),
        ("p50_us", ctypes.c_double),
        ("p95_us", ctypes.c_double),
        ("p99_us", ctypes.c_double),
        ("max_us", ctypes.c_double),
        ("fail_closed_count", ctypes.c_int32),
    ]


@dataclass(frozen=True)
class RTConfig:
    action_low: float = -2.0
    action_high: float = 2.0
    max_step_delta: float = 0.8
    pos_min: float = -1.5
    pos_max: float = 1.5
    max_vel: float = 2.0
    dt_s: float = 0.05
    freshness_limit_ms: float = 100.0
    fallback_action: float = 0.0


@dataclass(frozen=True)
class RTStepInput:
    position: float
    velocity: float
    proposed_action: float
    prev_action: float
    obs_time_ms: float
    now_ms: float
    estop_tripped: bool = False


@dataclass(frozen=True)
class RTStepOutput:
    safe_action: float
    predicted_next_pos: float
    predicted_next_vel: float
    status_code: int
    intervened: bool


@dataclass(frozen=True)
class RTBenchReport:
    backend: str
    ticks: int
    p50_us: float
    p95_us: float
    p99_us: float
    max_us: float
    fail_closed_count: int
    slo_passed: bool


def _clamp(x: float, lo: float, hi: float) -> float:
    if x < lo:
        return lo
    if x > hi:
        return hi
    return x


def _predict(pos: float, vel: float, u: float, dt_s: float) -> tuple[float, float]:
    return pos + vel * dt_s + 0.5 * u * dt_s * dt_s, 0.995 * vel + u * dt_s


def py_filter_step(cfg: RTConfig, inp: RTStepInput) -> RTStepOutput:
    """Bit-exact pure-Python reference matching native/gpai_rt_core/gpai_rt.c."""
    fb = cfg.fallback_action
    if inp.estop_tripped:
        np, nv = _predict(inp.position, inp.velocity, fb, cfg.dt_s)
        return RTStepOutput(fb, np, nv, GPAI_RT_FALLBACK_ESTOP, True)

    if not all(
        math.isfinite(v)
        for v in (
            inp.position,
            inp.velocity,
            inp.proposed_action,
            inp.prev_action,
            inp.obs_time_ms,
            inp.now_ms,
        )
    ):
        return RTStepOutput(fb, 0.0, 0.0, GPAI_RT_FALLBACK_NON_FINITE, True)

    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        np, nv = _predict(inp.position, inp.velocity, fb, cfg.dt_s)
        return RTStepOutput(fb, np, nv, GPAI_RT_FALLBACK_STALE, True)

    if inp.proposed_action < cfg.action_low or inp.proposed_action > cfg.action_high:
        np, nv = _predict(inp.position, inp.velocity, fb, cfg.dt_s)
        return RTStepOutput(fb, np, nv, GPAI_RT_FALLBACK_BOUNDS, True)

    if abs(inp.proposed_action - inp.prev_action) > cfg.max_step_delta:
        np, nv = _predict(inp.position, inp.velocity, fb, cfg.dt_s)
        return RTStepOutput(fb, np, nv, GPAI_RT_FALLBACK_RATE, True)

    u = inp.proposed_action
    np, nv = _predict(inp.position, inp.velocity, u, cfg.dt_s)
    a_brake_high = -cfg.action_low if cfg.action_low < 0.0 else 0.0
    a_brake_low = cfg.action_high if cfg.action_high > 0.0 else 0.0

    unsafe_high = (np > cfg.pos_max) or (nv > cfg.max_vel)
    if not unsafe_high and nv > 0.0:
        if a_brake_high < 1e-6:
            unsafe_high = True
        else:
            slew_gap = abs(-a_brake_high - inp.prev_action)
            t_slew = (slew_gap / cfg.max_step_delta) * cfg.dt_s if cfg.max_step_delta > 1e-9 else 0.0
            stop_dist_high = (nv * nv) / (2.0 * a_brake_high) + nv * t_slew
            if (np + stop_dist_high) > cfg.pos_max:
                unsafe_high = True

    unsafe_low = (np < cfg.pos_min) or (nv < -cfg.max_vel)
    if not unsafe_low and nv < 0.0:
        if a_brake_low < 1e-6:
            unsafe_low = True
        else:
            slew_gap = abs(a_brake_low - inp.prev_action)
            t_slew = (slew_gap / cfg.max_step_delta) * cfg.dt_s if cfg.max_step_delta > 1e-9 else 0.0
            stop_dist_low = (nv * nv) / (2.0 * a_brake_low) + abs(nv) * t_slew
            if (np - stop_dist_low) < cfg.pos_min:
                unsafe_low = True

    if unsafe_high:
        if a_brake_high < 1e-6:
            np2, nv2 = _predict(inp.position, inp.velocity, fb, cfg.dt_s)
            return RTStepOutput(fb, np2, nv2, GPAI_RT_RECOVERY_UNACHIEVABLE, True)
        brake = _clamp(-a_brake_high, cfg.action_low, cfg.action_high)
        rl = _clamp(brake, inp.prev_action - cfg.max_step_delta, inp.prev_action + cfg.max_step_delta)
        np2, nv2 = _predict(inp.position, inp.velocity, rl, cfg.dt_s)
        unachievable = (np2 > cfg.pos_max) or (nv2 > 0.0 and (np2 + (nv2 * nv2) / (2.0 * a_brake_high)) > cfg.pos_max)
        return RTStepOutput(rl, np2, nv2, GPAI_RT_RECOVERY_UNACHIEVABLE if unachievable else GPAI_RT_FILTERED, True)

    if unsafe_low:
        if a_brake_low < 1e-6:
            np2, nv2 = _predict(inp.position, inp.velocity, fb, cfg.dt_s)
            return RTStepOutput(fb, np2, nv2, GPAI_RT_RECOVERY_UNACHIEVABLE, True)
        brake = _clamp(a_brake_low, cfg.action_low, cfg.action_high)
        rl = _clamp(brake, inp.prev_action - cfg.max_step_delta, inp.prev_action + cfg.max_step_delta)
        np2, nv2 = _predict(inp.position, inp.velocity, rl, cfg.dt_s)
        unachievable = (np2 < cfg.pos_min) or (nv2 < 0.0 and (np2 - (nv2 * nv2) / (2.0 * a_brake_low)) < cfg.pos_min)
        return RTStepOutput(rl, np2, nv2, GPAI_RT_RECOVERY_UNACHIEVABLE if unachievable else GPAI_RT_FILTERED, True)

    return RTStepOutput(u, np, nv, GPAI_RT_ACCEPTED, False)


def default_native_lib_path() -> Path:
    return Path(__file__).resolve().parents[3] / "native" / "gpai_rt_core" / "libgpai_rt.so"


class NativeRTBridge:
    """Loads libgpai_rt.so via ctypes with automatic bit-exact pure-Python fallback."""

    def __init__(self, *, lib_path: Path | None = None, force_python: bool = False) -> None:
        self._lib = None
        self._abi_verified = False
        self.lib_path = lib_path or default_native_lib_path()
        if not force_python and self.lib_path.is_file():
            lib = ctypes.CDLL(str(self.lib_path))
            lib.gpai_rt_filter_step.argtypes = [
                ctypes.POINTER(_CConfig),
                ctypes.POINTER(_CStepIn),
                ctypes.POINTER(_CStepOut),
            ]
            lib.gpai_rt_filter_step.restype = ctypes.c_int32
            lib.gpai_rt_benchmark_ticks.argtypes = [
                ctypes.POINTER(_CConfig),
                ctypes.c_int32,
                ctypes.POINTER(_CBenchOut),
            ]
            lib.gpai_rt_benchmark_ticks.restype = ctypes.c_int32
            if not hasattr(lib, "gpai_rt_abi_sizes"):
                raise RuntimeError("C99 native library missing mandatory gpai_rt_abi_sizes ABI handshake symbol")
            lib.gpai_rt_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_abi_sizes.restype = None
            sizes = (ctypes.c_int32 * 4)()
            lib.gpai_rt_abi_sizes(sizes)
            expected = (
                ctypes.sizeof(_CConfig),
                ctypes.sizeof(_CStepIn),
                ctypes.sizeof(_CStepOut),
                ctypes.sizeof(_CBenchOut),
            )
            if tuple(int(s) for s in sizes) != expected:
                raise RuntimeError(f"C99 ABI struct size mismatch: got {tuple(sizes)}, expected {expected}")
            self._abi_verified = True
            self._lib = lib

    @property
    def native_loaded(self) -> bool:
        return self._lib is not None

    @property
    def abi_verified(self) -> bool:
        return self._abi_verified

    @staticmethod
    def _to_c_cfg(cfg: RTConfig) -> _CConfig:
        return _CConfig(
            action_low=cfg.action_low,
            action_high=cfg.action_high,
            max_step_delta=cfg.max_step_delta,
            pos_min=cfg.pos_min,
            pos_max=cfg.pos_max,
            max_vel=cfg.max_vel,
            dt_s=cfg.dt_s,
            freshness_limit_ms=cfg.freshness_limit_ms,
            fallback_action=cfg.fallback_action,
        )

    def filter_step(self, cfg: RTConfig, inp: RTStepInput) -> RTStepOutput:
        if self._lib is None:
            return py_filter_step(cfg, inp)
        c_cfg = self._to_c_cfg(cfg)
        c_in = _CStepIn(
            position=inp.position,
            velocity=inp.velocity,
            proposed_action=inp.proposed_action,
            prev_action=inp.prev_action,
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CStepOut()
        rc = self._lib.gpai_rt_filter_step(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"gpai_rt_filter_step failed with rc={rc}")
        return RTStepOutput(
            safe_action=float(c_out.safe_action),
            predicted_next_pos=float(c_out.predicted_next_pos),
            predicted_next_vel=float(c_out.predicted_next_vel),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def benchmark(self, cfg: RTConfig, *, ticks: int = 100_000, slo_p99_us: float = 100.0) -> RTBenchReport:
        if self._lib is not None:
            c_cfg = self._to_c_cfg(cfg)
            c_out = _CBenchOut()
            rc = self._lib.gpai_rt_benchmark_ticks(ctypes.byref(c_cfg), int(ticks), ctypes.byref(c_out))
            if rc != 0:
                raise RuntimeError(f"gpai_rt_benchmark_ticks failed with rc={rc}")
            return RTBenchReport(
                backend="c99-native",
                ticks=int(c_out.ticks),
                p50_us=round(float(c_out.p50_us), 3),
                p95_us=round(float(c_out.p95_us), 3),
                p99_us=round(float(c_out.p99_us), 3),
                max_us=round(float(c_out.max_us), 3),
                fail_closed_count=int(c_out.fail_closed_count),
                slo_passed=float(c_out.p99_us) < slo_p99_us,
            )

        # Pure-Python fallback benchmark
        samples_us: list[float] = []
        fail_closed = 0
        pos, vel, prev_u = -0.8, 0.0, 0.0
        for k in range(ticks):
            desired_u = _clamp(1.6 * (0.8 - pos) - 1.2 * vel, -1.8, 1.8)
            step_lim = 0.5 * cfg.max_step_delta
            raw_u = 9.9 if (k % 1000) == 999 else _clamp(desired_u, prev_u - step_lim, prev_u + step_lim)
            inp = RTStepInput(pos, vel, raw_u, prev_u, 1000.0, 1005.0, False)
            t0 = time.monotonic_ns()
            res = py_filter_step(cfg, inp)
            t1 = time.monotonic_ns()
            samples_us.append((t1 - t0) / 1000.0)
            if res.status_code >= GPAI_RT_FALLBACK_ESTOP:
                fail_closed += 1
            pos, vel, prev_u = res.predicted_next_pos, res.predicted_next_vel, res.safe_action
        samples_us.sort()
        n = len(samples_us)
        p50 = samples_us[int(0.50 * (n - 1))]
        p95 = samples_us[int(0.95 * (n - 1))]
        p99 = samples_us[int(0.99 * (n - 1))]
        mx = samples_us[-1]
        return RTBenchReport(
            backend="python-fallback",
            ticks=ticks,
            p50_us=round(p50, 3),
            p95_us=round(p95, 3),
            p99_us=round(p99, 3),
            max_us=round(mx, 3),
            fail_closed_count=fail_closed,
            slo_passed=p99 < slo_p99_us,
        )
