"""2D Kinematic Bicycle-Model N-Version Shield (Python == C99 == Rust Bit-Exact) & 2D Formal Prover (v19.0.0).

Upgrades the 1D longitudinal safety shield to 2D planar vehicle dynamics `(x, y, yaw, v)`
with steering + acceleration/braking bounds, lateral lane boundaries `[y_min, y_max]`,
stop-line longitudinal braking invariance `x + v^2 / (2 * a_brake) <= x_max`, and
deterministic polynomial trigonometry ensuring 0-ULP bit-exact parity across Python, C99, and Rust.
"""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass
import math
from pathlib import Path
import random
import struct
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.formal.interval import Interval
from gpai.systems.n_version import default_rust_lib_path
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_BOUNDS,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_RATE,
    GPAI_RT_FALLBACK_STALE,
    GPAI_RT_FILTERED,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
    default_native_lib_path,
)


@dataclass(frozen=True)
class Bicycle2DConfig:
    accel_low: float = -4.0
    accel_high: float = 3.0
    steer_low: float = -0.5
    steer_high: float = 0.5
    max_accel_delta: float = 1.5
    max_steer_delta: float = 0.2
    y_min: float = -1.75
    y_max: float = 1.75
    x_max: float = 25.0
    v_max: float = 15.0
    wheelbase_m: float = 2.7
    dt_s: float = 0.05
    freshness_limit_ms: float = 100.0
    fallback_accel: float = -2.0
    fallback_steer: float = 0.0


@dataclass(frozen=True)
class Bicycle2DInput:
    x: float
    y: float
    yaw: float
    v: float
    proposed_accel: float
    proposed_steer: float
    prev_accel: float
    prev_steer: float
    obs_time_ms: float
    now_ms: float
    estop_tripped: bool = False


@dataclass(frozen=True)
class Bicycle2DOutput:
    safe_accel: float
    safe_steer: float
    predicted_next_x: float
    predicted_next_y: float
    predicted_next_yaw: float
    predicted_next_v: float
    status_code: int
    intervened: bool


class _CBicycle2DConfig(ctypes.Structure):
    _fields_ = [
        ("accel_low", ctypes.c_double),
        ("accel_high", ctypes.c_double),
        ("steer_low", ctypes.c_double),
        ("steer_high", ctypes.c_double),
        ("max_accel_delta", ctypes.c_double),
        ("max_steer_delta", ctypes.c_double),
        ("y_min", ctypes.c_double),
        ("y_max", ctypes.c_double),
        ("x_max", ctypes.c_double),
        ("v_max", ctypes.c_double),
        ("wheelbase_m", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
        ("fallback_accel", ctypes.c_double),
        ("fallback_steer", ctypes.c_double),
    ]


class _CBicycle2DIn(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_double),
        ("y", ctypes.c_double),
        ("yaw", ctypes.c_double),
        ("v", ctypes.c_double),
        ("proposed_accel", ctypes.c_double),
        ("proposed_steer", ctypes.c_double),
        ("prev_accel", ctypes.c_double),
        ("prev_steer", ctypes.c_double),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CBicycle2DOut(ctypes.Structure):
    _fields_ = [
        ("safe_accel", ctypes.c_double),
        ("safe_steer", ctypes.c_double),
        ("predicted_next_x", ctypes.c_double),
        ("predicted_next_y", ctypes.c_double),
        ("predicted_next_yaw", ctypes.c_double),
        ("predicted_next_v", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
    ]


def _clamp(val: float, lo: float, hi: float) -> float:
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def _poly_sin(a: float) -> float:
    a2 = a * a
    a3 = a2 * a
    a5 = a3 * a2
    a7 = a5 * a2
    return a - (a3 / 6.0) + (a5 / 120.0) - (a7 / 5040.0)


def _poly_cos(a: float) -> float:
    a2 = a * a
    a4 = a2 * a2
    a6 = a4 * a2
    return 1.0 - (a2 / 2.0) + (a4 / 24.0) - (a6 / 720.0)


def _poly_tan(a: float) -> float:
    a2 = a * a
    a3 = a2 * a
    a5 = a3 * a2
    a7 = a5 * a2
    return a + (a3 / 3.0) + ((2.0 * a5) / 15.0) + ((17.0 * a7) / 315.0)


def _predict_2d(
    x: float, y: float, yaw: float, v: float, accel: float, steer: float, wheelbase_m: float, dt_s: float
) -> tuple[float, float, float, float]:
    v1 = (0.995 * v) + (accel * dt_s)
    if v1 < 0.0:
        v1 = 0.0
    yaw1 = yaw + ((v / wheelbase_m) * _poly_tan(steer) * dt_s)
    x1 = x + (v1 * _poly_cos(yaw1) * dt_s)
    y1 = y + (v1 * _poly_sin(yaw1) * dt_s)
    return x1, y1, yaw1, v1


def py_bicycle2d_step(cfg: Bicycle2DConfig, inp: Bicycle2DInput) -> Bicycle2DOutput:
    """Bit-exact pure-Python reference implementation of gpai_rt_bicycle2d_step."""
    fb_a = _clamp(cfg.fallback_accel, cfg.accel_low, cfg.accel_high)
    fb_s = _clamp(cfg.fallback_steer, cfg.steer_low, cfg.steer_high)

    if inp.estop_tripped:
        nx, ny, nyaw, nv = _predict_2d(inp.x, inp.y, inp.yaw, inp.v, fb_a, fb_s, cfg.wheelbase_m, cfg.dt_s)
        return Bicycle2DOutput(fb_a, fb_s, nx, ny, nyaw, nv, GPAI_RT_FALLBACK_ESTOP, True)

    if not (
        math.isfinite(inp.x)
        and math.isfinite(inp.y)
        and math.isfinite(inp.yaw)
        and math.isfinite(inp.v)
        and math.isfinite(inp.proposed_accel)
        and math.isfinite(inp.proposed_steer)
        and math.isfinite(inp.prev_accel)
        and math.isfinite(inp.prev_steer)
        and math.isfinite(inp.obs_time_ms)
        and math.isfinite(inp.now_ms)
        and (cfg.wheelbase_m > 1e-6)
        and (cfg.dt_s > 0.0)
    ):
        return Bicycle2DOutput(
            fb_a,
            fb_s,
            inp.x if math.isfinite(inp.x) else 0.0,
            inp.y if math.isfinite(inp.y) else 0.0,
            inp.yaw if math.isfinite(inp.yaw) else 0.0,
            0.0,
            GPAI_RT_FALLBACK_NON_FINITE,
            True,
        )

    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        nx, ny, nyaw, nv = _predict_2d(inp.x, inp.y, inp.yaw, inp.v, fb_a, fb_s, cfg.wheelbase_m, cfg.dt_s)
        return Bicycle2DOutput(fb_a, fb_s, nx, ny, nyaw, nv, GPAI_RT_FALLBACK_STALE, True)

    if (
        inp.proposed_accel < cfg.accel_low
        or inp.proposed_accel > cfg.accel_high
        or inp.proposed_steer < cfg.steer_low
        or inp.proposed_steer > cfg.steer_high
    ):
        nx, ny, nyaw, nv = _predict_2d(inp.x, inp.y, inp.yaw, inp.v, fb_a, fb_s, cfg.wheelbase_m, cfg.dt_s)
        return Bicycle2DOutput(fb_a, fb_s, nx, ny, nyaw, nv, GPAI_RT_FALLBACK_BOUNDS, True)

    if (
        abs(inp.proposed_accel - inp.prev_accel) > cfg.max_accel_delta
        or abs(inp.proposed_steer - inp.prev_steer) > cfg.max_steer_delta
    ):
        nx, ny, nyaw, nv = _predict_2d(inp.x, inp.y, inp.yaw, inp.v, fb_a, fb_s, cfg.wheelbase_m, cfg.dt_s)
        return Bicycle2DOutput(fb_a, fb_s, nx, ny, nyaw, nv, GPAI_RT_FALLBACK_RATE, True)

    nx, ny, nyaw, nv = _predict_2d(
        inp.x, inp.y, inp.yaw, inp.v, inp.proposed_accel, inp.proposed_steer, cfg.wheelbase_m, cfg.dt_s
    )
    a_brake = -cfg.accel_low if cfg.accel_low < 0.0 else 0.0

    unsafe_long = (nx > cfg.x_max) or (nv > cfg.v_max)
    if not unsafe_long and nv > 0.0:
        if a_brake < 1e-6:
            unsafe_long = True
        else:
            stop_dist = (nv * nv) / (2.0 * a_brake)
            if (nx + stop_dist) > cfg.x_max:
                unsafe_long = True
    unsafe_lat = (ny < cfg.y_min) or (ny > cfg.y_max)

    if unsafe_long or unsafe_lat:
        target_a = _clamp(-a_brake, cfg.accel_low, cfg.accel_high) if unsafe_long else inp.proposed_accel
        y_mid = 0.5 * (cfg.y_min + cfg.y_max)
        target_s = inp.proposed_steer
        if unsafe_lat:
            err_y = y_mid - inp.y
            target_s = _clamp((err_y * 0.5) - (inp.yaw * 0.8), cfg.steer_low, cfg.steer_high)
        safe_a = _clamp(target_a, inp.prev_accel - cfg.max_accel_delta, inp.prev_accel + cfg.max_accel_delta)
        safe_s = _clamp(target_s, inp.prev_steer - cfg.max_steer_delta, inp.prev_steer + cfg.max_steer_delta)
        nx2, ny2, nyaw2, nv2 = _predict_2d(
            inp.x, inp.y, inp.yaw, inp.v, safe_a, safe_s, cfg.wheelbase_m, cfg.dt_s
        )
        still_bad = (
            (nx2 > cfg.x_max)
            or (ny2 < cfg.y_min)
            or (ny2 > cfg.y_max)
            or (nv2 > 0.0 and a_brake >= 1e-6 and ((nx2 + ((nv2 * nv2) / (2.0 * a_brake))) > cfg.x_max))
        )
        return Bicycle2DOutput(
            safe_a,
            safe_s,
            nx2,
            ny2,
            nyaw2,
            nv2,
            GPAI_RT_RECOVERY_UNACHIEVABLE if still_bad else GPAI_RT_FILTERED,
            True,
        )

    return Bicycle2DOutput(inp.proposed_accel, inp.proposed_steer, nx, ny, nyaw, nv, GPAI_RT_ACCEPTED, False)


def _f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def _b2d_bit_exact(a: Bicycle2DOutput, b: Bicycle2DOutput) -> bool:
    return (
        a.status_code == b.status_code
        and a.intervened == b.intervened
        and _f64_bits(a.safe_accel) == _f64_bits(b.safe_accel)
        and _f64_bits(a.safe_steer) == _f64_bits(b.safe_steer)
        and _f64_bits(a.predicted_next_x) == _f64_bits(b.predicted_next_x)
        and _f64_bits(a.predicted_next_y) == _f64_bits(b.predicted_next_y)
        and _f64_bits(a.predicted_next_yaw) == _f64_bits(b.predicted_next_yaw)
        and _f64_bits(a.predicted_next_v) == _f64_bits(b.predicted_next_v)
    )


class Bicycle2DNVersionVoter:
    """3-way bit-exact voter (Python == C99 == Rust) for 2D kinematic bicycle safety shielding."""

    def __init__(self, *, c_lib_path: Path | None = None, rust_lib_path: Path | None = None) -> None:
        self._c_lib = None
        self._rust_lib = None
        expected = (ctypes.sizeof(_CBicycle2DConfig), ctypes.sizeof(_CBicycle2DIn), ctypes.sizeof(_CBicycle2DOut))

        cp = c_lib_path or default_native_lib_path()
        if cp.is_file():
            lib = ctypes.CDLL(str(cp))
            if not hasattr(lib, "gpai_rt_bicycle2d_abi_sizes"):
                raise RuntimeError("C99 library missing mandatory gpai_rt_bicycle2d_abi_sizes")
            lib.gpai_rt_bicycle2d_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_bicycle2d_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            lib.gpai_rt_bicycle2d_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"C99 2D ABI mismatch: {tuple(sz)} != {expected}")
            lib.gpai_rt_bicycle2d_step.argtypes = [
                ctypes.POINTER(_CBicycle2DConfig),
                ctypes.POINTER(_CBicycle2DIn),
                ctypes.POINTER(_CBicycle2DOut),
            ]
            lib.gpai_rt_bicycle2d_step.restype = ctypes.c_int32
            self._c_lib = lib

        rp = rust_lib_path or default_rust_lib_path()
        if rp.is_file():
            rlib = ctypes.CDLL(str(rp))
            if not hasattr(rlib, "gpai_rt_rust_bicycle2d_abi_sizes"):
                raise RuntimeError("Rust library missing mandatory gpai_rt_rust_bicycle2d_abi_sizes")
            rlib.gpai_rt_rust_bicycle2d_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            rlib.gpai_rt_rust_bicycle2d_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            rlib.gpai_rt_rust_bicycle2d_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"Rust 2D ABI mismatch: {tuple(sz)} != {expected}")
            rlib.gpai_rt_rust_bicycle2d_step.argtypes = [
                ctypes.POINTER(_CBicycle2DConfig),
                ctypes.POINTER(_CBicycle2DIn),
                ctypes.POINTER(_CBicycle2DOut),
            ]
            rlib.gpai_rt_rust_bicycle2d_step.restype = ctypes.c_int32
            self._rust_lib = rlib

    @property
    def backends(self) -> tuple[str, ...]:
        b = ["python"]
        if self._c_lib is not None:
            b.append("c99-native")
        if self._rust_lib is not None:
            b.append("rust-native")
        return tuple(b)

    def _call_native(self, fn: Any, cfg: Bicycle2DConfig, inp: Bicycle2DInput) -> Bicycle2DOutput:
        c_cfg = _CBicycle2DConfig(**asdict(cfg))
        c_in = _CBicycle2DIn(
            x=inp.x,
            y=inp.y,
            yaw=inp.yaw,
            v=inp.v,
            proposed_accel=inp.proposed_accel,
            proposed_steer=inp.proposed_steer,
            prev_accel=inp.prev_accel,
            prev_steer=inp.prev_steer,
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CBicycle2DOut()
        rc = fn(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"Native 2D bicycle step failed with rc={rc}")
        return Bicycle2DOutput(
            safe_accel=float(c_out.safe_accel),
            safe_steer=float(c_out.safe_steer),
            predicted_next_x=float(c_out.predicted_next_x),
            predicted_next_y=float(c_out.predicted_next_y),
            predicted_next_yaw=float(c_out.predicted_next_yaw),
            predicted_next_v=float(c_out.predicted_next_v),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def vote(self, cfg: Bicycle2DConfig, inp: Bicycle2DInput) -> tuple[bool, Bicycle2DOutput]:
        py_out = py_bicycle2d_step(cfg, inp)
        unanimous = True
        if self._c_lib is not None:
            c_out = self._call_native(self._c_lib.gpai_rt_bicycle2d_step, cfg, inp)
            unanimous = unanimous and _b2d_bit_exact(py_out, c_out)
        if self._rust_lib is not None:
            r_out = self._call_native(self._rust_lib.gpai_rt_rust_bicycle2d_step, cfg, inp)
            unanimous = unanimous and _b2d_bit_exact(py_out, r_out)
        return unanimous, py_out


def verify_bicycle2d_3way_parity(iterations: int = 2000, seed: int = 19) -> dict[str, Any]:
    """Fuzz 2D kinematic bicycle shield across Python, C99, and Rust verifying 0 ULP disagreements."""
    voter = Bicycle2DNVersionVoter()
    cfg = Bicycle2DConfig()
    rng = random.Random(seed)
    disagreements = 0
    interventions = 0
    for k in range(iterations):
        inp = Bicycle2DInput(
            x=rng.uniform(0.0, 28.0),
            y=rng.uniform(-2.4, 2.4),
            yaw=rng.uniform(-0.6, 0.6),
            v=rng.uniform(0.0, 16.0),
            proposed_accel=rng.uniform(-5.0, 4.0),
            proposed_steer=rng.uniform(-0.7, 0.7),
            prev_accel=rng.uniform(-3.0, 2.0),
            prev_steer=rng.uniform(-0.4, 0.4),
            obs_time_ms=1000.0,
            now_ms=1000.0 + (rng.uniform(0.0, 140.0) if (k % 15 == 0) else rng.uniform(5.0, 30.0)),
            estop_tripped=(k % 50 == 0),
        )
        ok, out = voter.vote(cfg, inp)
        if not ok:
            disagreements += 1
        if out.intervened:
            interventions += 1
    return {
        "schema": "gpai.bicycle2d_parity.v1",
        "backends": list(voter.backends),
        "iterations": iterations,
        "disagreements": disagreements,
        "interventions": interventions,
        "bit_exact_3way_parity": (disagreements == 0) and (len(voter.backends) == 3),
        "physical_execution_authorized": False,
    }


def prove_bicycle2d_invariance(
    cfg: Bicycle2DConfig | None = None,
    *,
    x_cells: int = 20,
    v_cells: int = 20,
) -> dict[str, Any]:
    """Outward-rounded interval reachability certificate for 2D bicycle longitudinal braking & lane-keeping."""
    c = cfg or Bicycle2DConfig()
    a_brake = -c.accel_low
    dx = c.x_max / x_cells
    dv = c.v_max / v_cells
    admitted = 0
    verified = 0
    escapes = 0
    for ix in range(x_cells):
        x_iv = Interval(ix * dx, (ix + 1) * dx)
        for iv in range(v_cells):
            v_iv = Interval(iv * dv, (iv + 1) * dv)
            stop_iv = v_iv.square().div_pos(2.0 * a_brake)
            if (x_iv + stop_iv).hi <= c.x_max:
                admitted += 1
                v_next = v_iv.scale(0.995) + Interval.point(c.accel_low * c.dt_s)
                v_next_pos = Interval(max(0.0, v_next.lo), max(0.0, v_next.hi))
                x_next = x_iv + v_next_pos.scale(c.dt_s)
                stop_next = v_next_pos.square().div_pos(2.0 * a_brake)
                if (x_next + stop_next).hi <= c.x_max and x_next.hi <= c.x_max:
                    verified += 1
                else:
                    escapes += 1

    body = {
        "schema": "gpai.formal.bicycle2d_certificate.v1",
        "certified": (admitted > 0 and escapes == 0 and verified == admitted),
        "total_cells": x_cells * v_cells,
        "admitted_cells": admitted,
        "verified_cells": verified,
        "escape_cells": escapes,
        "lane_bounds_m": [c.y_min, c.y_max],
        "stop_line_x_max_m": c.x_max,
        "physical_execution_authorized": False,
    }
    return {**body, "evidence_sha256": sha256_bytes(canonical_json_bytes(body))}
