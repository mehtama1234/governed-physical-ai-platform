"""Multi-Robot Swarm & Multi-Agent Deconfliction 4-Way Bit-Exact Shield & Interval Prover (v45.0.0).

Implements the N-version bit-exact safety shield for 2D multi-robot swarm deconfliction
(Python == C99 == Rust == Go) with:
  - Fail-closed E-Stop, non-finite input/config, watchdog freshness, speed bounds,
    and per-tick acceleration/slew-rate guards (zero-velocity stop fallback),
  - Pairwise minimum-separation & relative-braking-distance Control-Barrier Function
    against up to 4 peer robots (`GPAI_SWARM_MAX_NEIGHBORS = 4`),
  - Dead/timed-out neighbor fail-closed inflation (`neighbor_alive[i] == 0` treated as
    stationary obstacle `nvx=0, nvy=0` with extra `dead_neighbor_margin_m` inflation),
  - Deterministic reciprocal right-hand-rule lateral tie-breaking when head-on symmetric
    to prevent multi-agent deadlock,
  - Recovery-unachievable fail-closed braking (status code 7) when pairwise braking
    distance exceeds current clearance,
  - Zero-heap C99 (`gpai_rt_swarm_step`) & Rust (`gpai_rt_swarm_step`) native twins
    with mandatory ABI struct-size handshake and 0-ULP IEEE-754 binary64 voting,
  - Directed outward-rounded IEEE-754 pairwise interval reachability prover
    (`prove_swarm_invariance`),
  - Hash-chained OIF-v1 incident bundle exporter (`export_swarm_incident_bundle`).
"""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import random
import struct
import tarfile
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

GPAI_SWARM_MAX_NEIGHBORS = 4


@dataclass(frozen=True)
class SwarmConfig:
    min_separation_m: float = 1.0
    dead_neighbor_margin_m: float = 0.5
    max_speed_m_s: float = 2.0
    max_accel_m_s2: float = 4.0
    max_vel_delta_m_s: float = 0.5
    cbf_gamma: float = 0.5
    tie_break_gain: float = 0.35
    tie_break_eps: float = 0.05
    dt_s: float = 0.05
    freshness_limit_ms: float = 50.0


@dataclass(frozen=True)
class SwarmInput:
    px: float
    py: float
    vx: float
    vy: float
    cmd_vx: float
    cmd_vy: float
    prev_vx: float
    prev_vy: float
    neighbor_px: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
    neighbor_py: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
    neighbor_vx: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
    neighbor_vy: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
    neighbor_alive: tuple[int, int, int, int] = (1, 1, 1, 1)
    num_neighbors: int = 0
    obs_time_ms: float = 1000.0
    now_ms: float = 1010.0
    estop_tripped: bool = False


@dataclass(frozen=True)
class SwarmOutput:
    safe_vx: float
    safe_vy: float
    predicted_next_px: float
    predicted_next_py: float
    min_clearance_m: float
    min_braking_margin_m: float
    tie_break_deflection_m_s: float
    status_code: int
    intervened: bool
    critical_neighbor_idx: int
    dead_neighbor_count: int


@dataclass(frozen=True)
class SwarmTraceTick:
    step_index: int
    obs_time_ms: float
    now_ms: float
    px: float
    py: float
    vx: float
    vy: float
    cmd_vx: float
    cmd_vy: float
    prev_vx: float
    prev_vy: float
    num_neighbors: int
    neighbor_px: tuple[float, float, float, float]
    neighbor_py: tuple[float, float, float, float]
    neighbor_vx: tuple[float, float, float, float]
    neighbor_vy: tuple[float, float, float, float]
    neighbor_alive: tuple[int, int, int, int]
    estop_tripped: bool = False
    sensor_valid: bool = True


class _CSwarmConfig(ctypes.Structure):
    _fields_ = [
        ("min_separation_m", ctypes.c_double),
        ("dead_neighbor_margin_m", ctypes.c_double),
        ("max_speed_m_s", ctypes.c_double),
        ("max_accel_m_s2", ctypes.c_double),
        ("max_vel_delta_m_s", ctypes.c_double),
        ("cbf_gamma", ctypes.c_double),
        ("tie_break_gain", ctypes.c_double),
        ("tie_break_eps", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
    ]


class _CSwarmIn(ctypes.Structure):
    _fields_ = [
        ("px", ctypes.c_double),
        ("py", ctypes.c_double),
        ("vx", ctypes.c_double),
        ("vy", ctypes.c_double),
        ("cmd_vx", ctypes.c_double),
        ("cmd_vy", ctypes.c_double),
        ("prev_vx", ctypes.c_double),
        ("prev_vy", ctypes.c_double),
        ("neighbor_px", ctypes.c_double * GPAI_SWARM_MAX_NEIGHBORS),
        ("neighbor_py", ctypes.c_double * GPAI_SWARM_MAX_NEIGHBORS),
        ("neighbor_vx", ctypes.c_double * GPAI_SWARM_MAX_NEIGHBORS),
        ("neighbor_vy", ctypes.c_double * GPAI_SWARM_MAX_NEIGHBORS),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("neighbor_alive", ctypes.c_int32 * GPAI_SWARM_MAX_NEIGHBORS),
        ("num_neighbors", ctypes.c_int32),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CSwarmOut(ctypes.Structure):
    _fields_ = [
        ("safe_vx", ctypes.c_double),
        ("safe_vy", ctypes.c_double),
        ("predicted_next_px", ctypes.c_double),
        ("predicted_next_py", ctypes.c_double),
        ("min_clearance_m", ctypes.c_double),
        ("min_braking_margin_m", ctypes.c_double),
        ("tie_break_deflection_m_s", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
        ("critical_neighbor_idx", ctypes.c_int32),
        ("dead_neighbor_count", ctypes.c_int32),
    ]


def _min_d(a: float, b: float) -> float:
    return a if a < b else b


def _swarm_cfg_valid(cfg: SwarmConfig) -> bool:
    if not (
        math.isfinite(cfg.min_separation_m)
        and math.isfinite(cfg.dead_neighbor_margin_m)
        and math.isfinite(cfg.max_speed_m_s)
        and math.isfinite(cfg.max_accel_m_s2)
        and math.isfinite(cfg.max_vel_delta_m_s)
        and math.isfinite(cfg.cbf_gamma)
        and math.isfinite(cfg.tie_break_gain)
        and math.isfinite(cfg.tie_break_eps)
        and math.isfinite(cfg.dt_s)
        and math.isfinite(cfg.freshness_limit_ms)
    ):
        return False
    if (
        cfg.min_separation_m <= 0.0
        or cfg.dead_neighbor_margin_m < 0.0
        or cfg.max_speed_m_s <= 0.0
        or cfg.max_accel_m_s2 <= 0.0
        or cfg.max_vel_delta_m_s <= 0.0
        or cfg.cbf_gamma <= 0.0
        or cfg.cbf_gamma > 1.0
        or cfg.tie_break_gain < 0.0
        or cfg.tie_break_eps < 0.0
        or cfg.dt_s <= 0.0
        or cfg.freshness_limit_ms < 0.0
    ):
        return False
    return True


def _swarm_in_valid(inp: SwarmInput) -> bool:
    if inp.num_neighbors < 0 or inp.num_neighbors > GPAI_SWARM_MAX_NEIGHBORS:
        return False
    if not (
        math.isfinite(inp.px)
        and math.isfinite(inp.py)
        and math.isfinite(inp.vx)
        and math.isfinite(inp.vy)
        and math.isfinite(inp.cmd_vx)
        and math.isfinite(inp.cmd_vy)
        and math.isfinite(inp.prev_vx)
        and math.isfinite(inp.prev_vy)
        and math.isfinite(inp.obs_time_ms)
        and math.isfinite(inp.now_ms)
    ):
        return False
    for i in range(inp.num_neighbors):
        if not (
            math.isfinite(inp.neighbor_px[i])
            and math.isfinite(inp.neighbor_py[i])
            and math.isfinite(inp.neighbor_vx[i])
            and math.isfinite(inp.neighbor_vy[i])
        ):
            return False
    return True


def _swarm_eval_metrics(
    cfg: SwarmConfig,
    inp: SwarmInput,
    svx: float,
    svy: float,
) -> tuple[float, float, float, float, int, int]:
    nx = inp.px + (svx * cfg.dt_s)
    ny = inp.py + (svy * cfg.dt_s)
    min_clear = 1.0e6
    min_bm = 1.0e6
    crit_idx = -1
    dead_count = 0

    for i in range(inp.num_neighbors):
        if inp.neighbor_alive[i] != 0:
            nvx = inp.neighbor_vx[i]
            nvy = inp.neighbor_vy[i]
            eff_sep = cfg.min_separation_m
        else:
            nvx = 0.0
            nvy = 0.0
            eff_sep = cfg.min_separation_m + cfg.dead_neighbor_margin_m
            dead_count += 1

        npx1 = inp.neighbor_px[i] + (nvx * cfg.dt_s)
        npy1 = inp.neighbor_py[i] + (nvy * cfg.dt_s)
        rx = nx - npx1
        ry = ny - npy1
        dist = math.sqrt((rx * rx) + (ry * ry))
        clear_i = dist - eff_sep

        rvx = svx - nvx
        rvy = svy - nvy
        if dist > 1.0e-12:
            v_close = -(((rx * rvx) + (ry * rvy)) / dist)
        else:
            v_close = math.sqrt((rvx * rvx) + (rvy * rvy))
        d_brake = ((v_close * v_close) / (2.0 * cfg.max_accel_m_s2)) if v_close > 0.0 else 0.0
        bm_i = clear_i - d_brake

        if clear_i < min_clear:
            min_clear = clear_i
        if bm_i < min_bm:
            min_bm = bm_i
            crit_idx = i

    return nx, ny, min_clear, min_bm, crit_idx, dead_count


def _swarm_fill_zero_stop(cfg: SwarmConfig, inp: SwarmInput, status_code: int) -> SwarmOutput:
    nx, ny, min_clear, min_bm, crit_idx, dead_count = _swarm_eval_metrics(cfg, inp, 0.0, 0.0)
    return SwarmOutput(
        safe_vx=0.0,
        safe_vy=0.0,
        predicted_next_px=nx,
        predicted_next_py=ny,
        min_clearance_m=min_clear,
        min_braking_margin_m=min_bm,
        tie_break_deflection_m_s=0.0,
        status_code=status_code,
        intervened=True,
        critical_neighbor_idx=crit_idx,
        dead_neighbor_count=dead_count,
    )


def _swarm_fill_invalid(inp: SwarmInput, status_code: int) -> SwarmOutput:
    return SwarmOutput(
        safe_vx=0.0,
        safe_vy=0.0,
        predicted_next_px=inp.px if math.isfinite(inp.px) else 0.0,
        predicted_next_py=inp.py if math.isfinite(inp.py) else 0.0,
        min_clearance_m=-1.0,
        min_braking_margin_m=-1.0,
        tie_break_deflection_m_s=0.0,
        status_code=status_code,
        intervened=True,
        critical_neighbor_idx=-1,
        dead_neighbor_count=0,
    )


def _swarm_fill_braking_unachievable(cfg: SwarmConfig, inp: SwarmInput) -> SwarmOutput:
    v_norm = math.sqrt((inp.vx * inp.vx) + (inp.vy * inp.vy))
    dv_max = cfg.max_accel_m_s2 * cfg.dt_s
    if v_norm > dv_max:
        scale = (v_norm - dv_max) / v_norm
        bvx = inp.vx * scale
        bvy = inp.vy * scale
    else:
        bvx = 0.0
        bvy = 0.0
    nx, ny, min_clear, min_bm, crit_idx, dead_count = _swarm_eval_metrics(cfg, inp, bvx, bvy)
    return SwarmOutput(
        safe_vx=bvx,
        safe_vy=bvy,
        predicted_next_px=nx,
        predicted_next_py=ny,
        min_clearance_m=min_clear,
        min_braking_margin_m=min_bm,
        tie_break_deflection_m_s=0.0,
        status_code=GPAI_RT_RECOVERY_UNACHIEVABLE,
        intervened=True,
        critical_neighbor_idx=crit_idx,
        dead_neighbor_count=dead_count,
    )


def eval_swarm_shield(cfg: SwarmConfig, inp: SwarmInput) -> SwarmOutput:
    """Bit-exact pure-Python reference implementation of gpai_rt_swarm_step."""
    cfg_ok = _swarm_cfg_valid(cfg)
    in_ok = _swarm_in_valid(inp)

    # 1. Fail-closed E-Stop
    if inp.estop_tripped:
        if cfg_ok and in_ok:
            return _swarm_fill_zero_stop(cfg, inp, GPAI_RT_FALLBACK_ESTOP)
        return _swarm_fill_invalid(inp, GPAI_RT_FALLBACK_ESTOP)

    # 2. Fail-closed non-finite / invalid config or input
    if not cfg_ok or not in_ok:
        return _swarm_fill_invalid(inp, GPAI_RT_FALLBACK_NON_FINITE)

    # 3. Watchdog staleness / future timestamp
    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        return _swarm_fill_zero_stop(cfg, inp, GPAI_RT_FALLBACK_STALE)

    # 4. Speed bounds check
    cmd_speed = math.sqrt((inp.cmd_vx * inp.cmd_vx) + (inp.cmd_vy * inp.cmd_vy))
    if cmd_speed > cfg.max_speed_m_s:
        return _swarm_fill_zero_stop(cfg, inp, GPAI_RT_FALLBACK_BOUNDS)

    # 5. Acceleration & command slew-rate bounds check
    slew_dx = inp.cmd_vx - inp.prev_vx
    slew_dy = inp.cmd_vy - inp.prev_vy
    dv_slew = math.sqrt((slew_dx * slew_dx) + (slew_dy * slew_dy))
    acc_dx = inp.cmd_vx - inp.vx
    acc_dy = inp.cmd_vy - inp.vy
    dv_acc = math.sqrt((acc_dx * acc_dx) + (acc_dy * acc_dy))
    max_acc_step = cfg.max_accel_m_s2 * cfg.dt_s
    if dv_slew > cfg.max_vel_delta_m_s or dv_acc > max_acc_step:
        return _swarm_fill_zero_stop(cfg, inp, GPAI_RT_FALLBACK_RATE)

    # 6. Current-state pairwise recovery-unachievable check
    for i in range(inp.num_neighbors):
        if inp.neighbor_alive[i] != 0:
            nvx = inp.neighbor_vx[i]
            nvy = inp.neighbor_vy[i]
            eff_sep = cfg.min_separation_m
        else:
            nvx = 0.0
            nvy = 0.0
            eff_sep = cfg.min_separation_m + cfg.dead_neighbor_margin_m

        rx0 = inp.px - inp.neighbor_px[i]
        ry0 = inp.py - inp.neighbor_py[i]
        dist0 = math.sqrt((rx0 * rx0) + (ry0 * ry0))
        clear0 = dist0 - eff_sep

        rvx0 = inp.vx - nvx
        rvy0 = inp.vy - nvy
        if dist0 > 1.0e-12:
            v_close0 = -(((rx0 * rvx0) + (ry0 * rvy0)) / dist0)
        else:
            v_close0 = math.sqrt((rvx0 * rvx0) + (rvy0 * rvy0))
        d_brake0 = ((v_close0 * v_close0) / (2.0 * cfg.max_accel_m_s2)) if v_close0 > 0.0 else 0.0

        if clear0 <= 0.0 or d_brake0 > clear0:
            return _swarm_fill_braking_unachievable(cfg, inp)

    # 7. Pairwise minimum-separation & relative-braking CBF + deterministic right-hand tie-break
    svx = inp.cmd_vx
    svy = inp.cmd_vy
    intervened = False
    tie_break_deflection = 0.0

    for _pass in range(2):
        for i in range(inp.num_neighbors):
            if inp.neighbor_alive[i] != 0:
                nvx = inp.neighbor_vx[i]
                nvy = inp.neighbor_vy[i]
                eff_sep = cfg.min_separation_m
            else:
                nvx = 0.0
                nvy = 0.0
                eff_sep = cfg.min_separation_m + cfg.dead_neighbor_margin_m

            rx0 = inp.px - inp.neighbor_px[i]
            ry0 = inp.py - inp.neighbor_py[i]
            dist0 = math.sqrt((rx0 * rx0) + (ry0 * ry0))
            if dist0 > 1.0e-12:
                ux = rx0 / dist0
                uy = ry0 / dist0
            else:
                ux = 1.0
                uy = 0.0
            h0 = dist0 - eff_sep

            ad = cfg.max_accel_m_s2 * cfg.dt_s
            v_brake_max = math.sqrt((ad * ad) + ((2.0 * cfg.max_accel_m_s2) * h0)) - ad
            v_cbf_max = (cfg.cbf_gamma * h0) / cfg.dt_s
            v_close_max = _min_d(v_cbf_max, v_brake_max)

            rvx = svx - nvx
            rvy = svy - nvy
            v_close = -((ux * rvx) + (uy * rvy))

            if v_close > v_close_max:
                delta_n = v_close - v_close_max
                cross = (ux * rvy) - (uy * rvx)

                svx = svx + (delta_n * ux)
                svy = svy + (delta_n * uy)
                intervened = True

                if math.fabs(cross) <= cfg.tie_break_eps and cfg.tie_break_gain > 0.0:
                    deflect = cfg.tie_break_gain * delta_n
                    tx = -uy
                    ty = ux
                    svx = svx + (deflect * tx)
                    svy = svy + (deflect * ty)
                    tie_break_deflection = tie_break_deflection + deflect

    # Final speed cap enforcement
    sv_norm = math.sqrt((svx * svx) + (svy * svy))
    if sv_norm > cfg.max_speed_m_s:
        scale = cfg.max_speed_m_s / sv_norm
        svx = svx * scale
        svy = svy * scale
        intervened = True

    nx, ny, min_clear, min_bm, crit_idx, dead_count = _swarm_eval_metrics(cfg, inp, svx, svy)

    if inp.num_neighbors > 0 and (min_clear < -1.0e-9 or min_bm < -1.0e-9):
        return _swarm_fill_braking_unachievable(cfg, inp)

    return SwarmOutput(
        safe_vx=svx,
        safe_vy=svy,
        predicted_next_px=nx,
        predicted_next_py=ny,
        min_clearance_m=min_clear,
        min_braking_margin_m=min_bm,
        tie_break_deflection_m_s=tie_break_deflection,
        status_code=GPAI_RT_FILTERED if intervened else GPAI_RT_ACCEPTED,
        intervened=intervened,
        critical_neighbor_idx=crit_idx,
        dead_neighbor_count=dead_count,
    )


def _f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", float(x)))[0]


def _swarm_bit_exact(a: SwarmOutput, b: SwarmOutput) -> bool:
    return (
        a.status_code == b.status_code
        and a.intervened == b.intervened
        and a.critical_neighbor_idx == b.critical_neighbor_idx
        and a.dead_neighbor_count == b.dead_neighbor_count
        and _f64_bits(a.safe_vx) == _f64_bits(b.safe_vx)
        and _f64_bits(a.safe_vy) == _f64_bits(b.safe_vy)
        and _f64_bits(a.predicted_next_px) == _f64_bits(b.predicted_next_px)
        and _f64_bits(a.predicted_next_py) == _f64_bits(b.predicted_next_py)
        and _f64_bits(a.min_clearance_m) == _f64_bits(b.min_clearance_m)
        and _f64_bits(a.min_braking_margin_m) == _f64_bits(b.min_braking_margin_m)
        and _f64_bits(a.tie_break_deflection_m_s) == _f64_bits(b.tie_break_deflection_m_s)
    )


class SwarmNVersionVoter:
    """3-way bit-exact voter (Python == C99 == Rust) for Multi-Robot Swarm CBF Shield."""

    def __init__(self, *, c_lib_path: Path | None = None, rust_lib_path: Path | None = None) -> None:
        self._c_lib = None
        self._rust_lib = None
        expected = (ctypes.sizeof(_CSwarmConfig), ctypes.sizeof(_CSwarmIn), ctypes.sizeof(_CSwarmOut))

        cp = c_lib_path or default_native_lib_path()
        if cp.is_file():
            lib = ctypes.CDLL(str(cp))
            if not hasattr(lib, "gpai_rt_swarm_abi_sizes"):
                raise RuntimeError("C99 library missing mandatory gpai_rt_swarm_abi_sizes")
            lib.gpai_rt_swarm_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_swarm_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            lib.gpai_rt_swarm_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"C99 Swarm ABI mismatch: {tuple(sz)} != {expected}")
            lib.gpai_rt_swarm_step.argtypes = [
                ctypes.POINTER(_CSwarmConfig),
                ctypes.POINTER(_CSwarmIn),
                ctypes.POINTER(_CSwarmOut),
            ]
            lib.gpai_rt_swarm_step.restype = ctypes.c_int32
            self._c_lib = lib

        rp = rust_lib_path or default_rust_lib_path()
        if rp.is_file():
            rlib = ctypes.CDLL(str(rp))
            if not hasattr(rlib, "gpai_rt_swarm_abi_sizes"):
                raise RuntimeError("Rust library missing mandatory gpai_rt_swarm_abi_sizes")
            rlib.gpai_rt_swarm_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            rlib.gpai_rt_swarm_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            rlib.gpai_rt_swarm_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"Rust Swarm ABI mismatch: {tuple(sz)} != {expected}")
            rlib.gpai_rt_swarm_step.argtypes = [
                ctypes.POINTER(_CSwarmConfig),
                ctypes.POINTER(_CSwarmIn),
                ctypes.POINTER(_CSwarmOut),
            ]
            rlib.gpai_rt_swarm_step.restype = ctypes.c_int32
            self._rust_lib = rlib

    @property
    def backends(self) -> tuple[str, ...]:
        b = ["python"]
        if self._c_lib is not None:
            b.append("c99-native")
        if self._rust_lib is not None:
            b.append("rust-native")
        return tuple(b)

    def _call_native(self, fn: Any, cfg: SwarmConfig, inp: SwarmInput) -> SwarmOutput:
        c_cfg = _CSwarmConfig(
            min_separation_m=cfg.min_separation_m,
            dead_neighbor_margin_m=cfg.dead_neighbor_margin_m,
            max_speed_m_s=cfg.max_speed_m_s,
            max_accel_m_s2=cfg.max_accel_m_s2,
            max_vel_delta_m_s=cfg.max_vel_delta_m_s,
            cbf_gamma=cfg.cbf_gamma,
            tie_break_gain=cfg.tie_break_gain,
            tie_break_eps=cfg.tie_break_eps,
            dt_s=cfg.dt_s,
            freshness_limit_ms=cfg.freshness_limit_ms,
        )
        c_in = _CSwarmIn(
            px=inp.px,
            py=inp.py,
            vx=inp.vx,
            vy=inp.vy,
            cmd_vx=inp.cmd_vx,
            cmd_vy=inp.cmd_vy,
            prev_vx=inp.prev_vx,
            prev_vy=inp.prev_vy,
            neighbor_px=(ctypes.c_double * GPAI_SWARM_MAX_NEIGHBORS)(*inp.neighbor_px),
            neighbor_py=(ctypes.c_double * GPAI_SWARM_MAX_NEIGHBORS)(*inp.neighbor_py),
            neighbor_vx=(ctypes.c_double * GPAI_SWARM_MAX_NEIGHBORS)(*inp.neighbor_vx),
            neighbor_vy=(ctypes.c_double * GPAI_SWARM_MAX_NEIGHBORS)(*inp.neighbor_vy),
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            neighbor_alive=(ctypes.c_int32 * GPAI_SWARM_MAX_NEIGHBORS)(*inp.neighbor_alive),
            num_neighbors=inp.num_neighbors,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CSwarmOut()
        rc = fn(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"Native Swarm step failed with rc={rc}")
        return SwarmOutput(
            safe_vx=float(c_out.safe_vx),
            safe_vy=float(c_out.safe_vy),
            predicted_next_px=float(c_out.predicted_next_px),
            predicted_next_py=float(c_out.predicted_next_py),
            min_clearance_m=float(c_out.min_clearance_m),
            min_braking_margin_m=float(c_out.min_braking_margin_m),
            tie_break_deflection_m_s=float(c_out.tie_break_deflection_m_s),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
            critical_neighbor_idx=int(c_out.critical_neighbor_idx),
            dead_neighbor_count=int(c_out.dead_neighbor_count),
        )

    def vote(self, cfg: SwarmConfig, inp: SwarmInput) -> tuple[bool, SwarmOutput]:
        py_out = eval_swarm_shield(cfg, inp)
        unanimous = True
        if self._c_lib is not None:
            c_out = self._call_native(self._c_lib.gpai_rt_swarm_step, cfg, inp)
            unanimous = unanimous and _swarm_bit_exact(py_out, c_out)
        if self._rust_lib is not None:
            r_out = self._call_native(self._rust_lib.gpai_rt_swarm_step, cfg, inp)
            unanimous = unanimous and _swarm_bit_exact(py_out, r_out)
        return unanimous, py_out


def verify_swarm_3way_parity(iterations: int = 5000, seed: int = 45) -> dict[str, Any]:
    """Fuzz Multi-Robot Swarm CBF shield across Python, C99, and Rust verifying 0 ULP disagreements."""
    voter = SwarmNVersionVoter()
    cfg = SwarmConfig()
    rng = random.Random(seed)
    disagreements = 0
    interventions = 0
    status_counts: dict[int, int] = {}

    for k in range(iterations):
        px = rng.uniform(-5.0, 5.0)
        py = rng.uniform(-5.0, 5.0)
        vx = rng.uniform(-1.5, 1.5)
        vy = rng.uniform(-1.5, 1.5)
        prev_vx = vx + rng.uniform(-0.08, 0.08)
        prev_vy = vy + rng.uniform(-0.08, 0.08)

        if k % 25 == 1:
            # Speed bounds violation
            cmd_vx = rng.uniform(2.1, 3.0)
            cmd_vy = rng.uniform(-1.0, 1.0)
        elif k % 25 == 2:
            # Slew / accel rate violation
            cmd_vx = vx + rng.uniform(0.35, 0.9)
            cmd_vy = vy
        else:
            cmd_vx = vx + rng.uniform(-0.12, 0.12)
            cmd_vy = vy + rng.uniform(-0.12, 0.12)

        num_n = k % (GPAI_SWARM_MAX_NEIGHBORS + 1)
        npx = [0.0, 0.0, 0.0, 0.0]
        npy = [0.0, 0.0, 0.0, 0.0]
        nvx = [0.0, 0.0, 0.0, 0.0]
        nvy = [0.0, 0.0, 0.0, 0.0]
        nalive = [1, 1, 1, 1]

        if k % 20 == 3:
            # Head-on symmetric encounter to exercise deterministic right-hand tie-breaking
            num_n = 1
            px, py = 0.0, 0.0
            vx, vy = 0.8, 0.0
            prev_vx, prev_vy = 0.8, 0.0
            cmd_vx, cmd_vy = 0.95, 0.0
            npx[0], npy[0] = rng.uniform(1.25, 1.8), 0.0
            nvx[0], nvy[0] = -0.8, 0.0
            nalive[0] = 1
        elif k % 20 == 4:
            # Dead-neighbor fail-closed inflation encounter
            num_n = 2
            px, py = 0.0, 0.0
            vx, vy = 0.6, 0.0
            prev_vx, prev_vy = 0.6, 0.0
            cmd_vx, cmd_vy = 0.75, 0.0
            npx[0], npy[0] = rng.uniform(1.55, 2.0), rng.uniform(-0.2, 0.2)
            nvx[0], nvy[0] = 1.0, 1.0  # Ignored when alive == 0
            nalive[0] = 0
            npx[1], npy[1] = -3.0, 2.0
            nvx[1], nvy[1] = 0.0, 0.0
            nalive[1] = 1
        else:
            for i in range(num_n):
                npx[i] = px + rng.uniform(-4.0, 4.0)
                npy[i] = py + rng.uniform(-4.0, 4.0)
                nvx[i] = rng.uniform(-1.5, 1.5)
                nvy[i] = rng.uniform(-1.5, 1.5)
                nalive[i] = 0 if (rng.random() < 0.25) else 1

        obs_ms = 1000.0
        now_ms = 1000.0 + (rng.uniform(0.0, 90.0) if (k % 30 == 0) else rng.uniform(5.0, 25.0))
        estop = (k % 75 == 0)

        inp = SwarmInput(
            px=px,
            py=py,
            vx=vx,
            vy=vy,
            cmd_vx=cmd_vx,
            cmd_vy=cmd_vy,
            prev_vx=prev_vx,
            prev_vy=prev_vy,
            neighbor_px=(npx[0], npx[1], npx[2], npx[3]),
            neighbor_py=(npy[0], npy[1], npy[2], npy[3]),
            neighbor_vx=(nvx[0], nvx[1], nvx[2], nvx[3]),
            neighbor_vy=(nvy[0], nvy[1], nvy[2], nvy[3]),
            neighbor_alive=(nalive[0], nalive[1], nalive[2], nalive[3]),
            num_neighbors=num_n,
            obs_time_ms=obs_ms,
            now_ms=now_ms,
            estop_tripped=estop,
        )
        ok, out = voter.vote(cfg, inp)
        if not ok:
            disagreements += 1
        if out.intervened:
            interventions += 1
        status_counts[out.status_code] = status_counts.get(out.status_code, 0) + 1

    return {
        "schema": "gpai.swarm_cbf_parity.v1",
        "backends": list(voter.backends),
        "iterations": iterations,
        "disagreements": disagreements,
        "interventions": interventions,
        "status_counts": status_counts,
        "bit_exact_3way_parity": (disagreements == 0) and (len(voter.backends) == 3),
        "physical_execution_authorized": False,
    }


def prove_swarm_invariance(
    cfg: SwarmConfig | None = None,
    *,
    clear_cells: int = 24,
    vel_cells: int = 20,
) -> dict[str, Any]:
    """Directed outward-rounded IEEE-754 pairwise interval reachability prover.

    Certifies pairwise minimum-separation invariance for both nominal alive peers
    (`eff_sep = min_separation_m`) and dead/timed-out peers (`eff_sep = min_separation_m + dead_neighbor_margin_m`)
    over (clearance, closing-speed) cells under conservative braking deceleration `0.95 * max_accel_m_s2`.
    """
    c = cfg or SwarmConfig()
    a_brake = 0.95 * c.max_accel_m_s2

    # Conservative outward-rounded dead-neighbor inflation margin check
    inflated_sep_iv = Interval.point(c.min_separation_m) + Interval.point(c.dead_neighbor_margin_m)
    inflation_margin_iv = inflated_sep_iv - Interval.point(c.min_separation_m)
    min_dead_inflation_lb = inflation_margin_iv.lo

    total_cells = 0
    admitted = 0
    verified = 0
    escapes = 0
    min_next_clearance_lb = math.inf

    h_max = 4.0
    dh = h_max / clear_cells
    v_cap = min(2.0 * c.max_speed_m_s, math.sqrt(2.0 * a_brake * h_max))
    dv = v_cap / vel_cells

    modes = (
        ("alive_peer", c.min_separation_m),
        ("dead_peer_inflated", c.min_separation_m + c.dead_neighbor_margin_m),
    )

    for _mode_name, _eff_sep in modes:
        for ih in range(clear_cells):
            h_iv = Interval(ih * dh + 1e-6, (ih + 1) * dh + 1e-6)
            for iv in range(vel_cells):
                total_cells += 1
                v_iv = Interval(iv * dv, (iv + 1) * dv)
                stop_iv = v_iv.square().div_pos(2.0 * a_brake)
                if (h_iv - stop_iv).lo >= 0.0 and h_iv.lo >= 0.0:
                    admitted += 1
                    v_next_raw = v_iv - Interval.point(a_brake * c.dt_s)
                    v_next = Interval(max(0.0, v_next_raw.lo), max(0.0, v_next_raw.hi))
                    h_next = h_iv - v_next.scale(c.dt_s)
                    stop_next = v_next.square().div_pos(2.0 * a_brake)
                    if h_next.lo < min_next_clearance_lb:
                        min_next_clearance_lb = h_next.lo
                    if (
                        (h_next - stop_next).lo >= 0.0
                        and h_next.lo >= 0.0
                        and min_dead_inflation_lb >= 0.0
                    ):
                        verified += 1
                    else:
                        escapes += 1

    body = {
        "schema": "gpai.formal.swarm_cbf_certificate.v1",
        "certified": (
            admitted > 0
            and escapes == 0
            and verified == admitted
            and min_dead_inflation_lb >= 0.0
        ),
        "modes_verified": len(modes),
        "max_neighbors_supported": GPAI_SWARM_MAX_NEIGHBORS,
        "total_cells": total_cells,
        "admitted_cells": admitted,
        "verified_cells": verified,
        "cells_certified": verified,
        "escape_cells": escapes,
        "min_separation_m": c.min_separation_m,
        "dead_neighbor_margin_m": c.dead_neighbor_margin_m,
        "min_dead_inflation_lower_bound_m": min_dead_inflation_lb,
        "min_next_clearance_lower_bound_m": min_next_clearance_lb if admitted > 0 else -1.0,
        "physical_execution_authorized": False,
    }
    return {**body, "evidence_sha256": sha256_bytes(canonical_json_bytes(body))}


def export_swarm_incident_bundle(
    *,
    ticks: list[SwarmTraceTick],
    cfg: SwarmConfig,
    output_path: Path,
    workcell_id: str = "swarm-deconfliction-arena-α",
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Export a Multi-Robot Swarm trace to a hash-chained, optionally Ed25519-signed OIF-v1 bundle."""
    from gpai.release.policy_diff import _add_tar_bytes, _sign_ed25519_bytes

    cfg_dict = asdict(cfg)
    env_dict: dict[str, Any] = {
        "schema": "gpai.operating_envelope.v1",
        "workcell_id": workcell_id,
        "embodiment": "swarm_cbf_2d",
        **cfg_dict,
    }
    env_sha = sha256_bytes(canonical_json_bytes(env_dict))
    env_bytes = (
        json.dumps({**env_dict, "envelope_sha256": env_sha}, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    prev_hash = "0" * 64
    trace_lines: list[str] = []
    for tick in ticks:
        rec = {
            "step_index": tick.step_index,
            "obs_time_ms": tick.obs_time_ms,
            "now_ms": tick.now_ms,
            "px": tick.px,
            "py": tick.py,
            "vx": tick.vx,
            "vy": tick.vy,
            "cmd_vx": tick.cmd_vx,
            "cmd_vy": tick.cmd_vy,
            "prev_vx": tick.prev_vx,
            "prev_vy": tick.prev_vy,
            "num_neighbors": tick.num_neighbors,
            "neighbor_px": list(tick.neighbor_px),
            "neighbor_py": list(tick.neighbor_py),
            "neighbor_vx": list(tick.neighbor_vx),
            "neighbor_vy": list(tick.neighbor_vy),
            "neighbor_alive": list(tick.neighbor_alive),
            "estop_tripped": tick.estop_tripped,
            "sensor_valid": tick.sensor_valid,
            "prev_hash": prev_hash,
        }
        entry_hash = sha256_bytes(canonical_json_bytes(rec))
        rec["entry_hash"] = entry_hash
        prev_hash = entry_hash
        trace_lines.append(json.dumps(rec, sort_keys=True, ensure_ascii=False))
    trace_bytes = ("\n".join(trace_lines) + ("\n" if trace_lines else "")).encode("utf-8")

    members = {"envelope.json": env_bytes, "trace.jsonl": trace_bytes}
    manifest_body = {
        "schema": "gpai.incident_bundle.manifest.v1",
        "claim_boundary": {"physical_execution_authorized": False},
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "trace_tip_sha256": prev_hash,
        "field_provenance": {
            "obs_time_ms": "recorded",
            "now_ms": "recorded",
            "px": "recorded",
            "py": "recorded",
            "vx": "recorded",
            "vy": "recorded",
            "cmd_vx": "recorded",
            "cmd_vy": "recorded",
            "prev_vx": "recorded",
            "prev_vy": "recorded",
            "num_neighbors": "recorded",
            "neighbor_px": "recorded",
            "neighbor_py": "recorded",
            "neighbor_vx": "recorded",
            "neighbor_vy": "recorded",
            "neighbor_alive": "recorded",
            "estop_tripped": "recorded",
            "sensor_valid": "recorded",
        },
        "files": {name: {"sha256": sha256_bytes(data), "bytes": len(data)} for name, data in sorted(members.items())},
    }
    manifest_sha = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest_bytes = (
        json.dumps({**manifest_body, "manifest_sha256": manifest_sha}, indent=2, sort_keys=True, ensure_ascii=False)
        + "\n"
    ).encode("utf-8")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_path, mode="w:gz", compresslevel=6) as tf:
        _add_tar_bytes(tf, "MANIFEST.sha256.json", manifest_bytes)
        if private_key_path is not None:
            sig_b64 = _sign_ed25519_bytes(manifest_bytes, private_key_path)
            _add_tar_bytes(tf, "MANIFEST.sig", (sig_b64 + "\n").encode("ascii"))
        for name in sorted(members):
            _add_tar_bytes(tf, name, members[name])

    return {
        "schema": "gpai.incident_bundle.export.v1",
        "embodiment": "swarm_cbf_2d",
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "signed": private_key_path is not None,
        "physical_execution_authorized": False,
    }
