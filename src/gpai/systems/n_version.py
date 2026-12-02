"""N-Version Diverse Redundancy Voter (Python + C99 + Rust) & Differential Fuzzer (ADR-008).

Loads the zero-crate Rust `cdylib` (`libgpai_rt_rust.so`) alongside the C99
shared library (`libgpai_rt.so`) and pure-Python reference (`py_filter_step`).
`NVersionSafetyVoter` fails closed to `fallback_action` if ANY two redundant
implementations ever disagree.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from pathlib import Path
import random
import struct

from gpai.systems.native_rt import (
    GPAI_RT_FALLBACK_ESTOP,
    NativeRTBridge,
    RTBenchReport,
    RTConfig,
    RTStepInput,
    RTStepOutput,
    _CBenchOut,
    _CConfig,
    _CStepIn,
    _CStepOut,
    py_filter_step,
)


def _f64_bits(x: float) -> bytes:
    return struct.pack("!d", float(x))


def _outputs_bit_exact(a: RTStepOutput, b: RTStepOutput) -> bool:
    """Bit-exact IEEE-754 comparison (distinguishes +0.0 vs -0.0 and NaN payloads)."""
    return (
        a.status_code == b.status_code
        and a.intervened == b.intervened
        and _f64_bits(a.safe_action) == _f64_bits(b.safe_action)
        and _f64_bits(a.predicted_next_pos) == _f64_bits(b.predicted_next_pos)
        and _f64_bits(a.predicted_next_vel) == _f64_bits(b.predicted_next_vel)
    )


def default_rust_lib_path() -> Path:
    return Path(__file__).resolve().parents[3] / "native" / "gpai_rt_rust" / "libgpai_rt_rust.so"


class RustRTBridge:
    """ctypes loader for native/gpai_rt_rust/libgpai_rt_rust.so with Python fallback."""

    def __init__(self, *, lib_path: Path | None = None, force_python: bool = False) -> None:
        self._lib = None
        self._abi_verified = False
        self.lib_path = lib_path or default_rust_lib_path()
        if not force_python and self.lib_path.is_file():
            lib = ctypes.CDLL(str(self.lib_path))
            lib.gpai_rt_rust_filter_step.argtypes = [
                ctypes.POINTER(_CConfig),
                ctypes.POINTER(_CStepIn),
                ctypes.POINTER(_CStepOut),
            ]
            lib.gpai_rt_rust_filter_step.restype = ctypes.c_int32
            lib.gpai_rt_rust_benchmark_ticks.argtypes = [
                ctypes.POINTER(_CConfig),
                ctypes.c_int32,
                ctypes.POINTER(_CBenchOut),
            ]
            lib.gpai_rt_rust_benchmark_ticks.restype = ctypes.c_int32
            if not hasattr(lib, "gpai_rt_rust_abi_sizes"):
                raise RuntimeError("Rust native library missing mandatory gpai_rt_rust_abi_sizes ABI handshake symbol")
            lib.gpai_rt_rust_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_rust_abi_sizes.restype = None
            sizes = (ctypes.c_int32 * 4)()
            lib.gpai_rt_rust_abi_sizes(sizes)
            expected = (
                ctypes.sizeof(_CConfig),
                ctypes.sizeof(_CStepIn),
                ctypes.sizeof(_CStepOut),
                ctypes.sizeof(_CBenchOut),
            )
            if tuple(int(s) for s in sizes) != expected:
                raise RuntimeError(f"Rust ABI struct size mismatch: got {tuple(sizes)}, expected {expected}")
            self._abi_verified = True
            self._lib = lib

    @property
    def native_loaded(self) -> bool:
        return self._lib is not None

    @property
    def abi_verified(self) -> bool:
        return self._abi_verified

    def filter_step(self, cfg: RTConfig, inp: RTStepInput) -> RTStepOutput:
        if self._lib is None:
            return py_filter_step(cfg, inp)
        c_cfg = NativeRTBridge._to_c_cfg(cfg)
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
        rc = self._lib.gpai_rt_rust_filter_step(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"gpai_rt_rust_filter_step failed with rc={rc}")
        return RTStepOutput(
            safe_action=float(c_out.safe_action),
            predicted_next_pos=float(c_out.predicted_next_pos),
            predicted_next_vel=float(c_out.predicted_next_vel),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def benchmark(self, cfg: RTConfig, *, ticks: int = 100_000, slo_p99_us: float = 100.0) -> RTBenchReport:
        if self._lib is None:
            return NativeRTBridge(force_python=True).benchmark(cfg, ticks=ticks, slo_p99_us=slo_p99_us)
        c_cfg = NativeRTBridge._to_c_cfg(cfg)
        c_out = _CBenchOut()
        rc = self._lib.gpai_rt_rust_benchmark_ticks(ctypes.byref(c_cfg), int(ticks), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"gpai_rt_rust_benchmark_ticks failed with rc={rc}")
        return RTBenchReport(
            backend="rust-native",
            ticks=int(c_out.ticks),
            p50_us=round(float(c_out.p50_us), 3),
            p95_us=round(float(c_out.p95_us), 3),
            p99_us=round(float(c_out.p99_us), 3),
            max_us=round(float(c_out.max_us), 3),
            fail_closed_count=int(c_out.fail_closed_count),
            slo_passed=float(c_out.p99_us) < slo_p99_us,
        )


@dataclass(frozen=True)
class VoterDecision:
    output: RTStepOutput
    unanimous: bool
    backends_used: tuple[str, ...]
    native_diversity_verified: bool = False


class NVersionSafetyVoter:
    """Executes Python, C99, and Rust safety kernels and fails closed on any disagreement."""

    def __init__(
        self,
        *,
        c99_bridge: NativeRTBridge | None = None,
        rust_bridge: RustRTBridge | None = None,
    ) -> None:
        self.c99 = c99_bridge or NativeRTBridge()
        self.rust = rust_bridge or RustRTBridge()
        self.disagreements = 0

    @property
    def native_diversity_active(self) -> bool:
        return self.c99.native_loaded and self.rust.native_loaded

    def vote(self, cfg: RTConfig, inp: RTStepInput) -> VoterDecision:
        r_py = py_filter_step(cfg, inp)
        r_c = self.c99.filter_step(cfg, inp)
        r_rs = self.rust.filter_step(cfg, inp)
        backends = (
            "python",
            "c99-native" if self.c99.native_loaded else "c99-fallback",
            "rust-native" if self.rust.native_loaded else "rust-fallback",
        )
        diverse = self.native_diversity_active
        if _outputs_bit_exact(r_py, r_c) and _outputs_bit_exact(r_py, r_rs):
            return VoterDecision(output=r_py, unanimous=True, backends_used=backends, native_diversity_verified=diverse)
        self.disagreements += 1
        return VoterDecision(
            output=RTStepOutput(
                safe_action=cfg.fallback_action,
                predicted_next_pos=0.0,
                predicted_next_vel=0.0,
                status_code=GPAI_RT_FALLBACK_ESTOP,
                intervened=True,
            ),
            unanimous=False,
            backends_used=backends,
            native_diversity_verified=diverse,
        )


@dataclass(frozen=True)
class DifferentialFuzzReport:
    iterations: int
    c99_native_loaded: bool
    rust_native_loaded: bool
    disagreements: int
    bit_exact_3way_parity: bool
    c99_p99_us: float
    rust_p99_us: float
    passed: bool
    status: str = "passed"


def run_three_way_differential_fuzz(
    *,
    iterations: int = 100_000,
    seed: int = 2026,
    bench_ticks: int = 100_000,
    require_native: bool = True,
) -> DifferentialFuzzReport:
    """Run 3-way differential fuzzing across Python, C99, and Rust safety kernels."""
    c99 = NativeRTBridge()
    rust = RustRTBridge()
    voter = NVersionSafetyVoter(c99_bridge=c99, rust_bridge=rust)
    cfg = RTConfig()
    rng = random.Random(seed)

    # Always include adversarial NaN / Inf / stale / future / E-Stop cases first
    adversarial = [
        RTStepInput(0.0, 0.0, 0.5, 0.0, 1000.0, 1010.0, True),
        RTStepInput(float("nan"), 0.0, 0.5, 0.0, 1000.0, 1010.0, False),
        RTStepInput(0.0, 0.0, float("inf"), 0.0, 1000.0, 1010.0, False),
        RTStepInput(0.0, 0.0, float("-inf"), 0.0, 1000.0, 1010.0, False),
        RTStepInput(0.0, 0.0, 0.5, 0.0, 1000.0, 1500.0, False),
        RTStepInput(0.0, 0.0, 0.5, 0.0, 1010.0, 1000.0, False),
        RTStepInput(1.48, 1.9, 0.3, 0.1, 1000.0, 1010.0, False),
        RTStepInput(-1.48, -1.9, -0.3, -0.1, 1000.0, 1010.0, False),
    ]
    for case in adversarial:
        voter.vote(cfg, case)

    rem = max(0, iterations - len(adversarial))
    for _ in range(rem):
        prev_u = rng.uniform(-1.8, 1.8)
        inp = RTStepInput(
            position=rng.uniform(-1.6, 1.6),
            velocity=rng.uniform(-2.2, 2.2),
            proposed_action=prev_u + rng.uniform(-1.2, 1.2),
            prev_action=prev_u,
            obs_time_ms=1000.0,
            now_ms=1000.0 + rng.uniform(-5.0, 130.0),
            estop_tripped=rng.random() < 0.03,
        )
        voter.vote(cfg, inp)

    c_bench = c99.benchmark(cfg, ticks=bench_ticks, slo_p99_us=100.0)
    r_bench = rust.benchmark(cfg, ticks=bench_ticks, slo_p99_us=100.0)

    native_ok = (c99.native_loaded and rust.native_loaded) or (not require_native)
    passed = (
        native_ok
        and voter.disagreements == 0
        and c_bench.slo_passed
        and r_bench.slo_passed
    )
    status = "passed" if passed else ("native_unavailable" if not native_ok else "failed")
    return DifferentialFuzzReport(
        iterations=iterations,
        c99_native_loaded=c99.native_loaded,
        rust_native_loaded=rust.native_loaded,
        disagreements=voter.disagreements,
        bit_exact_3way_parity=(voter.disagreements == 0 and c99.native_loaded and rust.native_loaded),
        c99_p99_us=c_bench.p99_us,
        rust_p99_us=r_bench.p99_us,
        passed=passed,
        status=status,
    )
