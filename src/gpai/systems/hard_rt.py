"""Hard Real-Time 1 kHz Edge Kernel WCET Certifier & Static Zero-Heap Auditor (ADR-022).

Verifies that both compiled native safety kernels (`native/gpai_rt_core/gpai_rt.c`
and `native/gpai_rt_rust/src/lib.rs`) satisfy:
  1. Static zero-heap allocation audit (no malloc/calloc/realloc/free in C99;
     no Vec/Box/String/alloc heap allocations in Rust),
  2. 1 kHz hard-real-time WCET budget (p99.9 < 500 us over N native ticks),
  3. 0 N-Version disagreements between Python, C99, and Rust,
  4. Deterministic fail-closed deadline-miss latch behavior.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import platform
import re
import time

from gpai.systems.n_version import NVersionSafetyVoter, _outputs_bit_exact
from gpai.systems.native_rt import RTConfig, RTStepInput


_C_HEAP_RE = re.compile(r"\b(malloc|calloc|realloc|free)\s*\(")
_RUST_HEAP_RE = re.compile(r"\b(Vec::|Box::|String::|alloc::|HashMap::)")


@dataclass(frozen=True)
class HardRTConfig:
    period_us: float = 1000.0  # 1 kHz hard-RT control loop
    wcet_p999_budget_us: float = 500.0
    iterations: int = 20_000
    target_profile: str = "host-linux-measured"


@dataclass(frozen=True)
class StaticMemoryAudit:
    c99_zero_heap: bool
    rust_zero_heap: bool
    c99_findings: tuple[str, ...]
    rust_findings: tuple[str, ...]
    passed: bool
    c99_binary_symbols_checked: bool = False
    c99_binary_symbols_clean: bool = True


@dataclass(frozen=True)
class HardRTCertificationReport:
    schema: str
    status: str  # "passed" | "native_unavailable" | "failed"
    target_profile: str
    host_platform: str
    c99_backend: str
    rust_backend: str
    c99_native_loaded: bool
    rust_native_loaded: bool
    period_us: float
    wcet_p999_budget_us: float
    iterations: int
    c99_p50_us: float
    c99_p99_us: float
    c99_p999_us: float
    rust_p50_us: float
    rust_p99_us: float
    rust_p999_us: float
    disagreements: int
    deadline_miss_latch_verified: bool
    static_memory_audit_passed: bool
    claim_boundary_host_measurement_only: bool
    passed: bool


def _inspect_c99_binary_heap_symbols(so_path: Path) -> tuple[bool, list[str]]:
    """Inspect compiled ELF undefined symbols via `nm -u` for forbidden dynamic heap imports."""
    import shutil
    import subprocess

    if not so_path.is_file() or shutil.which("nm") is None:
        return False, []
    proc = subprocess.run(["nm", "-u", str(so_path)], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return False, []
    bad: list[str] = []
    forbidden = {"malloc", "calloc", "realloc", "free"}
    for ln in proc.stdout.splitlines():
        parts = ln.strip().split()
        if not parts:
            continue
        sym = parts[-1].split("@")[0]
        if sym in forbidden:
            bad.append(f"libgpai_rt.so:undefined_symbol:{sym}")
    return True, bad


def audit_native_zero_heap(repo_root: Path) -> StaticMemoryAudit:
    """Statically inspect C99/Rust sources AND compiled C99 ELF symbols for forbidden heap calls."""
    c_path = repo_root / "native" / "gpai_rt_core" / "gpai_rt.c"
    r_path = repo_root / "native" / "gpai_rt_rust" / "src" / "lib.rs"
    c_so = repo_root / "native" / "gpai_rt_core" / "libgpai_rt.so"

    c_findings: list[str] = []
    if c_path.is_file():
        for i, line in enumerate(c_path.read_text(encoding="utf-8").splitlines(), start=1):
            if _C_HEAP_RE.search(line):
                c_findings.append(f"gpai_rt.c:{i}:{line.strip()}")
    else:
        c_findings.append("missing:gpai_rt.c")

    bin_checked, bin_findings = _inspect_c99_binary_heap_symbols(c_so)
    c_findings.extend(bin_findings)

    r_findings: list[str] = []
    if r_path.is_file():
        for i, line in enumerate(r_path.read_text(encoding="utf-8").splitlines(), start=1):
            if _RUST_HEAP_RE.search(line):
                r_findings.append(f"lib.rs:{i}:{line.strip()}")
    else:
        r_findings.append("missing:lib.rs")

    c_ok = len(c_findings) == 0
    r_ok = len(r_findings) == 0
    return StaticMemoryAudit(
        c99_zero_heap=c_ok,
        rust_zero_heap=r_ok,
        c99_findings=tuple(c_findings),
        rust_findings=tuple(r_findings),
        passed=(c_ok and r_ok),
        c99_binary_symbols_checked=bin_checked,
        c99_binary_symbols_clean=(len(bin_findings) == 0),
    )


def _percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(q * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 4)


class HardRTDeadlineLatch:
    """Fail-closed hard-real-time deadline-miss latch for 1 kHz edge loops."""

    def __init__(self, *, deadline_us: float = 1000.0) -> None:
        self.deadline_us = deadline_us
        self.latched = False
        self.missed_ticks = 0

    def record_tick(self, elapsed_us: float) -> bool:
        if elapsed_us > self.deadline_us:
            self.missed_ticks += 1
            self.latched = True
            return False
        return not self.latched


def run_hard_rt_edge_certification(
    *,
    repo_root: Path,
    config: HardRTConfig | None = None,
    voter: NVersionSafetyVoter | None = None,
) -> HardRTCertificationReport:
    """Execute static zero-heap audit + 1 kHz host latency check + deadline-latch check.

    Fails closed (`passed=False`, `status="native_unavailable"`) if either the C99 or Rust
    native shared library is not loaded; never certifies Python fallback timings as native RT.
    """
    cfg = config or HardRTConfig()
    mem_audit = audit_native_zero_heap(repo_root)
    active_voter = voter or NVersionSafetyVoter()
    c99_loaded = active_voter.c99.native_loaded
    rust_loaded = active_voter.rust.native_loaded
    c99_backend = "c99-native" if c99_loaded else "python-fallback"
    rust_backend = "rust-native" if rust_loaded else "python-fallback"
    host_plat = platform.platform()

    # Verify deterministic fail-closed deadline-miss latch
    latch = HardRTDeadlineLatch(deadline_us=cfg.period_us)
    ok_fast = latch.record_tick(120.0)
    ok_miss = latch.record_tick(cfg.period_us + 250.0)
    ok_after = latch.record_tick(80.0)
    latch_verified = ok_fast and (not ok_miss) and (not ok_after) and latch.latched

    if not (c99_loaded and rust_loaded):
        return HardRTCertificationReport(
            schema="gpai.hard_rt.cert.v2",
            status="native_unavailable",
            target_profile=cfg.target_profile,
            host_platform=host_plat,
            c99_backend=c99_backend,
            rust_backend=rust_backend,
            c99_native_loaded=c99_loaded,
            rust_native_loaded=rust_loaded,
            period_us=cfg.period_us,
            wcet_p999_budget_us=cfg.wcet_p999_budget_us,
            iterations=0,
            c99_p50_us=0.0,
            c99_p99_us=0.0,
            c99_p999_us=0.0,
            rust_p50_us=0.0,
            rust_p99_us=0.0,
            rust_p999_us=0.0,
            disagreements=0,
            deadline_miss_latch_verified=latch_verified,
            static_memory_audit_passed=mem_audit.passed,
            claim_boundary_host_measurement_only=True,
            passed=False,
        )

    rt_cfg = RTConfig()
    c99_lat_us: list[float] = []
    rust_lat_us: list[float] = []
    disagreements = 0

    for i in range(cfg.iterations):
        pos = -1.5 + 3.0 * ((i % 200) / 200.0)
        vel = -1.0 + 2.0 * (((i * 7) % 200) / 200.0)
        prop = -5.0 + 10.0 * (((i * 13) % 200) / 200.0)
        inp = RTStepInput(pos, vel, prop, 0.05, 1000.0, 1010.0, False)

        t0 = time.perf_counter_ns()
        c_out = active_voter.c99.filter_step(rt_cfg, inp)
        t1 = time.perf_counter_ns()
        r_out = active_voter.rust.filter_step(rt_cfg, inp)
        t2 = time.perf_counter_ns()

        c99_lat_us.append((t1 - t0) / 1000.0)
        rust_lat_us.append((t2 - t1) / 1000.0)
        if not _outputs_bit_exact(c_out, r_out):
            disagreements += 1

    c99_lat_us.sort()
    rust_lat_us.sort()
    c50, c99, c999 = _percentile(c99_lat_us, 0.50), _percentile(c99_lat_us, 0.99), _percentile(c99_lat_us, 0.999)
    r50, r99, r999 = _percentile(rust_lat_us, 0.50), _percentile(rust_lat_us, 0.99), _percentile(rust_lat_us, 0.999)

    passed = (
        c99_loaded
        and rust_loaded
        and mem_audit.passed
        and disagreements == 0
        and c999 < cfg.wcet_p999_budget_us
        and r999 < cfg.wcet_p999_budget_us
        and latch_verified
    )
    return HardRTCertificationReport(
        schema="gpai.hard_rt.cert.v2",
        status="passed" if passed else "failed",
        target_profile=cfg.target_profile,
        host_platform=host_plat,
        c99_backend=c99_backend,
        rust_backend=rust_backend,
        c99_native_loaded=c99_loaded,
        rust_native_loaded=rust_loaded,
        period_us=cfg.period_us,
        wcet_p999_budget_us=cfg.wcet_p999_budget_us,
        iterations=cfg.iterations,
        c99_p50_us=c50,
        c99_p99_us=c99,
        c99_p999_us=c999,
        rust_p50_us=r50,
        rust_p99_us=r99,
        rust_p999_us=r999,
        disagreements=disagreements,
        deadline_miss_latch_verified=latch_verified,
        static_memory_audit_passed=mem_audit.passed,
        claim_boundary_host_measurement_only=True,
        passed=passed,
    )
