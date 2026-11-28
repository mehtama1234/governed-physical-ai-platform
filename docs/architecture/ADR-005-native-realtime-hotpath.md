# ADR-005: Native Real-Time C99 Hot-Path Core & Parity Fallback

- **Status:** Accepted
- **Date:** 2026-11-28
- **Scope:** `native/gpai_rt_core/`, `src/gpai/systems/native_rt.py`, `src/gpai/benchmarks/suite.py` (Mission F)

## Context
Python's interpreter overhead and GC pauses make sub-millisecond deterministic p99 tail latency difficult at 250–1,000 Hz industrial control rates. Yet the platform must remain 100% portable and runnable with zero external dependencies on any Python 3.11+ host.

## Decision
Implement the deterministic hot-path safety kernel in **zero-allocation standard C99** (`native/gpai_rt_core/gpai_rt.h`, `gpai_rt.c`):
1. Compiled with `gcc -O3 -std=c99 -Wall -Wextra -Werror -shared -fPIC` into `libgpai_rt.so`.
2. Provides `gpai_rt_filter_step` (invariant-set projection + NaN/Inf/stale/E-Stop/rate-limit fail-closed check), `gpai_rt_ring_push` (fixed-capacity zero-alloc ring buffer), and `gpai_rt_benchmark_ticks` (`CLOCK_MONOTONIC` 100k-tick latency profiler).
3. Accessed from Python via stdlib `ctypes` in `NativeRTBridge` with an automatic, **bit-exact pure-Python fallback** if the shared library is not built.

## Consequences
- Delivers `< 0.1 ms` (`100 µs`) p99 control-tick overhead over 100,000 ticks with zero heap allocations on the hot path.
- Preserves zero-dependency portability everywhere Python runs.
