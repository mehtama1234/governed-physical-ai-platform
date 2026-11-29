"""Tests for N-Version Diverse Redundancy (Python == C99 == Rust) (ADR-008)."""

from __future__ import annotations

import unittest

from gpai.systems.n_version import (
    NVersionSafetyVoter,
    RustRTBridge,
    run_three_way_differential_fuzz,
)
from gpai.systems.native_rt import NativeRTBridge, RTConfig, RTStepInput


class TestNVersionRedundancy(unittest.TestCase):
    def test_rust_and_c99_native_kernels_loaded_and_unanimous(self) -> None:
        c99 = NativeRTBridge()
        rust = RustRTBridge()
        self.assertTrue(c99.native_loaded, "Expected C99 libgpai_rt.so compiled")
        self.assertTrue(rust.native_loaded, "Expected Rust libgpai_rt_rust.so compiled")

        voter = NVersionSafetyVoter(c99_bridge=c99, rust_bridge=rust)
        dec = voter.vote(RTConfig(), RTStepInput(-0.4, 0.2, 0.5, 0.2, 1000.0, 1010.0, False))
        self.assertTrue(dec.unanimous)
        self.assertEqual(dec.backends_used, ("python", "c99-native", "rust-native"))

    def test_three_way_differential_fuzz_10k_bit_exact_and_sub_100us_p99(self) -> None:
        rep = run_three_way_differential_fuzz(iterations=10_000, seed=42, bench_ticks=100_000)
        self.assertTrue(rep.passed, f"3-way differential fuzz failed: {rep}")
        self.assertTrue(rep.c99_native_loaded)
        self.assertTrue(rep.rust_native_loaded)
        self.assertEqual(rep.disagreements, 0)
        self.assertTrue(rep.bit_exact_3way_parity)
        self.assertLess(rep.c99_p99_us, 100.0)
        self.assertLess(rep.rust_p99_us, 100.0)


if __name__ == "__main__":
    unittest.main()
