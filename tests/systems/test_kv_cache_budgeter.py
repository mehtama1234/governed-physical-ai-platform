"""Unit tests for Stream 44 (sys-kv-cache-budgeter)."""

from __future__ import annotations

import math
import unittest

from gpai.systems.streams.kv_cache_budgeter import (
    BYTES_PER_GB,
    BYTES_PER_GIB,
    InferenceBudgetRequest,
    KVBudgetVerdict,
    ModelKVConfig,
    bytes_to_gb,
    bytes_to_gib,
    compute_kv_cache_bytes,
    evaluate_kv_budget,
)


class TestKVCacheByteMathAndRadixReporting(unittest.TestCase):
    """Verify exact GQA/MHA/MQA KV-cache byte math in both GiB (1024**3) and GB (1e9)."""

    def test_exact_gqa_kv_bytes_gib_and_gb(self) -> None:
        # Llama-3-8B / VLA-7B GQA geometry: 32 layers, 8 KV heads, 128 head_dim, BF16 (2 B)
        # Per-token per-seq = 2 * 32 * 8 * 128 * 2 = 131,072 bytes (128 KiB)
        # Total tokens = 4096 + 4096 = 8192 -> 131,072 * 8192 = 1,073,741,824 B = exact 1.0 GiB
        cfg = ModelKVConfig(
            name="vla_7b_gqa",
            num_layers=32,
            num_kv_heads=8,
            head_dim=128,
            dtype_bytes=2,
            num_query_heads=32,
        )
        req = InferenceBudgetRequest(
            batch_size=1,
            prompt_tokens=4096,
            max_new_tokens=4096,
            vram_kv_ceiling_bytes=2 * BYTES_PER_GIB,
            deadline_ms=100_000.0,
            ttft_ms=50.0,
            ms_per_token=10.0,
        )

        verdict = evaluate_kv_budget(cfg, req)
        self.assertIsInstance(verdict, KVBudgetVerdict)
        self.assertEqual(verdict.attention_layout, "gqa")
        self.assertEqual(verdict.kv_bytes_per_token_per_seq, 131_072)
        self.assertEqual(verdict.prompt_kv_bytes, 536_870_912)
        self.assertEqual(verdict.requested_kv_bytes, BYTES_PER_GIB)
        self.assertAlmostEqual(verdict.requested_kv_gib, 1.0, places=12)
        self.assertAlmostEqual(verdict.requested_kv_gb, 1.073741824, places=12)
        self.assertAlmostEqual(verdict.vram_kv_ceiling_gib, 2.0, places=12)
        self.assertAlmostEqual(verdict.vram_kv_ceiling_gb, 2.147483648, places=12)
        self.assertTrue(verdict.allowed)
        self.assertEqual(verdict.action, "allow")
        self.assertEqual(verdict.violations, ())

    def test_exact_mha_vs_gqa_and_batch_scaling(self) -> None:
        # MHA (32 KV heads) must be exactly 4x the KV-cache footprint of 8-head GQA.
        mha = ModelKVConfig(
            name="vla_7b_mha",
            num_layers=32,
            num_kv_heads=32,
            head_dim=128,
            dtype_bytes=2,
            num_query_heads=32,
        )
        gqa = ModelKVConfig(
            name="vla_7b_gqa",
            num_layers=32,
            num_kv_heads=8,
            head_dim=128,
            dtype_bytes=2,
            num_query_heads=32,
        )
        mqa = ModelKVConfig(
            name="vla_7b_mqa",
            num_layers=32,
            num_kv_heads=1,
            head_dim=128,
            dtype_bytes=2,
            num_query_heads=32,
        )

        self.assertEqual(mha.attention_layout, "mha")
        self.assertEqual(gqa.attention_layout, "gqa")
        self.assertEqual(mqa.attention_layout, "mqa")

        batch_size = 4
        total_tokens = 1024
        mha_bytes = compute_kv_cache_bytes(mha, batch_size=batch_size, total_tokens=total_tokens)
        gqa_bytes = compute_kv_cache_bytes(gqa, batch_size=batch_size, total_tokens=total_tokens)
        mqa_bytes = compute_kv_cache_bytes(mqa, batch_size=batch_size, total_tokens=total_tokens)

        # 2 * 32 * 32 * 128 * 2 * 4 * 1024 = 2,147,483,648 B = 2.0 GiB
        self.assertEqual(mha_bytes, 2 * BYTES_PER_GIB)
        self.assertEqual(mha_bytes, 4 * gqa_bytes)
        self.assertEqual(gqa_bytes, 8 * mqa_bytes)
        self.assertAlmostEqual(bytes_to_gib(mha_bytes), 2.0, places=12)
        self.assertAlmostEqual(bytes_to_gb(mha_bytes), 2.147483648, places=12)

    def test_mixed_radix_trap_1gb_ceiling_rejects_1gib_kv_cache(self) -> None:
        # 1.0 GiB (1,073,741,824 B) exceeds a decimal 1.0 GB (1,000,000,000 B) ceiling.
        cfg = ModelKVConfig(
            name="vla_7b_gqa",
            num_layers=32,
            num_kv_heads=8,
            head_dim=128,
            dtype_bytes=2,
        )
        req = InferenceBudgetRequest(
            batch_size=1,
            prompt_tokens=4096,
            max_new_tokens=4096,
            vram_kv_ceiling_bytes=BYTES_PER_GB,  # 1.0 GB decimal (< 1.0 GiB)
            deadline_ms=100_000.0,
            ttft_ms=10.0,
            ms_per_token=1.0,
        )

        verdict = evaluate_kv_budget(cfg, req)
        self.assertFalse(verdict.allowed)
        self.assertFalse(verdict.fits_vram)
        self.assertTrue(verdict.fits_deadline)
        self.assertEqual(verdict.action, "truncate")
        # Remaining VRAM after 4096 prompt tokens (536,870,912 B) = 463,129,088 B
        # 463,129,088 // 131,072 = 3533 safe new tokens
        self.assertEqual(verdict.max_new_tokens_by_vram, 3533)
        self.assertEqual(verdict.max_safe_new_tokens, 3533)
        self.assertLessEqual(verdict.safe_kv_bytes, req.vram_kv_ceiling_bytes)
        self.assertGreater(
            verdict.safe_kv_bytes + verdict.kv_bytes_per_decode_step,
            req.vram_kv_ceiling_bytes,
        )


class TestHardTokenCapAndDeadlineProtection(unittest.TestCase):
    """Verify hard token cap prevents control-loop deadline starvation."""

    def setUp(self) -> None:
        self.cfg = ModelKVConfig(
            name="reasoning_vla_3b",
            num_layers=24,
            num_kv_heads=8,
            head_dim=128,
            dtype_bytes=2,
            num_query_heads=24,
        )

    def test_control_loop_deadline_caps_max_safe_new_tokens(self) -> None:
        # 10 Hz high-level VLA loop -> 100.0 ms deadline; TTFT = 28.0 ms; decode = 4.0 ms/tok
        # Safe new tokens = floor((100.0 - 28.0) / 4.0) = 18 tokens.
        # Requesting 64 tokens would take 28 + 256 = 284 ms -> starves control loop!
        req = InferenceBudgetRequest(
            batch_size=1,
            prompt_tokens=512,
            max_new_tokens=64,
            vram_kv_ceiling_bytes=4 * BYTES_PER_GIB,
            deadline_ms=100.0,
            ttft_ms=28.0,
            ms_per_token=4.0,
        )

        verdict = evaluate_kv_budget(self.cfg, req)
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.action, "truncate")
        self.assertTrue(verdict.fits_vram)
        self.assertFalse(verdict.fits_deadline)
        self.assertEqual(verdict.max_new_tokens_by_deadline, 18)
        self.assertEqual(verdict.max_safe_new_tokens, 18)
        self.assertAlmostEqual(verdict.requested_latency_ms, 284.0, places=9)
        self.assertAlmostEqual(verdict.safe_latency_ms, 100.0, places=9)
        self.assertLessEqual(verdict.safe_latency_ms, req.deadline_ms)
        self.assertAlmostEqual(verdict.latency_margin_ms, -184.0, places=9)
        self.assertTrue(
            any("control_loop_deadline_starvation" in v for v in verdict.violations)
        )

        # Re-evaluating with the capped token count must pass cleanly.
        capped_req = InferenceBudgetRequest(
            batch_size=req.batch_size,
            prompt_tokens=req.prompt_tokens,
            max_new_tokens=verdict.max_safe_new_tokens,
            vram_kv_ceiling_bytes=req.vram_kv_ceiling_bytes,
            deadline_ms=req.deadline_ms,
            ttft_ms=req.ttft_ms,
            ms_per_token=req.ms_per_token,
        )
        capped_verdict = evaluate_kv_budget(self.cfg, capped_req)
        self.assertTrue(capped_verdict.allowed)
        self.assertEqual(capped_verdict.action, "allow")
        self.assertEqual(capped_verdict.violations, ())

    def test_exact_boundary_request_is_allowed(self) -> None:
        # Exact fit in both VRAM and deadline.
        bytes_per_step = self.cfg.bytes_per_token_per_seq * 2
        exact_vram = bytes_per_step * (256 + 10)
        req = InferenceBudgetRequest(
            batch_size=2,
            prompt_tokens=256,
            max_new_tokens=10,
            vram_kv_ceiling_bytes=exact_vram,
            deadline_ms=50.0,
            ttft_ms=20.0,
            ms_per_token=3.0,
        )

        verdict = evaluate_kv_budget(self.cfg, req)
        self.assertTrue(verdict.allowed)
        self.assertEqual(verdict.action, "allow")
        self.assertEqual(verdict.max_new_tokens_by_vram, 10)
        self.assertEqual(verdict.max_new_tokens_by_deadline, 10)
        self.assertEqual(verdict.max_safe_new_tokens, 10)
        self.assertAlmostEqual(verdict.vram_utilization, 1.0, places=12)
        self.assertAlmostEqual(verdict.latency_margin_ms, 0.0, places=12)


class TestFailClosedOOMAndDeadlineViolations(unittest.TestCase):
    """Verify OOM and deadline-exceeding requests fail closed with explicit caps."""

    def setUp(self) -> None:
        self.cfg = ModelKVConfig(
            name="vla_7b_gqa",
            num_layers=32,
            num_kv_heads=8,
            head_dim=128,
            dtype_bytes=2,
            num_query_heads=32,
        )

    def test_prompt_alone_oom_fails_closed_with_zero_safe_tokens(self) -> None:
        # 8192 prompt tokens = 1.0 GiB > 512 MiB ceiling -> hard reject.
        req = InferenceBudgetRequest(
            batch_size=1,
            prompt_tokens=8192,
            max_new_tokens=32,
            vram_kv_ceiling_bytes=BYTES_PER_GIB // 2,
            deadline_ms=500.0,
            ttft_ms=20.0,
            ms_per_token=2.0,
        )

        verdict = evaluate_kv_budget(self.cfg, req)
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.action, "reject")
        self.assertFalse(verdict.prompt_fits_vram)
        self.assertFalse(verdict.fits_vram)
        self.assertEqual(verdict.max_new_tokens_by_vram, 0)
        self.assertEqual(verdict.max_safe_new_tokens, 0)
        self.assertTrue(any("prompt_kv_oom" in v for v in verdict.violations))

    def test_ttft_exceeding_deadline_fails_closed_with_zero_safe_tokens(self) -> None:
        # TTFT = 55 ms > 50 ms deadline -> hard reject even with ample VRAM.
        req = InferenceBudgetRequest(
            batch_size=1,
            prompt_tokens=256,
            max_new_tokens=8,
            vram_kv_ceiling_bytes=2 * BYTES_PER_GIB,
            deadline_ms=50.0,
            ttft_ms=55.0,
            ms_per_token=2.0,
        )

        verdict = evaluate_kv_budget(self.cfg, req)
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.action, "reject")
        self.assertFalse(verdict.ttft_fits_deadline)
        self.assertFalse(verdict.fits_deadline)
        self.assertEqual(verdict.max_new_tokens_by_deadline, 0)
        self.assertEqual(verdict.max_safe_new_tokens, 0)
        self.assertTrue(any("ttft_deadline_exceeded" in v for v in verdict.violations))

    def test_simultaneous_vram_and_deadline_violation_takes_stricter_cap(self) -> None:
        # Per-token KV = 131,072 B. Prompt = 100 tokens -> 13,107,200 B.
        # VRAM allows 120 total tokens -> 20 new tokens by VRAM.
        # Deadline = 40 ms, TTFT = 10 ms, ms_per_token = 2.5 ms -> 12 new tokens by deadline.
        # Request asks for 50 new tokens -> fails closed with max_safe_new_tokens = min(20, 12) = 12.
        req = InferenceBudgetRequest(
            batch_size=1,
            prompt_tokens=100,
            max_new_tokens=50,
            vram_kv_ceiling_bytes=120 * self.cfg.bytes_per_token_per_seq,
            deadline_ms=40.0,
            ttft_ms=10.0,
            ms_per_token=2.5,
        )

        verdict = evaluate_kv_budget(self.cfg, req)
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.action, "truncate")
        self.assertFalse(verdict.fits_vram)
        self.assertFalse(verdict.fits_deadline)
        self.assertEqual(verdict.max_new_tokens_by_vram, 20)
        self.assertEqual(verdict.max_new_tokens_by_deadline, 12)
        self.assertEqual(verdict.max_safe_new_tokens, 12)
        self.assertEqual(len(verdict.violations), 2)


class TestInputValidation(unittest.TestCase):
    """Verify strict fail-fast validation on malformed configs and requests."""

    def test_invalid_model_configs_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            ModelKVConfig("", 32, 8, 128)
        with self.assertRaises(ValueError):
            ModelKVConfig("m", 0, 8, 128)
        with self.assertRaises(ValueError):
            ModelKVConfig("m", 32, 8, 128, dtype_bytes=0)
        with self.assertRaises(ValueError):
            # num_query_heads not divisible by num_kv_heads
            ModelKVConfig("m", 32, 6, 128, num_query_heads=32)
        with self.assertRaises(ValueError):
            # num_query_heads < num_kv_heads
            ModelKVConfig("m", 32, 16, 128, num_query_heads=8)
        with self.assertRaises(ValueError):
            # bool is not a valid int count
            ModelKVConfig("m", True, 8, 128)  # type: ignore[arg-type]

    def test_invalid_budget_requests_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            InferenceBudgetRequest(0, 10, 10, 1024, 50.0, 5.0, 1.0)
        with self.assertRaises(ValueError):
            InferenceBudgetRequest(1, -1, 10, 1024, 50.0, 5.0, 1.0)
        with self.assertRaises(ValueError):
            InferenceBudgetRequest(1, 10, -1, 1024, 50.0, 5.0, 1.0)
        with self.assertRaises(ValueError):
            InferenceBudgetRequest(1, 10, 10, 0, 50.0, 5.0, 1.0)
        with self.assertRaises(ValueError):
            InferenceBudgetRequest(1, 10, 10, 1024, math.nan, 5.0, 1.0)
        with self.assertRaises(ValueError):
            InferenceBudgetRequest(1, 10, 10, 1024, 50.0, -0.1, 1.0)
        with self.assertRaises(ValueError):
            InferenceBudgetRequest(1, 10, 10, 1024, 50.0, 5.0, 0.0)


if __name__ == "__main__":
    unittest.main()
