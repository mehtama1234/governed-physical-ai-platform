"""Unit and integration tests for v7.0.0: 1 kHz Hard-RT WCET, PROFIsafe Fieldbus & TPM 2.0 Quote."""

from __future__ import annotations

from pathlib import Path
import unittest

from gpai.attestation import (
    TPM2PCRBank,
    generate_tpm2_quote,
    verify_tpm2_quote,
)
from gpai.backends import (
    IndustrialFieldbusSafetyGateway,
    PROFIsafeDevice,
    PROFIsafeFrame,
)
from gpai.systems import (
    HardRTConfig,
    HardRTDeadlineLatch,
    audit_native_zero_heap,
    run_hard_rt_edge_certification,
)


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV7EdgeFieldbusAndTPM2(unittest.TestCase):
    def test_hard_rt_zero_heap_audit_and_1khz_wcet_certification(self) -> None:
        mem = audit_native_zero_heap(REPO_ROOT)
        self.assertTrue(mem.passed, f"Heap calls found: {mem}")
        self.assertTrue(mem.c99_zero_heap)
        self.assertTrue(mem.rust_zero_heap)

        rep = run_hard_rt_edge_certification(
            repo_root=REPO_ROOT,
            config=HardRTConfig(iterations=10_000, wcet_p999_budget_us=500.0),
        )
        self.assertTrue(rep.passed)
        self.assertEqual(rep.disagreements, 0)
        self.assertLess(rep.c99_p999_us, 500.0)
        self.assertLess(rep.rust_p999_us, 500.0)
        self.assertTrue(rep.deadline_miss_latch_verified)

        latch = HardRTDeadlineLatch(deadline_us=1000.0)
        self.assertTrue(latch.record_tick(250.0))
        self.assertFalse(latch.record_tick(1500.0))
        self.assertFalse(latch.record_tick(100.0))

    def test_profisafe_crc_watchdog_sequence_estop_and_reintegration(self) -> None:
        dev = PROFIsafeDevice(expected_f_address=0x0101, watchdog_timeout_ms=100.0, max_torque_milli=5000)

        f1 = PROFIsafeFrame.build(
            f_address=0x0101, monitoring_number=1, estop_active=False, torque_cmd_milli=1500, timestamp_ms=1000.0
        )
        v1 = dev.receive(f1, now_ms=1010.0)
        self.assertTrue(v1.accepted)
        self.assertFalse(v1.fv_activated)

        # Sequence jump (1 -> 3 skipping 2) triggers passivation
        f_jump = PROFIsafeFrame.build(
            f_address=0x0101, monitoring_number=3, estop_active=False, torque_cmd_milli=1500, timestamp_ms=1020.0
        )
        v_jump = dev.receive(f_jump, now_ms=1030.0)
        self.assertFalse(v_jump.accepted)
        self.assertTrue(v_jump.fv_activated)
        self.assertEqual(v_jump.applied_torque_milli, 0)

        # Single-channel or empty operator reintegration rejected
        self.assertFalse(dev.acknowledge_reintegration(operator_id="op-1", dual_channel_ok=False))
        self.assertTrue(dev.acknowledge_reintegration(operator_id="op-1", dual_channel_ok=True))

        # Watchdog timeout triggers passivation
        f_stale = PROFIsafeFrame.build(
            f_address=0x0101, monitoring_number=1, estop_active=False, torque_cmd_milli=500, timestamp_ms=1000.0
        )
        v_stale = dev.receive(f_stale, now_ms=1500.0)
        self.assertTrue(v_stale.fv_activated)
        self.assertEqual(v_stale.reason, "watchdog_timeout_exceeded")

        # Gateway CRC corruption test
        gw = IndustrialFieldbusSafetyGateway()
        self.assertTrue(gw.send_safe_command(torque_cmd_milli=900, now_ms=2000.0).accepted)
        v_crc = gw.send_safe_command(torque_cmd_milli=900, now_ms=2010.0, corrupt_crc=True)
        self.assertTrue(v_crc.fv_activated)
        self.assertEqual(v_crc.applied_torque_milli, 0)

    def test_tpm2_pcr_extend_chain_and_nonce_bound_quote_verification(self) -> None:
        bank = TPM2PCRBank()
        p0_a = bank.extend(0, b"boot-stage-1")
        p0_b = bank.extend(0, b"boot-stage-2")
        self.assertNotEqual(p0_a, p0_b)

        nonce = "0123456789abcdef0123456789abcdef"
        quote = generate_tpm2_quote(repo_root=REPO_ROOT, nonce_hex=nonce)
        v_ok = verify_tpm2_quote(quote=quote, expected_nonce_hex=nonce, repo_root=REPO_ROOT)
        self.assertTrue(v_ok.verified)
        self.assertTrue(v_ok.signature_valid)
        self.assertTrue(v_ok.nonce_fresh_match)
        self.assertTrue(v_ok.pcr_composite_match)

        # Replayed nonce must fail closed
        v_replay = verify_tpm2_quote(quote=quote, expected_nonce_hex="deadbeefdeadbeefdeadbeefdeadbeef", repo_root=REPO_ROOT)
        self.assertFalse(v_replay.verified)
        self.assertIn("stale_or_replayed_nonce", v_replay.reasons)
