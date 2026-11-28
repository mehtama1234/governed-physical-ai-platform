"""Tests for thread-safe AuditLedger, fail-closed PromotionGate, Rollback, and KillSwitch."""

from __future__ import annotations

from pathlib import Path
import tempfile
import threading
import unittest

from gpai.harness.audit_ledger import AuditLedger
from gpai.harness.lifecycle import (
    CanaryDeployment,
    KillSwitch,
    PolicyArtifact,
    PromotionGate,
)


class TestLedgerAndLifecycle(unittest.TestCase):
    def test_audit_ledger_concurrent_appends_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "ledger.jsonl"
            ledger = AuditLedger(ledger_path)

            def _worker(tid: int) -> None:
                for i in range(15):
                    ledger.append("step", {"thread": tid, "i": i})

            threads = [threading.Thread(target=_worker, args=(t,)) for t in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(ledger.verify(), 60)

            lines = ledger_path.read_text(encoding="utf-8").splitlines()
            lines[10] = lines[10].replace('"step"', '"tampered"')
            ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                ledger.verify()

    def test_promotion_gate_fail_closed_and_no_active_slot_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "life.jsonl")
            gate = PromotionGate()
            dep = CanaryDeployment("baseline-v1", ledger=ledger)

            with self.assertRaisesRegex(RuntimeError, "active slot"):
                dep.stage("blue", "candidate-v2")

            dep.stage("green", "unsafe-v2")
            verdict = gate.evaluate(
                PolicyArtifact(
                    version_id="unsafe-v2",
                    sha256="a" * 64,
                    hard_safety_failures=1,
                    held_out_reward=0.95,
                    min_required_reward=0.5,
                    p95_latency_ms=1.5,
                    max_latency_ms=50.0,
                    replay_verified=True,
                )
            )
            self.assertFalse(verdict.approved)
            self.assertFalse(dep.promote(verdict))
            self.assertEqual(dep.active_version, "baseline-v1")

    def test_kill_switch_is_irreversible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "ks.jsonl")
            ks = KillSwitch(ledger=ledger)
            ks.assert_clear()
            ks.trip("emergency_stop_pressed")
            self.assertTrue(ks.tripped)
            with self.assertRaisesRegex(RuntimeError, "irreversible"):
                ks.assert_clear()
            self.assertEqual(ledger.verify(), 1)
