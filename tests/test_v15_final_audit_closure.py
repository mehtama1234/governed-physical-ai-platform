"""Verification tests for the final 4 Codex audit closure items (v15.0.0)."""

from __future__ import annotations

from pathlib import Path
import unittest

from gpai.contracts import ActionProposal
from gpai.control.action_chunk_shield import ActionChunkHorizonShield
from gpai.formal.prover import prove_invariant_set_reachability
from gpai.harness.action_gateway import ActionGateway
from gpai.systems.hard_rt import audit_native_zero_heap
from gpai.systems.n_version import RustRTBridge
from gpai.systems.native_rt import NativeRTBridge


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV15FinalAuditClosure(unittest.TestCase):
    def test_action_gateway_explicit_ack_prevents_slew_desync_on_transport_failure(self) -> None:
        gw = ActionGateway(
            asset_id="cell-1",
            action_low=(-2.0,),
            action_high=(2.0,),
            freshness_limit_ms=100.0,
            fallback_action=(0.0,),
            max_step_delta=(0.5,),
            require_explicit_ack=True,
        )
        p1 = ActionProposal("p1", "v1", "cell-1", (0.4,), "o1", 1000.0, 1050.0)
        d1 = gw.evaluate(p1, now_ms=1010.0)
        self.assertEqual(d1.status, "accepted")
        # Before downstream ack, last_acknowledged_action is still None!
        self.assertIsNone(gw.last_acknowledged_action)
        self.assertEqual(gw.pending_action, (0.4,))
        gw.confirm_actuation()
        self.assertEqual(gw.last_acknowledged_action, (0.4,))

        # Next command (+0.9) is accepted, then transport fails -> rollback!
        p2 = ActionProposal("p2", "v1", "cell-1", (0.9,), "o2", 1050.0, 1100.0)
        d2 = gw.evaluate(p2, now_ms=1060.0)
        self.assertEqual(d2.status, "accepted")
        gw.rollback_pending_actuation()
        self.assertEqual(gw.last_acknowledged_action, (0.4,))

        # A follow-up jumping to +1.3 (valid from 0.9, but >0.5 delta from real plant 0.4) MUST be blocked!
        p3 = ActionProposal("p3", "v1", "cell-1", (1.3,), "o3", 1100.0, 1150.0)
        d3 = gw.evaluate(p3, now_ms=1110.0)
        self.assertEqual(d3.status, "fallback")
        self.assertEqual(d3.reason, "action_rate_exceeded")

    def test_formal_prover_inductive_grid_union_closure_and_runtime_consistency(self) -> None:
        cert = prove_invariant_set_reachability()
        self.assertTrue(cert.certified)
        self.assertTrue(cert.inductive_closure_verified)
        self.assertTrue(cert.runtime_corner_consistency_verified)
        self.assertGreater(cert.inductive_closure_cells, 0)
        self.assertLessEqual(cert.inductive_closure_cells, cert.safe_invariant_cells)
        self.assertGreaterEqual(cert.inductive_closure_iterations, 1)

    def test_action_chunk_shield_shares_single_urdf_kinematics_with_cbf(self) -> None:
        shield = ActionChunkHorizonShield()
        self.assertTrue(shield.cbf.uses_urdf_kinematics)
        self.assertIs(shield.cbf.urdf_model, shield.model)

    def test_native_abi_struct_size_handshake_and_elf_symbol_audit(self) -> None:
        c99 = NativeRTBridge()
        rust = RustRTBridge()
        if c99.native_loaded:
            self.assertTrue(c99.abi_verified)
        if rust.native_loaded:
            self.assertTrue(rust.abi_verified)
        mem = audit_native_zero_heap(REPO_ROOT)
        self.assertTrue(mem.passed)
        self.assertTrue(mem.c99_binary_symbols_clean)
        if c99.native_loaded:
            self.assertTrue(mem.c99_binary_symbols_checked)
