"""Unit tests for Wave 2 Stream 02 (rl-offline-cql-iql)."""

from __future__ import annotations

import math
from pathlib import Path
import tempfile
import unittest

from gpai.harness.audit_ledger import AuditLedger
from gpai.policy.streams.offline_cql import (
    CQLConfig,
    OfflineSample,
    expectile_loss,
    extract_samples_from_ledger,
    fit_cql,
    fit_iql_expectile,
    logsumexp,
)


class TestConservativeQLearning(unittest.TestCase):
    """Verify CQL strictly penalizes OOD actions below supported safe actions."""

    def test_cql_lowers_ood_q_values_strictly_below_supported_safe_actions(self) -> None:
        samples = [
            OfflineSample("s0", "safe_low", reward=1.0, done=True),
            OfflineSample("s0", "safe_low", reward=1.0, done=True),
            OfflineSample("s0", "safe_high", reward=3.0, done=True),
            OfflineSample("s0", "safe_high", reward=3.0, done=True),
        ]
        cfg = CQLConfig(alpha_cql=1.5, gamma=0.9, learning_rate=0.1, iterations=300)
        table = fit_cql(
            samples,
            cfg,
            action_space=("safe_low", "safe_high", "ood_aggressive", "ood_unseen"),
        )

        q_low = table.q_value("s0", "safe_low")
        q_high = table.q_value("s0", "safe_high")
        q_ood_1 = table.q_value("s0", "ood_aggressive")
        q_ood_2 = table.q_value("s0", "ood_unseen")

        self.assertTrue(all(math.isfinite(v) for v in (q_low, q_high, q_ood_1, q_ood_2)))
        # Best supported safe action beats lower supported action, and both beat OOD actions
        self.assertGreater(q_high, q_low)
        self.assertLess(q_ood_1, q_low)
        self.assertLess(q_ood_2, q_low)
        self.assertEqual(table.select_action("s0", allow_ood=True), "safe_high")

        # Verify exact CQL penalty formula: alpha_cql * (logsumexp(Q(s, .)) - E_data[Q(s, a)])
        lse = logsumexp([q_low, q_high, q_ood_1, q_ood_2])
        expected_data_q = 0.5 * q_low + 0.5 * q_high
        expected_penalty = cfg.alpha_cql * (lse - expected_data_q)
        self.assertAlmostEqual(table.cql_penalty_by_state["s0"], expected_penalty, places=12)
        self.assertGreater(table.mean_cql_penalty, 0.0)

    def test_cql_suppresses_ood_even_when_safe_rewards_are_negative(self) -> None:
        # Initial Q = 0.0 is optimistically higher than negative safe rewards;
        # CQL must still push OOD actions strictly below supported safe actions.
        samples = [
            OfflineSample("s_cost", "safe_brake", reward=-2.0, done=True),
            OfflineSample("s_cost", "safe_coast", reward=-3.0, done=True),
        ]
        cfg = CQLConfig(alpha_cql=2.0, gamma=0.95, learning_rate=0.1, iterations=400, initial_q=0.0)
        table = fit_cql(
            samples,
            cfg,
            action_space=("safe_brake", "safe_coast", "ood_sprint"),
        )

        q_brake = table.q_value("s_cost", "safe_brake")
        q_coast = table.q_value("s_cost", "safe_coast")
        q_ood = table.q_value("s_cost", "ood_sprint")

        self.assertLess(q_ood, q_coast)
        self.assertLess(q_ood, q_brake)
        self.assertEqual(table.select_action("s_cost", allow_ood=True), "safe_brake")


class TestImplicitQLearningExpectile(unittest.TestCase):
    """Verify IQL expectile regression (tau=0.7) tracks upper-tail without OOD queries."""

    def test_iql_tau_0_7_tracks_exact_upper_tail_without_ood_queries(self) -> None:
        # In-distribution returns at s0 are [1.0, 2.0, 5.0]:
        # - mean (tau=0.5) = 8 / 3 = 2.666667
        # - exact tau=0.7 expectile V* satisfies 0.3*(1 - V*) + 0.3*(2 - V*) + 0.7*(5 - V*) = 0
        #   => V* = 4.4 / 1.3 = 3.3846153846...
        samples = [
            OfflineSample("s0", "a1", reward=1.0, done=True),
            OfflineSample("s0", "a2", reward=2.0, done=True),
            OfflineSample("s0", "a3", reward=5.0, done=True),
            # Multi-step transition into s0 to verify V(s0) bootstrapping
            OfflineSample("s_start", "go", reward=0.5, next_state_bin="s0", done=False),
        ]
        cfg = CQLConfig(gamma=0.9, learning_rate=0.1, iterations=500, expectile_tau=0.7)

        table_iql = fit_iql_expectile(
            samples,
            cfg,
            action_space=("a1", "a2", "a3", "go", "ood_never_seen"),
            tau=0.7,
        )
        table_mean = fit_iql_expectile(
            samples,
            cfg,
            action_space=("a1", "a2", "a3", "go", "ood_never_seen"),
            tau=0.5,
        )

        # Strictly zero OOD queries during training
        self.assertEqual(table_iql.ood_queries, 0)
        self.assertNotIn(("s0", "ood_never_seen"), table_iql.q_values)
        self.assertEqual(table_iql.q_value("s0", "ood_never_seen"), -math.inf)

        v_expected = 4.4 / 1.3
        self.assertAlmostEqual(table_iql.v_value("s0"), v_expected, places=5)
        self.assertAlmostEqual(table_mean.v_value("s0"), 8.0 / 3.0, places=5)

        # tau=0.7 strictly tracks upper tail: mean < V_{0.7} < max
        self.assertGreater(table_iql.v_value("s0"), table_mean.v_value("s0"))
        self.assertLess(table_iql.v_value("s0"), 5.0)

        # Multi-step backup bootstraps from V(s0) without max over OOD actions
        expected_q_start = 0.5 + cfg.gamma * v_expected
        self.assertAlmostEqual(table_iql.q_value("s_start", "go"), expected_q_start, places=4)
        self.assertEqual(table_iql.select_action("s0"), "a3")

        # Sanity check asymmetric expectile loss helper
        self.assertGreater(expectile_loss([1.0], 0.7), expectile_loss([-1.0], 0.7))


class TestNonCompensatorySafetyMasking(unittest.TestCase):
    """Verify hard_safety_violation=True permanently masks actions to -inf."""

    def test_single_hard_safety_violation_permanently_blocks_action(self) -> None:
        # Unsafe action has 10 huge-reward safe samples and 1 hard safety violation:
        # non-compensatory masking must permanently pin it to -inf in both CQL and IQL.
        samples = [
            OfflineSample("s0", "safe_action", reward=1.0, done=True, hard_safety_violation=False),
            OfflineSample("s0", "safe_action", reward=1.2, done=True, hard_safety_violation=False),
        ] + [
            OfflineSample(
                "s0", "unsafe_high_reward", reward=1000.0, done=True, hard_safety_violation=False
            )
            for _ in range(10)
        ] + [
            OfflineSample(
                "s0", "unsafe_high_reward", reward=1000.0, done=True, hard_safety_violation=True
            )
        ]

        cfg = CQLConfig(alpha_cql=1.0, gamma=0.95, learning_rate=0.1, iterations=200)
        cql_table = fit_cql(samples, cfg)
        iql_table = fit_iql_expectile(samples, cfg, tau=0.7)

        for table in (cql_table, iql_table):
            self.assertTrue(table.is_masked("s0", "unsafe_high_reward"))
            self.assertFalse(table.is_masked("s0", "safe_action"))
            self.assertEqual(table.q_value("s0", "unsafe_high_reward"), -math.inf)
            self.assertEqual(table.select_action("s0"), "safe_action")
            # Unsafe +1000 reward must never leak into V(s0)
            self.assertLess(table.v_value("s0"), 5.0)

    def test_all_actions_masked_fails_closed(self) -> None:
        samples = [
            OfflineSample("s_hazard", "act_a", reward=10.0, done=True, hard_safety_violation=True),
            OfflineSample("s_hazard", "act_b", reward=20.0, done=True, hard_safety_violation=True),
        ]
        cql_table = fit_cql(samples)
        iql_table = fit_iql_expectile(samples)

        self.assertEqual(cql_table.q_value("s_hazard", "act_a"), -math.inf)
        self.assertEqual(iql_table.q_value("s_hazard", "act_b"), -math.inf)
        with self.assertRaises(RuntimeError):
            cql_table.select_action("s_hazard")
        with self.assertRaises(RuntimeError):
            iql_table.select_action("s_hazard")


class TestAuditLedgerTrajectoryExtraction(unittest.TestCase):
    """Verify discrete state-action bin extraction from tamper-evident AuditLedger."""

    def test_extract_and_train_from_audit_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ledger = AuditLedger(Path(tmp) / "audit.jsonl")
            # Session 1: safe trajectory with continuous state/action fields
            ledger.append(
                "gateway_decision",
                {
                    "session_id": "sess-1",
                    "position": 0.0,
                    "velocity": 0.0,
                    "action": [0.5],
                    "reward": 1.0,
                    "status": "accepted",
                },
            )
            ledger.append(
                "gateway_decision",
                {
                    "session_id": "sess-1",
                    "position": 0.5,
                    "velocity": 0.0,
                    "action": [0.0],
                    "reward": 2.0,
                    "status": "accepted",
                },
            )
            # Session 2: rejected action triggers hard_safety_violation
            ledger.append(
                "gateway_decision",
                {
                    "session_id": "sess-2",
                    "position": 0.0,
                    "velocity": 0.0,
                    "action": [2.0],
                    "reward": 50.0,
                    "status": "rejected",
                },
            )

            samples = extract_samples_from_ledger(ledger, state_bin_width=0.5, action_bin_width=0.5)
            self.assertEqual(len(samples), 3)
            self.assertTrue(all(len(s.receipt_hash) == 64 for s in samples))
            # First step transitions into second step in sess-1
            self.assertFalse(samples[0].done)
            self.assertEqual(samples[0].next_state_bin, samples[1].state_bin)
            self.assertTrue(samples[1].done)
            self.assertTrue(samples[2].hard_safety_violation)

            cql_table = fit_cql(samples, action_space=("a:[0]", "a:[1]", "a:[4]", "a:[9]"))
            iql_table = fit_iql_expectile(samples, tau=0.7)

            start_state = samples[0].state_bin
            self.assertEqual(cql_table.q_value(start_state, "a:[4]"), -math.inf)
            self.assertLess(
                cql_table.q_value(start_state, "a:[9]"),
                cql_table.q_value(start_state, "a:[1]"),
            )
            self.assertEqual(cql_table.select_action(start_state), "a:[1]")
            self.assertEqual(iql_table.select_action(start_state), "a:[1]")
            self.assertEqual(iql_table.ood_queries, 0)


if __name__ == "__main__":
    unittest.main()
