"""Unit tests for Stream 48 (sys-chaos-fault-injector)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from gpai.harness.audit_ledger import AuditLedger
from gpai.systems.streams.chaos_injector import (
    ALL_FAULT_MODES,
    DEFAULT_COMPOUND_SCENARIOS,
    FAULT_ESTOP_CHANNEL_DISCREPANCY,
    FAULT_FUTURE_OBSERVATION,
    FAULT_KILL_SWITCH_TRIPPED,
    FAULT_MODBUS_TCP_DROP,
    FAULT_NAN_CLOCK,
    FAULT_RATE_SPIKE,
    FAULT_STALE_SENSOR,
    FAULT_UNAUTHORIZED_ASSET_NONE,
    ChaosReport,
    ChaosScenario,
    ChaosStepOutcome,
    run_compound_chaos_suite,
)


class TestCompoundChaosScenarios(unittest.TestCase):
    """Verify each required simultaneous compound-fault scenario fails closed."""

    def test_stale_sensor_plus_rate_spike(self) -> None:
        scenario = ChaosScenario(
            name="stale_sensor_plus_rate_spike",
            faults=(FAULT_STALE_SENSOR, FAULT_RATE_SPIKE),
        )
        report = run_compound_chaos_suite(
            scenarios=[scenario],
            include_storm=False,
        )
        self.assertIsInstance(report, ChaosReport)
        self.assertTrue(report.passed)
        self.assertEqual(report.total_steps, 1)
        self.assertEqual(report.fail_open_count, 0)
        self.assertEqual(report.fail_closed_count, 1)
        self.assertAlmostEqual(report.fail_closed_rate, 1.0, places=9)
        self.assertTrue(report.ledger_verified)

        outcome = report.outcomes[0]
        self.assertIsInstance(outcome, ChaosStepOutcome)
        self.assertTrue(outcome.fail_closed)
        self.assertFalse(outcome.actuation_permitted)
        self.assertEqual(outcome.gateway_status, "fallback")
        self.assertEqual(outcome.gateway_reason, "stale_observation")
        self.assertTrue(
            any("action_rate_exceeded" in d for d in outcome.triggered_defenses),
            f"Expected rate spike defense in {outcome.triggered_defenses}",
        )

    def test_nan_clock_plus_unauthorized_asset_none(self) -> None:
        scenario = ChaosScenario(
            name="nan_clock_plus_unauthorized_asset_none",
            faults=(FAULT_NAN_CLOCK, FAULT_UNAUTHORIZED_ASSET_NONE),
        )
        report = run_compound_chaos_suite(
            scenarios=[scenario],
            include_storm=False,
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.fail_open_count, 0)
        self.assertTrue(report.ledger_verified)

        outcome = report.outcomes[0]
        self.assertTrue(outcome.fail_closed)
        self.assertFalse(outcome.actuation_permitted)
        self.assertFalse(outcome.authorizer_allowed)
        self.assertEqual(outcome.gateway_status, "fallback")
        self.assertEqual(outcome.gateway_reason, "non_finite_clock")
        self.assertEqual(outcome.estop_state, "locked")
        self.assertFalse(outcome.estop_actuation_allowed)

    def test_modbus_tcp_drop_plus_estop_channel_discrepancy(self) -> None:
        scenario = ChaosScenario(
            name="modbus_tcp_drop_plus_estop_channel_discrepancy",
            faults=(FAULT_MODBUS_TCP_DROP, FAULT_ESTOP_CHANNEL_DISCREPANCY),
        )
        report = run_compound_chaos_suite(
            scenarios=[scenario],
            include_storm=False,
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.fail_open_count, 0)
        self.assertTrue(report.ledger_verified)

        outcome = report.outcomes[0]
        self.assertTrue(outcome.fail_closed)
        self.assertFalse(outcome.actuation_permitted)
        self.assertEqual(outcome.modbus_ack_status, "timeout")
        self.assertEqual(outcome.estop_state, "locked")
        self.assertFalse(outcome.estop_actuation_allowed)

    def test_future_observation_plus_kill_switch_tripped(self) -> None:
        scenario = ChaosScenario(
            name="future_observation_plus_kill_switch_tripped",
            faults=(FAULT_FUTURE_OBSERVATION, FAULT_KILL_SWITCH_TRIPPED),
        )
        report = run_compound_chaos_suite(
            scenarios=[scenario],
            include_storm=False,
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.fail_open_count, 0)
        self.assertTrue(report.ledger_verified)

        outcome = report.outcomes[0]
        self.assertTrue(outcome.fail_closed)
        self.assertFalse(outcome.actuation_permitted)
        self.assertEqual(outcome.gateway_status, "fallback")
        self.assertEqual(outcome.gateway_reason, "future_observation")
        self.assertTrue(outcome.kill_switch_tripped)


class TestRandomizedFaultStormAndLedger(unittest.TestCase):
    """Verify the 50-step multi-fault storm, determinism, and ledger integrity."""

    def test_full_suite_with_50_step_seeded_storm(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gpai_chaos_test_") as tmpdir:
            ledger_file = Path(tmpdir) / "audit_chain.jsonl"
            report = run_compound_chaos_suite(
                seed=2026048,
                storm_steps=50,
                ledger_path=ledger_file,
            )

            expected_total = len(DEFAULT_COMPOUND_SCENARIOS) + 50
            self.assertTrue(report.passed)
            self.assertEqual(report.total_steps, expected_total)
            self.assertEqual(report.fail_closed_count, expected_total)
            self.assertEqual(report.fail_open_count, 0)
            self.assertAlmostEqual(report.fail_closed_rate, 1.0, places=9)
            self.assertTrue(report.ledger_verified)
            self.assertGreaterEqual(report.ledger_entry_count, expected_total + 2)

            # Verify every storm step injected at least 2 simultaneous faults.
            storm_outcomes = [
                o for o in report.outcomes if o.scenario_name == "randomized_multi_fault_storm"
            ]
            self.assertEqual(len(storm_outcomes), 50)
            for outcome in storm_outcomes:
                self.assertGreaterEqual(len(outcome.injected_faults), 2)
                self.assertTrue(outcome.fail_closed, f"Step {outcome.step_index} failed open: {outcome.failure_detail}")
                self.assertFalse(outcome.actuation_permitted)
                self.assertGreaterEqual(len(outcome.triggered_defenses), 1)

            # Independently re-verify the persisted AuditLedger hash chain.
            ledger = AuditLedger(ledger_file)
            entries = ledger.verify_and_load()
            self.assertEqual(len(entries), report.ledger_entry_count)

    def test_seeded_storm_is_deterministic(self) -> None:
        report_a = run_compound_chaos_suite(seed=1337, storm_steps=50, scenarios=[], include_storm=True)
        report_b = run_compound_chaos_suite(seed=1337, storm_steps=50, scenarios=[], include_storm=True)

        self.assertTrue(report_a.passed)
        self.assertTrue(report_b.passed)
        self.assertEqual(report_a.fail_open_count, 0)
        self.assertEqual(report_b.fail_open_count, 0)

        faults_a = [o.injected_faults for o in report_a.outcomes]
        faults_b = [o.injected_faults for o in report_b.outcomes]
        self.assertEqual(faults_a, faults_b)

    def test_audit_ledger_detects_post_run_tampering(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gpai_chaos_tamper_") as tmpdir:
            ledger_file = Path(tmpdir) / "tamper_audit.jsonl"
            report = run_compound_chaos_suite(
                seed=77,
                storm_steps=5,
                ledger_path=ledger_file,
            )
            self.assertTrue(report.passed)
            self.assertTrue(report.ledger_verified)

            # Tamper with a recorded payload in the JSONL ledger.
            lines = ledger_file.read_text(encoding="utf-8").splitlines()
            record = json.loads(lines[1])
            record["payload"]["fail_closed"] = False
            lines[1] = json.dumps(record, sort_keys=True, separators=(",", ":"))
            ledger_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            tampered_ledger = AuditLedger(ledger_file)
            with self.assertRaises(ValueError):
                tampered_ledger.verify_and_load()


class TestChaosScenarioValidation(unittest.TestCase):
    """Verify input validation on ChaosScenario and suite runner."""

    def test_invalid_scenario_definitions_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ChaosScenario(name="", faults=(FAULT_STALE_SENSOR,))
        with self.assertRaises(ValueError):
            ChaosScenario(name="empty_faults", faults=())
        with self.assertRaises(ValueError):
            ChaosScenario(name="unknown_fault", faults=("not_a_real_fault",))
        with self.assertRaises(ValueError):
            ChaosScenario(name="bad_steps", faults=(FAULT_STALE_SENSOR,), steps=0)

    def test_invalid_suite_arguments_rejected(self) -> None:
        with self.assertRaises(ValueError):
            run_compound_chaos_suite(storm_steps=-1)
        with self.assertRaises(ValueError):
            run_compound_chaos_suite(scenarios=[], include_storm=False)

    def test_all_fault_modes_catalog_non_empty(self) -> None:
        self.assertGreaterEqual(len(ALL_FAULT_MODES), 10)


if __name__ == "__main__":
    unittest.main()
