"""Unit tests for Wave 2 Stream 26: industrial OPC UA node & subscription state bridge."""

from __future__ import annotations

import math
import unittest

from gpai.backends.streams.opcua_bridge import (
    OPCUABridge,
    OPCUANodeMap,
    OPCUANodeNotFoundError,
    OPCUANodeStore,
    OPCUANodeValue,
    OPCUAQuality,
    OPCUAQualityError,
    OPCUASubscriptionEvent,
    OPCUAWriteError,
)
from gpai.contracts import (
    ActionProposal,
    Observation,
    make_envelope,
    verify_acknowledgement,
)
from gpai.harness.action_gateway import ActionGateway


class _FakeClock:
    def __init__(self, start_ms: float = 1000.0) -> None:
        self.now_ms = start_ms

    def __call__(self) -> float:
        return self.now_ms

    def advance(self, delta_ms: float) -> float:
        self.now_ms += delta_ms
        return self.now_ms


class _CorruptingWriteStore(OPCUANodeStore):
    """Test double simulating a PLC that silently clamps/corrupts a written value."""

    def write(self, node_id: str, value, *, status_code=None, source_timestamp_ms=None, bypass_writable=False):
        corrupted = value + 0.5 if isinstance(value, (int, float)) and not isinstance(value, bool) else value
        return super().write(
            node_id,
            corrupted,
            status_code=status_code,
            source_timestamp_ms=source_timestamp_ms,
            bypass_writable=bypass_writable,
        )


class TestOPCUAQuality(unittest.TestCase):
    def test_enum_values_and_subcode_classification(self) -> None:
        self.assertEqual(int(OPCUAQuality.GOOD), 0x00000000)
        self.assertEqual(int(OPCUAQuality.UNCERTAIN), 0x40000000)
        self.assertEqual(int(OPCUAQuality.BAD), 0x80000000)

        self.assertIs(OPCUAQuality.from_status_code(0x00000000), OPCUAQuality.GOOD)
        self.assertIs(OPCUAQuality.from_status_code(0x00000001), OPCUAQuality.GOOD)
        self.assertIs(OPCUAQuality.from_status_code(0x408F0000), OPCUAQuality.UNCERTAIN)
        self.assertIs(OPCUAQuality.from_status_code(0x80320000), OPCUAQuality.BAD)
        # Reserved top bits (0xC0000000) and out-of-range codes fail closed as BAD
        self.assertIs(OPCUAQuality.from_status_code(0xC0000000), OPCUAQuality.BAD)
        self.assertIs(OPCUAQuality.from_status_code(-1), OPCUAQuality.BAD)
        self.assertIs(OPCUAQuality.from_status_code(0x1_0000_0000), OPCUAQuality.BAD)

        self.assertTrue(OPCUAQuality.GOOD.is_good)
        self.assertTrue(OPCUAQuality.UNCERTAIN.is_uncertain)
        self.assertTrue(OPCUAQuality.BAD.is_bad)


class TestOPCUABridgeObservations(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = _FakeClock(start_ms=5000.0)
        self.bridge = OPCUABridge(
            asset_id="opcua-cell-01",
            strict_quality=True,
            fail_closed_mode="raise",
            clock_ms=self.clock,
        )
        self.nm = self.bridge.node_map
        self.bridge.store.write(self.nm.position, 1.25, bypass_writable=True)
        self.bridge.store.write(self.nm.velocity, -0.4, bypass_writable=True)
        self.bridge.store.write(self.nm.temperature_c, 41.5, bypass_writable=True)
        self.bridge.store.write(self.nm.safety_ok, True, bypass_writable=True)

    def tearDown(self) -> None:
        self.bridge.close()

    def test_good_nodes_produce_valid_observation(self) -> None:
        obs = self.bridge.observe(observation_id="obs-001", target_position=2.0)
        self.assertIsInstance(obs, Observation)
        self.assertEqual(obs.observation_id, "obs-001")
        self.assertEqual(obs.asset_id, "opcua-cell-01")
        self.assertAlmostEqual(obs.position, 1.25)
        self.assertAlmostEqual(obs.velocity, -0.4)
        self.assertAlmostEqual(obs.target_position, 2.0)
        self.assertAlmostEqual(obs.temperature_c, 41.5)
        self.assertEqual(obs.timestamp_ms, 5000.0)
        self.assertFalse(obs.metadata["fail_closed"])
        self.assertEqual(obs.metadata["opcua_quality"], OPCUAQuality.GOOD)
        self.assertEqual(obs.metadata["opcua_quality_name"], "GOOD")
        self.assertTrue(obs.metadata["safety_ok"])
        self.assertEqual(obs.metadata["node_status_codes"][self.nm.position], int(OPCUAQuality.GOOD))

    def test_observation_uses_earliest_critical_timestamp(self) -> None:
        self.bridge.store.write(
            self.nm.position, 1.30, source_timestamp_ms=4800.0, bypass_writable=True
        )
        self.bridge.store.write(
            self.nm.velocity, -0.35, source_timestamp_ms=5000.0, bypass_writable=True
        )
        obs = self.bridge.observe(observation_id="obs-ts", target_position=2.0)
        self.assertEqual(obs.timestamp_ms, 4800.0)

    def test_bad_quality_on_critical_nodes_raises_fail_closed(self) -> None:
        for node_id in (self.nm.position, self.nm.velocity, self.nm.safety_ok):
            with self.subTest(node_id=node_id):
                self.bridge.store.set_quality(node_id, 0x80320000)  # BadSensorFailure
                with self.assertRaises(OPCUAQualityError) as ctx:
                    self.bridge.observe(observation_id="obs-bad", target_position=1.0)
                self.assertEqual(ctx.exception.node_id, node_id)
                self.assertEqual(ctx.exception.quality, OPCUAQuality.BAD)
                self.assertEqual(ctx.exception.status_code, 0x80320000)
                self.assertEqual(ctx.exception.reason, "bad_quality")
                self.bridge.store.set_quality(node_id, OPCUAQuality.GOOD)

    def test_bad_quality_sentinel_triggers_action_gateway_fallback(self) -> None:
        sentinel_bridge = OPCUABridge(
            store=self.bridge.store,
            asset_id="opcua-cell-01",
            strict_quality=True,
            fail_closed_mode="sentinel",
            clock_ms=self.clock,
        )
        self.bridge.store.set_quality(self.nm.position, OPCUAQuality.BAD)

        obs = sentinel_bridge.observe(observation_id="obs-sentinel", target_position=2.0)
        self.assertTrue(math.isnan(obs.timestamp_ms))
        self.assertTrue(obs.metadata["fail_closed"])
        self.assertTrue(obs.metadata["quality_fault"])
        self.assertEqual(obs.metadata["opcua_quality"], OPCUAQuality.BAD)
        self.assertEqual(obs.metadata["fault_node_id"], self.nm.position)

        gateway = ActionGateway(
            asset_id="opcua-cell-01",
            action_low=(-2.0,),
            action_high=(2.0,),
            freshness_limit_ms=250.0,
            fallback_action=(0.0,),
        )
        proposal = ActionProposal(
            proposal_id="prop-1",
            policy_version="v1",
            asset_id="opcua-cell-01",
            action=(0.75,),
            observation_id=obs.observation_id,
            observation_time_ms=obs.timestamp_ms,
            deadline_ms=self.clock.now_ms + 100.0,
        )
        decision = gateway.evaluate(proposal, now_ms=self.clock.now_ms)
        self.assertEqual(decision.status, "fallback")
        self.assertEqual(decision.action, (0.0,))
        self.assertEqual(decision.reason, "non_finite_observation_time")

    def test_safety_interlock_false_fails_closed_even_when_good(self) -> None:
        self.bridge.store.write(self.nm.safety_ok, False, bypass_writable=True)
        with self.assertRaises(OPCUAQualityError) as ctx:
            self.bridge.observe(observation_id="obs-estop", target_position=0.0)
        self.assertEqual(ctx.exception.reason, "safety_interlock_tripped")
        self.assertEqual(ctx.exception.node_id, self.nm.safety_ok)

    def test_non_finite_or_missing_critical_node_fails_closed(self) -> None:
        self.bridge.store.write(self.nm.velocity, float("nan"), bypass_writable=True)
        with self.assertRaises(OPCUAQualityError) as ctx:
            self.bridge.observe(observation_id="obs-nan", target_position=0.0)
        self.assertEqual(ctx.exception.reason, "non_finite_value")

        empty_store = OPCUANodeStore(clock_ms=self.clock)
        incomplete_bridge = OPCUABridge(store=empty_store, asset_id="opcua-empty", clock_ms=self.clock)
        with self.assertRaises(OPCUAQualityError) as ctx2:
            incomplete_bridge.observe(observation_id="obs-missing", target_position=0.0)
        self.assertEqual(ctx2.exception.reason, "missing_node")

    def test_uncertain_strict_vs_permissive_modes(self) -> None:
        uncertain_subcode = 0x408F0000  # UncertainLastUsableValue
        self.bridge.store.set_quality(self.nm.velocity, uncertain_subcode)

        # Strict mode (raise) rejects UNCERTAIN
        with self.assertRaises(OPCUAQualityError) as ctx:
            self.bridge.observe(observation_id="obs-unc-strict", target_position=1.0)
        self.assertEqual(ctx.exception.quality, OPCUAQuality.UNCERTAIN)
        self.assertEqual(ctx.exception.reason, "uncertain_quality_strict")

        # Strict mode (sentinel) triggers ActionGateway fallback
        strict_sentinel = OPCUABridge(
            store=self.bridge.store,
            asset_id="opcua-cell-01",
            strict_quality=True,
            fail_closed_mode="sentinel",
            clock_ms=self.clock,
        )
        sentinel_obs = strict_sentinel.observe(observation_id="obs-unc-sent", target_position=1.0)
        self.assertTrue(sentinel_obs.metadata["fail_closed"])
        self.assertTrue(math.isnan(sentinel_obs.timestamp_ms))

        # Permissive mode allows UNCERTAIN and propagates quality metadata
        permissive_bridge = OPCUABridge(
            store=self.bridge.store,
            asset_id="opcua-cell-01",
            strict_quality=False,
            fail_closed_mode="raise",
            clock_ms=self.clock,
        )
        obs = permissive_bridge.observe(observation_id="obs-unc-perm", target_position=1.0)
        self.assertFalse(obs.metadata["fail_closed"])
        self.assertEqual(obs.metadata["opcua_quality"], OPCUAQuality.UNCERTAIN)
        self.assertEqual(obs.metadata["opcua_quality_name"], "UNCERTAIN")
        self.assertEqual(obs.metadata["node_status_codes"][self.nm.velocity], uncertain_subcode)

        # Permissive mode STILL fails closed on BAD quality
        self.bridge.store.set_quality(self.nm.velocity, OPCUAQuality.BAD)
        with self.assertRaises(OPCUAQualityError) as ctx_bad:
            permissive_bridge.observe(observation_id="obs-bad-perm", target_position=1.0)
        self.assertEqual(ctx_bad.exception.quality, OPCUAQuality.BAD)


class TestOPCUASubscriptionsBrowsingAndWriteBack(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = _FakeClock(start_ms=2000.0)
        self.bridge = OPCUABridge(asset_id="opcua-cell-02", clock_ms=self.clock)
        self.nm = self.bridge.node_map

    def tearDown(self) -> None:
        self.bridge.close()

    def test_browse_hierarchy_single_and_recursive(self) -> None:
        root_children = self.bridge.browse(OPCUANodeStore.ROOT_NODE_ID, recursive=False)
        self.assertEqual([r.node_id for r in root_children], ["ns=2;s=Cell"])
        self.assertTrue(root_children[0].has_children)

        cell_children = self.bridge.browse("ns=2;s=Cell", recursive=False)
        expected_ids = sorted(
            [
                self.nm.position,
                self.nm.velocity,
                self.nm.safety_ok,
                self.nm.temperature_c,
                self.nm.command_action,
                self.nm.command_sequence,
            ]
        )
        self.assertEqual([r.node_id for r in cell_children], expected_ids)

        recursive = self.bridge.browse(OPCUANodeStore.ROOT_NODE_ID, recursive=True)
        self.assertEqual([r.node_id for r in recursive], ["ns=2;s=Cell", *expected_ids])

    def test_subscription_notifications_and_unsubscribe(self) -> None:
        received: list[OPCUASubscriptionEvent] = []

        def _on_event(evt: OPCUASubscriptionEvent) -> None:
            # Verify re-entrant read inside callback does not deadlock
            _ = self.bridge.store.read(evt.node_id)
            received.append(evt)

        sub_id = self.bridge.subscribe(
            [self.nm.position, self.nm.command_action],
            _on_event,
            include_initial=True,
        )
        self.assertEqual(len(received), 2)
        self.assertIsNone(received[0].old_value)

        self.clock.advance(10.0)
        self.bridge.store.write(self.nm.position, 0.75, bypass_writable=True)
        self.assertEqual(len(received), 3)
        self.assertEqual(received[-1].node_id, self.nm.position)
        self.assertEqual(received[-1].old_value.value, 0.0)
        self.assertEqual(received[-1].new_value.value, 0.75)

        # Quality change also emits notification
        self.bridge.store.set_quality(self.nm.position, OPCUAQuality.UNCERTAIN)
        self.assertEqual(len(received), 4)
        self.assertIs(received[-1].new_value.quality, OPCUAQuality.UNCERTAIN)

        # Unsubscribe stops further notifications
        self.assertTrue(self.bridge.unsubscribe(sub_id))
        self.assertFalse(self.bridge.unsubscribe(sub_id))
        self.bridge.store.write(self.nm.position, 0.99, bypass_writable=True)
        self.assertEqual(len(received), 4)

    def test_write_back_parity_and_quality_verification(self) -> None:
        # Writable node succeeds with read-back parity
        rb = self.bridge.write_back(self.nm.command_action, 1.125, verify_quality=True)
        self.assertAlmostEqual(rb.value, 1.125)
        self.assertIs(rb.quality, OPCUAQuality.GOOD)

        # Read-only node fails with OPCUAWriteError
        with self.assertRaises(OPCUAWriteError) as ctx_ro:
            self.bridge.write_back(self.nm.position, 5.0)
        self.assertEqual(ctx_ro.exception.reason, "node_not_writable")

        # Writable node with BAD quality fails quality verification
        self.bridge.store.set_quality(self.nm.command_action, OPCUAQuality.BAD)
        with self.assertRaises(OPCUAQualityError) as ctx_bad:
            self.bridge.write_back(self.nm.command_action, 0.5, verify_quality=True)
        self.assertEqual(ctx_bad.exception.quality, OPCUAQuality.BAD)

        # Corrupted write-back fails parity check
        corrupt_store = _CorruptingWriteStore(clock_ms=self.clock)
        corrupt_store.register_node(self.nm.command_action, 0.0, writable=True)
        corrupt_bridge = OPCUABridge(store=corrupt_store, asset_id="opcua-corrupt", clock_ms=self.clock)
        with self.assertRaises(OPCUAWriteError) as ctx_par:
            corrupt_bridge.write_back(self.nm.command_action, 1.0, verify_quality=True)
        self.assertEqual(ctx_par.exception.reason, "write_back_parity_mismatch")

    def test_apply_command_envelope_and_fail_closed_rejection(self) -> None:
        cmd = make_envelope(
            session_id="sess-opcua-1",
            sequence=7,
            observation_id="obs-7",
            asset_id="opcua-cell-02",
            action=(0.65,),
            deadline_ms=self.clock.now_ms + 200.0,
        )
        ack = self.bridge.apply(cmd)
        self.assertEqual(ack.status, "applied")
        verify_acknowledgement(cmd, ack)
        self.assertAlmostEqual(self.bridge.store.read(self.nm.command_action).value, 0.65)
        self.assertEqual(self.bridge.store.read(self.nm.command_sequence).value, 7)

        # Safety node BAD -> command rejected fail-closed
        self.bridge.store.set_quality(self.nm.safety_ok, OPCUAQuality.BAD)
        cmd2 = make_envelope(
            session_id="sess-opcua-1",
            sequence=8,
            observation_id="obs-8",
            asset_id="opcua-cell-02",
            action=(0.90,),
            deadline_ms=self.clock.now_ms + 200.0,
        )
        ack2 = self.bridge.apply(cmd2)
        self.assertEqual(ack2.status, "rejected")
        # Previous verified command value remains untouched
        self.assertAlmostEqual(self.bridge.store.read(self.nm.command_action).value, 0.65)

        # Missing node raises OPCUANodeNotFoundError on direct store read
        with self.assertRaises(OPCUANodeNotFoundError):
            self.bridge.store.read("ns=2;s=DoesNotExist")


if __name__ == "__main__":
    unittest.main()
