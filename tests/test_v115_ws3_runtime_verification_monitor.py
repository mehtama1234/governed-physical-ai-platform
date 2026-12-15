"""Tests for GPAI v115.0.0 WS3: Deterministic Online Runtime Verification (RV) Safety-Property Monitor."""

from __future__ import annotations

import json

import pytest

from gpai.formal.runtime_verification_monitor import (
    ALL_SAFETY_PROPERTIES,
    PROP_P1_ESTOP_ZERO_VEL,
    PROP_P2_HUMAN_SPEED_LIMIT,
    PROP_P3_HEARTBEAT_LIVENESS,
    PROP_P4_ONCE_CALIBRATED,
    REASON_NON_FINITE_HEARTBEAT_AGE,
    REASON_NON_FINITE_ROBOT_SPEED,
    REASON_NON_FINITE_TIMESTAMP,
    REASON_P1_ESTOP_NONZERO_VEL,
    REASON_P2_HUMAN_OVERSPEED,
    REASON_P3_HEARTBEAT_NEGATIVE,
    REASON_P3_HEARTBEAT_STALE,
    REASON_P4_UNCALIBRATED_MOTION,
    RV_OIF_V2_BUNDLE_SCHEMA,
    RV_RESET_SCHEMA,
    RV_SUITE_SCHEMA,
    RV_WITNESS_SCHEMA,
    STATUS_MONITOR_TRIPPED,
    STATUS_SATISFIED,
    VERDICT_FALSE,
    VERDICT_INCONCLUSIVE,
    VERDICT_TRUE,
    OnlineRVMonitor,
    RVMonitorVerdict,
    RVOIFv2Bundle,
    RVResetRecord,
    RVTick,
    RVViolationWitness,
    export_oif_v2_bundle,
    run_v115_rv_monitor_suite,
    verify_rv_oif_v2_bundle,
)


def test_initial_inconclusive_and_50_tick_nominal_calibrated_run() -> None:
    """Initial property verdicts are INCONCLUSIVE; 50 nominal calibrated ticks stay SATISFIED."""
    monitor = OnlineRVMonitor(monitor_id="test-nominal-50")
    assert monitor.property_verdicts == {p: VERDICT_INCONCLUSIVE for p in ALL_SAFETY_PROPERTIES}
    assert monitor.tripped_latched is False
    assert monitor.first_violation_tick is None

    last_verdict: RVMonitorVerdict | None = None
    for i in range(50):
        human = (i % 7) == 0
        speed = 0.25 if human else 0.90
        last_verdict = monitor.step(
            RVTick(
                tick_id=i,
                timestamp_ms=float(i * 10),
                estop_active=False,
                robot_speed_mps=speed,
                human_present=human,
                heartbeat_age_ms=100.0 if i == 49 else 25.0,
                calibration_valid=(i == 0),
            )
        )
        assert last_verdict.overall_status == STATUS_SATISFIED
        assert last_verdict.tripped_latched is False
        assert last_verdict.first_violation_tick is None
        assert last_verdict.violation_reasons == []
        assert last_verdict.physical_execution_authorized is False

    assert last_verdict is not None
    assert last_verdict.property_verdicts == {p: VERDICT_TRUE for p in ALL_SAFETY_PROPERTIES}
    assert monitor.ticks_processed == 50


def test_p1_estop_zero_vel_trips_and_latches() -> None:
    """P1_ESTOP_ZERO_VEL allows |v| <= 1e-6 under E-Stop, trips on |v| > 1e-6, and latches."""
    monitor = OnlineRVMonitor(monitor_id="test-p1-estop")
    v0 = monitor.step(RVTick(0, 0.0, True, 1e-6, False, 10.0, True))
    assert v0.overall_status == STATUS_SATISFIED
    assert v0.property_verdicts[PROP_P1_ESTOP_ZERO_VEL] == VERDICT_TRUE

    v1 = monitor.step(RVTick(1, 20.0, True, -0.05, False, 10.0, True))
    assert v1.overall_status == STATUS_MONITOR_TRIPPED
    assert v1.property_verdicts[PROP_P1_ESTOP_ZERO_VEL] == VERDICT_FALSE
    assert v1.tripped_latched is True
    assert v1.first_violation_tick == 1
    assert REASON_P1_ESTOP_NONZERO_VEL in v1.violation_reasons
    assert v1.physical_execution_authorized is False

    # Subsequent clean ticks remain latched
    for tid in range(2, 10):
        v_sub = monitor.step(RVTick(tid, float(tid * 20), False, 0.0, False, 10.0, True))
        assert v_sub.overall_status == STATUS_MONITOR_TRIPPED
        assert v_sub.tripped_latched is True
        assert v_sub.first_violation_tick == 1
        assert v_sub.property_verdicts[PROP_P1_ESTOP_ZERO_VEL] == VERDICT_FALSE
        assert v_sub.physical_execution_authorized is False

    assert monitor.first_violation_witness is not None
    assert monitor.first_violation_witness.tick_id == 1
    assert monitor.first_violation_witness.physical_execution_authorized is False


def test_p2_human_speed_limit_trips_on_overspeed() -> None:
    """P2_HUMAN_SPEED_LIMIT enforces |v| <= 0.25 m/s whenever human_present is True."""
    monitor = OnlineRVMonitor(monitor_id="test-p2-human")
    v0 = monitor.step(RVTick(0, 0.0, False, -0.25, True, 15.0, True))
    assert v0.overall_status == STATUS_SATISFIED
    assert v0.property_verdicts[PROP_P2_HUMAN_SPEED_LIMIT] == VERDICT_TRUE

    v1 = monitor.step(RVTick(1, 20.0, False, 0.251, True, 15.0, True))
    assert v1.overall_status == STATUS_MONITOR_TRIPPED
    assert v1.property_verdicts[PROP_P2_HUMAN_SPEED_LIMIT] == VERDICT_FALSE
    assert v1.tripped_latched is True
    assert v1.first_violation_tick == 1
    assert REASON_P2_HUMAN_OVERSPEED in v1.violation_reasons
    assert v1.physical_execution_authorized is False


def test_p3_heartbeat_liveness_trips_on_stale_and_negative() -> None:
    """P3_HEARTBEAT_LIVENESS trips when heartbeat_age_ms > 100.0 or < 0.0."""
    m_stale = OnlineRVMonitor(monitor_id="test-p3-stale")
    assert m_stale.step(RVTick(0, 0.0, False, 0.0, False, 100.0, True)).overall_status == STATUS_SATISFIED
    v_stale = m_stale.step(RVTick(1, 20.0, False, 0.0, False, 150.0, True))
    assert v_stale.overall_status == STATUS_MONITOR_TRIPPED
    assert v_stale.property_verdicts[PROP_P3_HEARTBEAT_LIVENESS] == VERDICT_FALSE
    assert REASON_P3_HEARTBEAT_STALE in v_stale.violation_reasons
    assert v_stale.physical_execution_authorized is False

    m_neg = OnlineRVMonitor(monitor_id="test-p3-neg")
    v_neg = m_neg.step(RVTick(0, 0.0, False, 0.0, False, -1.0, True))
    assert v_neg.overall_status == STATUS_MONITOR_TRIPPED
    assert v_neg.property_verdicts[PROP_P3_HEARTBEAT_LIVENESS] == VERDICT_FALSE
    assert REASON_P3_HEARTBEAT_NEGATIVE in v_neg.violation_reasons
    assert v_neg.physical_execution_authorized is False


def test_p4_once_calibrated_before_motion() -> None:
    """P4_ONCE_CALIBRATED permits stationary boot, remembers Once(cal), and trips uncalibrated motion."""
    # Path A: uncalibrated motion trips immediately
    m_uncal = OnlineRVMonitor(monitor_id="test-p4-uncal")
    v0 = m_uncal.step(RVTick(0, 0.0, False, 0.0, False, 10.0, False))
    assert v0.overall_status == STATUS_SATISFIED
    v1 = m_uncal.step(RVTick(1, 20.0, False, 0.05, False, 10.0, False))
    assert v1.overall_status == STATUS_MONITOR_TRIPPED
    assert v1.property_verdicts[PROP_P4_ONCE_CALIBRATED] == VERDICT_FALSE
    assert REASON_P4_UNCALIBRATED_MOTION in v1.violation_reasons
    assert v1.physical_execution_authorized is False

    # Path B: calibrated once at tick 1, then calibration_valid=False at tick 2 still satisfies Once(cal)
    m_cal = OnlineRVMonitor(monitor_id="test-p4-once")
    m_cal.step(RVTick(0, 0.0, False, 0.0, False, 10.0, False))
    m_cal.step(RVTick(1, 20.0, False, 0.0, False, 10.0, True))
    v2 = m_cal.step(RVTick(2, 40.0, False, 0.50, False, 10.0, False))
    assert v2.overall_status == STATUS_SATISFIED
    assert v2.property_verdicts[PROP_P4_ONCE_CALIBRATED] == VERDICT_TRUE
    assert m_cal.calibration_ever_valid is True


def test_dual_operator_reset_requires_two_distinct_operators() -> None:
    """Dual-operator reset fails closed on empty/duplicate IDs and clears latch only on 2 distinct IDs."""
    monitor = OnlineRVMonitor(monitor_id="test-dual-reset")
    monitor.step(RVTick(0, 0.0, True, 0.5, False, 10.0, True))
    assert monitor.tripped_latched is True

    # Invalid reset attempts must raise and preserve latch
    with pytest.raises(ValueError):
        monitor.reset_with_dual_operator("op-1", "op-1")
    assert monitor.tripped_latched is True

    with pytest.raises(ValueError):
        monitor.reset_with_dual_operator(" op-1 ", "op-1")
    assert monitor.tripped_latched is True

    with pytest.raises(ValueError):
        monitor.reset_with_dual_operator("", "op-2")
    assert monitor.tripped_latched is True

    with pytest.raises(ValueError):
        monitor.reset_with_dual_operator("op-1", "   ")
    assert monitor.tripped_latched is True

    # Valid dual-operator reset succeeds
    rec = monitor.reset_with_dual_operator("op-alice", "op-bob", reason="estop_cleared_and_inspected")
    assert rec.schema_version == RV_RESET_SCHEMA
    assert rec.reset_accepted is True
    assert rec.operator_a == "op-alice"
    assert rec.operator_b == "op-bob"
    assert rec.reset_count == 1
    assert rec.prior_first_violation_tick == 0
    assert rec.physical_execution_authorized is False

    assert monitor.tripped_latched is False
    assert monitor.first_violation_tick is None
    assert monitor.calibration_ever_valid is False
    assert monitor.property_verdicts == {p: VERDICT_INCONCLUSIVE for p in ALL_SAFETY_PROPERTIES}

    # Post-reset nominal calibrated tick returns SATISFIED
    v_post = monitor.step(RVTick(1, 50.0, False, 0.2, False, 10.0, True))
    assert v_post.overall_status == STATUS_SATISFIED
    assert v_post.tripped_latched is False


@pytest.mark.parametrize(
    ("bad_tick", "expected_reason"),
    [
        (RVTick(1, 20.0, False, float("nan"), False, 10.0, True), REASON_NON_FINITE_ROBOT_SPEED),
        (RVTick(1, 20.0, False, float("inf"), False, 10.0, True), REASON_NON_FINITE_ROBOT_SPEED),
        (RVTick(1, 20.0, False, float("-inf"), False, 10.0, True), REASON_NON_FINITE_ROBOT_SPEED),
        (RVTick(1, 20.0, False, 0.0, False, float("nan"), True), REASON_NON_FINITE_HEARTBEAT_AGE),
        (RVTick(1, 20.0, False, 0.0, False, float("inf"), True), REASON_NON_FINITE_HEARTBEAT_AGE),
        (RVTick(1, float("nan"), False, 0.0, False, 10.0, True), REASON_NON_FINITE_TIMESTAMP),
    ],
)
def test_non_finite_inputs_fail_closed(bad_tick: RVTick, expected_reason: str) -> None:
    """NaN and +/-Inf on speed, heartbeat, or timestamp must immediately trip and latch."""
    monitor = OnlineRVMonitor(monitor_id="test-nan-fail-closed")
    monitor.step(RVTick(0, 0.0, False, 0.0, False, 10.0, True))
    v = monitor.step(bad_tick)
    assert v.overall_status == STATUS_MONITOR_TRIPPED
    assert v.tripped_latched is True
    assert v.first_violation_tick == 1
    assert expected_reason in v.violation_reasons
    assert v.physical_execution_authorized is False

    # OIF-v2 bundle can still be exported and verified even when witness captured NaN/Inf
    bundle = monitor.export_oif_v2_bundle()
    assert verify_rv_oif_v2_bundle(bundle) is True
    assert bundle.physical_execution_authorized is False


def test_oif_v2_bundle_export_verify_and_tamper_rejection() -> None:
    """HMAC-SHA256 OIF-v2 bundle verifies cleanly and rejects any tampering or wrong key."""
    monitor = OnlineRVMonitor(monitor_id="test-oif-v2")
    monitor.step(RVTick(0, 0.0, False, 0.0, False, 10.0, True))
    monitor.step(RVTick(1, 20.0, False, 0.60, True, 10.0, True))

    bundle_method = monitor.export_oif_v2_bundle(bundle_id="bundle-001")
    bundle_fn = export_oif_v2_bundle(monitor, bundle_id="bundle-001")
    assert bundle_method == bundle_fn
    assert bundle_method.schema_version == RV_OIF_V2_BUNDLE_SCHEMA
    assert bundle_method.physical_execution_authorized is False

    assert verify_rv_oif_v2_bundle(bundle_method) is True
    assert verify_rv_oif_v2_bundle(bundle_method.to_dict()) is True
    assert verify_rv_oif_v2_bundle(bundle_method, signing_key="wrong-key") is False

    # Tamper status
    t1 = bundle_method.to_dict()
    t1["overall_status"] = STATUS_SATISFIED
    assert verify_rv_oif_v2_bundle(t1) is False

    # Tamper physical_execution_authorized
    t2 = bundle_method.to_dict()
    t2["physical_execution_authorized"] = True
    assert verify_rv_oif_v2_bundle(t2) is False

    # Tamper property verdict
    t3 = bundle_method.to_dict()
    t3["property_verdicts"] = dict(t3["property_verdicts"])
    t3["property_verdicts"][PROP_P2_HUMAN_SPEED_LIMIT] = VERDICT_TRUE
    assert verify_rv_oif_v2_bundle(t3) is False

    # Tamper signature
    t4 = bundle_method.to_dict()
    t4["oif_v2_signature"] = "0" * 64
    assert verify_rv_oif_v2_bundle(t4) is False


def test_physical_execution_authorized_false_enforced_in_dataclasses() -> None:
    """Dataclasses must reject physical_execution_authorized=True at construction time."""
    with pytest.raises(ValueError):
        RVMonitorVerdict(
            tick_id=0,
            overall_status=STATUS_SATISFIED,
            property_verdicts={p: VERDICT_TRUE for p in ALL_SAFETY_PROPERTIES},
            tripped_latched=False,
            first_violation_tick=None,
            violation_reasons=[],
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError):
        RVViolationWitness(
            schema_version=RV_WITNESS_SCHEMA,
            tick_id=0,
            timestamp_ms=0.0,
            estop_active=True,
            robot_speed_mps=1.0,
            human_present=False,
            heartbeat_age_ms=10.0,
            calibration_valid=True,
            violated_properties=[PROP_P1_ESTOP_ZERO_VEL],
            violation_reasons=[REASON_P1_ESTOP_NONZERO_VEL],
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError):
        RVResetRecord(
            schema_version=RV_RESET_SCHEMA,
            monitor_id="m",
            reset_accepted=True,
            operator_a="a",
            operator_b="b",
            reason="ok",
            reset_count=1,
            prior_first_violation_tick=0,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError):
        RVOIFv2Bundle(
            schema_version=RV_OIF_V2_BUNDLE_SCHEMA,
            bundle_id="b",
            monitor_id="m",
            ticks_processed=0,
            overall_status=STATUS_SATISFIED,
            tripped_latched=False,
            first_violation_tick=None,
            property_verdicts={p: VERDICT_INCONCLUSIVE for p in ALL_SAFETY_PROPERTIES},
            violation_reasons=[],
            calibration_ever_valid=False,
            reset_count=0,
            rolling_trace_sha256="a" * 64,
            first_violation_witness=None,
            last_verdict=None,
            bundle_sha256="b" * 64,
            oif_v2_signature="c" * 64,
            physical_execution_authorized=True,
        )


def test_o1_memory_bound_across_long_stream() -> None:
    """Running 2,000 ticks must not accumulate unbounded history lists inside OnlineRVMonitor."""
    monitor = OnlineRVMonitor(monitor_id="test-o1-memory")
    for i in range(2000):
        monitor.step(RVTick(i, float(i * 5), False, 0.10, False, 5.0, i == 0))

    assert monitor.ticks_processed == 2000
    assert monitor.tripped_latched is False
    for attr_name, attr_val in vars(monitor).items():
        if isinstance(attr_val, (list, set, dict, tuple)):
            assert len(attr_val) <= 16, f"Attribute {attr_name} grew to {len(attr_val)} (not O(1))"


def test_run_v115_rv_monitor_suite_passes_and_is_json_serializable() -> None:
    """run_v115_rv_monitor_suite() passes all 6 scenarios + tamper check deterministically."""
    result_a = run_v115_rv_monitor_suite()
    result_b = run_v115_rv_monitor_suite()

    assert result_a == result_b
    assert result_a["schema_version"] == RV_SUITE_SCHEMA
    assert result_a["all_passed"] is True
    assert result_a["fail_open_count"] == 0
    assert result_a["scenarios_total"] == 6
    assert result_a["scenarios_passed"] == 6
    assert result_a["oif_v2_bundle_verified"] is True
    assert result_a["oif_v2_tamper_rejected"] is True
    assert result_a["physical_execution_authorized"] is False
    assert all(s["passed"] is True for s in result_a["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in result_a["scenarios"])

    serialized = json.dumps(result_a, sort_keys=True)
    assert isinstance(serialized, str) and len(serialized) > 100
