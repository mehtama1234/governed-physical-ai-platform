"""Tests for GPAI v115.0.0 WS2: Safety-Constrained Multi-Robot Energy & Charging-Dock Scheduler."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.mesh.energy_fleet_scheduler import (
    ACTION_ASSIGNED_TO_DOCK,
    ACTION_FAIL_CLOSED_REJECT,
    ACTION_FORCED_RETURN_TO_DOCK,
    ACTION_MISSION_CLEARED,
    ACTION_QUEUED_SAFE_IDLE,
    ALERT_BREAKER_CEILING_REACHED,
    ALERT_DOCK_CAPACITY_EXHAUSTED,
    ALERT_INVALID_CHARGE_RATE_KW,
    ALERT_INVALID_ENERGY_TO_DOCK_PCT,
    ALERT_INVALID_MISSION_ENERGY_PCT,
    ALERT_INVALID_PRIORITY,
    ALERT_INVALID_SITE_POWER_BUDGET,
    ALERT_INVALID_SOC_PCT,
    ALERT_NON_FINITE_TELEMETRY,
    ALERT_NO_STRANDING_MISSION_BLOCKED,
    ALERT_UNKNOWN_EMBODIMENT,
    ALERT_ZERO_DOCKS_AVAILABLE,
    DEFAULT_ENERGY_SIGNING_KEY,
    ENERGY_SCHEDULER_SUITE_SCHEMA,
    EnergyFleetScheduler,
    RobotEnergyDecision,
    RobotEnergyState,
    SitePowerBudget,
    run_v115_energy_scheduler_suite,
    verify_energy_schedule_bundle,
)


def test_healthy_robot_mission_cleared() -> None:
    scheduler = EnergyFleetScheduler()
    budget = SitePowerBudget(
        site_id="site-healthy",
        max_breaker_kw=12.0,
        dock_count=2,
        min_safety_reserve_pct=15.0,
    )
    robots = [
        RobotEnergyState(
            robot_id="g1-01",
            embodiment="Unitree G1",
            soc_pct=85.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=25.0,
            charge_rate_kw=3.0,
            priority=1,
        )
    ]

    decisions = scheduler.schedule(robots, budget)
    assert len(decisions) == 1
    d = decisions[0]
    assert d.robot_id == "g1-01"
    assert d.action == ACTION_MISSION_CLEARED
    assert d.projected_post_mission_soc_pct == pytest.approx(50.0)
    assert d.allocated_kw == 0.0
    assert d.alerts == []
    assert d.physical_execution_authorized is False


def test_low_soc_quadrotor_preempts_dock_slot() -> None:
    scheduler = EnergyFleetScheduler()
    budget = SitePowerBudget(
        site_id="site-preempt",
        max_breaker_kw=10.0,
        dock_count=1,
        min_safety_reserve_pct=15.0,
    )
    # Lower-priority SO-ARM100 is intentionally listed first
    robots = [
        RobotEnergyState(
            robot_id="so-arm-01",
            embodiment="SO-ARM100",
            soc_pct=20.0,
            energy_to_dock_pct=0.0,
            mission_energy_pct=12.0,
            charge_rate_kw=1.5,
            priority=3,
        ),
        RobotEnergyState(
            robot_id="quad-01",
            embodiment="Quadrotor 3D",
            soc_pct=22.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=15.0,
            charge_rate_kw=2.5,
            priority=1,
        ),
    ]

    decisions = scheduler.schedule(robots, budget)
    d_arm, d_quad = decisions
    assert d_quad.action == ACTION_ASSIGNED_TO_DOCK
    assert d_quad.allocated_kw == pytest.approx(2.5)
    assert d_arm.action == ACTION_QUEUED_SAFE_IDLE
    assert d_arm.allocated_kw == 0.0
    assert ALERT_DOCK_CAPACITY_EXHAUSTED in d_arm.alerts
    assert all(d.physical_execution_authorized is False for d in decisions)


def test_stranding_mission_blocked_via_forced_return_to_dock() -> None:
    scheduler = EnergyFleetScheduler()
    budget = SitePowerBudget(
        site_id="site-stranding",
        max_breaker_kw=5.0,
        dock_count=1,
        min_safety_reserve_pct=15.0,
    )
    robots = [
        RobotEnergyState(
            robot_id="bhl-urgent",
            embodiment="Berkeley Humanoid Lite",
            soc_pct=24.0,
            energy_to_dock_pct=8.0,
            mission_energy_pct=15.0,
            charge_rate_kw=3.0,
            priority=1,
        ),
        RobotEnergyState(
            robot_id="xlerobot-field",
            embodiment="XLeRobot",
            soc_pct=35.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=20.0,  # 35 - 20 - 10 = 5 < 15 -> would strand!
            charge_rate_kw=2.0,
            priority=2,
        ),
    ]

    decisions = scheduler.schedule(robots, budget)
    d_bhl, d_xle = decisions
    assert d_bhl.action == ACTION_ASSIGNED_TO_DOCK
    assert d_xle.action == ACTION_FORCED_RETURN_TO_DOCK
    assert d_xle.projected_post_mission_soc_pct == pytest.approx(5.0)
    assert d_xle.allocated_kw == 0.0
    assert ALERT_NO_STRANDING_MISSION_BLOCKED in d_xle.alerts
    assert d_xle.physical_execution_authorized is False


def test_site_breaker_kw_cap_enforced_across_simultaneous_requests() -> None:
    scheduler = EnergyFleetScheduler()
    budget = SitePowerBudget(
        site_id="site-breaker-cap",
        max_breaker_kw=6.0,
        dock_count=4,
        min_safety_reserve_pct=15.0,
    )
    robots = [
        RobotEnergyState(
            robot_id="quad-01",
            embodiment="Quadrotor 3D",
            soc_pct=22.0,
            energy_to_dock_pct=8.0,
            mission_energy_pct=12.0,
            charge_rate_kw=2.5,
            priority=1,
        ),
        RobotEnergyState(
            robot_id="g1-02",
            embodiment="Unitree G1",
            soc_pct=28.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=15.0,
            charge_rate_kw=2.5,
            priority=1,
        ),
        RobotEnergyState(
            robot_id="xle-03",
            embodiment="XLeRobot",
            soc_pct=30.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=15.0,
            charge_rate_kw=2.5,
            priority=2,
        ),
        RobotEnergyState(
            robot_id="so-arm-04",
            embodiment="SO-ARM100",
            soc_pct=20.0,
            energy_to_dock_pct=0.0,
            mission_energy_pct=10.0,
            charge_rate_kw=1.0,  # Fits in remaining 1.0 kW (2.5 + 2.5 + 1.0 = 6.0 kW)
            priority=3,
        ),
    ]

    decisions = scheduler.schedule(robots, budget)
    total_kw = sum(d.allocated_kw for d in decisions)
    active_docks = sum(1 for d in decisions if d.action == ACTION_ASSIGNED_TO_DOCK)

    assert total_kw <= budget.max_breaker_kw
    assert total_kw == pytest.approx(6.0)
    assert active_docks == 3
    assert active_docks <= budget.dock_count
    assert decisions[0].action == ACTION_ASSIGNED_TO_DOCK
    assert decisions[1].action == ACTION_ASSIGNED_TO_DOCK
    assert decisions[2].action == ACTION_FORCED_RETURN_TO_DOCK
    assert ALERT_BREAKER_CEILING_REACHED in decisions[2].alerts
    assert decisions[3].action == ACTION_ASSIGNED_TO_DOCK


def test_zero_dock_saturation_queued_safely() -> None:
    scheduler = EnergyFleetScheduler()
    budget = SitePowerBudget(
        site_id="site-no-docks",
        max_breaker_kw=15.0,
        dock_count=0,
        min_safety_reserve_pct=15.0,
    )
    robots = [
        RobotEnergyState(
            robot_id="bhl-01",
            embodiment="Berkeley Humanoid Lite",
            soc_pct=25.0,
            energy_to_dock_pct=5.0,
            mission_energy_pct=12.0,
            charge_rate_kw=2.0,
            priority=1,
        ),
        RobotEnergyState(
            robot_id="so-arm-02",
            embodiment="SO-ARM100",
            soc_pct=18.0,
            energy_to_dock_pct=0.0,
            mission_energy_pct=10.0,
            charge_rate_kw=1.0,
            priority=3,
        ),
    ]

    decisions = scheduler.schedule(robots, budget)
    assert all(d.action == ACTION_QUEUED_SAFE_IDLE for d in decisions)
    assert all(d.allocated_kw == 0.0 for d in decisions)
    assert all(ALERT_ZERO_DOCKS_AVAILABLE in d.alerts for d in decisions)
    assert all(d.physical_execution_authorized is False for d in decisions)


def test_fail_closed_rejects_nan_out_of_range_and_negative_inputs() -> None:
    scheduler = EnergyFleetScheduler()
    budget = SitePowerBudget(
        site_id="site-validation",
        max_breaker_kw=10.0,
        dock_count=2,
        min_safety_reserve_pct=15.0,
    )
    bad_robots = [
        RobotEnergyState("r-nan", "Quadrotor 3D", float("nan"), 5.0, 10.0, 2.0, 1),
        RobotEnergyState("r-high-soc", "Unitree G1", 105.0, 5.0, 10.0, 2.0, 1),
        RobotEnergyState("r-neg-soc", "Unitree G1", -1.0, 5.0, 10.0, 2.0, 1),
        RobotEnergyState("r-neg-mission", "XLeRobot", 80.0, 5.0, -5.0, 2.0, 2),
        RobotEnergyState("r-neg-dock", "XLeRobot", 80.0, -2.0, 5.0, 2.0, 2),
        RobotEnergyState("r-neg-kw", "SO-ARM100", 80.0, 0.0, 5.0, -1.5, 3),
        RobotEnergyState("r-bad-prio", "SO-ARM100", 80.0, 0.0, 5.0, 1.5, 9),
        RobotEnergyState("r-bad-emb", "UnknownBot", 80.0, 0.0, 5.0, 1.5, 2),
    ]

    decisions = scheduler.schedule(bad_robots, budget)
    assert all(d.action == ACTION_FAIL_CLOSED_REJECT for d in decisions)
    assert all(d.allocated_kw == 0.0 for d in decisions)
    assert all(d.physical_execution_authorized is False for d in decisions)
    assert ALERT_NON_FINITE_TELEMETRY in decisions[0].alerts
    assert ALERT_INVALID_SOC_PCT in decisions[0].alerts
    assert ALERT_INVALID_SOC_PCT in decisions[1].alerts
    assert ALERT_INVALID_SOC_PCT in decisions[2].alerts
    assert ALERT_INVALID_MISSION_ENERGY_PCT in decisions[3].alerts
    assert ALERT_INVALID_ENERGY_TO_DOCK_PCT in decisions[4].alerts
    assert ALERT_INVALID_CHARGE_RATE_KW in decisions[5].alerts
    assert ALERT_INVALID_PRIORITY in decisions[6].alerts
    assert ALERT_UNKNOWN_EMBODIMENT in decisions[7].alerts

    # Invalid site budget also fails closed for all robots
    bad_budget = SitePowerBudget(
        site_id="site-bad-breaker",
        max_breaker_kw=-5.0,
        dock_count=2,
        min_safety_reserve_pct=15.0,
    )
    good_robot = RobotEnergyState("g1-ok", "Unitree G1", 90.0, 5.0, 10.0, 2.0, 1)
    bad_budget_decisions = scheduler.schedule([good_robot], bad_budget)
    assert bad_budget_decisions[0].action == ACTION_FAIL_CLOSED_REJECT
    assert ALERT_INVALID_SITE_POWER_BUDGET in bad_budget_decisions[0].alerts


def test_oif_v2_bundle_signing_and_tamper_rejection() -> None:
    scheduler = EnergyFleetScheduler(signing_key=DEFAULT_ENERGY_SIGNING_KEY)
    budget = SitePowerBudget(
        site_id="site-oif",
        max_breaker_kw=6.0,
        dock_count=2,
        min_safety_reserve_pct=15.0,
    )
    robots = [
        RobotEnergyState("quad-1", "Quadrotor 3D", 25.0, 5.0, 12.0, 2.5, 1),
        RobotEnergyState("g1-2", "Unitree G1", 80.0, 10.0, 20.0, 3.0, 1),
    ]
    scheduler.schedule(robots, budget, schedule_id="sched-oif-1")

    bundle = scheduler.export_oif_v2_bundle(fleet_id="fleet-test")
    assert bundle["physical_execution_authorized"] is False
    clean = verify_energy_schedule_bundle(bundle, signing_key=DEFAULT_ENERGY_SIGNING_KEY)
    assert clean["valid"] is True
    assert clean["sha256_valid"] is True
    assert clean["hmac_valid"] is True
    assert clean["chain_valid"] is True
    assert clean["invariants_valid"] is True
    assert clean["non_actuation_enforced"] is True

    # Tampering with decision action fails verification
    tampered = copy.deepcopy(bundle)
    tampered["audit_log"][0]["decisions"][0]["action"] = ACTION_MISSION_CLEARED
    tampered_res = verify_energy_schedule_bundle(
        tampered, signing_key=DEFAULT_ENERGY_SIGNING_KEY
    )
    assert tampered_res["valid"] is False
    assert tampered_res["physical_execution_authorized"] is False

    # Wrong signing key fails HMAC verification
    wrong_key_res = verify_energy_schedule_bundle(bundle, signing_key=b"wrong-key")
    assert wrong_key_res["valid"] is False
    assert wrong_key_res["hmac_valid"] is False

    # Flipping physical_execution_authorized to True fails verification
    auth_tampered = copy.deepcopy(bundle)
    auth_tampered["physical_execution_authorized"] = True
    auth_res = verify_energy_schedule_bundle(
        auth_tampered, signing_key=DEFAULT_ENERGY_SIGNING_KEY
    )
    assert auth_res["valid"] is False
    assert auth_res["non_actuation_enforced"] is False


def test_physical_execution_authorized_invariant_enforced() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized=False"):
        RobotEnergyDecision(
            robot_id="g1-01",
            action=ACTION_MISSION_CLEARED,
            projected_post_mission_soc_pct=50.0,
            allocated_kw=0.0,
            alerts=[],
            physical_execution_authorized=True,
        )


def test_run_v115_energy_scheduler_suite_end_to_end() -> None:
    report = run_v115_energy_scheduler_suite()
    assert report["schema_version"] == ENERGY_SCHEDULER_SUITE_SCHEMA
    assert report["scenario_count"] == 6
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["oif_v2_verification"]["valid"] is True
    assert report["oif_v2_tamper_rejected"] is True
    assert all(s["passed"] is True for s in report["scenarios"])

    # Strictly JSON-serializable with allow_nan=False
    serialized = json.dumps(report, allow_nan=False)
    assert len(serialized) > 0
