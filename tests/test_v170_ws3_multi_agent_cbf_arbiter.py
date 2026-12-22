"""Tests for GPAI v170.0.0 WS3: Deterministic Multi-Agent CBF Conflict Arbiter."""

from __future__ import annotations

import math

import pytest

from gpai.formal.multi_agent_cbf_arbiter import (
    ACTION_CBF_SAFE_PROJECTION,
    ACTION_MULTI_AGENT_ALL_STOP,
    ACTION_NOMINAL_SAFE_PASS,
    AgentKinematics2D,
    CBFProofBundle,
    CBF_ARBITER_SUITE_SCHEMA,
    MultiAgentCBFArbiter,
    REASON_CBF_PROJECTION_INFEASIBLE,
    REASON_DUPLICATE_AGENT_ID,
    REASON_INITIAL_SAFETY_RADIUS_BREACHED,
    REASON_INSUFFICIENT_AGENTS,
    REASON_INVALID_MAX_SPEED,
    REASON_NON_FINITE_KINEMATICS,
    run_v170_cbf_arbiter_suite,
    verify_cbf_proof_bundle,
)


def test_nominal_safe_pass_preserves_commands_within_speed_limit() -> None:
    arbiter = MultiAgentCBFArbiter(safe_radius_m=1.5, alpha=1.0)
    agents = [
        AgentKinematics2D("a1", x=-2.0, y=0.0, vx_cmd=-0.5, vy_cmd=0.3, max_speed_mps=2.0),
        AgentKinematics2D("a2", x=2.0, y=0.0, vx_cmd=0.5, vy_cmd=-0.3, max_speed_mps=2.0),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="nominal_diverging")

    assert bundle.approved is True
    assert bundle.action == ACTION_NOMINAL_SAFE_PASS
    assert bundle.rejection_reasons == ()
    assert bundle.safe_velocities["a1"] == pytest.approx((-0.5, 0.3))
    assert bundle.safe_velocities["a2"] == pytest.approx((0.5, -0.3))
    assert bundle.min_barrier_h == pytest.approx(16.0 - 2.25)
    assert bundle.min_cbf_margin > 0.0
    assert bundle.physical_execution_authorized is False
    assert verify_cbf_proof_bundle(bundle) is True
    assert verify_cbf_proof_bundle(bundle.to_dict()) is True


def test_nominal_safe_pass_clamps_excessive_speed() -> None:
    arbiter = MultiAgentCBFArbiter(safe_radius_m=1.5, alpha=1.0)
    agents = [
        AgentKinematics2D("a1", x=-3.0, y=0.0, vx_cmd=-6.0, vy_cmd=8.0, max_speed_mps=2.0),
        AgentKinematics2D("a2", x=3.0, y=0.0, vx_cmd=3.0, vy_cmd=4.0, max_speed_mps=1.0),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="nominal_speed_clamped")

    assert bundle.approved is True
    assert bundle.action == ACTION_NOMINAL_SAFE_PASS
    assert math.hypot(*bundle.safe_velocities["a1"]) == pytest.approx(2.0)
    assert math.hypot(*bundle.safe_velocities["a2"]) == pytest.approx(1.0)
    assert bundle.physical_execution_authorized is False
    assert verify_cbf_proof_bundle(bundle) is True


def test_head_on_cbf_safe_projection_enforces_barrier_derivative() -> None:
    arbiter = MultiAgentCBFArbiter(safe_radius_m=1.5, alpha=1.0)
    agents = [
        AgentKinematics2D("left", x=-1.0, y=0.0, vx_cmd=2.0, vy_cmd=0.0, max_speed_mps=2.0),
        AgentKinematics2D("right", x=1.0, y=0.0, vx_cmd=-2.0, vy_cmd=0.0, max_speed_mps=2.0),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="head_on_projection")

    assert bundle.approved is True
    assert bundle.action == ACTION_CBF_SAFE_PROJECTION
    assert bundle.rejection_reasons == ()
    assert bundle.min_barrier_h == pytest.approx(4.0 - 2.25)
    assert bundle.min_cbf_margin >= -1e-9

    # Independently verify pairwise CBF inequality on returned velocities
    v_left = bundle.safe_velocities["left"]
    v_right = bundle.safe_velocities["right"]
    dx = -1.0 - 1.0
    h = dx * dx - 1.5 * 1.5
    h_dot = 2.0 * dx * (v_left[0] - v_right[0])
    assert h_dot + 1.0 * h >= -1e-9
    assert math.hypot(*v_left) <= 2.0 + 1e-9
    assert math.hypot(*v_right) <= 2.0 + 1e-9
    assert verify_cbf_proof_bundle(bundle) is True


def test_three_agent_intersection_cbf_safe_projection() -> None:
    arbiter = MultiAgentCBFArbiter(safe_radius_m=1.5, alpha=1.0)
    agents = [
        AgentKinematics2D("r1", x=1.6, y=0.0, vx_cmd=-1.8, vy_cmd=0.0, max_speed_mps=2.0),
        AgentKinematics2D("r2", x=-0.8, y=1.4, vx_cmd=0.9, vy_cmd=-1.6, max_speed_mps=2.0),
        AgentKinematics2D("r3", x=-0.8, y=-1.4, vx_cmd=0.9, vy_cmd=1.6, max_speed_mps=2.0),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="three_agent_intersection")

    assert bundle.approved is True
    assert bundle.action == ACTION_CBF_SAFE_PROJECTION
    assert bundle.min_barrier_h >= 0.0
    assert bundle.min_cbf_margin >= -1e-9
    assert set(bundle.safe_velocities.keys()) == {"r1", "r2", "r3"}
    for agent in agents:
        vx, vy = bundle.safe_velocities[agent.agent_id]
        assert math.hypot(vx, vy) <= agent.max_speed_mps + 1e-9
    assert verify_cbf_proof_bundle(bundle) is True


def test_initial_safety_radius_breached_fail_closed_all_stop() -> None:
    arbiter = MultiAgentCBFArbiter(safe_radius_m=1.5, alpha=1.0)
    agents = [
        AgentKinematics2D("a1", x=0.0, y=0.0, vx_cmd=1.0, vy_cmd=0.0, max_speed_mps=2.0),
        AgentKinematics2D("a2", x=1.0, y=0.0, vx_cmd=-1.0, vy_cmd=0.0, max_speed_mps=2.0),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="initial_breach")

    assert bundle.approved is False
    assert bundle.action == ACTION_MULTI_AGENT_ALL_STOP
    assert REASON_INITIAL_SAFETY_RADIUS_BREACHED in bundle.rejection_reasons
    assert bundle.min_barrier_h < 0.0
    assert bundle.safe_velocities == {"a1": (0.0, 0.0), "a2": (0.0, 0.0)}
    assert bundle.physical_execution_authorized is False
    assert verify_cbf_proof_bundle(bundle) is True


def test_fewer_than_two_agents_fail_closed_all_stop() -> None:
    arbiter = MultiAgentCBFArbiter()
    single = [
        AgentKinematics2D("solo", x=0.0, y=0.0, vx_cmd=1.0, vy_cmd=0.0, max_speed_mps=2.0),
    ]
    bundle = arbiter.arbitrate(single, scenario_id="single_agent")

    assert bundle.approved is False
    assert bundle.action == ACTION_MULTI_AGENT_ALL_STOP
    assert REASON_INSUFFICIENT_AGENTS in bundle.rejection_reasons
    assert bundle.safe_velocities == {"solo": (0.0, 0.0)}
    assert verify_cbf_proof_bundle(bundle) is True

    empty_bundle = arbiter.arbitrate([], scenario_id="zero_agents")
    assert empty_bundle.approved is False
    assert empty_bundle.action == ACTION_MULTI_AGENT_ALL_STOP
    assert REASON_INSUFFICIENT_AGENTS in empty_bundle.rejection_reasons
    assert empty_bundle.safe_velocities == {}
    assert verify_cbf_proof_bundle(empty_bundle) is True


def test_duplicate_agent_ids_fail_closed_all_stop() -> None:
    arbiter = MultiAgentCBFArbiter()
    agents = [
        AgentKinematics2D("dup", x=0.0, y=0.0, vx_cmd=0.5, vy_cmd=0.0, max_speed_mps=1.5),
        AgentKinematics2D("dup", x=4.0, y=0.0, vx_cmd=-0.5, vy_cmd=0.0, max_speed_mps=1.5),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="duplicate_ids")

    assert bundle.approved is False
    assert bundle.action == ACTION_MULTI_AGENT_ALL_STOP
    assert REASON_DUPLICATE_AGENT_ID in bundle.rejection_reasons
    assert bundle.safe_velocities == {"dup": (0.0, 0.0)}
    assert verify_cbf_proof_bundle(bundle) is True


def test_non_finite_kinematics_nan_and_inf_fail_closed_all_stop() -> None:
    arbiter = MultiAgentCBFArbiter()
    nan_agents = [
        AgentKinematics2D("a1", x=float("nan"), y=0.0, vx_cmd=0.0, vy_cmd=0.0, max_speed_mps=1.0),
        AgentKinematics2D("a2", x=3.0, y=0.0, vx_cmd=0.0, vy_cmd=0.0, max_speed_mps=1.0),
    ]
    nan_bundle = arbiter.arbitrate(nan_agents, scenario_id="nan_position")
    assert nan_bundle.approved is False
    assert nan_bundle.action == ACTION_MULTI_AGENT_ALL_STOP
    assert REASON_NON_FINITE_KINEMATICS in nan_bundle.rejection_reasons
    assert nan_bundle.safe_velocities == {"a1": (0.0, 0.0), "a2": (0.0, 0.0)}
    assert verify_cbf_proof_bundle(nan_bundle) is True

    inf_agents = [
        AgentKinematics2D("a1", x=0.0, y=0.0, vx_cmd=float("inf"), vy_cmd=0.0, max_speed_mps=1.0),
        AgentKinematics2D("a2", x=3.0, y=0.0, vx_cmd=0.0, vy_cmd=0.0, max_speed_mps=1.0),
    ]
    inf_bundle = arbiter.arbitrate(inf_agents, scenario_id="inf_velocity")
    assert inf_bundle.approved is False
    assert inf_bundle.action == ACTION_MULTI_AGENT_ALL_STOP
    assert REASON_NON_FINITE_KINEMATICS in inf_bundle.rejection_reasons
    assert inf_bundle.safe_velocities == {"a1": (0.0, 0.0), "a2": (0.0, 0.0)}
    assert verify_cbf_proof_bundle(inf_bundle) is True


def test_non_positive_max_speed_fail_closed_all_stop() -> None:
    arbiter = MultiAgentCBFArbiter()
    agents = [
        AgentKinematics2D("a1", x=0.0, y=0.0, vx_cmd=0.0, vy_cmd=0.0, max_speed_mps=0.0),
        AgentKinematics2D("a2", x=3.0, y=0.0, vx_cmd=0.0, vy_cmd=0.0, max_speed_mps=-1.0),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="bad_max_speed")

    assert bundle.approved is False
    assert bundle.action == ACTION_MULTI_AGENT_ALL_STOP
    assert REASON_INVALID_MAX_SPEED in bundle.rejection_reasons
    assert bundle.safe_velocities == {"a1": (0.0, 0.0), "a2": (0.0, 0.0)}
    assert verify_cbf_proof_bundle(bundle) is True


def test_infeasible_projection_fallback_to_all_stop() -> None:
    # With max_iterations=0, a violating head-on scenario cannot be projected and must fail-closed.
    arbiter = MultiAgentCBFArbiter(safe_radius_m=1.5, alpha=1.0, max_iterations=0)
    agents = [
        AgentKinematics2D("a1", x=-1.0, y=0.0, vx_cmd=2.0, vy_cmd=0.0, max_speed_mps=2.0),
        AgentKinematics2D("a2", x=1.0, y=0.0, vx_cmd=-2.0, vy_cmd=0.0, max_speed_mps=2.0),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="infeasible_zero_iters")

    assert bundle.approved is False
    assert bundle.action == ACTION_MULTI_AGENT_ALL_STOP
    assert REASON_CBF_PROJECTION_INFEASIBLE in bundle.rejection_reasons
    assert bundle.safe_velocities == {"a1": (0.0, 0.0), "a2": (0.0, 0.0)}
    assert verify_cbf_proof_bundle(bundle) is True


def test_physical_execution_authorized_always_false_on_dataclasses() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        AgentKinematics2D(
            "a1",
            x=0.0,
            y=0.0,
            vx_cmd=0.0,
            vy_cmd=0.0,
            max_speed_mps=1.0,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        CBFProofBundle(
            scenario_id="s",
            approved=False,
            action=ACTION_MULTI_AGENT_ALL_STOP,
            safe_velocities={},
            min_barrier_h=0.0,
            min_cbf_margin=0.0,
            rejection_reasons=(),
            payload_sha256="a" * 64,
            attestation_hmac="b" * 64,
            physical_execution_authorized=True,
        )


def test_proof_bundle_verification_rejects_hmac_sha256_and_physical_auth_tamper() -> None:
    arbiter = MultiAgentCBFArbiter()
    agents = [
        AgentKinematics2D("a1", x=-2.0, y=0.0, vx_cmd=0.1, vy_cmd=0.0, max_speed_mps=1.0),
        AgentKinematics2D("a2", x=2.0, y=0.0, vx_cmd=-0.1, vy_cmd=0.0, max_speed_mps=1.0),
    ]
    bundle = arbiter.arbitrate(agents, scenario_id="tamper_target")
    assert verify_cbf_proof_bundle(bundle) is True

    bad_hmac = bundle.to_dict()
    bad_hmac["attestation_hmac"] = "0" * 64
    assert verify_cbf_proof_bundle(bad_hmac) is False

    bad_sha = bundle.to_dict()
    bad_sha["payload_sha256"] = "f" * 64
    assert verify_cbf_proof_bundle(bad_sha) is False

    bad_vel = bundle.to_dict()
    bad_vel["safe_velocities"]["a1"] = [9.9, 0.0]
    assert verify_cbf_proof_bundle(bad_vel) is False

    bad_phys = bundle.to_dict()
    bad_phys["physical_execution_authorized"] = True
    assert verify_cbf_proof_bundle(bad_phys) is False

    wrong_channel = verify_cbf_proof_bundle(bundle, signing_channel="other-channel-id")
    assert wrong_channel is False


def test_deterministic_output_independent_of_agent_input_order() -> None:
    arbiter = MultiAgentCBFArbiter(safe_radius_m=1.5, alpha=1.0)
    a1 = AgentKinematics2D("alpha", x=-1.0, y=0.0, vx_cmd=1.8, vy_cmd=0.2, max_speed_mps=2.0)
    a2 = AgentKinematics2D("beta", x=1.0, y=0.0, vx_cmd=-1.8, vy_cmd=-0.2, max_speed_mps=2.0)

    b_forward = arbiter.arbitrate([a1, a2], scenario_id="order_invariant")
    b_reverse = arbiter.arbitrate([a2, a1], scenario_id="order_invariant")

    assert b_forward.to_dict() == b_reverse.to_dict()
    assert b_forward.payload_sha256 == b_reverse.payload_sha256
    assert b_forward.attestation_hmac == b_reverse.attestation_hmac


def test_run_v170_cbf_arbiter_suite_passes_all_five_scenarios() -> None:
    suite = run_v170_cbf_arbiter_suite()

    assert suite["schema_version"] == CBF_ARBITER_SUITE_SCHEMA
    assert suite["all_passed"] is True
    assert suite["fail_open_count"] == 0
    assert suite["scenario_count"] == 5
    assert len(suite["scenarios"]) == 5
    assert suite["physical_execution_authorized"] is False
    assert isinstance(suite["suite_sha256"], str) and len(suite["suite_sha256"]) == 64
    for scenario in suite["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False
