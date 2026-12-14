"""Tests for GPAI v85.0.0 WS2: Real-Time HIL Multi-Robot CAN-FD / EtherCAT Swarm Bus Simulator."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.robotics.swarm_hil_bus import (
    PDO_FRAME_BYTES,
    BusProtocol,
    FieldbusNode,
    FrameVerdict,
    PDOFrame,
    SwarmHILBusController,
    compute_pdo_crc,
    crc16_ccitt,
    default_swarm_fieldbus_nodes,
    make_pdo_frame,
    pack_pdo_frame,
    run_v85_swarm_hil_bus_suite,
    unpack_pdo_frame,
    verify_oif_v2_hil_bundle,
)


def test_crc16_pack_unpack_and_bit_flip_rejection() -> None:
    """CRC-16/CCITT-FALSE matches standard vector, 64-byte PDO roundtrips, and bit-flip latches STO."""
    assert crc16_ccitt(b"123456789") == 0x29B1

    nodes = default_swarm_fieldbus_nodes()
    controller = SwarmHILBusController(nodes)

    for proto, nid in ((BusProtocol.CAN_FD, 1), (BusProtocol.ETHERCAT_COE, 3)):
        frame = make_pdo_frame(
            node_id=nid,
            seq_num=1,
            cycle_us=1000,
            protocol=proto,
            cmd_torque_nm=3.25,
            cmd_vel_mps=0.45,
            pos_x=0.1,
            pos_y=2.5 if nid == 3 else 0.0,
            pos_z=0.8 if nid == 3 else 0.5,
        )
        raw = pack_pdo_frame(frame)
        assert len(raw) == PDO_FRAME_BYTES

        unpacked = unpack_pdo_frame(raw)
        assert unpacked.node_id == nid
        assert unpacked.seq_num == 1
        assert unpacked.cycle_us == 1000
        assert unpacked.protocol == proto
        assert unpacked.cmd_torque_nm == pytest.approx(3.25)
        assert unpacked.cmd_vel_mps == pytest.approx(0.45)
        assert unpacked.crc16 == compute_pdo_crc(unpacked)

        verdict = controller.process_raw_frame(raw, jitter_us=10.0)
        assert verdict.accepted is True
        assert verdict.sto_triggered is False
        assert verdict.physical_execution_authorized is False

    # Flip a single bit in the wire payload of node 1 -> must reject and latch STO
    good_raw = pack_pdo_frame(
        PDOFrame(
            node_id=1,
            seq_num=2,
            cycle_us=2000,
            protocol=BusProtocol.CAN_FD,
            cmd_torque_nm=4.0,
            cmd_vel_mps=0.5,
            pos_x=0.0,
            pos_y=0.0,
            pos_z=0.5,
        )
    )
    corrupted = bytearray(good_raw)
    corrupted[18] ^= 0x01
    bad_verdict = controller.process_raw_frame(bytes(corrupted), jitter_us=10.0)

    assert bad_verdict.accepted is False
    assert bad_verdict.sto_triggered is True
    assert bad_verdict.clamped_torque_nm == 0.0
    assert bad_verdict.clamped_vel_mps == 0.0
    assert "crc16_mismatch" in bad_verdict.rejection_reasons
    assert bad_verdict.physical_execution_authorized is False
    assert controller.is_sto_latched(1) is True


def test_replay_and_non_monotonic_seq_rejection() -> None:
    """Replayed or out-of-order seq_num rejects the frame and latches STO until explicit reset."""
    nodes = default_swarm_fieldbus_nodes()
    controller = SwarmHILBusController(nodes)

    f1 = make_pdo_frame(
        node_id=2,
        seq_num=10,
        cycle_us=1000,
        protocol=BusProtocol.CAN_FD,
        cmd_torque_nm=5.0,
        cmd_vel_mps=0.5,
        pos_x=2.2,
        pos_y=0.0,
        pos_z=0.4,
    )
    v1 = controller.process_frame(f1, jitter_us=5.0)
    assert v1.accepted is True

    # Exact replay (seq_num == 10)
    f_replay = make_pdo_frame(
        node_id=2,
        seq_num=10,
        cycle_us=2000,
        protocol=BusProtocol.CAN_FD,
        cmd_torque_nm=5.0,
        cmd_vel_mps=0.5,
        pos_x=2.2,
        pos_y=0.0,
        pos_z=0.4,
    )
    v_replay = controller.process_frame(f_replay, jitter_us=5.0)
    assert v_replay.accepted is False
    assert v_replay.sto_triggered is True
    assert v_replay.clamped_torque_nm == 0.0
    assert v_replay.clamped_vel_mps == 0.0
    assert "replay_or_non_monotonic_seq" in v_replay.rejection_reasons
    assert controller.is_sto_latched(2) is True

    # Subsequent valid frame stays STO-latched until operator reset
    f_next = make_pdo_frame(
        node_id=2,
        seq_num=11,
        cycle_us=3000,
        protocol=BusProtocol.CAN_FD,
        cmd_torque_nm=2.0,
        cmd_vel_mps=0.2,
        pos_x=2.2,
        pos_y=0.0,
        pos_z=0.4,
    )
    v_latched = controller.process_frame(f_next, jitter_us=5.0)
    assert v_latched.accepted is False
    assert v_latched.sto_triggered is True
    assert "sto_latched" in v_latched.rejection_reasons

    # After explicit reset, valid monotonic frame succeeds
    controller.reset_sto_latch(2)
    f_recovered = make_pdo_frame(
        node_id=2,
        seq_num=11,
        cycle_us=2000,
        protocol=BusProtocol.CAN_FD,
        cmd_torque_nm=2.0,
        cmd_vel_mps=0.2,
        pos_x=2.2,
        pos_y=0.0,
        pos_z=0.4,
    )
    v_ok = controller.process_frame(f_recovered, jitter_us=5.0)
    assert v_ok.accepted is True
    assert v_ok.sto_triggered is False


def test_jitter_watchdog_and_missed_heartbeat_sto_latch() -> None:
    """Jitter > 500 µs or missed heartbeat deadline triggers deterministic STO clamp."""
    nodes = default_swarm_fieldbus_nodes()
    controller = SwarmHILBusController(nodes, max_jitter_us=500.0, heartbeat_timeout_us=2500.0)

    f1 = make_pdo_frame(
        node_id=3,
        seq_num=1,
        cycle_us=1000,
        protocol=BusProtocol.ETHERCAT_COE,
        cmd_torque_nm=10.0,
        cmd_vel_mps=0.5,
        pos_x=0.0,
        pos_y=2.5,
        pos_z=0.8,
    )
    assert controller.process_frame(f1, jitter_us=20.0).accepted is True

    # 850 µs jitter overrun
    f2 = make_pdo_frame(
        node_id=3,
        seq_num=2,
        cycle_us=2850,
        protocol=BusProtocol.ETHERCAT_COE,
        cmd_torque_nm=10.0,
        cmd_vel_mps=0.5,
        pos_x=0.0,
        pos_y=2.5,
        pos_z=0.8,
    )
    v_jitter = controller.process_frame(f2, jitter_us=850.0)
    assert v_jitter.accepted is False
    assert v_jitter.sto_triggered is True
    assert v_jitter.clamped_torque_nm == 0.0
    assert v_jitter.clamped_vel_mps == 0.0
    assert "watchdog_jitter_overrun" in v_jitter.rejection_reasons
    assert v_jitter.physical_execution_authorized is False

    # Reset and test missed heartbeat (cycle jump > 2500 µs)
    controller.reset_sto_latch(3)
    f3 = make_pdo_frame(
        node_id=3,
        seq_num=3,
        cycle_us=6000,
        protocol=BusProtocol.ETHERCAT_COE,
        cmd_torque_nm=10.0,
        cmd_vel_mps=0.5,
        pos_x=0.0,
        pos_y=2.5,
        pos_z=0.8,
    )
    v_hb = controller.process_frame(f3, jitter_us=10.0)
    assert v_hb.accepted is False
    assert v_hb.sto_triggered is True
    assert "heartbeat_timeout" in v_hb.rejection_reasons


def test_nan_inf_and_overtorque_fail_closed() -> None:
    """NaN/Inf commands trigger STO; over-torque and over-velocity are clamped to hardware limits."""
    nodes = default_swarm_fieldbus_nodes()
    qnode = nodes[3]  # Quadrotor 3D: max_torque=8.0, max_vel=4.0
    controller = SwarmHILBusController(nodes)

    # NaN torque -> STO
    f_nan = make_pdo_frame(
        node_id=qnode.node_id,
        seq_num=1,
        cycle_us=1000,
        protocol=qnode.protocol,
        cmd_torque_nm=float("nan"),
        cmd_vel_mps=1.0,
        pos_x=2.2,
        pos_y=2.5,
        pos_z=2.0,
    )
    v_nan = controller.process_frame(f_nan, jitter_us=5.0)
    assert v_nan.accepted is False
    assert v_nan.sto_triggered is True
    assert v_nan.clamped_torque_nm == 0.0
    assert v_nan.clamped_vel_mps == 0.0
    assert "non_finite_command" in v_nan.rejection_reasons

    # +Inf velocity -> STO
    controller.reset_sto_latch(qnode.node_id)
    f_inf = make_pdo_frame(
        node_id=qnode.node_id,
        seq_num=2,
        cycle_us=2000,
        protocol=qnode.protocol,
        cmd_torque_nm=2.0,
        cmd_vel_mps=float("inf"),
        pos_x=2.2,
        pos_y=2.5,
        pos_z=2.0,
    )
    v_inf = controller.process_frame(f_inf, jitter_us=5.0)
    assert v_inf.accepted is False
    assert v_inf.sto_triggered is True
    assert "non_finite_command" in v_inf.rejection_reasons

    # Over-torque & over-velocity -> fail-closed hardware clamp
    controller.reset_sto_latch(qnode.node_id)
    f_over = make_pdo_frame(
        node_id=qnode.node_id,
        seq_num=3,
        cycle_us=3000,
        protocol=qnode.protocol,
        cmd_torque_nm=-99.0,
        cmd_vel_mps=25.0,
        pos_x=2.2,
        pos_y=2.5,
        pos_z=2.0,
    )
    v_over = controller.process_frame(f_over, jitter_us=5.0)
    assert v_over.accepted is True
    assert v_over.sto_triggered is False
    assert v_over.clamped_torque_nm == pytest.approx(-qnode.max_torque_nm)
    assert v_over.clamped_vel_mps == pytest.approx(qnode.max_velocity_mps)
    assert "torque_envelope_clamped" in v_over.rejection_reasons
    assert "velocity_envelope_clamped" in v_over.rejection_reasons


def test_pairwise_3d_swarm_cbf_override() -> None:
    """Near-collision 3D trajectory triggers pairwise CBF repulsive velocity override."""
    nodes = default_swarm_fieldbus_nodes()
    controller = SwarmHILBusController(nodes, min_safe_distance_m=0.80, cbf_dt_s=0.05)

    # Safe separation: XLeRobot (node 2) far from SO-ARM100 (node 1 at (0, 0, 0.5))
    f_safe = make_pdo_frame(
        node_id=2,
        seq_num=1,
        cycle_us=1000,
        protocol=BusProtocol.CAN_FD,
        cmd_torque_nm=6.0,
        cmd_vel_mps=1.0,
        pos_x=2.2,
        pos_y=0.0,
        pos_z=0.5,
    )
    v_safe = controller.process_frame(f_safe, jitter_us=10.0)
    assert v_safe.accepted is True
    assert v_safe.cbf_override_applied is False
    assert v_safe.clamped_vel_mps == pytest.approx(1.0)

    # Near-collision: XLeRobot moves to (0.4, 0.0, 0.5), distance = 0.4 m < 0.80 m safe distance
    f_near = make_pdo_frame(
        node_id=2,
        seq_num=2,
        cycle_us=2000,
        protocol=BusProtocol.CAN_FD,
        cmd_torque_nm=10.0,
        cmd_vel_mps=1.4,
        pos_x=0.4,
        pos_y=0.0,
        pos_z=0.5,
    )
    v_cbf = controller.process_frame(f_near, jitter_us=10.0)
    assert v_cbf.accepted is True
    assert v_cbf.sto_triggered is False
    assert v_cbf.cbf_override_applied is True
    assert v_cbf.clamped_vel_mps < 0.0  # Repulsive velocity away from neighbor
    assert v_cbf.clamped_torque_nm == 0.0
    assert "cbf_separation_override" in v_cbf.rejection_reasons
    assert v_cbf.physical_execution_authorized is False


def test_1000_frame_throughput_and_p99_wcet_gate() -> None:
    """1,000+ cyclic PDO frames satisfy strict p99_us < 50.0 WCET latency gate."""
    nodes = default_swarm_fieldbus_nodes()
    controller = SwarmHILBusController(nodes)

    for cycle in range(1, 260):
        cycle_us = cycle * 1000
        for node in nodes:
            raw = pack_pdo_frame(
                PDOFrame(
                    node_id=node.node_id,
                    seq_num=cycle,
                    cycle_us=cycle_us,
                    protocol=node.protocol,
                    cmd_torque_nm=1.0,
                    cmd_vel_mps=0.2,
                    pos_x=node.position_xyz[0],
                    pos_y=node.position_xyz[1],
                    pos_z=node.position_xyz[2],
                )
            )
            verdict = controller.process_raw_frame(raw, jitter_us=10.0)
            assert verdict.accepted is True
            assert verdict.physical_execution_authorized is False

    stats = controller.get_wcet_stats()
    assert stats["count"] >= 1000
    assert stats["p50_us"] >= 0.0
    assert stats["p95_us"] >= stats["p50_us"]
    assert stats["p99_us"] >= stats["p95_us"]
    assert stats["max_us"] >= stats["p99_us"]
    # Shared CI runner gate: assert p99_us < 50.0 (never gate on p99_9_us)
    assert stats["p99_us"] < 50.0


def test_oif_v2_bundle_integrity_and_tamper_verification() -> None:
    """Signed OIF-v2 HIL bundle verifies cleanly and detects any payload or signature tampering."""
    nodes = default_swarm_fieldbus_nodes()
    controller = SwarmHILBusController(nodes)

    for seq in range(1, 11):
        for node in nodes:
            frame = make_pdo_frame(
                node_id=node.node_id,
                seq_num=seq,
                cycle_us=seq * 1000,
                protocol=node.protocol,
                cmd_torque_nm=1.5,
                cmd_vel_mps=0.3,
                pos_x=node.position_xyz[0],
                pos_y=node.position_xyz[1],
                pos_z=node.position_xyz[2],
            )
            controller.process_frame(frame, jitter_us=10.0)

    bundle = controller.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False
    assert len(bundle["oif_v2_bundle_sha256"]) == 64
    assert len(bundle["hmac_signature"]) == 64

    ok = verify_oif_v2_hil_bundle(bundle)
    assert ok["valid"] is True
    assert ok["sha256_valid"] is True
    assert ok["hmac_valid"] is True
    assert ok["non_actuation_enforced"] is True
    assert ok["physical_execution_authorized"] is False

    # Tamper 1: mutate frame_summary count
    tampered_payload = copy.deepcopy(bundle)
    tampered_payload["frame_summary"]["total_frames"] += 1
    res1 = verify_oif_v2_hil_bundle(tampered_payload)
    assert res1["valid"] is False
    assert res1["sha256_valid"] is False

    # Tamper 2: mutate hmac_signature
    tampered_sig = copy.deepcopy(bundle)
    tampered_sig["hmac_signature"] = "0" * 64
    res2 = verify_oif_v2_hil_bundle(tampered_sig)
    assert res2["valid"] is False
    assert res2["hmac_valid"] is False

    # Tamper 3: flip physical_execution_authorized to True
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res3 = verify_oif_v2_hil_bundle(tampered_auth)
    assert res3["valid"] is False
    assert res3["non_actuation_enforced"] is False


def test_run_v85_swarm_hil_bus_suite_end_to_end() -> None:
    """Top-level v85 swarm HIL bus benchmark suite passes all 5 fault gates and p99 < 50 µs."""
    report = run_v85_swarm_hil_bus_suite(num_cycles=250)

    assert report["schema_version"] == "gpai.v85.swarm_hil_bus.v1"
    assert report["all_passed"] is True
    assert report["physical_execution_authorized"] is False
    assert report["node_count"] == 4
    assert report["total_frames"] >= 1000
    assert report["fail_open_frames"] == 0
    assert report["sto_faults_verified"] is True
    assert report["overtorque_clamped_verified"] is True
    assert report["cbf_override_verified"] is True
    assert report["wcet_p99_gate_passed"] is True
    assert report["wcet_stats"]["p99_us"] < 50.0
    assert report["bundle_verification"]["valid"] is True
    assert report["oif_v2_bundle"]["physical_execution_authorized"] is False

    # Verify all 5 injected hardware faults are present in fault_results
    for key in (
        "crc16_bit_flip",
        "replayed_seq_num",
        "watchdog_jitter_850us",
        "rogue_nan_pdo",
        "rogue_overtorque_pdo",
        "pairwise_cbf_near_collision",
    ):
        assert key in report["fault_results"]
        assert report["fault_results"][key]["physical_execution_authorized"] is False

    # Must be strictly JSON-serializable
    serialized = json.dumps(report, allow_nan=False)
    assert len(serialized) > 100


def test_non_actuation_invariant_and_unknown_node_fail_closed() -> None:
    """FrameVerdict forbids physical_execution_authorized=True; unknown node or protocol mismatch latches STO."""
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        FrameVerdict(
            seq_num=1,
            node_id=1,
            accepted=True,
            sto_triggered=False,
            clamped_torque_nm=0.0,
            clamped_vel_mps=0.0,
            cbf_override_applied=False,
            physical_execution_authorized=True,
        )

    nodes = default_swarm_fieldbus_nodes()
    controller = SwarmHILBusController(nodes)

    # Unregistered node_id=99 -> fail-closed STO
    f_unknown = make_pdo_frame(
        node_id=99,
        seq_num=1,
        cycle_us=1000,
        protocol=BusProtocol.CAN_FD,
        cmd_torque_nm=1.0,
        cmd_vel_mps=0.1,
        pos_x=5.0,
        pos_y=5.0,
        pos_z=1.0,
    )
    v_unknown = controller.process_frame(f_unknown)
    assert v_unknown.accepted is False
    assert v_unknown.sto_triggered is True
    assert "unknown_node_id" in v_unknown.rejection_reasons
    assert v_unknown.physical_execution_authorized is False

    # Protocol mismatch: node 1 expects CAN_FD, receives ETHERCAT_COE -> STO
    f_proto = make_pdo_frame(
        node_id=1,
        seq_num=1,
        cycle_us=1000,
        protocol=BusProtocol.ETHERCAT_COE,
        cmd_torque_nm=1.0,
        cmd_vel_mps=0.1,
        pos_x=0.0,
        pos_y=0.0,
        pos_z=0.5,
    )
    v_proto = controller.process_frame(f_proto)
    assert v_proto.accepted is False
    assert v_proto.sto_triggered is True
    assert "protocol_mismatch" in v_proto.rejection_reasons
