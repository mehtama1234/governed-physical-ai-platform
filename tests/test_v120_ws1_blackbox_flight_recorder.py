"""Tests for GPAI v120.0.0 WS1: Cryptographic Tamper-Proof Black-Box Flight Recorder."""

from __future__ import annotations

import copy
import json
import math

import pytest

from gpai.attestation.blackbox_flight_recorder import (
    GENESIS_HASH,
    REASON_FRAME_HASH_MISMATCH,
    REASON_HMAC_SIGNATURE_INVALID,
    REASON_NON_FINITE_FRAME_DATA,
    REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION,
    REASON_SEQUENCE_GAP_DETECTED,
    SUITE_SCHEMA_VERSION,
    TRIGGER_COLLISION_NEAR_MISS,
    TRIGGER_ESTOP,
    TRIGGER_THERMAL_CUTOFF,
    BlackBoxFlightRecorder,
    BlackBoxFrame,
    NonFiniteFrameDataError,
    ReconstructionVerdict,
    _compute_bundle_hmac,
    reconstruct_and_verify_blackbox,
    run_v120_blackbox_recorder_suite,
)

SIGNING_KEY = b"gpai-v120-test-blackbox-hmac-key"


def test_nominal_ring_wraparound_and_valid_reconstruction() -> None:
    """Ring buffer wraps cleanly at capacity=64 while preserving SHA-256 chain continuity."""
    recorder = BlackBoxFlightRecorder(capacity=64, post_trigger_frames=5)
    for i in range(1, 91):
        frame = recorder.record_frame(
            timestamp_ms=100.0 + i * 5.0,
            robot_id="humanoid-07",
            embodiment="biped",
            state_summary={"imu_pitch": 0.01 * i, "battery_pct": 95.0 - 0.1 * i},
        )
        assert frame is not None
        assert frame.seq == i
        assert frame.physical_execution_authorized is False

    assert len(recorder.frames) == 64
    assert recorder.evicted_frames == 26
    assert recorder.frames[0].seq == 27
    assert recorder.frames[-1].seq == 90
    assert recorder.frames[0].prev_hash != GENESIS_HASH

    bundle = recorder.export_sealed_blackbox(SIGNING_KEY)
    assert bundle["physical_execution_authorized"] is False
    verdict = reconstruct_and_verify_blackbox(bundle, SIGNING_KEY)

    assert verdict.valid is True
    assert verdict.total_frames == 64
    assert verdict.frozen_trigger is None
    assert verdict.gap_detected is False
    assert verdict.tamper_detected is False
    assert verdict.failure_reasons == []
    assert verdict.chain_head_hash == recorder.chain_head_hash
    assert verdict.physical_execution_authorized is False


def test_trigger_estop_crash_window_freeze_prevents_overwrite() -> None:
    """TRIGGER_ESTOP captures exactly post_trigger_frames then freezes against overwrites."""
    recorder = BlackBoxFlightRecorder(capacity=12, post_trigger_frames=5)

    for i in range(1, 7):
        recorder.record_frame(
            timestamp_ms=500.0 + i * 10.0,
            robot_id="arm-03",
            embodiment="manipulator",
            state_summary={"pre_crash_step": i},
        )

    trigger_frame = recorder.record_frame(
        timestamp_ms=570.0,
        robot_id="arm-03",
        embodiment="manipulator",
        state_summary={"estop": True, "force_n": 240.0},
        trigger_code=TRIGGER_ESTOP,
    )
    assert trigger_frame is not None
    assert trigger_frame.seq == 7
    assert recorder.frozen is False
    assert recorder.frozen_trigger == TRIGGER_ESTOP

    # 5 post-trigger frames should still be recorded; 5th freezes the buffer
    for j in range(1, 6):
        post_frame = recorder.record_frame(
            timestamp_ms=570.0 + j * 10.0,
            robot_id="arm-03",
            embodiment="manipulator",
            state_summary={"post_step": j},
        )
        assert post_frame is not None
        assert post_frame.seq == 7 + j

    assert recorder.frozen is True
    pre_freeze_seqs = [f.seq for f in recorder.frames]
    pre_freeze_head = recorder.chain_head_hash

    # Subsequent writes must NOT overwrite pre-crash forensic evidence
    for k in range(30):
        dropped = recorder.record_frame(
            timestamp_ms=2000.0 + k * 10.0,
            robot_id="arm-03",
            embodiment="manipulator",
            state_summary={"spam": k},
        )
        assert dropped is None

    assert recorder.dropped_after_freeze == 30
    assert [f.seq for f in recorder.frames] == pre_freeze_seqs
    assert recorder.chain_head_hash == pre_freeze_head
    assert recorder.frames[0].seq == 1

    bundle = recorder.export_sealed_blackbox(SIGNING_KEY)
    verdict = reconstruct_and_verify_blackbox(bundle, SIGNING_KEY)
    assert verdict.valid is True
    assert verdict.frozen_trigger == TRIGGER_ESTOP
    assert verdict.total_frames == 12
    assert verdict.physical_execution_authorized is False


def test_other_trigger_codes_freeze_correctly() -> None:
    """TRIGGER_COLLISION_NEAR_MISS and TRIGGER_THERMAL_CUTOFF also trigger crash-window freeze."""
    for trigger_code in (TRIGGER_COLLISION_NEAR_MISS, TRIGGER_THERMAL_CUTOFF):
        rec = BlackBoxFlightRecorder(capacity=10, post_trigger_frames=2)
        rec.record_frame(10.0, "bot-1", "amr", {"temp": 40.0})
        rec.record_frame(20.0, "bot-1", "amr", {"temp": 95.0}, trigger_code=trigger_code)
        rec.record_frame(30.0, "bot-1", "amr", {"temp": 94.0})
        rec.record_frame(40.0, "bot-1", "amr", {"temp": 92.0})
        assert rec.frozen is True
        assert rec.record_frame(50.0, "bot-1", "amr", {"temp": 90.0}) is None

        bundle = rec.export_sealed_blackbox(SIGNING_KEY)
        verdict = reconstruct_and_verify_blackbox(bundle, SIGNING_KEY)
        assert verdict.valid is True
        assert verdict.frozen_trigger == trigger_code
        assert verdict.total_frames == 4


def test_deleted_frame_gap_detection() -> None:
    """Deleting a middle frame sets gap_detected=True even if an attacker re-signs the bundle."""
    recorder = BlackBoxFlightRecorder(capacity=16, post_trigger_frames=5)
    for i in range(1, 9):
        recorder.record_frame(
            timestamp_ms=100.0 + i * 10.0,
            robot_id="rover-01",
            embodiment="wheeled",
            state_summary={"speed": float(i)},
        )
    bundle = recorder.export_sealed_blackbox(SIGNING_KEY)

    # Delete frame at index 3 (seq 4)
    tampered = copy.deepcopy(bundle)
    del tampered["frames"][3]

    verdict = reconstruct_and_verify_blackbox(tampered, SIGNING_KEY)
    assert verdict.valid is False
    assert verdict.gap_detected is True
    assert REASON_SEQUENCE_GAP_DETECTED in verdict.failure_reasons
    assert verdict.physical_execution_authorized is False

    # Even if an insider re-signs the bundle with the valid key, gap_detected still triggers
    payload_no_sig = {k: v for k, v in tampered.items() if k != "hmac_sha256"}
    tampered["hmac_sha256"] = _compute_bundle_hmac(payload_no_sig, SIGNING_KEY)
    verdict_resigned = reconstruct_and_verify_blackbox(tampered, SIGNING_KEY)
    assert verdict_resigned.valid is False
    assert verdict_resigned.gap_detected is True
    assert REASON_SEQUENCE_GAP_DETECTED in verdict_resigned.failure_reasons


def test_tampered_frame_payload_detection() -> None:
    """Altering any field in a recorded frame's state_summary triggers tamper_detected=True."""
    recorder = BlackBoxFlightRecorder(capacity=16, post_trigger_frames=5)
    for i in range(1, 6):
        recorder.record_frame(
            timestamp_ms=10.0 * i,
            robot_id="drone-01",
            embodiment="quadrotor",
            state_summary={"altitude_m": 2.5 * i},
        )
    bundle = recorder.export_sealed_blackbox(SIGNING_KEY)
    bundle["frames"][2]["state_summary"]["altitude_m"] = 999.0

    verdict = reconstruct_and_verify_blackbox(bundle, SIGNING_KEY)
    assert verdict.valid is False
    assert verdict.tamper_detected is True
    assert REASON_FRAME_HASH_MISMATCH in verdict.failure_reasons
    assert verdict.physical_execution_authorized is False


def test_forged_hmac_and_wrong_key_rejection() -> None:
    """Forged HMAC digests and mismatched verification keys are rejected fail-closed."""
    recorder = BlackBoxFlightRecorder(capacity=8, post_trigger_frames=2)
    recorder.record_frame(1.0, "bot-x", "biped", {"ok": 1})
    bundle = recorder.export_sealed_blackbox(SIGNING_KEY)

    # Wrong key
    verdict_wrong_key = reconstruct_and_verify_blackbox(bundle, b"wrong-signing-key")
    assert verdict_wrong_key.valid is False
    assert verdict_wrong_key.tamper_detected is True
    assert REASON_HMAC_SIGNATURE_INVALID in verdict_wrong_key.failure_reasons

    # Forged signature
    forged = copy.deepcopy(bundle)
    forged["hmac_sha256"] = "a" * 64
    verdict_forged = reconstruct_and_verify_blackbox(forged, SIGNING_KEY)
    assert verdict_forged.valid is False
    assert verdict_forged.tamper_detected is True
    assert REASON_HMAC_SIGNATURE_INVALID in verdict_forged.failure_reasons


def test_non_finite_nan_and_inf_rejected_fail_closed() -> None:
    """NaN and Inf in timestamp_ms or nested state_summary raise NonFiniteFrameDataError."""
    recorder = BlackBoxFlightRecorder(capacity=8, post_trigger_frames=2)

    with pytest.raises(NonFiniteFrameDataError, match=REASON_NON_FINITE_FRAME_DATA):
        recorder.record_frame(math.nan, "bot-1", "humanoid", {"v": 1.0})

    with pytest.raises(NonFiniteFrameDataError, match=REASON_NON_FINITE_FRAME_DATA):
        recorder.record_frame(math.inf, "bot-1", "humanoid", {"v": 1.0})

    with pytest.raises(NonFiniteFrameDataError, match=REASON_NON_FINITE_FRAME_DATA):
        recorder.record_frame(10.0, "bot-1", "humanoid", {"nested": {"torque": float("-inf")}})

    with pytest.raises(NonFiniteFrameDataError, match=REASON_NON_FINITE_FRAME_DATA):
        recorder.record_frame(10.0, "bot-1", "humanoid", {"joints": [0.1, float("nan"), 0.3]})

    # Buffer must remain completely clean after rejected writes
    assert len(recorder.frames) == 0
    assert recorder.total_recorded_frames == 0


def test_physical_execution_authorized_invariant_enforced_everywhere() -> None:
    """physical_execution_authorized=True is rejected in models, recorder, and bundle verification."""
    with pytest.raises(ValueError, match=REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION):
        BlackBoxFrame(
            seq=1,
            timestamp_ms=1.0,
            robot_id="r1",
            embodiment="biped",
            state_summary={},
            trigger_code=None,
            prev_hash=GENESIS_HASH,
            frame_hash="0" * 64,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match=REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION):
        ReconstructionVerdict(
            valid=True,
            total_frames=0,
            frozen_trigger=None,
            gap_detected=False,
            tamper_detected=False,
            physical_execution_authorized=True,
        )

    recorder = BlackBoxFlightRecorder(capacity=8, post_trigger_frames=2)
    with pytest.raises(ValueError, match=REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION):
        recorder.record_frame(
            10.0,
            "r1",
            "biped",
            {"x": 1.0},
            physical_execution_authorized=True,
        )

    recorder.record_frame(10.0, "r1", "biped", {"x": 1.0})
    bundle = recorder.export_sealed_blackbox(SIGNING_KEY)

    # Tamper frame-level flag
    tampered_frame = copy.deepcopy(bundle)
    tampered_frame["frames"][0]["physical_execution_authorized"] = True
    v1 = reconstruct_and_verify_blackbox(tampered_frame, SIGNING_KEY)
    assert v1.valid is False
    assert v1.tamper_detected is True
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION in v1.failure_reasons
    assert v1.physical_execution_authorized is False

    # Tamper bundle-level flag
    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["physical_execution_authorized"] = True
    v2 = reconstruct_and_verify_blackbox(tampered_bundle, SIGNING_KEY)
    assert v2.valid is False
    assert v2.tamper_detected is True
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION in v2.failure_reasons
    assert v2.physical_execution_authorized is False


def test_ring_buffer_wraparound_preserves_genesis_link_before_eviction_and_exact_tail_after() -> None:
    """Before wraparound seq 1 links to GENESIS; after wraparound oldest retained frame preserves prior link."""
    recorder = BlackBoxFlightRecorder(capacity=4, post_trigger_frames=1)
    recorded = [
        recorder.record_frame(float(i), "r-wrap", "amr", {"i": i})
        for i in range(1, 8)
    ]
    assert all(f is not None for f in recorded)
    assert recorded[0] is not None and recorded[0].prev_hash == GENESIS_HASH

    retained = recorder.frames
    assert [f.seq for f in retained] == [4, 5, 6, 7]
    assert recorded[2] is not None
    assert retained[0].prev_hash == recorded[2].frame_hash

    bundle = recorder.export_sealed_blackbox(SIGNING_KEY)
    verdict = reconstruct_and_verify_blackbox(bundle, SIGNING_KEY)
    assert verdict.valid is True
    assert verdict.total_frames == 4
    assert verdict.chain_head_hash == retained[-1].frame_hash


def test_run_v120_blackbox_recorder_suite() -> None:
    """Suite entrypoint runs all 6 deterministic scenarios and returns valid JSON-serializable report."""
    report = run_v120_blackbox_recorder_suite()

    assert report["schema_version"] == SUITE_SCHEMA_VERSION
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["total_scenarios"] == 6
    assert report["passed_scenarios"] == 6
    assert report["physical_execution_authorized"] is False
    assert len(report["scenarios"]) == 6
    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["fail_open"] is False
        assert scenario["physical_execution_authorized"] is False

    # Must be strictly JSON-serializable with allow_nan=False
    serialized = json.dumps(report, allow_nan=False)
    assert SUITE_SCHEMA_VERSION in serialized
