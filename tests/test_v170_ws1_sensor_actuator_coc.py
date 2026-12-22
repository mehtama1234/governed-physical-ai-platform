"""Unit & security tests for GPAI v170.0.0 WS1 Sensor-to-Actuator Chain-of-Custody."""

from __future__ import annotations

import json
import pytest

from gpai.attestation.sensor_actuator_coc import (
    ACTION_CHAIN_REJECTED_FAIL_CLOSED,
    ACTION_CHAIN_VERIFIED,
    CoCLink,
    CoCVerificationVerdict,
    GENESIS_PARENT_DIGEST,
    MAX_END_TO_END_LATENCY_MS,
    PIPELINE_STAGES,
    REASON_BROKEN_PARENT_HASH_LINK,
    REASON_INVALID_DIGEST_FORMAT,
    REASON_INVALID_LINK_HMAC,
    REASON_INVALID_STAGE_ORDER,
    REASON_LATENCY_BUDGET_EXCEEDED,
    REASON_NEGATIVE_SEQUENCE_OR_TIMESTAMP,
    REASON_NON_MONOTONIC_SEQUENCE,
    REASON_PHYSICAL_AUTH_FORBIDDEN,
    REASON_TIMESTAMP_ROLLBACK,
    SUITE_SCHEMA_VERSION,
    SensorActuatorCoCVerifier,
    compute_link_digest,
    compute_link_hmac,
    compute_payload_digest,
    run_v170_sensor_coc_suite,
    verify_coc_verdict,
)


def _sample_payloads() -> dict[str, dict[str, object]]:
    return {
        "SENSOR_FRAME": {"lidar_scan_id": 101, "points": 8192},
        "PERCEPTION_STATE": {"objects": 3, "min_distance_m": 1.8},
        "PLANNER_INTENT": {"vx_mps": 0.5, "yaw_rate_rps": 0.02},
        "SHIELD_VERDICT": {"cbf_h": 0.35, "clamped": False},
    }


def test_nominal_four_stage_chain_verified() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-nominal-01",
        stage_payloads=_sample_payloads(),
        base_ts_ms=1_700_000_000_000,
        step_ms=10,
    )
    assert len(chain) == 4
    assert tuple(link.stage for link in chain) == PIPELINE_STAGES
    assert chain[0].parent_digest_sha256 == GENESIS_PARENT_DIGEST
    assert all(link.physical_execution_authorized is False for link in chain)

    verdict = verifier.verify_chain("chain-nominal-01", chain)
    assert verdict.approved is True
    assert verdict.action == ACTION_CHAIN_VERIFIED
    assert verdict.end_to_end_latency_ms == 30
    assert verdict.verified_stages == PIPELINE_STAGES
    assert verdict.rejection_reasons == ()
    assert len(verdict.chain_root_sha256) == 64
    assert len(verdict.attestation_hmac) == 64
    assert verdict.physical_execution_authorized is False
    assert verifier.verify_coc_verdict(verdict) is True
    assert verify_coc_verdict(verdict) is True


def test_build_signed_chain_accepts_sequence_payloads() -> None:
    verifier = SensorActuatorCoCVerifier()
    seq_payloads = [b"raw-frame", "state-v1", {"cmd": 0.1}, {"shield": "ok"}]
    chain = verifier.build_signed_chain(
        chain_id="chain-seq-02",
        stage_payloads=seq_payloads,
        base_ts_ms=5000,
        step_ms=5,
        start_seq=10,
    )
    assert [link.seq for link in chain] == [10, 11, 12, 13]
    verdict = verifier.verify_chain("chain-seq-02", chain)
    assert verdict.approved is True
    assert verdict.end_to_end_latency_ms == 15
    assert verdict.physical_execution_authorized is False


def test_latency_boundary_exact_50ms_allowed_51ms_rejected() -> None:
    verifier = SensorActuatorCoCVerifier()
    # Exact 50 ms end-to-end: timestamps 1000, 1015, 1030, 1050
    payloads = _sample_payloads()
    links_50: list[CoCLink] = []
    parent = GENESIS_PARENT_DIGEST
    for idx, (stage, ts) in enumerate(zip(PIPELINE_STAGES, (1000, 1015, 1030, 1050))):
        p_digest = compute_payload_digest(payloads[stage])
        tag = compute_link_hmac(
            chain_id="chain-50ms",
            stage=stage,
            seq=idx,
            timestamp_ms=ts,
            parent_digest_sha256=parent,
            payload_digest_sha256=p_digest,
            physical_execution_authorized=False,
        )
        link = CoCLink(
            stage=stage,
            seq=idx,
            timestamp_ms=ts,
            parent_digest_sha256=parent,
            payload_digest_sha256=p_digest,
            link_hmac=tag,
            physical_execution_authorized=False,
        )
        links_50.append(link)
        parent = compute_link_digest(link)

    verdict_50 = verifier.verify_chain("chain-50ms", links_50)
    assert verdict_50.approved is True
    assert verdict_50.end_to_end_latency_ms == MAX_END_TO_END_LATENCY_MS

    # 51 ms end-to-end: step_ms=17 -> 3 * 17 = 51 ms
    chain_51 = verifier.build_signed_chain(
        chain_id="chain-51ms",
        stage_payloads=payloads,
        base_ts_ms=1000,
        step_ms=17,
    )
    verdict_51 = verifier.verify_chain("chain-51ms", chain_51)
    assert verdict_51.approved is False
    assert verdict_51.action == ACTION_CHAIN_REJECTED_FAIL_CLOSED
    assert verdict_51.end_to_end_latency_ms == 51
    assert REASON_LATENCY_BUDGET_EXCEEDED in verdict_51.rejection_reasons
    assert verdict_51.physical_execution_authorized is False


def test_invalid_stage_order_swapped_and_truncated_rejected() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-order",
        stage_payloads=_sample_payloads(),
        base_ts_ms=2000,
    )
    # Swapped stages
    verdict_swapped = verifier.verify_chain(
        "chain-order", [chain[0], chain[2], chain[1], chain[3]]
    )
    assert verdict_swapped.approved is False
    assert verdict_swapped.action == ACTION_CHAIN_REJECTED_FAIL_CLOSED
    assert REASON_INVALID_STAGE_ORDER in verdict_swapped.rejection_reasons
    assert verdict_swapped.physical_execution_authorized is False

    # Truncated 3-stage chain
    verdict_short = verifier.verify_chain("chain-order", chain[:3])
    assert verdict_short.approved is False
    assert REASON_INVALID_STAGE_ORDER in verdict_short.rejection_reasons

    # Empty chain
    verdict_empty = verifier.verify_chain("chain-order", [])
    assert verdict_empty.approved is False
    assert REASON_INVALID_STAGE_ORDER in verdict_empty.rejection_reasons
    assert verdict_empty.end_to_end_latency_ms == 0


def test_non_monotonic_sequence_rejected() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-seq-dup",
        stage_payloads=_sample_payloads(),
        base_ts_ms=3000,
    )
    dup_seq_link = CoCLink(
        stage=chain[2].stage,
        seq=chain[1].seq,  # equal to previous seq (not strictly increasing)
        timestamp_ms=chain[2].timestamp_ms,
        parent_digest_sha256=chain[2].parent_digest_sha256,
        payload_digest_sha256=chain[2].payload_digest_sha256,
        link_hmac=compute_link_hmac(
            chain_id="chain-seq-dup",
            stage=chain[2].stage,
            seq=chain[1].seq,
            timestamp_ms=chain[2].timestamp_ms,
            parent_digest_sha256=chain[2].parent_digest_sha256,
            payload_digest_sha256=chain[2].payload_digest_sha256,
            physical_execution_authorized=False,
        ),
        physical_execution_authorized=False,
    )
    verdict = verifier.verify_chain(
        "chain-seq-dup", [chain[0], chain[1], dup_seq_link, chain[3]]
    )
    assert verdict.approved is False
    assert REASON_NON_MONOTONIC_SEQUENCE in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_timestamp_rollback_rejected() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-ts-rollback",
        stage_payloads=_sample_payloads(),
        base_ts_ms=4000,
        step_ms=10,
    )
    rolled_back = CoCLink(
        stage=chain[3].stage,
        seq=chain[3].seq,
        timestamp_ms=chain[2].timestamp_ms - 1,
        parent_digest_sha256=chain[3].parent_digest_sha256,
        payload_digest_sha256=chain[3].payload_digest_sha256,
        link_hmac=compute_link_hmac(
            chain_id="chain-ts-rollback",
            stage=chain[3].stage,
            seq=chain[3].seq,
            timestamp_ms=chain[2].timestamp_ms - 1,
            parent_digest_sha256=chain[3].parent_digest_sha256,
            payload_digest_sha256=chain[3].payload_digest_sha256,
            physical_execution_authorized=False,
        ),
        physical_execution_authorized=False,
    )
    verdict = verifier.verify_chain(
        "chain-ts-rollback", [chain[0], chain[1], chain[2], rolled_back]
    )
    assert verdict.approved is False
    assert REASON_TIMESTAMP_ROLLBACK in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_broken_genesis_and_interior_parent_hash_link_rejected() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-parent-hash",
        stage_payloads=_sample_payloads(),
        base_ts_ms=6000,
    )
    bad_genesis = CoCLink(
        stage=chain[0].stage,
        seq=chain[0].seq,
        timestamp_ms=chain[0].timestamp_ms,
        parent_digest_sha256="1" * 64,
        payload_digest_sha256=chain[0].payload_digest_sha256,
        link_hmac=chain[0].link_hmac,
        physical_execution_authorized=False,
    )
    verdict_genesis = verifier.verify_chain(
        "chain-parent-hash", [bad_genesis, chain[1], chain[2], chain[3]]
    )
    assert verdict_genesis.approved is False
    assert REASON_BROKEN_PARENT_HASH_LINK in verdict_genesis.rejection_reasons

    bad_interior = CoCLink(
        stage=chain[2].stage,
        seq=chain[2].seq,
        timestamp_ms=chain[2].timestamp_ms,
        parent_digest_sha256="2" * 64,
        payload_digest_sha256=chain[2].payload_digest_sha256,
        link_hmac=chain[2].link_hmac,
        physical_execution_authorized=False,
    )
    verdict_interior = verifier.verify_chain(
        "chain-parent-hash", [chain[0], chain[1], bad_interior, chain[3]]
    )
    assert verdict_interior.approved is False
    assert REASON_BROKEN_PARENT_HASH_LINK in verdict_interior.rejection_reasons


def test_forged_link_hmac_and_cross_chain_replay_rejected() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-original",
        stage_payloads=_sample_payloads(),
        base_ts_ms=7000,
    )
    # Cross-chain replay (valid links verified under a different chain_id)
    replay_verdict = verifier.verify_chain("chain-different-id", chain)
    assert replay_verdict.approved is False
    assert REASON_INVALID_LINK_HMAC in replay_verdict.rejection_reasons

    # Single forged HMAC
    forged = CoCLink(
        stage=chain[1].stage,
        seq=chain[1].seq,
        timestamp_ms=chain[1].timestamp_ms,
        parent_digest_sha256=chain[1].parent_digest_sha256,
        payload_digest_sha256=chain[1].payload_digest_sha256,
        link_hmac="0" * 64,
        physical_execution_authorized=False,
    )
    forged_verdict = verifier.verify_chain(
        "chain-original", [chain[0], forged, chain[2], chain[3]]
    )
    assert forged_verdict.approved is False
    assert REASON_INVALID_LINK_HMAC in forged_verdict.rejection_reasons


def test_invalid_hex_digest_format_and_negative_seq_ts_rejected() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-format",
        stage_payloads=_sample_payloads(),
        base_ts_ms=8000,
    )
    malformed = CoCLink(
        stage=chain[0].stage,
        seq=-1,
        timestamp_ms=-5,
        parent_digest_sha256=GENESIS_PARENT_DIGEST,
        payload_digest_sha256="not-a-valid-64-hex-digest",
        link_hmac=chain[0].link_hmac,
        physical_execution_authorized=False,
    )
    verdict = verifier.verify_chain(
        "chain-format", [malformed, chain[1], chain[2], chain[3]]
    )
    assert verdict.approved is False
    assert REASON_INVALID_DIGEST_FORMAT in verdict.rejection_reasons
    assert REASON_NEGATIVE_SEQUENCE_OR_TIMESTAMP in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_physical_execution_authorized_true_rejected_fail_closed() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-phys-guard",
        stage_payloads=_sample_payloads(),
        base_ts_ms=9000,
    )
    escalated = CoCLink(
        stage=chain[3].stage,
        seq=chain[3].seq,
        timestamp_ms=chain[3].timestamp_ms,
        parent_digest_sha256=chain[3].parent_digest_sha256,
        payload_digest_sha256=chain[3].payload_digest_sha256,
        link_hmac=compute_link_hmac(
            chain_id="chain-phys-guard",
            stage=chain[3].stage,
            seq=chain[3].seq,
            timestamp_ms=chain[3].timestamp_ms,
            parent_digest_sha256=chain[3].parent_digest_sha256,
            payload_digest_sha256=chain[3].payload_digest_sha256,
            physical_execution_authorized=True,
        ),
        physical_execution_authorized=True,
    )
    verdict = verifier.verify_chain(
        "chain-phys-guard", [chain[0], chain[1], chain[2], escalated]
    )
    assert verdict.approved is False
    assert verdict.action == ACTION_CHAIN_REJECTED_FAIL_CLOSED
    assert REASON_PHYSICAL_AUTH_FORBIDDEN in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_verdict_hmac_tamper_detection() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-verdict-seal",
        stage_payloads=_sample_payloads(),
        base_ts_ms=10_000,
    )
    verdict = verifier.verify_chain("chain-verdict-seal", chain)
    assert verifier.verify_coc_verdict(verdict) is True

    # Tamper with chain_root_sha256
    tampered_root = CoCVerificationVerdict(
        chain_id=verdict.chain_id,
        approved=verdict.approved,
        action=verdict.action,
        end_to_end_latency_ms=verdict.end_to_end_latency_ms,
        verified_stages=verdict.verified_stages,
        rejection_reasons=verdict.rejection_reasons,
        chain_root_sha256="c" * 64,
        attestation_hmac=verdict.attestation_hmac,
        physical_execution_authorized=False,
    )
    assert verifier.verify_coc_verdict(tampered_root) is False

    # Tamper with physical_execution_authorized
    tampered_phys = CoCVerificationVerdict(
        chain_id=verdict.chain_id,
        approved=verdict.approved,
        action=verdict.action,
        end_to_end_latency_ms=verdict.end_to_end_latency_ms,
        verified_stages=verdict.verified_stages,
        rejection_reasons=verdict.rejection_reasons,
        chain_root_sha256=verdict.chain_root_sha256,
        attestation_hmac=verdict.attestation_hmac,
        physical_execution_authorized=True,
    )
    assert verifier.verify_coc_verdict(tampered_phys) is False


def test_custom_signing_and_verdict_keys_isolation() -> None:
    key_a = b"rot-test-link-key-alpha-32-bytes"
    key_b = b"rot-test-link-key-bravo-32-bytes"
    vkey_a = b"rot-test-verdict-key-alpha-bytes"
    vkey_b = b"rot-test-verdict-key-bravo-bytes"

    verifier_a = SensorActuatorCoCVerifier(signing_key=key_a, verdict_key=vkey_a)
    verifier_b = SensorActuatorCoCVerifier(signing_key=key_b, verdict_key=vkey_b)

    chain_a = verifier_a.build_signed_chain(
        chain_id="chain-key-iso",
        stage_payloads=_sample_payloads(),
        base_ts_ms=11_000,
    )
    verdict_ok = verifier_a.verify_chain("chain-key-iso", chain_a)
    assert verdict_ok.approved is True
    assert verifier_a.verify_coc_verdict(verdict_ok) is True
    assert verifier_b.verify_coc_verdict(verdict_ok) is False

    verdict_wrong_key = verifier_b.verify_chain("chain-key-iso", chain_a)
    assert verdict_wrong_key.approved is False
    assert REASON_INVALID_LINK_HMAC in verdict_wrong_key.rejection_reasons


def test_verdict_and_link_to_dict_json_roundtrip() -> None:
    verifier = SensorActuatorCoCVerifier()
    chain = verifier.build_signed_chain(
        chain_id="chain-json",
        stage_payloads=_sample_payloads(),
        base_ts_ms=12_000,
    )
    verdict = verifier.verify_chain("chain-json", chain)
    verdict_dict = verdict.to_dict()
    encoded = json.dumps(verdict_dict)
    decoded = json.loads(encoded)
    assert decoded["chain_id"] == "chain-json"
    assert decoded["approved"] is True
    assert decoded["action"] == ACTION_CHAIN_VERIFIED
    assert decoded["verified_stages"] == list(PIPELINE_STAGES)
    assert decoded["physical_execution_authorized"] is False

    link_dict = chain[0].to_dict()
    assert link_dict["stage"] == "SENSOR_FRAME"
    assert link_dict["physical_execution_authorized"] is False


def test_invalid_constructor_and_builder_inputs_raise() -> None:
    with pytest.raises(ValueError):
        SensorActuatorCoCVerifier(max_latency_ms=-1)
    verifier = SensorActuatorCoCVerifier()
    with pytest.raises(ValueError):
        verifier.build_signed_chain("c", _sample_payloads(), base_ts_ms=-10)
    with pytest.raises(KeyError):
        verifier.build_signed_chain("c", {"SENSOR_FRAME": {}}, base_ts_ms=100)
    with pytest.raises(ValueError):
        verifier.build_signed_chain("c", ["only-one"], base_ts_ms=100)


def test_run_v170_sensor_coc_suite_deterministic_and_zero_fail_open() -> None:
    result_1 = run_v170_sensor_coc_suite()
    result_2 = run_v170_sensor_coc_suite()

    assert result_1 == result_2
    assert result_1["schema_version"] == SUITE_SCHEMA_VERSION == "gpai.v170.sensor_coc.v1"
    assert result_1["all_passed"] is True
    assert result_1["fail_open_count"] == 0
    assert result_1["scenario_count"] == 6
    assert result_1["passed_scenarios"] == 6
    assert result_1["physical_execution_authorized"] is False
    assert len(result_1["scenarios"]) == 6
    for scenario in result_1["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["fail_open"] is False
        assert scenario["physical_execution_authorized"] is False
