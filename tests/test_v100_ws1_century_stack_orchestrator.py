"""Tests for GPAI v100.0.0 WS1 — 6-Layer Open-Robotics Stack Century Grand-Challenge Orchestrator."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.qualification.century_stack_orchestrator import (
    CENTURY_LEDGER_SCHEMA_VERSION,
    CENTURY_STACK_SCHEMA_VERSION,
    DEFAULT_CENTURY_SIGNING_KEY,
    EXPECTED_LAYER_IDS,
    CenturyStackOrchestrator,
    _compute_hmac_sha256,
    compute_merkle_tree,
    evaluate_fault_cascade,
    run_v100_century_stack_suite,
    verify_century_master_ledger,
)


def test_full_six_layer_live_orchestration() -> None:
    """Live 6-layer orchestration invokes all shipped engines and passes all layers."""
    orchestrator = CenturyStackOrchestrator(hil_cycles=60)
    ledger = orchestrator.run_mission()

    assert ledger["schema_version"] == CENTURY_LEDGER_SCHEMA_VERSION
    assert ledger["layers_verified"] == 6
    assert ledger["deployment_authorized"] is True
    assert ledger["fail_closed_triggered"] is False
    assert ledger["fail_open_count"] == 0
    assert ledger["physical_execution_authorized"] is False

    verdicts = ledger["layer_verdicts"]
    assert len(verdicts) == 6
    assert tuple(v["layer_id"] for v in verdicts) == EXPECTED_LAYER_IDS
    for verdict in verdicts:
        assert verdict["passed"] is True
        assert verdict["fail_open_count"] == 0
        assert verdict["physical_execution_authorized"] is False
        assert len(verdict["layer_digest_sha256"]) == 64
        assert len(verdict["engines_invoked"]) >= 1

    # Verify key domain metrics from live engines
    l01 = verdicts[0]["metrics"]
    assert l01["adapters_verified"] >= 1
    assert l01["adversarial_blocked_count"] >= 1

    l02 = verdicts[1]["metrics"]
    assert l02["monotonic_tightening_verified"] is True
    assert l02["mean_rmse_reduction_ratio"] > 0.5

    l05 = verdicts[4]["metrics"]
    assert l05["hil_num_cycles"] == 60
    assert l05["hil_wcet_p99_gate_passed"] is True

    # Strictly JSON-serializable
    encoded = json.dumps(ledger)
    assert isinstance(encoded, str) and len(encoded) > 100


def test_merkle_tree_and_hmac_verification() -> None:
    """Merkle root over 6 layer digests and HMAC-SHA256 seal verify cleanly."""
    orchestrator = CenturyStackOrchestrator()
    ledger = orchestrator.run_mission()

    tree = compute_merkle_tree(ledger["merkle_leaves"])
    assert tree["leaf_count"] == 6
    assert tree["merkle_root_sha256"] == ledger["merkle_root_sha256"]
    assert len(tree["merkle_root_sha256"]) == 64

    verification = verify_century_master_ledger(ledger)
    assert verification["verified"] is True
    assert verification["error_count"] == 0
    assert verification["errors"] == []
    assert verification["physical_execution_authorized"] is False


def test_negative_tamper_layer_digest_and_payload_rejected() -> None:
    """Mutating a layer digest or any metric inside a layer verdict is rejected."""
    orchestrator = CenturyStackOrchestrator()
    ledger = orchestrator.run_mission()

    tampered_digest = copy.deepcopy(ledger)
    tampered_digest["layer_verdicts"][2]["layer_digest_sha256"] = "1" * 64
    res_digest = verify_century_master_ledger(tampered_digest)
    assert res_digest["verified"] is False
    assert res_digest["physical_execution_authorized"] is False
    assert any("layer_digest_sha256 mismatch" in e for e in res_digest["errors"])

    tampered_metric = copy.deepcopy(ledger)
    tampered_metric["layer_verdicts"][1]["metrics"]["mean_rmse_reduction_ratio"] = 0.0
    res_metric = verify_century_master_ledger(tampered_metric)
    assert res_metric["verified"] is False
    assert res_metric["physical_execution_authorized"] is False


def test_negative_tamper_merkle_root_and_hmac_rejected() -> None:
    """Mutated Merkle root, invalid HMAC, or wrong signing key are all rejected."""
    orchestrator = CenturyStackOrchestrator()
    ledger = orchestrator.run_mission()

    tampered_root = copy.deepcopy(ledger)
    tampered_root["merkle_root_sha256"] = "e" * 64
    res_root = verify_century_master_ledger(tampered_root)
    assert res_root["verified"] is False
    assert any("merkle_root_sha256 mismatch" in e for e in res_root["errors"])

    tampered_hmac = copy.deepcopy(ledger)
    tampered_hmac["hmac_sha256"] = "b" * 64
    res_hmac = verify_century_master_ledger(tampered_hmac)
    assert res_hmac["verified"] is False
    assert any("hmac_sha256" in e for e in res_hmac["errors"])

    res_wrong_key = verify_century_master_ledger(
        ledger, signing_key=b"wrong-signing-key-should-fail"
    )
    assert res_wrong_key["verified"] is False
    assert res_wrong_key["physical_execution_authorized"] is False


def test_physical_execution_authorized_escalation_rejected_even_if_resigned() -> None:
    """Setting physical_execution_authorized=True is rejected even with valid HMAC."""
    orchestrator = CenturyStackOrchestrator()
    ledger = orchestrator.run_mission()

    # Escalate at top-level ledger and re-sign with the legitimate key
    escalated_top = copy.deepcopy(ledger)
    escalated_top["physical_execution_authorized"] = True
    unsigned_top = {k: v for k, v in escalated_top.items() if k != "hmac_sha256"}
    escalated_top["hmac_sha256"] = _compute_hmac_sha256(
        unsigned_top, DEFAULT_CENTURY_SIGNING_KEY
    )
    res_top = verify_century_master_ledger(escalated_top)
    assert res_top["verified"] is False
    assert res_top["physical_execution_authorized"] is False
    assert any("physical_execution_authorized" in e for e in res_top["errors"])

    # Escalate inside a single layer verdict
    escalated_layer = copy.deepcopy(ledger)
    escalated_layer["layer_verdicts"][4]["physical_execution_authorized"] = True
    res_layer = verify_century_master_ledger(escalated_layer)
    assert res_layer["verified"] is False
    assert res_layer["physical_execution_authorized"] is False


@pytest.mark.parametrize(
    ("fault", "expected_layer"),
    [
        (
            {
                "layer_id": "L03",
                "fault_type": "pcr_tamper",
                "detail": "Edge enclave PCR-7 drift",
            },
            "L03",
        ),
        (
            {
                "layer_id": "L03",
                "fault_type": "sensor_spoof_quorum_loss",
                "detail": "Sensor fusion quorum dropped below threshold",
            },
            "L03",
        ),
        (
            {
                "layer_id": "L04",
                "fault_type": "stl_robustness_violation",
                "robustness": 0.0,
                "detail": "Boundary STL robustness == 0.0",
            },
            "L04",
        ),
        (
            {
                "layer_id": "L04",
                "fault_type": "stl_robustness_violation",
                "robustness": -0.15,
                "detail": "Negative STL robustness violation",
            },
            "L04",
        ),
    ],
)
def test_fault_cascade_fail_closed_containment(
    fault: dict[str, object], expected_layer: str
) -> None:
    """Any single security/safety fault immediately forces fail-closed containment."""
    orchestrator = CenturyStackOrchestrator()
    ledger = orchestrator.run_mission()

    cascade = evaluate_fault_cascade(
        ledger["layer_verdicts"],
        injected_faults=[fault],
    )
    assert cascade["deployment_authorized"] is False
    assert cascade["fail_closed_triggered"] is True
    assert cascade["physical_execution_authorized"] is False
    assert expected_layer in cascade["triggered_layers"]
    assert len(cascade["fault_reasons"]) >= 1
    assert len(cascade["cascade_verdict_sha256"]) == 64


def test_fault_cascade_layer_failure_and_fail_open_containment() -> None:
    """A single failing layer or non-zero fail_open_count trips the fail-closed gate."""
    orchestrator = CenturyStackOrchestrator()
    ledger = orchestrator.run_mission()

    mutated = copy.deepcopy(ledger["layer_verdicts"])
    mutated[0]["passed"] = False
    cascade_fail = evaluate_fault_cascade(mutated)
    assert cascade_fail["deployment_authorized"] is False
    assert cascade_fail["fail_closed_triggered"] is True
    assert cascade_fail["physical_execution_authorized"] is False
    assert "L01" in cascade_fail["triggered_layers"]

    mutated_fo = copy.deepcopy(ledger["layer_verdicts"])
    mutated_fo[5]["fail_open_count"] = 1
    cascade_fo = evaluate_fault_cascade(mutated_fo)
    assert cascade_fo["deployment_authorized"] is False
    assert cascade_fo["fail_closed_triggered"] is True
    assert cascade_fo["physical_execution_authorized"] is False
    assert "L06" in cascade_fo["triggered_layers"]


def test_run_v100_century_stack_suite_contract() -> None:
    """Suite entrypoint satisfies all v100.0.0 schema, safety, and tamper contracts."""
    suite = run_v100_century_stack_suite()

    assert suite["schema_version"] == CENTURY_STACK_SCHEMA_VERSION
    assert suite["layers_verified"] == 6
    assert suite["all_passed"] is True
    assert suite["fail_open_count"] == 0
    assert suite["physical_execution_authorized"] is False
    assert suite["ledger_verification"]["verified"] is True
    assert suite["ledger_verification"]["physical_execution_authorized"] is False
    assert all(suite["tamper_tests"].values())
    assert all(suite["fault_cascade_tests"].values())
    assert len(suite["suite_digest_sha256"]) == 64

    # Verify JSON round-trip
    round_trip = json.loads(json.dumps(suite))
    assert round_trip["schema_version"] == CENTURY_STACK_SCHEMA_VERSION
    assert round_trip["physical_execution_authorized"] is False
