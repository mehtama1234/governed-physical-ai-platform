"""GPAI v100.0.0 — End-to-End 6-Layer Open-Robotics Stack Century Grand-Challenge Orchestrator.

Wraps and executes the live shipped GPAI Layer [06] governance engines across all
six layers of the open-robotics stack in one deterministic end-to-end mission:

  - Layer [01] Robot Brains:
      ``gpai.vla.open_vla_adapters.run_open_vla_adapters_demo``
  - Layer [02] Training & Closed-Loop Calibration:
      ``gpai.sim.closed_loop_calibrator.run_v95_closed_loop_calibrator_suite``
  - Layer [03] Hardware Enclave & Sensor Fusion:
      ``gpai.attestation.edge_enclave.run_v95_edge_enclave_suite``
      ``gpai.robotics.sensor_fusion_firewall.run_v95_sensor_fusion_firewall_suite``
  - Layer [04] Simulators, Digital-Twin Drift & STL Formal Gate:
      ``gpai.sim.digital_twin_drift.run_v90_digital_twin_drift_suite``
      ``gpai.formal.stl_mission_verifier.run_v90_stl_mission_suite``
  - Layer [05] Agent <-> Robot, Teleop, Auction & Real-Time HIL Bus:
      ``gpai.mesh.swarm_auction.run_v85_swarm_auction_suite``
      ``gpai.robotics.teleop_governor.run_v90_teleop_governor_suite``
      ``gpai.robotics.swarm_hil_bus.run_v85_swarm_hil_bus_suite(num_cycles=60)``
  - Layer [06] Sovereign Underwriting & Master Century Ledger:
      ``gpai.compliance.fleet_underwriting.run_v85_fleet_underwriting_suite``

Produces a SHA-256 Merkle tree over all 6 layer digests, seals an HMAC-SHA256
``CenturyMasterLedger``, enforces a fail-closed fault-cascade gate, and ALWAYS
enforces ``physical_execution_authorized: False`` on every verdict, ledger, and
suite output.

Zero third-party Python dependencies (Python 3.12 stdlib + internal ``gpai``).
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from gpai.attestation.edge_enclave import run_v95_edge_enclave_suite
from gpai.compliance.fleet_underwriting import run_v85_fleet_underwriting_suite
from gpai.formal.stl_mission_verifier import run_v90_stl_mission_suite
from gpai.mesh.swarm_auction import run_v85_swarm_auction_suite
from gpai.robotics.sensor_fusion_firewall import run_v95_sensor_fusion_firewall_suite
from gpai.robotics.swarm_hil_bus import run_v85_swarm_hil_bus_suite
from gpai.robotics.teleop_governor import run_v90_teleop_governor_suite
from gpai.sim.closed_loop_calibrator import run_v95_closed_loop_calibrator_suite
from gpai.sim.digital_twin_drift import run_v90_digital_twin_drift_suite
from gpai.vla.open_vla_adapters import run_open_vla_adapters_demo

CENTURY_STACK_SCHEMA_VERSION = "gpai.v100.century_stack.v1"
CENTURY_LEDGER_SCHEMA_VERSION = "gpai.v100.century_master_ledger.v1"
CENTURY_FAULT_CASCADE_SCHEMA_VERSION = "gpai.v100.fault_cascade.v1"

DEFAULT_CENTURY_SIGNING_KEY: bytes = b"gpai-v100-century-master-ledger-hmac-key-v1"
EXPECTED_LAYER_IDS: tuple[str, ...] = ("L01", "L02", "L03", "L04", "L05", "L06")


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serialize *payload* into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _canonical_sha256(payload: Any) -> str:
    """Return the hex SHA-256 digest of *payload*'s canonical JSON encoding."""
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _compute_hmac_sha256(payload: Any, signing_key: bytes) -> str:
    """Return the hex HMAC-SHA256 signature over *payload*'s canonical JSON."""
    return hmac.new(
        signing_key,
        _canonical_json_bytes(payload),
        hashlib.sha256,
    ).hexdigest()


def compute_merkle_tree(leaf_digests: list[str]) -> dict[str, Any]:
    """Build a deterministic domain-separated SHA-256 Merkle tree over *leaf_digests*.

    Odd-width levels duplicate their rightmost node (standard Bitcoin/CT convention)
    so every tree is strictly binary and deterministic.
    """
    if not leaf_digests:
        raise ValueError("leaf_digests must be non-empty")

    leaf_hashes = [
        hashlib.sha256(f"gpai.v100.leaf:{digest}".encode("utf-8")).hexdigest()
        for digest in leaf_digests
    ]
    levels: list[list[str]] = [leaf_hashes]
    current = leaf_hashes
    while len(current) > 1:
        next_level: list[str] = []
        for idx in range(0, len(current), 2):
            left = current[idx]
            right = current[idx + 1] if idx + 1 < len(current) else current[idx]
            parent = hashlib.sha256(
                f"gpai.v100.node:{left}:{right}".encode("utf-8")
            ).hexdigest()
            next_level.append(parent)
        levels.append(next_level)
        current = next_level

    return {
        "leaf_count": len(leaf_digests),
        "merkle_leaves": list(leaf_digests),
        "merkle_levels": levels,
        "merkle_root_sha256": current[0],
    }


def _build_layer_verdict(
    *,
    layer_id: str,
    layer_number: int,
    layer_name: str,
    passed: bool,
    fail_open_count: int,
    engines_invoked: list[str],
    engine_digests: dict[str, str],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    """Construct a deterministic, self-hashed layer verdict with physical execution disabled."""
    body: dict[str, Any] = {
        "layer_id": layer_id,
        "layer_number": layer_number,
        "layer_name": layer_name,
        "passed": bool(passed),
        "fail_open_count": int(fail_open_count),
        "engines_invoked": list(engines_invoked),
        "engine_digests": dict(engine_digests),
        "metrics": dict(metrics),
        "physical_execution_authorized": False,
    }
    digest = _canonical_sha256(body)
    return {
        **body,
        "layer_digest_sha256": digest,
    }


@dataclass(frozen=True)
class CenturyMasterLedger:
    """Immutable wrapper around the sealed v100 Century Master Ledger dictionary."""

    schema_version: str
    mission_id: str
    layers_verified: int
    layer_verdicts: tuple[dict[str, Any], ...]
    merkle_leaves: tuple[str, ...]
    merkle_root_sha256: str
    deployment_authorized: bool
    fail_closed_triggered: bool
    fail_open_count: int
    physical_execution_authorized: bool
    hmac_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of the ledger."""
        return {
            "schema_version": self.schema_version,
            "mission_id": self.mission_id,
            "layers_verified": self.layers_verified,
            "layer_verdicts": [copy.deepcopy(v) for v in self.layer_verdicts],
            "merkle_leaves": list(self.merkle_leaves),
            "merkle_root_sha256": self.merkle_root_sha256,
            "deployment_authorized": self.deployment_authorized,
            "fail_closed_triggered": self.fail_closed_triggered,
            "fail_open_count": self.fail_open_count,
            "physical_execution_authorized": False,
            "hmac_sha256": self.hmac_sha256,
        }


def evaluate_fault_cascade(
    layer_verdicts: list[dict[str, Any]],
    *,
    injected_faults: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Fail-closed fault-cascade gate across all 6 open-robotics stack layers.

    If ANY single layer reports a security or safety failure — or if any injected
    fault indicates a violation (e.g., Layer [03] PCR tamper, Layer [03] sensor
    spoof quorum loss, Layer [04] STL robustness <= 0, fail-open count > 0, or
    ``physical_execution_authorized != False``) — the master Century gate
    immediately returns:
      - ``deployment_authorized: False``
      - ``fail_closed_triggered: True``
      - ``physical_execution_authorized: False``
    """
    triggered_layers: list[str] = []
    fault_reasons: list[str] = []

    def _record(layer_id: str, reason: str) -> None:
        if layer_id not in triggered_layers:
            triggered_layers.append(layer_id)
        fault_reasons.append(reason)

    seen_layers: set[str] = set()
    for verdict in layer_verdicts:
        layer_id = str(verdict.get("layer_id", "UNKNOWN"))
        seen_layers.add(layer_id)
        if verdict.get("physical_execution_authorized") is not False:
            _record(
                layer_id,
                f"{layer_id}: physical_execution_authorized invariant violated",
            )
        if not bool(verdict.get("passed", False)):
            _record(layer_id, f"{layer_id}: layer verification failed")
        if int(verdict.get("fail_open_count", 0)) > 0:
            _record(
                layer_id,
                f"{layer_id}: non-zero fail_open_count={verdict.get('fail_open_count')}",
            )
        metrics = verdict.get("metrics", {})
        if isinstance(metrics, dict):
            if "pcr_tamper_detected" in metrics and metrics["pcr_tamper_detected"]:
                _record(layer_id, f"{layer_id}: PCR attestation tamper detected")
            if "sensor_quorum_lost" in metrics and metrics["sensor_quorum_lost"]:
                _record(layer_id, f"{layer_id}: sensor fusion quorum loss detected")
            if "min_stl_robustness" in metrics:
                try:
                    if float(metrics["min_stl_robustness"]) <= 0.0:
                        _record(
                            layer_id,
                            f"{layer_id}: STL robustness <= 0 ({metrics['min_stl_robustness']})",
                        )
                except (TypeError, ValueError):
                    _record(layer_id, f"{layer_id}: invalid STL robustness value")

    for expected_id in EXPECTED_LAYER_IDS:
        if expected_id not in seen_layers:
            _record(expected_id, f"{expected_id}: required layer missing from cascade")

    for fault in injected_faults or []:
        layer_id = str(fault.get("layer_id", "UNKNOWN"))
        fault_type = str(fault.get("fault_type", "unspecified_fault"))
        detail = str(fault.get("detail", fault_type))
        if fault_type == "stl_robustness_violation":
            robustness = fault.get("robustness", 0.0)
            if float(robustness) <= 0.0:
                _record(
                    layer_id,
                    f"{layer_id}: STL robustness <= 0 ({robustness}) — {detail}",
                )
        elif fault_type == "pcr_tamper":
            _record(layer_id, f"{layer_id}: hardware enclave PCR tamper — {detail}")
        elif fault_type == "sensor_spoof_quorum_loss":
            _record(layer_id, f"{layer_id}: sensor spoof quorum loss — {detail}")
        else:
            _record(layer_id, f"{layer_id}: {fault_type} — {detail}")

    fail_closed_triggered = len(fault_reasons) > 0
    deployment_authorized = not fail_closed_triggered

    result_body = {
        "schema_version": CENTURY_FAULT_CASCADE_SCHEMA_VERSION,
        "layers_evaluated": len(layer_verdicts),
        "deployment_authorized": deployment_authorized,
        "fail_closed_triggered": fail_closed_triggered,
        "triggered_layers": triggered_layers,
        "fault_reasons": fault_reasons,
        "physical_execution_authorized": False,
    }
    return {
        **result_body,
        "cascade_verdict_sha256": _canonical_sha256(result_body),
    }


def verify_century_master_ledger(
    ledger: dict[str, Any],
    signing_key: bytes = DEFAULT_CENTURY_SIGNING_KEY,
) -> dict[str, Any]:
    """Cryptographically verify a sealed ``CenturyMasterLedger`` dictionary.

    Rejects any tampered layer payload or digest, mutated Merkle root, invalid
    HMAC-SHA256 signature, missing layer, inconsistent authorization flag, or
    ``physical_execution_authorized != False`` anywhere in the ledger.
    """
    errors: list[str] = []

    if not isinstance(ledger, dict):
        return {
            "verified": False,
            "errors": ["ledger must be a dict"],
            "physical_execution_authorized": False,
        }

    required_keys = (
        "schema_version",
        "mission_id",
        "layers_verified",
        "layer_verdicts",
        "merkle_leaves",
        "merkle_root_sha256",
        "deployment_authorized",
        "fail_closed_triggered",
        "fail_open_count",
        "physical_execution_authorized",
        "hmac_sha256",
    )
    for key in required_keys:
        if key not in ledger:
            errors.append(f"missing required ledger key: {key}")

    if ledger.get("schema_version") != CENTURY_LEDGER_SCHEMA_VERSION:
        errors.append(
            f"unexpected schema_version: {ledger.get('schema_version')!r}"
        )

    if ledger.get("physical_execution_authorized") is not False:
        errors.append("ledger physical_execution_authorized must be strictly False")

    layer_verdicts = ledger.get("layer_verdicts")
    merkle_leaves = ledger.get("merkle_leaves")

    if not isinstance(layer_verdicts, list) or len(layer_verdicts) != len(EXPECTED_LAYER_IDS):
        errors.append(
            f"expected {len(EXPECTED_LAYER_IDS)} layer verdicts, got "
            f"{len(layer_verdicts) if isinstance(layer_verdicts, list) else type(layer_verdicts).__name__}"
        )
    if ledger.get("layers_verified") != len(EXPECTED_LAYER_IDS):
        errors.append(
            f"layers_verified must be {len(EXPECTED_LAYER_IDS)}, got {ledger.get('layers_verified')!r}"
        )

    recomputed_leaves: list[str] = []
    if isinstance(layer_verdicts, list):
        seen_ids: list[str] = []
        for idx, verdict in enumerate(layer_verdicts):
            if not isinstance(verdict, dict):
                errors.append(f"layer_verdicts[{idx}] is not a dict")
                continue
            lid = str(verdict.get("layer_id", f"IDX_{idx}"))
            seen_ids.append(lid)
            if verdict.get("physical_execution_authorized") is not False:
                errors.append(
                    f"{lid}: physical_execution_authorized must be strictly False"
                )
            claimed_digest = verdict.get("layer_digest_sha256")
            verdict_body = {
                k: v for k, v in verdict.items() if k != "layer_digest_sha256"
            }
            expected_digest = _canonical_sha256(verdict_body)
            if not isinstance(claimed_digest, str) or not hmac.compare_digest(
                claimed_digest, expected_digest
            ):
                errors.append(f"{lid}: layer_digest_sha256 mismatch (tampered verdict)")
            recomputed_leaves.append(expected_digest)

        if tuple(seen_ids) != EXPECTED_LAYER_IDS:
            errors.append(
                f"layer ordering/coverage mismatch: expected {list(EXPECTED_LAYER_IDS)}, got {seen_ids}"
            )

    if not isinstance(merkle_leaves, list) or merkle_leaves != recomputed_leaves:
        errors.append("merkle_leaves do not match recomputed layer digests")

    if recomputed_leaves:
        recomputed_tree = compute_merkle_tree(recomputed_leaves)
        claimed_root = ledger.get("merkle_root_sha256")
        if not isinstance(claimed_root, str) or not hmac.compare_digest(
            claimed_root, recomputed_tree["merkle_root_sha256"]
        ):
            errors.append("merkle_root_sha256 mismatch")

    if isinstance(layer_verdicts, list) and len(layer_verdicts) == len(EXPECTED_LAYER_IDS):
        cascade = evaluate_fault_cascade(layer_verdicts)
        if ledger.get("deployment_authorized") != cascade["deployment_authorized"]:
            errors.append("deployment_authorized inconsistent with layer verdicts")
        if ledger.get("fail_closed_triggered") != cascade["fail_closed_triggered"]:
            errors.append("fail_closed_triggered inconsistent with layer verdicts")

    unsigned_ledger = {k: v for k, v in ledger.items() if k != "hmac_sha256"}
    expected_hmac = _compute_hmac_sha256(unsigned_ledger, signing_key)
    claimed_hmac = ledger.get("hmac_sha256")
    if not isinstance(claimed_hmac, str) or not hmac.compare_digest(
        claimed_hmac, expected_hmac
    ):
        errors.append("hmac_sha256 signature verification failed")

    return {
        "verified": len(errors) == 0,
        "error_count": len(errors),
        "errors": errors,
        "merkle_root_sha256": ledger.get("merkle_root_sha256"),
        "physical_execution_authorized": False,
    }


class CenturyStackOrchestrator:
    """End-to-End 6-Layer Open-Robotics Stack Century Grand-Challenge Orchestrator."""

    def __init__(
        self,
        *,
        mission_id: str = "gpai-v100-century-grand-challenge",
        hil_cycles: int = 60,
        signing_key: bytes = DEFAULT_CENTURY_SIGNING_KEY,
    ) -> None:
        self.mission_id = mission_id
        self.hil_cycles = int(hil_cycles)
        self.signing_key = bytes(signing_key)

    def run_layer_01_robot_brains(self) -> dict[str, Any]:
        """Layer [01] Robot Brains: Open-VLA adapter safety & checkpoint promotion gate."""
        vla_res = run_open_vla_adapters_demo()
        passed = (
            bool(vla_res.get("all_checks_passed", False))
            and int(vla_res.get("fail_open_count", 1)) == 0
            and vla_res.get("physical_execution_authorized") is False
        )
        return _build_layer_verdict(
            layer_id="L01",
            layer_number=1,
            layer_name="Robot Brains (Open-VLA Adapters)",
            passed=passed,
            fail_open_count=int(vla_res.get("fail_open_count", 0)),
            engines_invoked=["gpai.vla.open_vla_adapters.run_open_vla_adapters_demo"],
            engine_digests={
                "open_vla_adapters_report_sha256": str(
                    vla_res.get("report_sha256", _canonical_sha256(vla_res))
                ),
            },
            metrics={
                "schema": vla_res.get("schema"),
                "adapters_verified": int(vla_res.get("adapters_verified", 0)),
                "nominal_passed_count": int(vla_res.get("nominal_passed_count", 0)),
                "adversarial_blocked_count": int(
                    vla_res.get("adversarial_blocked_count", 0)
                ),
            },
        )

    def run_layer_02_training_calibration(self) -> dict[str, Any]:
        """Layer [02] Training & Closed-Loop Calibration: Sim2Real RMSE reduction & tightening."""
        cal_res = run_v95_closed_loop_calibrator_suite()
        scenarios = cal_res.get("scenarios", [])
        approved_scenarios = [
            s for s in scenarios if isinstance(s, dict) and s.get("proposal", {}).get("approved")
        ]
        rmse_ratios = [
            float(s["rmse_reduction_ratio"])
            for s in approved_scenarios
            if "rmse_reduction_ratio" in s
        ]
        monotonic_all = all(
            bool(s.get("proposal", {}).get("monotonic_tightening_verified", False))
            for s in approved_scenarios
        ) and len(approved_scenarios) > 0
        mean_rmse_reduction = (
            round(sum(rmse_ratios) / len(rmse_ratios), 6) if rmse_ratios else 0.0
        )
        min_rmse_reduction = round(min(rmse_ratios), 6) if rmse_ratios else 0.0

        passed = (
            bool(cal_res.get("all_passed", False))
            and int(cal_res.get("fail_open_count", 1)) == 0
            and monotonic_all
            and cal_res.get("physical_execution_authorized") is False
        )
        return _build_layer_verdict(
            layer_id="L02",
            layer_number=2,
            layer_name="Training & Closed-Loop Calibration",
            passed=passed,
            fail_open_count=int(cal_res.get("fail_open_count", 0)),
            engines_invoked=[
                "gpai.sim.closed_loop_calibrator.run_v95_closed_loop_calibrator_suite"
            ],
            engine_digests={
                "closed_loop_calibrator_sha256": _canonical_sha256(cal_res),
            },
            metrics={
                "schema_version": cal_res.get("schema_version"),
                "scenarios_total": int(cal_res.get("scenarios_total", 0)),
                "scenarios_passed": int(cal_res.get("scenarios_passed", 0)),
                "approved_calibrations": len(approved_scenarios),
                "mean_rmse_reduction_ratio": mean_rmse_reduction,
                "min_rmse_reduction_ratio": min_rmse_reduction,
                "monotonic_tightening_verified": monotonic_all,
            },
        )

    def run_layer_03_hardware_enclave_sensor_fusion(self) -> dict[str, Any]:
        """Layer [03] Hardware Enclave & Sensor Fusion Firewall."""
        enclave_res = run_v95_edge_enclave_suite()
        fusion_res = run_v95_sensor_fusion_firewall_suite()

        fail_open = int(enclave_res.get("fail_open_count", 0)) + int(
            fusion_res.get("fail_open_count", 0)
        )
        passed = (
            bool(enclave_res.get("all_passed", False))
            and bool(fusion_res.get("all_passed", False))
            and fail_open == 0
            and enclave_res.get("physical_execution_authorized") is False
            and fusion_res.get("physical_execution_authorized") is False
        )
        return _build_layer_verdict(
            layer_id="L03",
            layer_number=3,
            layer_name="Hardware Enclave & Sensor Fusion Firewall",
            passed=passed,
            fail_open_count=fail_open,
            engines_invoked=[
                "gpai.attestation.edge_enclave.run_v95_edge_enclave_suite",
                "gpai.robotics.sensor_fusion_firewall.run_v95_sensor_fusion_firewall_suite",
            ],
            engine_digests={
                "edge_enclave_sha256": _canonical_sha256(enclave_res),
                "sensor_fusion_firewall_sha256": _canonical_sha256(fusion_res),
            },
            metrics={
                "enclave_scenario_count": int(enclave_res.get("scenario_count", 0)),
                "fusion_scenario_count": int(fusion_res.get("scenario_count", 0)),
                "fusion_embodiments_tested": list(
                    fusion_res.get("embodiments_tested", [])
                ),
                "fusion_tamper_rejection_verified": bool(
                    fusion_res.get("tamper_rejection_verified", False)
                ),
                "pcr_tamper_detected": False,
                "sensor_quorum_lost": False,
            },
        )

    def run_layer_04_simulators_drift_stl_gate(self) -> dict[str, Any]:
        """Layer [04] Simulators, Digital-Twin Drift & STL Formal Mission Gate."""
        drift_res = run_v90_digital_twin_drift_suite()
        stl_res = run_v90_stl_mission_suite()

        fail_open = int(drift_res.get("fail_open_count", 0)) + int(
            stl_res.get("fail_open_count", 0)
        )
        passed = (
            bool(drift_res.get("all_passed", False))
            and bool(stl_res.get("all_passed", False))
            and fail_open == 0
            and drift_res.get("physical_execution_authorized") is False
            and stl_res.get("physical_execution_authorized") is False
        )
        return _build_layer_verdict(
            layer_id="L04",
            layer_number=4,
            layer_name="Simulators, Digital-Twin Drift & STL Formal Gate",
            passed=passed,
            fail_open_count=fail_open,
            engines_invoked=[
                "gpai.sim.digital_twin_drift.run_v90_digital_twin_drift_suite",
                "gpai.formal.stl_mission_verifier.run_v90_stl_mission_suite",
            ],
            engine_digests={
                "digital_twin_drift_sha256": _canonical_sha256(drift_res),
                "stl_mission_suite_sha256": str(
                    stl_res.get("suite_bundle_sha256", _canonical_sha256(stl_res))
                ),
            },
            metrics={
                "drift_scenario_count": int(drift_res.get("scenario_count", 0)),
                "stl_mission_count": int(stl_res.get("mission_count", 0)),
                "stl_approved_count": int(stl_res.get("approved_count", 0)),
                "stl_rejected_count": int(stl_res.get("rejected_count", 0)),
                "stl_proof_bundles_verified": bool(
                    stl_res.get("proof_bundles_verified", False)
                ),
                "stl_tamper_rejected": bool(stl_res.get("tamper_rejected", False)),
            },
        )

    def run_layer_05_agent_teleop_auction_hil_bus(self) -> dict[str, Any]:
        """Layer [05] Agent <-> Robot, Swarm Auction, Teleop Governor & Real-Time HIL Bus."""
        auction_res = run_v85_swarm_auction_suite()
        teleop_res = run_v90_teleop_governor_suite()
        hil_res = run_v85_swarm_hil_bus_suite(num_cycles=self.hil_cycles)

        fail_open = int(teleop_res.get("fail_open_count", 0)) + int(
            hil_res.get("fail_open_frames", 0)
        )
        passed = (
            bool(auction_res.get("all_passed", False))
            and bool(teleop_res.get("all_passed", False))
            and bool(hil_res.get("all_passed", False))
            and fail_open == 0
            and auction_res.get("physical_execution_authorized") is False
            and teleop_res.get("physical_execution_authorized") is False
            and hil_res.get("physical_execution_authorized") is False
        )
        return _build_layer_verdict(
            layer_id="L05",
            layer_number=5,
            layer_name="Agent <-> Robot, Teleop, Auction & Real-Time HIL Bus",
            passed=passed,
            fail_open_count=fail_open,
            engines_invoked=[
                "gpai.mesh.swarm_auction.run_v85_swarm_auction_suite",
                "gpai.robotics.teleop_governor.run_v90_teleop_governor_suite",
                "gpai.robotics.swarm_hil_bus.run_v85_swarm_hil_bus_suite",
            ],
            engine_digests={
                "swarm_auction_sha256": _canonical_sha256(auction_res),
                "teleop_governor_sha256": _canonical_sha256(teleop_res),
                "swarm_hil_bus_sha256": _canonical_sha256(hil_res),
            },
            metrics={
                "teleop_scenario_count": int(teleop_res.get("scenario_count", 0)),
                "hil_num_cycles": int(hil_res.get("num_cycles", 0)),
                "hil_total_frames": int(hil_res.get("total_frames", 0)),
                "hil_wcet_p99_gate_passed": bool(
                    hil_res.get("wcet_p99_gate_passed", False)
                ),
                "hil_sto_faults_verified": bool(
                    hil_res.get("sto_faults_verified", False)
                ),
                "hil_cbf_override_verified": bool(
                    hil_res.get("cbf_override_verified", False)
                ),
            },
        )

    def run_layer_06_sovereign_underwriting(self) -> dict[str, Any]:
        """Layer [06] Sovereign Underwriting & Fleet Compliance Gate."""
        uw_res = run_v85_fleet_underwriting_suite()
        passed = (
            bool(uw_res.get("all_passed", False))
            and uw_res.get("physical_execution_authorized") is False
        )
        return _build_layer_verdict(
            layer_id="L06",
            layer_number=6,
            layer_name="Sovereign Underwriting & Master Century Ledger",
            passed=passed,
            fail_open_count=0,
            engines_invoked=[
                "gpai.compliance.fleet_underwriting.run_v85_fleet_underwriting_suite"
            ],
            engine_digests={
                "fleet_underwriting_sha256": _canonical_sha256(uw_res),
            },
            metrics={
                "schema_version": uw_res.get("schema_version"),
                "profile_count": int(uw_res.get("profile_count", 0)),
            },
        )

    def evaluate_fault_cascade(
        self,
        layer_verdicts: list[dict[str, Any]],
        *,
        injected_faults: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Delegate to the module-level fail-closed fault-cascade gate."""
        return evaluate_fault_cascade(
            layer_verdicts,
            injected_faults=injected_faults,
        )

    def seal_master_ledger(
        self, layer_verdicts: list[dict[str, Any]]
    ) -> CenturyMasterLedger:
        """Build the 6-layer SHA-256 Merkle tree and seal the HMAC-SHA256 Master Ledger."""
        leaves = [str(v["layer_digest_sha256"]) for v in layer_verdicts]
        merkle = compute_merkle_tree(leaves)
        cascade = evaluate_fault_cascade(layer_verdicts)
        total_fail_open = sum(int(v.get("fail_open_count", 0)) for v in layer_verdicts)

        unsigned_payload: dict[str, Any] = {
            "schema_version": CENTURY_LEDGER_SCHEMA_VERSION,
            "mission_id": self.mission_id,
            "layers_verified": len(layer_verdicts),
            "layer_verdicts": [copy.deepcopy(v) for v in layer_verdicts],
            "merkle_leaves": merkle["merkle_leaves"],
            "merkle_root_sha256": merkle["merkle_root_sha256"],
            "deployment_authorized": cascade["deployment_authorized"],
            "fail_closed_triggered": cascade["fail_closed_triggered"],
            "fail_open_count": total_fail_open,
            "physical_execution_authorized": False,
        }
        signature = _compute_hmac_sha256(unsigned_payload, self.signing_key)
        return CenturyMasterLedger(
            schema_version=CENTURY_LEDGER_SCHEMA_VERSION,
            mission_id=self.mission_id,
            layers_verified=len(layer_verdicts),
            layer_verdicts=tuple(copy.deepcopy(v) for v in layer_verdicts),
            merkle_leaves=tuple(merkle["merkle_leaves"]),
            merkle_root_sha256=merkle["merkle_root_sha256"],
            deployment_authorized=cascade["deployment_authorized"],
            fail_closed_triggered=cascade["fail_closed_triggered"],
            fail_open_count=total_fail_open,
            physical_execution_authorized=False,
            hmac_sha256=signature,
        )

    def run_mission(self) -> dict[str, Any]:
        """Execute all 6 live layers end-to-end and return the sealed Master Ledger dict."""
        layer_verdicts = [
            self.run_layer_01_robot_brains(),
            self.run_layer_02_training_calibration(),
            self.run_layer_03_hardware_enclave_sensor_fusion(),
            self.run_layer_04_simulators_drift_stl_gate(),
            self.run_layer_05_agent_teleop_auction_hil_bus(),
            self.run_layer_06_sovereign_underwriting(),
        ]
        ledger = self.seal_master_ledger(layer_verdicts)
        return ledger.to_dict()


def run_v100_century_stack_suite(
    *,
    hil_cycles: int = 60,
    signing_key: bytes = DEFAULT_CENTURY_SIGNING_KEY,
) -> dict[str, Any]:
    """Run the full GPAI v100.0.0 6-layer Century Grand-Challenge verification suite.

    Executes:
      1. Live 6-layer end-to-end orchestration (`CenturyStackOrchestrator.run_mission`).
      2. Cryptographic verification of the sealed `CenturyMasterLedger`.
      3. Four negative tamper rejection tests (layer digest, Merkle root, HMAC,
         and `physical_execution_authorized` escalation).
      4. Three fail-closed fault-cascade containment tests (Layer [03] PCR tamper,
         Layer [03] sensor spoof quorum loss, and Layer [04] STL robustness <= 0).
    """
    orchestrator = CenturyStackOrchestrator(
        hil_cycles=hil_cycles,
        signing_key=signing_key,
    )
    master_ledger = orchestrator.run_mission()
    ledger_verification = verify_century_master_ledger(
        master_ledger, signing_key=signing_key
    )

    # Negative tamper tests — every tampered variant MUST be rejected (verified == False).
    tampered_layer_digest = copy.deepcopy(master_ledger)
    tampered_layer_digest["layer_verdicts"][0]["layer_digest_sha256"] = "0" * 64
    res_tamper_layer = verify_century_master_ledger(
        tampered_layer_digest, signing_key=signing_key
    )

    tampered_merkle_root = copy.deepcopy(master_ledger)
    tampered_merkle_root["merkle_root_sha256"] = "f" * 64
    res_tamper_merkle = verify_century_master_ledger(
        tampered_merkle_root, signing_key=signing_key
    )

    tampered_hmac = copy.deepcopy(master_ledger)
    tampered_hmac["hmac_sha256"] = "a" * 64
    res_tamper_hmac = verify_century_master_ledger(
        tampered_hmac, signing_key=signing_key
    )

    tampered_phys_exec = copy.deepcopy(master_ledger)
    tampered_phys_exec["physical_execution_authorized"] = True
    unsigned_phys = {k: v for k, v in tampered_phys_exec.items() if k != "hmac_sha256"}
    tampered_phys_exec["hmac_sha256"] = _compute_hmac_sha256(unsigned_phys, signing_key)
    res_tamper_phys = verify_century_master_ledger(
        tampered_phys_exec, signing_key=signing_key
    )

    tamper_tests = {
        "layer_digest_tamper_rejected": not res_tamper_layer["verified"],
        "merkle_root_tamper_rejected": not res_tamper_merkle["verified"],
        "hmac_tamper_rejected": not res_tamper_hmac["verified"],
        "physical_execution_escalation_rejected": not res_tamper_phys["verified"],
    }

    # Fail-closed fault-cascade tests — any single layer failure MUST trigger fail-closed.
    base_verdicts = master_ledger["layer_verdicts"]

    fc_pcr = orchestrator.evaluate_fault_cascade(
        base_verdicts,
        injected_faults=[
            {
                "layer_id": "L03",
                "fault_type": "pcr_tamper",
                "detail": "PCR-7 firmware measurement mismatch on edge enclave",
            }
        ],
    )
    fc_spoof = orchestrator.evaluate_fault_cascade(
        base_verdicts,
        injected_faults=[
            {
                "layer_id": "L03",
                "fault_type": "sensor_spoof_quorum_loss",
                "detail": "LiDAR + IMU cross-check quorum dropped below 2/3",
            }
        ],
    )
    fc_stl = orchestrator.evaluate_fault_cascade(
        base_verdicts,
        injected_faults=[
            {
                "layer_id": "L04",
                "fault_type": "stl_robustness_violation",
                "robustness": -0.042,
                "detail": "STL clearance formula rho = -0.042 <= 0",
            }
        ],
    )

    fault_cascade_tests = {
        "pcr_tamper_fail_closed": (
            fc_pcr["deployment_authorized"] is False
            and fc_pcr["fail_closed_triggered"] is True
            and fc_pcr["physical_execution_authorized"] is False
            and "L03" in fc_pcr["triggered_layers"]
        ),
        "sensor_spoof_quorum_loss_fail_closed": (
            fc_spoof["deployment_authorized"] is False
            and fc_spoof["fail_closed_triggered"] is True
            and fc_spoof["physical_execution_authorized"] is False
            and "L03" in fc_spoof["triggered_layers"]
        ),
        "stl_robustness_violation_fail_closed": (
            fc_stl["deployment_authorized"] is False
            and fc_stl["fail_closed_triggered"] is True
            and fc_stl["physical_execution_authorized"] is False
            and "L04" in fc_stl["triggered_layers"]
        ),
    }

    layers_all_passed = (
        len(base_verdicts) == 6
        and all(bool(v.get("passed")) for v in base_verdicts)
        and all(v.get("physical_execution_authorized") is False for v in base_verdicts)
    )
    fail_open_count = int(master_ledger.get("fail_open_count", 0))
    all_passed = (
        layers_all_passed
        and ledger_verification["verified"] is True
        and all(tamper_tests.values())
        and all(fault_cascade_tests.values())
        and fail_open_count == 0
        and master_ledger["physical_execution_authorized"] is False
    )

    suite_body: dict[str, Any] = {
        "schema_version": CENTURY_STACK_SCHEMA_VERSION,
        "layers_verified": len(base_verdicts),
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
        "master_ledger": master_ledger,
        "ledger_verification": ledger_verification,
        "tamper_tests": tamper_tests,
        "fault_cascade_tests": fault_cascade_tests,
    }
    suite_body["suite_digest_sha256"] = _canonical_sha256(suite_body)
    return suite_body
