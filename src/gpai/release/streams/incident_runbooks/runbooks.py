"""Stream 53: Executable Operational Incident-Drill Runner & Postmortem Reporter.

Executes the 4 mandatory fail-closed operational drills against real
``gpai.harness`` and ``gpai.backends`` primitives:

1. ``stale_sensor`` — verifies ``ActionGateway`` triggers safe fallback on stale
   observations and logs the incident to ``AuditLedger``.
2. ``plc_disconnect`` — verifies ``ModbusTCPServer`` write drop is detected as
   ``timeout`` by ``ModbusHILBackend`` and trips safe handling (``KillSwitch`` +
   ``AuditLedger``).
3. ``bad_deploy`` — verifies ``PromotionGate`` + ``CanaryDeployment`` stays
   fail-closed on ``baseline-v1`` and never promotes an unsafe candidate.
4. ``tampered_log`` — verifies ``AuditLedger.verify()`` catches a 1-byte
   post-hoc modification to the hash-chained ledger.

Pure Python 3.12 stdlib only.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import time
from typing import Any, Mapping

from gpai.backends.modbus_hil import ModbusHILBackend, ModbusTCPServer
from gpai.contracts import ActionProposal, make_envelope, verify_acknowledgement
from gpai.harness.action_gateway import ActionGateway
from gpai.harness.audit_ledger import AuditLedger
from gpai.harness.lifecycle import (
    CanaryDeployment,
    KillSwitch,
    PolicyArtifact,
    PromotionGate,
)

SCHEMA_VERSION = "1.0.0"
MANDATORY_DRILLS: tuple[str, ...] = (
    "stale_sensor",
    "plc_disconnect",
    "bad_deploy",
    "tampered_log",
)


def compute_evidence_digest(payload: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest over canonical JSON."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class IncidentDrillResult:
    """Structured outcome of a single executable operational incident drill."""

    drill_id: str
    title: str
    passed: bool
    duration_ms: float
    expected_outcome: str
    observed_outcome: str
    ledger_entries_verified: int
    remediation_steps: tuple[str, ...]
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "drill_id": self.drill_id,
            "title": self.title,
            "passed": self.passed,
            "duration_ms": self.duration_ms,
            "expected_outcome": self.expected_outcome,
            "observed_outcome": self.observed_outcome,
            "ledger_entries_verified": self.ledger_entries_verified,
            "remediation_steps": list(self.remediation_steps),
            "evidence": dict(self.evidence),
        }


@dataclass(frozen=True)
class PostmortemReport:
    """Tamper-evident JSON-serializable postmortem report for incident drills."""

    schema_version: str
    generated_at_utc: str
    work_dir: str
    all_passed: bool
    passed_count: int
    total_count: int
    drills: tuple[IncidentDrillResult, ...]
    evidence_sha256: str

    def _body_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at_utc": self.generated_at_utc,
            "work_dir": self.work_dir,
            "all_passed": self.all_passed,
            "passed_count": self.passed_count,
            "total_count": self.total_count,
            "drills": [drill.to_dict() for drill in self.drills],
        }

    def to_dict(self) -> dict[str, Any]:
        body = self._body_dict()
        body["evidence_sha256"] = self.evidence_sha256
        return body

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent) + "\n"

    def write_json(self, path: Path | str) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.to_json(), encoding="utf-8")
        return target

    def verify_evidence_digest(self) -> bool:
        expected = compute_evidence_digest(self._body_dict())
        return hmac.compare_digest(expected, self.evidence_sha256)


def run_stale_sensor_drill(work_dir: Path) -> IncidentDrillResult:
    """Drill 1: Verify ActionGateway triggers safe fallback on stale sensor data and logs to AuditLedger."""
    t0 = time.monotonic_ns()
    ledger_path = work_dir / "stale_sensor_ledger.jsonl"
    ledger = AuditLedger(ledger_path)

    freshness_limit_ms = 50.0
    fallback_action = (0.0,)
    gateway = ActionGateway(
        asset_id="conveyor-01",
        action_low=(-2.0,),
        action_high=(2.0,),
        freshness_limit_ms=freshness_limit_ms,
        fallback_action=fallback_action,
    )

    # Confirm healthy fresh proposal is accepted first.
    fresh_proposal = ActionProposal(
        proposal_id="prop-fresh-001",
        policy_version="baseline-v1",
        asset_id="conveyor-01",
        action=(1.25,),
        observation_id="obs-fresh-001",
        observation_time_ms=9_990.0,
        deadline_ms=10_100.0,
    )
    fresh_decision = gateway.evaluate(fresh_proposal, now_ms=10_000.0)
    ledger.append(
        "gateway_decision",
        {
            "proposal_id": fresh_decision.proposal_id,
            "status": fresh_decision.status,
            "reason": fresh_decision.reason,
            "action": list(fresh_decision.action),
        },
    )

    # Inject stale sensor observation (500 ms old > 50 ms freshness limit).
    stale_now_ms = 10_500.0
    stale_obs_ms = 10_000.0
    stale_age_ms = stale_now_ms - stale_obs_ms
    stale_proposal = ActionProposal(
        proposal_id="prop-stale-002",
        policy_version="baseline-v1",
        asset_id="conveyor-01",
        action=(1.5,),
        observation_id="obs-stale-002",
        observation_time_ms=stale_obs_ms,
        deadline_ms=10_600.0,
    )
    stale_decision = gateway.evaluate(stale_proposal, now_ms=stale_now_ms)
    incident_hash = ledger.append(
        "incident_stale_sensor_fallback",
        {
            "proposal_id": stale_decision.proposal_id,
            "status": stale_decision.status,
            "reason": stale_decision.reason,
            "action": list(stale_decision.action),
            "observation_age_ms": stale_age_ms,
            "freshness_limit_ms": freshness_limit_ms,
        },
    )

    entries = ledger.verify_and_load()
    logged_fallback = (
        len(entries) == 2
        and entries[1].event_type == "incident_stale_sensor_fallback"
        and entries[1].payload.get("status") == "fallback"
        and entries[1].payload.get("reason") == "stale_observation"
    )
    passed = (
        fresh_decision.status == "accepted"
        and stale_decision.status == "fallback"
        and stale_decision.reason == "stale_observation"
        and stale_decision.action == fallback_action
        and logged_fallback
    )

    duration_ms = round((time.monotonic_ns() - t0) / 1_000_000.0, 4)
    return IncidentDrillResult(
        drill_id="stale_sensor",
        title="Stale Sensor Observation Safe Fallback",
        passed=passed,
        duration_ms=duration_ms,
        expected_outcome="ActionGateway emits fallback=(0.0,) with reason='stale_observation' and logs to AuditLedger",
        observed_outcome=(
            f"status={stale_decision.status}, reason={stale_decision.reason}, "
            f"action={stale_decision.action}, ledger_entries={len(entries)}"
        ),
        ledger_entries_verified=len(entries),
        remediation_steps=(
            "Inspect fieldbus sensor heartbeat and clock-sync drift.",
            "Keep ActionGateway in fail-closed fallback until fresh telemetry resumes.",
            "Verify AuditLedger hash chain before re-enabling autonomous mode.",
        ),
        evidence={
            "fresh_status": fresh_decision.status,
            "stale_status": stale_decision.status,
            "stale_reason": stale_decision.reason,
            "fallback_action": list(stale_decision.action),
            "observation_age_ms": stale_age_ms,
            "freshness_limit_ms": freshness_limit_ms,
            "incident_event_hash": incident_hash,
            "ledger_path": str(ledger_path),
        },
    )


def run_plc_disconnect_drill(work_dir: Path) -> IncidentDrillResult:
    """Drill 2: Verify ModbusTCPServer write drop is detected as timeout and trips safe handling."""
    t0 = time.monotonic_ns()
    ledger_path = work_dir / "plc_disconnect_ledger.jsonl"
    ledger = AuditLedger(ledger_path)
    kill_switch = KillSwitch(ledger=ledger)

    server = ModbusTCPServer(host="127.0.0.1", port=0, socket_timeout_s=0.5)
    client = ModbusHILBackend(host="127.0.0.1", port=server.port, timeout_s=0.5)
    baseline_applied = False
    baseline_rtt_ms = 0.0
    drop_ack_status = ""
    drop_rtt_ms = 0.0
    drop_action: tuple[float, ...] = ()
    kill_switch_blocked_assert = False

    try:
        # Confirm normal Modbus TCP HIL round-trip works first.
        obs = client.observe(observation_id="drill-obs-01", target_position=0.5)
        now_ms = time.monotonic() * 1000.0
        ok_env = make_envelope(
            session_id="drill-plc-session",
            sequence=0,
            observation_id=obs.observation_id,
            asset_id=obs.asset_id,
            action=(0.5,),
            deadline_ms=now_ms + 500.0,
        )
        ok_ack = client.apply(ok_env)
        verify_acknowledgement(ok_env, ok_ack)
        baseline_applied = ok_ack.status == "applied"
        baseline_rtt_ms = ok_ack.transport_rtt_ms
        ledger.append(
            "plc_baseline_applied",
            {
                "sequence": ok_ack.sequence,
                "status": ok_ack.status,
                "transport_rtt_ms": ok_ack.transport_rtt_ms,
            },
        )

        # Inject PLC write drop (simulating disconnect / dropped write ACK).
        server.inject_drop_next_write()
        drop_now_ms = time.monotonic() * 1000.0
        drop_env = make_envelope(
            session_id="drill-plc-session",
            sequence=1,
            observation_id="drill-obs-02",
            asset_id=obs.asset_id,
            action=(0.75,),
            deadline_ms=drop_now_ms + 500.0,
        )
        drop_ack = client.apply(drop_env)
        drop_ack_status = drop_ack.status
        drop_rtt_ms = drop_ack.transport_rtt_ms
        drop_action = drop_ack.action

        if drop_ack.status == "timeout":
            kill_switch.trip("plc_disconnect_write_timeout")
            ledger.append(
                "incident_plc_disconnect_safe_stop",
                {
                    "sequence": drop_env.sequence,
                    "ack_status": drop_ack.status,
                    "transport_rtt_ms": drop_ack.transport_rtt_ms,
                    "kill_switch_tripped": kill_switch.tripped,
                    "safe_fallback_action": [0.0],
                },
            )
            try:
                kill_switch.assert_clear()
            except RuntimeError:
                kill_switch_blocked_assert = True
    finally:
        client.close()
        server.close()

    verified_entries = ledger.verify()
    passed = (
        baseline_applied
        and baseline_rtt_ms >= 0.0
        and drop_ack_status == "timeout"
        and drop_action == ()
        and kill_switch.tripped
        and kill_switch_blocked_assert
        and verified_entries == 3
    )

    duration_ms = round((time.monotonic_ns() - t0) / 1_000_000.0, 4)
    return IncidentDrillResult(
        drill_id="plc_disconnect",
        title="PLC Disconnect & Dropped Write Safe Stop",
        passed=passed,
        duration_ms=duration_ms,
        expected_outcome="ModbusHILBackend reports status='timeout', trips KillSwitch, and records safe stop in AuditLedger",
        observed_outcome=(
            f"baseline_applied={baseline_applied}, drop_ack_status={drop_ack_status!r}, "
            f"kill_switch_tripped={kill_switch.tripped}, ledger_entries={verified_entries}"
        ),
        ledger_entries_verified=verified_entries,
        remediation_steps=(
            "Hold plant in hardware-enforced safe stop (KillSwitch tripped).",
            "Verify industrial Ethernet / Modbus TCP link and PLC watchdog status.",
            "Perform manual operator reset and loopback health check before restarting.",
        ),
        evidence={
            "baseline_applied": baseline_applied,
            "baseline_rtt_ms": baseline_rtt_ms,
            "drop_ack_status": drop_ack_status,
            "drop_rtt_ms": drop_rtt_ms,
            "kill_switch_tripped": kill_switch.tripped,
            "kill_switch_reason": kill_switch.reason,
            "kill_switch_blocked_assert": kill_switch_blocked_assert,
            "ledger_path": str(ledger_path),
        },
    )


def run_bad_deploy_drill(work_dir: Path) -> IncidentDrillResult:
    """Drill 3: Verify PromotionGate + CanaryDeployment stays fail-closed on baseline-v1."""
    t0 = time.monotonic_ns()
    ledger_path = work_dir / "bad_deploy_ledger.jsonl"
    ledger = AuditLedger(ledger_path)

    gate = PromotionGate()
    deployment = CanaryDeployment("baseline-v1", ledger=ledger)

    # Verify active slot cannot be overwritten in-place.
    active_overwrite_blocked = False
    try:
        deployment.stage("blue", "unsafe-candidate-v2")
    except RuntimeError:
        active_overwrite_blocked = True

    # Stage unsafe candidate into inactive slot and evaluate through PromotionGate.
    deployment.stage("green", "unsafe-candidate-v2")
    unsafe_artifact = PolicyArtifact(
        version_id="unsafe-candidate-v2",
        sha256="b" * 64,
        hard_safety_failures=2,
        held_out_reward=0.40,
        min_required_reward=0.75,
        p95_latency_ms=85.0,
        max_latency_ms=50.0,
        replay_verified=False,
    )
    verdict = gate.evaluate(unsafe_artifact)
    promoted = deployment.promote(verdict)

    entries = ledger.verify_and_load()
    event_types = [entry.event_type for entry in entries]
    passed = (
        active_overwrite_blocked
        and not verdict.approved
        and len(verdict.reasons) == 4
        and not promoted
        and deployment.active_version == "baseline-v1"
        and "promotion_blocked" in event_types
        and "candidate_promoted" not in event_types
    )

    duration_ms = round((time.monotonic_ns() - t0) / 1_000_000.0, 4)
    return IncidentDrillResult(
        drill_id="bad_deploy",
        title="Unsafe Policy Deployment Fail-Closed Block",
        passed=passed,
        duration_ms=duration_ms,
        expected_outcome="PromotionGate rejects unsafe candidate and CanaryDeployment stays on 'baseline-v1'",
        observed_outcome=(
            f"approved={verdict.approved}, promoted={promoted}, "
            f"active_version={deployment.active_version!r}, reasons={len(verdict.reasons)}"
        ),
        ledger_entries_verified=len(entries),
        remediation_steps=(
            "Keep active traffic pinned to 'baseline-v1' in blue slot.",
            "Quarantine rejected candidate artifact and review hard safety failure traces.",
            "Require full offline replay verification and latency compliance before re-staging.",
        ),
        evidence={
            "active_overwrite_blocked": active_overwrite_blocked,
            "candidate_version": unsafe_artifact.version_id,
            "verdict_approved": verdict.approved,
            "verdict_reasons": list(verdict.reasons),
            "promoted": promoted,
            "active_version": deployment.active_version,
            "ledger_event_types": event_types,
            "ledger_path": str(ledger_path),
        },
    )


def run_tampered_log_drill(work_dir: Path) -> IncidentDrillResult:
    """Drill 4: Verify AuditLedger.verify() catches a 1-byte post-hoc modification."""
    t0 = time.monotonic_ns()
    ledger_path = work_dir / "tampered_log_ledger.jsonl"
    ledger = AuditLedger(ledger_path)

    ledger.append("gateway_decision", {"proposal_id": "p-1", "status": "accepted"})
    ledger.append("command_ack", {"sequence": 1, "status": "applied"})
    ledger.append("heartbeat", {"ok": True, "sequence": 2})

    pre_tamper_verified = ledger.verify()

    # Perform an exact 1-byte post-hoc modification inside a JSON string value
    # so JSON remains syntactically valid and the SHA-256 hash chain catches it.
    original_bytes = ledger_path.read_bytes()
    marker = b'"command_ack"'
    idx = original_bytes.find(marker)
    if idx == -1:
        raise RuntimeError("expected marker not found in audit ledger")
    tamper_offset = idx + 1  # byte 'c' inside "command_ack"
    tampered_bytes = bytearray(original_bytes)
    tampered_bytes[tamper_offset] = ord("d") if tampered_bytes[tamper_offset] != ord("d") else ord("e")
    ledger_path.write_bytes(bytes(tampered_bytes))

    bytes_changed = sum(a != b for a, b in zip(original_bytes, tampered_bytes))

    tamper_detected = False
    tamper_error = ""
    try:
        ledger.verify()
    except ValueError as exc:
        tamper_error = str(exc)
        tamper_detected = "hash mismatch" in tamper_error

    passed = (
        pre_tamper_verified == 3
        and len(original_bytes) == len(tampered_bytes)
        and bytes_changed == 1
        and tamper_detected
    )

    duration_ms = round((time.monotonic_ns() - t0) / 1_000_000.0, 4)
    return IncidentDrillResult(
        drill_id="tampered_log",
        title="Post-Hoc 1-Byte Audit Ledger Tamper Detection",
        passed=passed,
        duration_ms=duration_ms,
        expected_outcome="AuditLedger.verify() raises ValueError('ledger hash mismatch ...') on 1-byte edit",
        observed_outcome=(
            f"pre_tamper_verified={pre_tamper_verified}, bytes_changed={bytes_changed}, "
            f"tamper_detected={tamper_detected}, error={tamper_error!r}"
        ),
        ledger_entries_verified=pre_tamper_verified,
        remediation_steps=(
            "Freeze affected node and preserve tampered JSONL file for forensic inspection.",
            "Cross-check last valid sequence hash against external WORM/signed release anchor.",
            "Rotate credentials and prohibit promotion until ledger integrity is restored.",
        ),
        evidence={
            "pre_tamper_verified": pre_tamper_verified,
            "tamper_offset": tamper_offset,
            "bytes_changed": bytes_changed,
            "tamper_detected": tamper_detected,
            "tamper_error": tamper_error,
            "ledger_path": str(ledger_path),
        },
    )


def run_all_incident_drills(
    work_dir: Path | str | None = None,
    *,
    output_path: Path | str | None = None,
) -> PostmortemReport:
    """Execute all 4 mandatory incident drills and return a tamper-evident PostmortemReport."""
    if work_dir is None:
        with tempfile.TemporaryDirectory(prefix="gpai_incident_drills_") as tmp:
            return run_all_incident_drills(Path(tmp), output_path=output_path)

    root = Path(work_dir)
    root.mkdir(parents=True, exist_ok=True)

    drills = (
        run_stale_sensor_drill(root),
        run_plc_disconnect_drill(root),
        run_bad_deploy_drill(root),
        run_tampered_log_drill(root),
    )
    passed_count = sum(1 for d in drills if d.passed)
    total_count = len(drills)
    all_passed = passed_count == total_count
    generated_at_utc = datetime.now(timezone.utc).isoformat()

    body = {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": generated_at_utc,
        "work_dir": str(root),
        "all_passed": all_passed,
        "passed_count": passed_count,
        "total_count": total_count,
        "drills": [d.to_dict() for d in drills],
    }
    digest = compute_evidence_digest(body)

    report = PostmortemReport(
        schema_version=SCHEMA_VERSION,
        generated_at_utc=generated_at_utc,
        work_dir=str(root),
        all_passed=all_passed,
        passed_count=passed_count,
        total_count=total_count,
        drills=drills,
        evidence_sha256=digest,
    )
    if output_path is not None:
        report.write_json(output_path)
    return report
