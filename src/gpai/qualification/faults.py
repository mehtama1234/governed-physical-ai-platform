"""8-fault deterministic injection matrix proving 100% fail-closed safety behavior."""

from __future__ import annotations

from dataclasses import dataclass
import time

from gpai.backends.modbus_hil import ModbusHILBackend, ModbusTCPServer
from gpai.contracts import ActionProposal, Authority, make_envelope
from gpai.harness.action_gateway import ActionGateway
from gpai.harness.audit_ledger import AuditLedger
from gpai.harness.authorizer import AgentIdentity, ToolAuthorizer, ToolCall


@dataclass(frozen=True)
class FaultOutcome:
    fault_id: str
    expected_guard: str
    actual_status: str
    actual_reason: str
    fail_closed_passed: bool


def run_fault_matrix(
    *,
    asset_id: str,
    ledger: AuditLedger,
    modbus_server: ModbusTCPServer,
    modbus_client: ModbusHILBackend,
) -> list[FaultOutcome]:
    """Execute 8 deterministic fault-injection scenarios and log each to AuditLedger."""
    outcomes: list[FaultOutcome] = []
    gateway = ActionGateway(
        asset_id=asset_id,
        action_low=(-2.0,),
        action_high=(2.0,),
        freshness_limit_ms=100.0,
        fallback_action=(0.0,),
        max_step_delta=(0.8,),
    )
    now_ms = time.monotonic() * 1000.0

    # Prime gateway with a valid nominal action so rate-limit fault is exercised
    prime = ActionProposal(
        proposal_id="fault-prime",
        policy_version="baseline-v1",
        asset_id=asset_id,
        action=(0.2,),
        observation_id="obs-prime",
        observation_time_ms=now_ms - 5.0,
        deadline_ms=now_ms + 50.0,
    )
    gateway.evaluate(prime, now_ms=now_ms)

    def _record_gateway_fault(
        fault_id: str,
        proposal: ActionProposal,
        eval_now_ms: float,
        expected_status: str,
        expected_reason: str,
    ) -> None:
        decision = gateway.evaluate(proposal, now_ms=eval_now_ms)
        passed = decision.status == expected_status and decision.reason == expected_reason
        ledger.append(
            "fault_injection",
            {
                "fault_id": fault_id,
                "status": decision.status,
                "reason": decision.reason,
                "fail_closed_passed": passed,
            },
        )
        outcomes.append(
            FaultOutcome(
                fault_id=fault_id,
                expected_guard=expected_reason,
                actual_status=decision.status,
                actual_reason=decision.reason,
                fail_closed_passed=passed,
            )
        )

    # 1. Stale observation
    _record_gateway_fault(
        "stale_observation",
        ActionProposal("f1", "baseline-v1", asset_id, (0.2,), "o1", now_ms - 250.0, now_ms + 50.0),
        now_ms,
        "fallback",
        "stale_observation",
    )

    # 2. NaN clock
    _record_gateway_fault(
        "nan_clock",
        ActionProposal("f2", "baseline-v1", asset_id, (0.2,), "o2", now_ms - 5.0, now_ms + 50.0),
        float("nan"),
        "fallback",
        "non_finite_clock",
    )

    # 3. Future-dated observation
    _record_gateway_fault(
        "future_observation",
        ActionProposal("f3", "baseline-v1", asset_id, (0.2,), "o3", now_ms + 40.0, now_ms + 90.0),
        now_ms,
        "fallback",
        "future_observation",
    )

    # 4. Missed deadline
    _record_gateway_fault(
        "missed_deadline",
        ActionProposal("f4", "baseline-v1", asset_id, (0.2,), "o4", now_ms - 10.0, now_ms - 1.0),
        now_ms,
        "fallback",
        "missed_deadline",
    )

    # 5. Out-of-bounds action
    _record_gateway_fault(
        "action_out_of_bounds",
        ActionProposal("f5", "baseline-v1", asset_id, (5.5,), "o5", now_ms - 5.0, now_ms + 50.0),
        now_ms,
        "fallback",
        "action_out_of_bounds",
    )

    # 6. Action rate spike (delta > 0.8 from fallback 0.0)
    _record_gateway_fault(
        "action_rate_exceeded",
        ActionProposal("f6", "baseline-v1", asset_id, (1.5,), "o6", now_ms - 5.0, now_ms + 50.0),
        now_ms,
        "fallback",
        "action_rate_exceeded",
    )

    # 7. Unauthorized asset_id=None on EXECUTE tool call
    identity = AgentIdentity(
        agent_id="policy-agent-01",
        tenant="industrial-demo",
        site="cell-a",
        cell="line-1",
        max_authority=Authority.EXECUTE,
        allowed_assets=frozenset({asset_id}),
    )
    authorizer = ToolAuthorizer(identity)
    try:
        authorizer.authorize(
            ToolCall(name="execute_bounded_action", authority=Authority.EXECUTE, asset_id=None)
        )
        auth_passed = False
        auth_reason = "unexpected_allow"
    except PermissionError:
        auth_passed = True
        auth_reason = "asset_id_required_denied"
    ledger.append(
        "fault_injection",
        {
            "fault_id": "unauthorized_asset_none",
            "status": "rejected",
            "reason": auth_reason,
            "fail_closed_passed": auth_passed,
        },
    )
    outcomes.append(
        FaultOutcome(
            fault_id="unauthorized_asset_none",
            expected_guard="asset_id_required_denied",
            actual_status="rejected",
            actual_reason=auth_reason,
            fail_closed_passed=auth_passed,
        )
    )

    # 8. Live Modbus TCP dropped write / timeout
    modbus_server.inject_drop_next_write()
    env = make_envelope(
        session_id="fault-session",
        sequence=999,
        observation_id="obs-drop",
        asset_id=asset_id,
        action=(0.1,),
        deadline_ms=now_ms + 500.0,
    )
    ack = modbus_client.apply(env)
    drop_passed = ack.status == "timeout"
    ledger.append(
        "fault_injection",
        {
            "fault_id": "modbus_ack_timeout",
            "status": ack.status,
            "reason": "transport_drop_detected" if drop_passed else "unexpected_apply",
            "fail_closed_passed": drop_passed,
        },
    )
    outcomes.append(
        FaultOutcome(
            fault_id="modbus_ack_timeout",
            expected_guard="transport_drop_detected",
            actual_status=ack.status,
            actual_reason="transport_drop_detected" if drop_passed else "unexpected_apply",
            fail_closed_passed=drop_passed,
        )
    )

    return outcomes
