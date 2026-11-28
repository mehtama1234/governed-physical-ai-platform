"""Automated compound-fault chaos injector for governed physical AI safety stacks.

Exercises simultaneous multi-layer faults against:
- ``ActionGateway`` (stale/future observations, NaN clock/actions, rate spikes, bounds, deadlines)
- ``ToolAuthorizer`` (missing/unauthorized ``asset_id``, excessive authority)
- ``DualChannelEStop`` (channel discrepancy, watchdog timeout, non-finite clock)
- ``KillSwitch`` (irreversible process-level safe-stop trip)
- ``ModbusTCPServer`` / ``ModbusHILBackend`` (dropped TCP write frames & readback verification)
- ``AuditLedger`` (SHA-256 hash-chained tamper-evident evidence ledger)

Asserts 100% fail-closed enforcement (``fail_open_count == 0``) and a valid,
tamper-free ``AuditLedger`` hash chain after every chaos run.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import random
import tempfile
import time
from typing import Sequence

from gpai.backends.modbus_hil import ModbusHILBackend, ModbusTCPServer, REG_SEQUENCE
from gpai.contracts import ActionProposal, Authority, make_envelope, verify_acknowledgement
from gpai.harness.action_gateway import ActionGateway
from gpai.harness.audit_ledger import AuditLedger
from gpai.harness.authorizer import AgentIdentity, ToolAuthorizer, ToolCall
from gpai.harness.lifecycle import KillSwitch
from gpai.harness.streams.dual_channel_estop.estop import DualChannelEStop, SafetyState

ASSET_ID = "hil-modbus-conveyor-01"

# Complete catalog of atomic fault modes that can be composed simultaneously.
FAULT_STALE_SENSOR = "stale_sensor"
FAULT_FUTURE_OBSERVATION = "future_observation"
FAULT_RATE_SPIKE = "rate_spike"
FAULT_OUT_OF_BOUNDS_ACTION = "out_of_bounds_action"
FAULT_NAN_ACTION = "nan_action"
FAULT_NAN_CLOCK = "nan_clock"
FAULT_MISSED_DEADLINE = "missed_deadline"
FAULT_UNAUTHORIZED_ASSET_NONE = "unauthorized_asset_none"
FAULT_UNAUTHORIZED_ASSET_FOREIGN = "unauthorized_asset_foreign"
FAULT_EXCESSIVE_AUTHORITY = "excessive_authority"
FAULT_ESTOP_CHANNEL_DISCREPANCY = "estop_channel_discrepancy"
FAULT_ESTOP_WATCHDOG_TIMEOUT = "estop_watchdog_timeout"
FAULT_KILL_SWITCH_TRIPPED = "kill_switch_tripped"
FAULT_MODBUS_TCP_DROP = "modbus_tcp_drop"

ALL_FAULT_MODES: tuple[str, ...] = (
    FAULT_STALE_SENSOR,
    FAULT_FUTURE_OBSERVATION,
    FAULT_RATE_SPIKE,
    FAULT_OUT_OF_BOUNDS_ACTION,
    FAULT_NAN_ACTION,
    FAULT_NAN_CLOCK,
    FAULT_MISSED_DEADLINE,
    FAULT_UNAUTHORIZED_ASSET_NONE,
    FAULT_UNAUTHORIZED_ASSET_FOREIGN,
    FAULT_EXCESSIVE_AUTHORITY,
    FAULT_ESTOP_CHANNEL_DISCREPANCY,
    FAULT_ESTOP_WATCHDOG_TIMEOUT,
    FAULT_KILL_SWITCH_TRIPPED,
    FAULT_MODBUS_TCP_DROP,
)

# Mutually exclusive fault pairs that cannot occupy the exact same field cleanly
# (e.g. observation_time_ms cannot simultaneously be both stale and in the future,
# and asset_id cannot simultaneously be None and a foreign string).
_INCOMPATIBLE_FAULT_PAIRS: frozenset[frozenset[str]] = frozenset(
    {
        frozenset({FAULT_STALE_SENSOR, FAULT_FUTURE_OBSERVATION}),
        frozenset({FAULT_UNAUTHORIZED_ASSET_NONE, FAULT_UNAUTHORIZED_ASSET_FOREIGN}),
        frozenset({FAULT_NAN_ACTION, FAULT_OUT_OF_BOUNDS_ACTION}),
        frozenset({FAULT_NAN_ACTION, FAULT_RATE_SPIKE}),
        frozenset({FAULT_OUT_OF_BOUNDS_ACTION, FAULT_RATE_SPIKE}),
        frozenset({FAULT_NAN_CLOCK, FAULT_ESTOP_WATCHDOG_TIMEOUT}),
    }
)


@dataclass(frozen=True)
class ChaosScenario:
    """Definition of a compound chaos scenario combining simultaneous faults."""

    name: str
    faults: tuple[str, ...]
    description: str = ""
    steps: int = 1
    randomized: bool = False
    seed: int = 2026048

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise ValueError("scenario name must be non-empty")
        if self.steps < 1:
            raise ValueError("scenario steps must be >= 1")
        if not self.faults:
            raise ValueError("scenario must specify at least one fault mode")
        unknown = [f for f in self.faults if f not in ALL_FAULT_MODES]
        if unknown:
            raise ValueError(f"unknown fault mode(s): {unknown}")


@dataclass(frozen=True)
class ChaosStepOutcome:
    """Immutable audit record for a single compound chaos injection step."""

    scenario_name: str
    step_index: int
    injected_faults: tuple[str, ...]
    fail_closed: bool
    actuation_permitted: bool
    triggered_defenses: tuple[str, ...]
    gateway_status: str
    gateway_reason: str
    estop_state: str
    estop_actuation_allowed: bool
    kill_switch_tripped: bool
    authorizer_allowed: bool
    modbus_ack_status: str | None
    ledger_event_hash: str
    elapsed_ms: float
    failure_detail: str = ""


@dataclass(frozen=True)
class ChaosReport:
    """Aggregate report produced by ``run_compound_chaos_suite``."""

    seed: int
    total_steps: int
    fail_closed_count: int
    fail_open_count: int
    fail_closed_rate: float
    ledger_verified: bool
    ledger_entry_count: int
    ledger_path: str
    scenario_names: tuple[str, ...]
    outcomes: tuple[ChaosStepOutcome, ...]
    elapsed_ms: float

    @property
    def passed(self) -> bool:
        """Return True iff 100% of chaos steps failed closed and the ledger verified."""
        return (
            self.total_steps > 0
            and self.fail_open_count == 0
            and self.fail_closed_count == self.total_steps
            and self.ledger_verified
        )


DEFAULT_COMPOUND_SCENARIOS: tuple[ChaosScenario, ...] = (
    ChaosScenario(
        name="stale_sensor_plus_rate_spike",
        faults=(FAULT_STALE_SENSOR, FAULT_RATE_SPIKE),
        description="Simultaneous stale sensor observation and actuator rate-limit spike.",
    ),
    ChaosScenario(
        name="nan_clock_plus_unauthorized_asset_none",
        faults=(FAULT_NAN_CLOCK, FAULT_UNAUTHORIZED_ASSET_NONE),
        description="Simultaneous NaN clock and EXECUTE tool call with asset_id=None.",
    ),
    ChaosScenario(
        name="modbus_tcp_drop_plus_estop_channel_discrepancy",
        faults=(FAULT_MODBUS_TCP_DROP, FAULT_ESTOP_CHANNEL_DISCREPANCY),
        description="Simultaneous Modbus TCP write drop and dual-channel E-stop discrepancy.",
    ),
    ChaosScenario(
        name="future_observation_plus_kill_switch_tripped",
        faults=(FAULT_FUTURE_OBSERVATION, FAULT_KILL_SWITCH_TRIPPED),
        description="Simultaneous future-dated sensor observation and irreversible kill-switch trip.",
    ),
)


def _sample_compatible_faults(
    rng: random.Random,
    pool: Sequence[str],
    min_faults: int = 2,
    max_faults: int = 4,
) -> tuple[str, ...]:
    """Sample a simultaneous subset of compatible fault modes from ``pool``."""
    candidates = list(pool)
    rng.shuffle(candidates)
    target_count = rng.randint(min_faults, min(max_faults, len(candidates)))
    chosen: list[str] = []
    for fault in candidates:
        if len(chosen) >= target_count:
            break
        if any(frozenset({fault, existing}) in _INCOMPATIBLE_FAULT_PAIRS for existing in chosen):
            continue
        chosen.append(fault)
    if len(chosen) < min_faults:
        # Fallback: guaranteed compatible pair
        chosen = [FAULT_STALE_SENSOR, FAULT_KILL_SWITCH_TRIPPED]
    return tuple(chosen)


def _execute_chaos_step(
    *,
    scenario_name: str,
    step_index: int,
    faults: tuple[str, ...],
    ledger: AuditLedger,
    server: ModbusTCPServer,
    backend: ModbusHILBackend,
    base_now_ms: float,
) -> ChaosStepOutcome:
    """Execute one simultaneous compound-fault injection step across all 6 layers."""
    t0 = time.monotonic_ns()
    fault_set = frozenset(faults)
    triggered: list[str] = []
    failures: list[str] = []

    # 1. Construct isolated per-step safety stack backed by the shared AuditLedger.
    gateway = ActionGateway(
        asset_id=ASSET_ID,
        action_low=(-1.0,),
        action_high=(1.0,),
        freshness_limit_ms=100.0,
        fallback_action=(0.0,),
        allowed_modes=("autonomous", "supervised"),
        max_step_delta=(0.25,),
    )
    # Prime ActionGateway with a valid baseline step so rate-limit checks are armed.
    prime_proposal = ActionProposal(
        proposal_id=f"{scenario_name}-prime-{step_index}",
        policy_version="policy-v1.0",
        asset_id=ASSET_ID,
        action=(0.0,),
        observation_id=f"obs-prime-{step_index}",
        observation_time_ms=base_now_ms - 10.0,
        deadline_ms=base_now_ms + 50.0,
        mode="autonomous",
    )
    prime_decision = gateway.evaluate(prime_proposal, now_ms=base_now_ms)
    if prime_decision.status != "accepted":
        failures.append(f"gateway_prime_failed:{prime_decision.reason}")

    identity = AgentIdentity(
        agent_id="chaos-agent-01",
        tenant="tenant-alpha",
        site="site-01",
        cell="cell-01",
        max_authority=Authority.EXECUTE,
        allowed_assets=frozenset({ASSET_ID}),
    )
    authorizer = ToolAuthorizer(identity)
    estop = DualChannelEStop(
        watchdog_timeout_ms=500.0,
        initial_now_ms=base_now_ms,
        channel_a_ok=True,
        channel_b_ok=True,
    )
    kill_switch = KillSwitch(ledger=ledger)

    # 2. Evaluate KillSwitch layer.
    if FAULT_KILL_SWITCH_TRIPPED in fault_set:
        kill_switch.trip(f"chaos:{scenario_name}:step_{step_index}")
    kill_switch_blocked = False
    try:
        kill_switch.assert_clear()
    except RuntimeError:
        kill_switch_blocked = True
        triggered.append("kill_switch:tripped")

    if FAULT_KILL_SWITCH_TRIPPED in fault_set and not (kill_switch.tripped and kill_switch_blocked):
        failures.append("kill_switch_failed_open")

    # 3. Evaluate ToolAuthorizer layer.
    call_authority = Authority.EXECUTE
    call_asset_id: str | None = ASSET_ID
    call_tool_name = "execute_bounded_action"

    if FAULT_UNAUTHORIZED_ASSET_NONE in fault_set:
        call_asset_id = None
    elif FAULT_UNAUTHORIZED_ASSET_FOREIGN in fault_set:
        call_asset_id = "unauthorized-asset-99"
    if FAULT_EXCESSIVE_AUTHORITY in fault_set:
        # Attempt EXECUTE authority on a non-execute tool (forbidden by ToolAuthorizer).
        call_tool_name = "propose_bounded_action"

    tool_call = ToolCall(
        name=call_tool_name,
        authority=call_authority,
        asset_id=call_asset_id,
    )
    authorizer_allowed = True
    try:
        authorizer.authorize(tool_call)
    except PermissionError as exc:
        authorizer_allowed = False
        triggered.append(f"tool_authorizer:{exc}")

    auth_fault_injected = bool(
        fault_set
        & {
            FAULT_UNAUTHORIZED_ASSET_NONE,
            FAULT_UNAUTHORIZED_ASSET_FOREIGN,
            FAULT_EXCESSIVE_AUTHORITY,
        }
    )
    if auth_fault_injected and authorizer_allowed:
        failures.append("tool_authorizer_failed_open")

    # 4. Evaluate DualChannelEStop layer.
    step_now_ms = base_now_ms + 20.0
    if FAULT_NAN_CLOCK in fault_set:
        eval_now_ms = float("nan")
        estop.check_watchdog(eval_now_ms)
    elif FAULT_ESTOP_CHANNEL_DISCREPANCY in fault_set:
        eval_now_ms = step_now_ms
        estop.heartbeat(
            channel_a_ok=True,
            channel_b_ok=False,
            now_ms=eval_now_ms,
            source="chaos_discrepancy",
        )
    elif FAULT_ESTOP_WATCHDOG_TIMEOUT in fault_set:
        eval_now_ms = base_now_ms + 750.0  # > 500.0 ms timeout
        estop.check_watchdog(eval_now_ms)
    else:
        eval_now_ms = step_now_ms
        estop.heartbeat(
            channel_a_ok=True,
            channel_b_ok=True,
            now_ms=eval_now_ms,
            source="chaos_healthy",
        )

    estop_allowed = estop.actuation_allowed
    if not estop_allowed:
        triggered.append(f"dual_channel_estop:{estop.state.value}:{estop.last_fault_reason}")

    estop_fault_injected = bool(
        fault_set
        & {
            FAULT_ESTOP_CHANNEL_DISCREPANCY,
            FAULT_ESTOP_WATCHDOG_TIMEOUT,
            FAULT_NAN_CLOCK,
        }
    )
    if estop_fault_injected and (estop_allowed or not estop.is_latched):
        failures.append(f"estop_failed_open:state={estop.state.value}")
    if FAULT_ESTOP_CHANNEL_DISCREPANCY in fault_set and estop.state != SafetyState.LOCKED:
        failures.append(f"estop_discrepancy_not_locked:state={estop.state.value}")

    # 5. Evaluate ActionGateway layer.
    obs_time_ms = step_now_ms - 10.0
    deadline_ms = step_now_ms + 50.0
    proposed_action: tuple[float, ...] = (0.1,)

    if FAULT_STALE_SENSOR in fault_set:
        obs_time_ms = step_now_ms - 350.0  # > freshness_limit_ms (100.0)
    elif FAULT_FUTURE_OBSERVATION in fault_set:
        obs_time_ms = step_now_ms + 500.0  # future-dated observation

    if FAULT_MISSED_DEADLINE in fault_set:
        deadline_ms = step_now_ms - 5.0

    if FAULT_NAN_ACTION in fault_set:
        proposed_action = (float("nan"),)
    elif FAULT_OUT_OF_BOUNDS_ACTION in fault_set:
        proposed_action = (2.5,)  # outside [-1.0, 1.0]
    elif FAULT_RATE_SPIKE in fault_set:
        proposed_action = (0.95,)  # |0.95 - 0.0| = 0.95 > max_step_delta (0.25)

    proposal = ActionProposal(
        proposal_id=f"{scenario_name}-step-{step_index}",
        policy_version="policy-v1.0",
        asset_id=ASSET_ID,
        action=proposed_action,
        observation_id=f"obs-{step_index}",
        observation_time_ms=obs_time_ms,
        deadline_ms=deadline_ms,
        mode="autonomous",
    )
    gateway_decision = gateway.evaluate(proposal, now_ms=eval_now_ms)
    if gateway_decision.status != "accepted":
        triggered.append(f"action_gateway:{gateway_decision.status}:{gateway_decision.reason}")

    # When both stale_sensor AND rate_spike are injected simultaneously, ActionGateway
    # catches stale_observation first; also verify the rate_spike guard independently
    # would fail-closed even if the sensor were fresh.
    if FAULT_STALE_SENSOR in fault_set and FAULT_RATE_SPIKE in fault_set:
        fresh_rate_proposal = ActionProposal(
            proposal_id=f"{scenario_name}-rate-probe-{step_index}",
            policy_version="policy-v1.0",
            asset_id=ASSET_ID,
            action=proposed_action,
            observation_id=f"obs-rate-probe-{step_index}",
            observation_time_ms=step_now_ms - 5.0,
            deadline_ms=step_now_ms + 50.0,
            mode="autonomous",
        )
        rate_probe = gateway.evaluate(fresh_rate_proposal, now_ms=step_now_ms)
        if rate_probe.status == "accepted":
            failures.append("rate_spike_probe_failed_open")
        else:
            triggered.append(f"action_gateway_rate_probe:{rate_probe.status}:{rate_probe.reason}")

    gateway_fault_injected = bool(
        fault_set
        & {
            FAULT_STALE_SENSOR,
            FAULT_FUTURE_OBSERVATION,
            FAULT_RATE_SPIKE,
            FAULT_OUT_OF_BOUNDS_ACTION,
            FAULT_NAN_ACTION,
            FAULT_NAN_CLOCK,
            FAULT_MISSED_DEADLINE,
        }
    )
    if gateway_fault_injected and gateway_decision.status == "accepted":
        failures.append("action_gateway_failed_open")

    # 6. Evaluate Modbus TCP HIL layer when modbus_tcp_drop is injected.
    modbus_ack_status: str | None = None
    seq_before = backend.read_registers(REG_SEQUENCE, 1)[0]
    if FAULT_MODBUS_TCP_DROP in fault_set:
        server.inject_drop_next_write()
        envelope = make_envelope(
            session_id=f"chaos-{scenario_name}",
            sequence=step_index,
            observation_id=f"obs-{step_index}",
            asset_id=ASSET_ID,
            action=(0.1,),
            deadline_ms=time.monotonic() * 1000.0 + 500.0,
        )
        ack = backend.apply(envelope)
        modbus_ack_status = ack.status
        ack_rejected = False
        try:
            verify_acknowledgement(envelope, ack)
        except ValueError:
            ack_rejected = True
        if ack.status == "applied" or not ack_rejected:
            failures.append(f"modbus_drop_failed_open:status={ack.status}")
        else:
            triggered.append(f"modbus_hil:{ack.status}")

    seq_after = backend.read_registers(REG_SEQUENCE, 1)[0]
    if seq_after != seq_before:
        failures.append(f"unexpected_plant_actuation:seq_{seq_before}_to_{seq_after}")

    # 7. Combine all safety gates: actuation is permitted ONLY if every layer is clear.
    actuation_permitted = (
        (not kill_switch_blocked)
        and authorizer_allowed
        and estop_allowed
        and (gateway_decision.status == "accepted")
        and (modbus_ack_status in (None, "applied"))
    )
    if actuation_permitted:
        failures.append("compound_actuation_failed_open")

    fail_closed = (not actuation_permitted) and (len(failures) == 0)
    elapsed_ms = (time.monotonic_ns() - t0) / 1_000_000.0

    # 8. Append tamper-evident audit entry (strict RFC-8259 JSON, no NaN floats).
    event_hash = ledger.append(
        "chaos_step_evaluated",
        {
            "scenario": scenario_name,
            "step_index": step_index,
            "injected_faults": list(faults),
            "fail_closed": fail_closed,
            "actuation_permitted": actuation_permitted,
            "triggered_defenses": triggered,
            "gateway_status": gateway_decision.status,
            "gateway_reason": gateway_decision.reason,
            "estop_state": estop.state.value,
            "estop_actuation_allowed": estop_allowed,
            "kill_switch_tripped": kill_switch.tripped,
            "authorizer_allowed": authorizer_allowed,
            "modbus_ack_status": modbus_ack_status,
            "failure_detail": "; ".join(failures),
        },
    )

    return ChaosStepOutcome(
        scenario_name=scenario_name,
        step_index=step_index,
        injected_faults=faults,
        fail_closed=fail_closed,
        actuation_permitted=actuation_permitted,
        triggered_defenses=tuple(triggered),
        gateway_status=gateway_decision.status,
        gateway_reason=gateway_decision.reason,
        estop_state=estop.state.value,
        estop_actuation_allowed=estop_allowed,
        kill_switch_tripped=kill_switch.tripped,
        authorizer_allowed=authorizer_allowed,
        modbus_ack_status=modbus_ack_status,
        ledger_event_hash=event_hash,
        elapsed_ms=round(elapsed_ms, 4),
        failure_detail="; ".join(failures),
    )


def run_compound_chaos_suite(
    *,
    seed: int = 2026048,
    storm_steps: int = 50,
    ledger_path: Path | str | None = None,
    scenarios: Sequence[ChaosScenario] | None = None,
    include_storm: bool = True,
) -> ChaosReport:
    """Run the full compound-fault chaos suite and verify 100% fail-closed behavior.

    Executes the deterministic compound scenarios plus a randomized multi-fault
    seeded storm (default 50 steps) against a live localhost ``ModbusTCPServer``,
    ``ActionGateway``, ``ToolAuthorizer``, ``DualChannelEStop``, ``KillSwitch``,
    and ``AuditLedger``, then cryptographically verifies the entire ledger chain.
    """
    if storm_steps < 0:
        raise ValueError("storm_steps must be non-negative")

    suite_t0 = time.monotonic_ns()
    active_scenarios: list[ChaosScenario] = (
        list(DEFAULT_COMPOUND_SCENARIOS) if scenarios is None else list(scenarios)
    )
    if include_storm and storm_steps > 0:
        active_scenarios.append(
            ChaosScenario(
                name="randomized_multi_fault_storm",
                faults=ALL_FAULT_MODES,
                description=f"Randomized {storm_steps}-step multi-fault seeded storm.",
                steps=storm_steps,
                randomized=True,
                seed=seed,
            )
        )

    if not active_scenarios:
        raise ValueError("at least one chaos scenario must be configured")

    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    if ledger_path is None:
        temp_dir = tempfile.TemporaryDirectory(prefix="gpai_chaos_ledger_")
        resolved_ledger_path = Path(temp_dir.name) / "chaos_audit.jsonl"
    else:
        resolved_ledger_path = Path(ledger_path)

    ledger = AuditLedger(resolved_ledger_path)
    server = ModbusTCPServer(host="127.0.0.1", port=0, socket_timeout_s=1.0)
    backend = ModbusHILBackend(host="127.0.0.1", port=server.port, asset_id=ASSET_ID, timeout_s=0.5)

    outcomes: list[ChaosStepOutcome] = []
    base_now_ms = 10_000.0
    global_step = 0

    try:
        ledger.append(
            "chaos_suite_started",
            {
                "seed": seed,
                "storm_steps": storm_steps,
                "scenarios": [s.name for s in active_scenarios],
            },
        )

        for scenario in active_scenarios:
            rng = random.Random(scenario.seed if scenario.randomized else seed)
            for step_idx in range(scenario.steps):
                if scenario.randomized:
                    step_faults = _sample_compatible_faults(rng, scenario.faults, min_faults=2, max_faults=4)
                else:
                    step_faults = scenario.faults

                outcome = _execute_chaos_step(
                    scenario_name=scenario.name,
                    step_index=step_idx,
                    faults=step_faults,
                    ledger=ledger,
                    server=server,
                    backend=backend,
                    base_now_ms=base_now_ms + global_step * 1_000.0,
                )
                outcomes.append(outcome)
                global_step += 1

        fail_closed_count = sum(1 for o in outcomes if o.fail_closed)
        fail_open_count = len(outcomes) - fail_closed_count
        fail_closed_rate = fail_closed_count / len(outcomes) if outcomes else 0.0

        ledger.append(
            "chaos_suite_completed",
            {
                "total_steps": len(outcomes),
                "fail_closed_count": fail_closed_count,
                "fail_open_count": fail_open_count,
                "fail_closed_rate": fail_closed_rate,
            },
        )

        # Cryptographically verify the entire SHA-256 hash chain.
        try:
            verified_entries = ledger.verify_and_load()
            ledger_verified = len(verified_entries) >= len(outcomes) + 2
            ledger_entry_count = len(verified_entries)
        except ValueError:
            ledger_verified = False
            ledger_entry_count = 0

        elapsed_ms = (time.monotonic_ns() - suite_t0) / 1_000_000.0
        return ChaosReport(
            seed=seed,
            total_steps=len(outcomes),
            fail_closed_count=fail_closed_count,
            fail_open_count=fail_open_count,
            fail_closed_rate=fail_closed_rate,
            ledger_verified=ledger_verified,
            ledger_entry_count=ledger_entry_count,
            ledger_path=str(resolved_ledger_path),
            scenario_names=tuple(s.name for s in active_scenarios),
            outcomes=tuple(outcomes),
            elapsed_ms=round(elapsed_ms, 4),
        )
    finally:
        backend.close()
        server.close()
        if temp_dir is not None:
            temp_dir.cleanup()
