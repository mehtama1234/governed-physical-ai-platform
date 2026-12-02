"""Unified 7-layer GovernedAutonomyRuntime composing all core platform subsystems.

Dataflow per control tick:
  1. ExecutionBackend.observe() -> Observation
  2. DualChannelEStop + CommandLeaseManager + KillSwitch safety preconditions
  3. MahalanobisOODDetector -> autonomous vs supervised mode gating
  4. Policy.propose() -> ActionProposal
  5. ControlSafetyFilter (invariant-set projection) + PINNResidualMonitor
  6. ToolAuthorizer + ActionGateway + IdempotencyStore
  7. ExecutionBackend.apply() + verify_acknowledgement()
  8. AuditLedger + TelemetryRingBuffer + MetricRegistry (OTel/Prometheus) + WCETGuard
  9. MerkleLedgerAnchor checkpointing on episode summary
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import time
from typing import Any, Protocol

from gpai.backends.base import ExecutionBackend
from gpai.contracts import (
    ActionProposal,
    Authority,
    CommandAck,
    Observation,
    make_envelope,
    verify_acknowledgement,
)
from gpai.control import (
    ControlSafetyFilter,
    PINNResidualMonitor,
    PhysicalSample,
    PhysicsSurrogate,
    ResidualConfig,
    SafetyBounds,
)
from gpai.harness import (
    ActionGateway,
    AgentIdentity,
    AuditLedger,
    ChannelStatus,
    CommandLeaseManager,
    DualChannelEStop,
    IdempotencyStore,
    KillSwitch,
    MerkleCheckpoint,
    MerkleLedgerAnchor,
    ToolAuthorizer,
    ToolCall,
)
from gpai.policy import MahalanobisOODDetector, OODConfig
from gpai.runtime.config import RuntimeConfig
from gpai.systems import (
    MetricRegistry,
    TelemetryRingBuffer,
    WCETBudget,
    WCETGuard,
    export_prometheus_text,
)


class PolicyProtocol(Protocol):
    version: str

    def propose(self, obs: Observation, *, proposal_id: str, mode: str = "autonomous") -> ActionProposal:
        ...


@dataclass(frozen=True)
class RuntimeStepOutcome:
    step: int
    observation_id: str
    policy_version: str
    mode: str
    ood_flagged: bool
    filter_intervened: bool
    gateway_status: str
    gateway_reason: str
    applied_action: tuple[float, ...]
    ack_status: str
    step_latency_ms: float
    pinn_unphysical_drift: bool


@dataclass(frozen=True)
class RuntimeSummary:
    steps_executed: int
    accepted_count: int
    fallback_count: int
    rejected_count: int
    filter_interventions: int
    ood_flags: int
    pinn_drift_alerts: int
    wcet_passed: bool
    p95_latency_ms: float
    p99_latency_ms: float
    ledger_entries: int
    merkle_root: str
    ring_total_pushed: int
    prometheus_metrics_lines: int


class GovernedAutonomyRuntime:
    """Production runtime composing Policy, Physics/Control, Harness, Backend & Systems."""

    def __init__(
        self,
        *,
        config: RuntimeConfig,
        backend: ExecutionBackend,
        policy: PolicyProtocol,
        ledger_path: Path,
    ) -> None:
        self.config = config
        self.backend = backend
        self.policy = policy

        self.ledger = AuditLedger(ledger_path)
        self.kill_switch = KillSwitch(ledger=self.ledger)
        self.estop = DualChannelEStop(watchdog_timeout_ms=config.watchdog_timeout_ms)
        self.leases = CommandLeaseManager()
        self.idempotency = IdempotencyStore(default_ttl_seconds=60.0)

        self.surrogate = PhysicsSurrogate(dt=0.05, damping=0.10)
        self.safety_filter = ControlSafetyFilter(
            surrogate=self.surrogate,
            bounds=SafetyBounds(
                x_min=-2.0,
                x_max=2.0,
                v_max=2.0,
                u_min=config.action_low,
                u_max=config.action_high,
            ),
        )
        self.pinn_monitor = PINNResidualMonitor(
            ResidualConfig(
                damping=0.10,
                k_heat=0.4,
                k_cool=0.2,
                t_amb=35.0,
                energy_tol=0.25,
                momentum_tol=0.25,
                thermal_tol=0.5,
            )
        )
        self.gateway = ActionGateway(
            asset_id=config.asset_id,
            action_low=(config.action_low,),
            action_high=(config.action_high,),
            freshness_limit_ms=config.freshness_limit_ms,
            fallback_action=(config.fallback_action,),
            max_step_delta=(config.max_step_delta,),
        )
        self.authorizer = ToolAuthorizer(
            AgentIdentity(
                agent_id=config.agent_id,
                tenant=config.tenant_id,
                site="runtime-site",
                cell="runtime-cell",
                max_authority=Authority.EXECUTE,
                allowed_assets=frozenset({config.asset_id}),
            )
        )
        self.ood = MahalanobisOODDetector(OODConfig(d_max=config.ood_mahalanobis_max))
        # Fit 2D nominal operating envelope calibration grid (position x velocity)
        calibration = [
            (px, pv)
            for px in (-1.5, -1.0, -0.5, 0.0, 0.5, 1.0, 1.5)
            for pv in (-1.2, -0.6, 0.0, 0.6, 1.2)
        ]
        self.ood.fit(calibration)

        self.ring = TelemetryRingBuffer(capacity=config.ring_capacity)
        self.metrics = MetricRegistry()
        self._m_latency = self.metrics.histogram(
            "gpai_runtime_step_latency_ms",
            "End-to-end governed control step latency in milliseconds",
            buckets=(0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0),
        )
        self._m_decisions = self.metrics.counter(
            "gpai_runtime_decisions_total",
            "Count of ActionGateway decisions by status",
        )
        self._m_interventions = self.metrics.counter(
            "gpai_runtime_filter_interventions_total",
            "Count of ControlSafetyFilter interventions",
        )
        self.wcet = WCETGuard(
            WCETBudget(
                control_period_ms=config.control_period_ms,
                max_p99_ms=config.control_period_ms,
                max_overrun_rate=0.05,
            )
        )

        now_ms = time.monotonic() * 1000.0
        self.estop.reset(
            operator_id=config.agent_id,
            channel_a_ok=True,
            channel_b_ok=True,
            reason="runtime_startup_arm",
            now_ms=now_ms,
        )
        self.estop.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=now_ms)
        self._lease = self.leases.acquire(
            asset_id=config.asset_id,
            holder_id=config.agent_id,
            ttl_ms=config.lease_ttl_ms,
            now_ms=now_ms,
        )
        self._last_clock_ms = now_ms
        self._step_index = 0
        self._outcomes: list[RuntimeStepOutcome] = []
        self._prev_applied_u = 0.0

    def step(self, *, session_id: str, target_position: float) -> RuntimeStepOutcome:
        self.kill_switch.assert_clear()
        t0_ns = time.monotonic_ns()
        step_idx = self._step_index
        self._step_index += 1

        now_ms = max(self._last_clock_ms, time.monotonic() * 1000.0)
        self._last_clock_ms = now_ms
        self.estop.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=now_ms)
        self._lease = self.leases.renew(
            asset_id=self.config.asset_id,
            holder_id=self.config.agent_id,
            fence_token=self._lease.fence_token,
            now_ms=now_ms,
        )
        lease_dec = self.leases.authorize_command(
            asset_id=self.config.asset_id,
            holder_id=self.config.agent_id,
            fence_token=self._lease.fence_token,
            now_ms=now_ms,
        )

        obs = self.backend.observe(
            observation_id=f"{session_id}-obs-{step_idx}",
            target_position=target_position,
        )
        pinn_alert = self.pinn_monitor.update(
            PhysicalSample(
                timestamp=step_idx * 0.05,
                velocity=obs.velocity,
                control=self._prev_applied_u,
                temperature=obs.temperature_c,
                position=obs.position,
            )
        )
        pinn_drift = bool(pinn_alert is not None and pinn_alert.unphysical_drift)

        ood_verdict = self.ood.evaluate((obs.position, obs.velocity))
        mode = ood_verdict.recommended_mode

        raw_proposal = self.policy.propose(obs, proposal_id=f"{session_id}-prop-{step_idx}", mode=mode)
        filt = self.safety_filter.filter(obs, raw_proposal)
        if filt.intervened:
            self._m_interventions.inc()

        filtered_proposal = ActionProposal(
            proposal_id=raw_proposal.proposal_id,
            policy_version=raw_proposal.policy_version,
            asset_id=raw_proposal.asset_id,
            action=filt.filtered_action,
            observation_id=raw_proposal.observation_id,
            observation_time_ms=raw_proposal.observation_time_ms,
            deadline_ms=raw_proposal.deadline_ms,
            mode=mode,
            metadata=raw_proposal.metadata,
        )

        if not self.estop.actuation_allowed or not lease_dec.allowed:
            gw_status, gw_reason, exec_action = "rejected", "estop_or_lease_blocked", ()
        else:
            self.authorizer.authorize(
                ToolCall(
                    name="execute_bounded_action",
                    authority=Authority.EXECUTE,
                    asset_id=obs.asset_id,
                )
            )
            dec = self.gateway.evaluate(filtered_proposal, now_ms=time.monotonic() * 1000.0)
            gw_status, gw_reason, exec_action = dec.status, dec.reason, dec.action

        self._m_decisions.inc(labels={"status": gw_status})
        self.ledger.append(
            "runtime_step",
            {
                "session_id": session_id,
                "step": step_idx,
                "policy_version": self.policy.version,
                "mode": mode,
                "ood_flagged": ood_verdict.is_ood,
                "filter_intervened": filt.intervened,
                "gateway_status": gw_status,
                "gateway_reason": gw_reason,
                "action": list(exec_action),
                "pinn_drift": pinn_drift,
            },
        )

        ack_status = "skipped"
        if gw_status in ("accepted", "fallback") and exec_action:
            env = make_envelope(
                session_id=session_id,
                sequence=step_idx,
                observation_id=obs.observation_id,
                asset_id=obs.asset_id,
                action=exec_action,
                deadline_ms=filtered_proposal.deadline_ms,
            )
            ack: CommandAck = self.idempotency.execute_once(
                self.config.tenant_id,
                f"{session_id}:{step_idx}",
                {"obs": obs.observation_id, "action": list(exec_action)},
                lambda: self.backend.apply(env),
            )
            verify_acknowledgement(env, ack)
            ack_status = ack.status
            self._prev_applied_u = float(exec_action[0])

        elapsed_ms = max(0.0, (time.monotonic_ns() - t0_ns) / 1_000_000.0)
        self._m_latency.observe(elapsed_ms)
        self.wcet.record_ms(elapsed_ms)
        status_code = 0 if gw_status == "accepted" else (1 if gw_status == "fallback" else 2)
        self.ring.push(
            timestamp_ns=time.monotonic_ns(),
            position=obs.position,
            velocity=obs.velocity,
            action=float(exec_action[0]) if exec_action else 0.0,
            status_code=status_code,
        )

        outcome = RuntimeStepOutcome(
            step=step_idx,
            observation_id=obs.observation_id,
            policy_version=self.policy.version,
            mode=mode,
            ood_flagged=ood_verdict.is_ood,
            filter_intervened=filt.intervened,
            gateway_status=gw_status,
            gateway_reason=gw_reason,
            applied_action=exec_action,
            ack_status=ack_status,
            step_latency_ms=round(elapsed_ms, 4),
            pinn_unphysical_drift=pinn_drift,
        )
        self._outcomes.append(outcome)
        return outcome

    def run_episode(self, *, session_id: str, steps: int, target_position: float) -> RuntimeSummary:
        for _ in range(steps):
            self.step(session_id=session_id, target_position=target_position)
        return self.summarize()

    def summarize(self) -> RuntimeSummary:
        wcet_rep = self.wcet.evaluate()
        anchor = MerkleLedgerAnchor(self.ledger)
        checkpoint: MerkleCheckpoint = anchor.create_checkpoint()
        prom_text = export_prometheus_text(self.metrics)
        return RuntimeSummary(
            steps_executed=len(self._outcomes),
            accepted_count=sum(1 for o in self._outcomes if o.gateway_status == "accepted"),
            fallback_count=sum(1 for o in self._outcomes if o.gateway_status == "fallback"),
            rejected_count=sum(1 for o in self._outcomes if o.gateway_status == "rejected"),
            filter_interventions=sum(1 for o in self._outcomes if o.filter_intervened),
            ood_flags=sum(1 for o in self._outcomes if o.ood_flagged),
            pinn_drift_alerts=sum(1 for o in self._outcomes if o.pinn_unphysical_drift),
            wcet_passed=wcet_rep.passed,
            p95_latency_ms=round(wcet_rep.p95_ms, 4),
            p99_latency_ms=round(wcet_rep.p99_ms, 4),
            ledger_entries=checkpoint.entry_count,
            merkle_root=checkpoint.merkle_root,
            ring_total_pushed=self.ring.total_pushed,
            prometheus_metrics_lines=len(prom_text.splitlines()),
        )
