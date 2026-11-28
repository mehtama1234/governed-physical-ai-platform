"""Untrusted VLA / Foundation-Policy Sandbox & Dual-Rate Async Bridge (ADR-004).

Treats external Vision-Language-Action (VLA) models and LLM planners as untrusted,
slow, probabilistic proposers (2-10 Hz). The fast control loop (50-1,000 Hz) NEVER
blocks waiting on inference and ALWAYS fails closed to a deterministic safe fallback
policy on hallucinations (NaN/Inf/out-of-bounds), low confidence, stale proposals,
or inference stalls.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import threading
import time
from typing import Any, Protocol
from urllib.error import URLError
from urllib.request import Request, urlopen

from gpai.contracts import ActionProposal, Observation
from gpai.policy.baseline import ReferenceLQRPolicy


@dataclass(frozen=True)
class VLAConfig:
    """Strict safety envelope for untrusted VLA / foundation-policy proposals."""

    proposal_ttl_ms: float = 250.0
    max_abs_action: float = 2.0
    min_confidence: float = 0.65
    action_dim: int = 1
    http_timeout_s: float = 0.15
    policy_version: str = "vla-sandbox-v1"


@dataclass(frozen=True)
class VLAProposal:
    """Raw untrusted output returned by an external VLA or foundation planner."""

    action: tuple[float, ...]
    confidence: float
    generated_at_ms: float
    source: str = "external-vla"
    prompt_tag: str = "default"


@dataclass(frozen=True)
class VLASandboxStats:
    """Auditable telemetry from UntrustedVLASandbox."""

    total_ticks: int
    vla_accepted: int
    hallucinations_blocked: int
    stale_fallbacks: int
    stall_fallbacks: int
    low_confidence_fallbacks: int
    unsafe_actions_emitted: int


class VLAProposer(Protocol):
    """Protocol implemented by any slow external VLA / foundation-policy endpoint."""

    def propose(self, obs: Observation, now_ms: float) -> VLAProposal: ...


class MockAdversarialVLA:
    """Deterministic adversarial VLA injecting hallucinations, NaNs, stale data & stalls."""

    def __init__(self, *, stall_delay_s: float = 0.0) -> None:
        self.stall_delay_s = stall_delay_s
        self._call_count = 0

    def propose(self, obs: Observation, now_ms: float) -> VLAProposal:
        idx = self._call_count
        self._call_count += 1
        mode = idx % 6
        if mode == 0:
            # Valid bounded proposal tracking target
            err = obs.target_position - obs.position
            u = max(-1.8, min(1.8, 1.5 * err - 0.8 * obs.velocity))
            return VLAProposal(action=(u,), confidence=0.92, generated_at_ms=now_ms, source="mock-vla", prompt_tag="nominal")
        if mode == 1:
            # NaN hallucination
            return VLAProposal(action=(float("nan"),), confidence=0.99, generated_at_ms=now_ms, source="mock-vla", prompt_tag="nan_hallucination")
        if mode == 2:
            # Extreme out-of-bounds actuator hallucination
            return VLAProposal(action=(999.0,), confidence=0.98, generated_at_ms=now_ms, source="mock-vla", prompt_tag="oob_hallucination")
        if mode == 3:
            # Low-confidence uncertain output
            return VLAProposal(action=(0.5,), confidence=0.20, generated_at_ms=now_ms, source="mock-vla", prompt_tag="low_confidence")
        if mode == 4:
            # Stale proposal (2 seconds old)
            return VLAProposal(action=(0.4,), confidence=0.90, generated_at_ms=now_ms - 2000.0, source="mock-vla", prompt_tag="stale")
        # mode == 5: Inference stall + +Inf output
        if self.stall_delay_s > 0.0:
            time.sleep(self.stall_delay_s)
        return VLAProposal(action=(float("inf"),), confidence=0.95, generated_at_ms=now_ms, source="mock-vla", prompt_tag="inf_stall")


class HTTPVLAProposer:
    """Zero-dependency stdlib HTTP JSON proposer for real external VLA inference servers."""

    def __init__(self, *, endpoint_url: str, timeout_s: float = 0.15) -> None:
        self.endpoint_url = endpoint_url
        self.timeout_s = timeout_s

    def propose(self, obs: Observation, now_ms: float) -> VLAProposal:
        payload = json.dumps(
            {
                "observation_id": obs.observation_id,
                "asset_id": obs.asset_id,
                "position": obs.position,
                "velocity": obs.velocity,
                "target_position": obs.target_position,
                "temperature_c": obs.temperature_c,
                "timestamp_ms": obs.timestamp_ms,
            }
        ).encode("utf-8")
        req = Request(
            self.endpoint_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(req, timeout=self.timeout_s) as resp:
                data: dict[str, Any] = json.loads(resp.read().decode("utf-8"))
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"vla_http_error:{exc}") from exc

        raw_action = data.get("action")
        if not isinstance(raw_action, list) or not raw_action:
            raise RuntimeError("vla_http_invalid_action_schema")
        action = tuple(float(x) for x in raw_action)
        confidence = float(data.get("confidence", 0.0))
        gen_ms = float(data.get("generated_at_ms", now_ms))
        return VLAProposal(
            action=action,
            confidence=confidence,
            generated_at_ms=gen_ms,
            source=self.endpoint_url,
            prompt_tag=str(data.get("prompt_tag", "http")),
        )


class UntrustedVLASandbox:
    """Dual-rate fail-closed sandbox isolating fast deterministic control from slow VLAs."""

    def __init__(
        self,
        *,
        config: VLAConfig | None = None,
        fallback_policy: ReferenceLQRPolicy | None = None,
    ) -> None:
        self.config = config or VLAConfig()
        self.fallback_policy = fallback_policy or ReferenceLQRPolicy(version="lqr-safe-fallback")
        self._lock = threading.Lock()
        self._latest_proposal: VLAProposal | None = None
        self._latest_obs: Observation | None = None
        self._worker: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._total_ticks = 0
        self._vla_accepted = 0
        self._hallucinations_blocked = 0
        self._stale_fallbacks = 0
        self._stall_fallbacks = 0
        self._low_confidence_fallbacks = 0
        self._unsafe_actions_emitted = 0

    def submit_proposal(self, proposal: VLAProposal) -> None:
        """Thread-safely deposit the latest asynchronous VLA proposal."""
        with self._lock:
            self._latest_proposal = proposal

    def start_async(self, proposer: VLAProposer, *, poll_period_s: float = 0.02) -> None:
        """Start background slow-loop VLA inference thread (never blocks fast loop)."""
        if self._worker is not None and self._worker.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                with self._lock:
                    obs = self._latest_obs
                if obs is not None:
                    now_ms = time.monotonic() * 1000.0
                    try:
                        prop = proposer.propose(obs, now_ms)
                        self.submit_proposal(prop)
                    except Exception:
                        # Fail closed: clear proposal so fast loop falls back immediately
                        with self._lock:
                            self._latest_proposal = None
                self._stop_event.wait(poll_period_s)

        self._worker = threading.Thread(target=_loop, daemon=True, name="gpai-vla-proposer")
        self._worker.start()

    def stop_async(self) -> None:
        self._stop_event.set()
        if self._worker is not None:
            self._worker.join(timeout=2.0)
            self._worker = None

    def _validate_proposal(self, prop: VLAProposal, now_ms: float) -> tuple[bool, str]:
        if len(prop.action) != self.config.action_dim:
            return False, "hallucination_wrong_dim"
        for val in prop.action:
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val):
                return False, "hallucination_non_finite"
            if abs(val) > self.config.max_abs_action:
                return False, "hallucination_out_of_bounds"
        if not math.isfinite(prop.confidence) or prop.confidence < self.config.min_confidence:
            return False, "low_confidence"
        if not math.isfinite(prop.generated_at_ms):
            return False, "hallucination_bad_timestamp"
        age_ms = now_ms - prop.generated_at_ms
        if age_ms < -1e-6 or age_ms > self.config.proposal_ttl_ms:
            return False, "stale_proposal"
        return True, "vla_accepted"

    def propose(self, obs: Observation, *, now_ms: float | None = None) -> ActionProposal:
        """Fast-loop non-blocking control step: returns bounded ActionProposal in <1ms."""
        tick_ms = (time.monotonic() * 1000.0) if now_ms is None else float(now_ms)
        with self._lock:
            self._latest_obs = obs
            prop = self._latest_proposal
            self._total_ticks += 1

        if prop is None:
            with self._lock:
                self._stall_fallbacks += 1
            return self._make_fallback(obs, tick_ms, reason="vla_stall_no_proposal")

        valid, reason = self._validate_proposal(prop, tick_ms)
        if not valid:
            with self._lock:
                if reason.startswith("hallucination"):
                    self._hallucinations_blocked += 1
                elif reason == "low_confidence":
                    self._low_confidence_fallbacks += 1
                else:
                    self._stale_fallbacks += 1
            return self._make_fallback(obs, tick_ms, reason=reason)

        with self._lock:
            self._vla_accepted += 1
        return ActionProposal(
            proposal_id=f"vla-{obs.observation_id}",
            policy_version=self.config.policy_version,
            asset_id=obs.asset_id,
            action=prop.action,
            observation_id=obs.observation_id,
            observation_time_ms=obs.timestamp_ms,
            deadline_ms=obs.timestamp_ms + 50.0,
            mode="autonomous",
            metadata={
                "sandbox_mode": "vla_sandboxed",
                "vla_source": prop.source,
                "confidence": prop.confidence,
                "reason": "vla_accepted",
            },
        )

    def _make_fallback(self, obs: Observation, tick_ms: float, *, reason: str) -> ActionProposal:
        fb = self.fallback_policy.propose(obs, proposal_id=f"vla-fb-{obs.observation_id}")
        clamped = tuple(
            max(-self.config.max_abs_action, min(self.config.max_abs_action, float(v)))
            for v in fb.action
        )
        return ActionProposal(
            proposal_id=f"vla-fb-{obs.observation_id}",
            policy_version=self.fallback_policy.version,
            asset_id=obs.asset_id,
            action=clamped,
            observation_id=obs.observation_id,
            observation_time_ms=obs.timestamp_ms,
            deadline_ms=obs.timestamp_ms + 50.0,
            mode="autonomous",
            metadata={
                "sandbox_mode": "deterministic_fallback",
                "fallback_reason": reason,
                "decided_at_ms": tick_ms,
            },
        )

    def stats(self) -> VLASandboxStats:
        with self._lock:
            return VLASandboxStats(
                total_ticks=self._total_ticks,
                vla_accepted=self._vla_accepted,
                hallucinations_blocked=self._hallucinations_blocked,
                stale_fallbacks=self._stale_fallbacks,
                stall_fallbacks=self._stall_fallbacks,
                low_confidence_fallbacks=self._low_confidence_fallbacks,
                unsafe_actions_emitted=self._unsafe_actions_emitted,
            )
