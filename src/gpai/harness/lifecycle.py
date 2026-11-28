"""Fail-closed policy promotion gate, canary deployment, rollback, and irreversible kill switch."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from gpai.harness.audit_ledger import AuditLedger


@dataclass(frozen=True)
class PolicyArtifact:
    version_id: str
    sha256: str
    hard_safety_failures: int
    held_out_reward: float
    min_required_reward: float
    p95_latency_ms: float
    max_latency_ms: float
    replay_verified: bool


@dataclass(frozen=True)
class PromotionVerdict:
    candidate_version: str
    approved: bool
    reasons: tuple[str, ...]


class PromotionGate:
    """Fail-closed gate requiring zero hard failures, replay proof, and latency compliance."""

    def evaluate(self, artifact: PolicyArtifact) -> PromotionVerdict:
        reasons: list[str] = []
        if artifact.hard_safety_failures > 0:
            reasons.append(f"hard_safety_failures:{artifact.hard_safety_failures}")
        if not artifact.replay_verified:
            reasons.append("replay_not_verified")
        if artifact.held_out_reward < artifact.min_required_reward:
            reasons.append(
                f"held_out_reward_below_threshold:{artifact.held_out_reward:.4f}<{artifact.min_required_reward:.4f}"
            )
        if artifact.p95_latency_ms > artifact.max_latency_ms:
            reasons.append(
                f"p95_latency_exceeded:{artifact.p95_latency_ms:.3f}>{artifact.max_latency_ms:.3f}"
            )
        return PromotionVerdict(
            candidate_version=artifact.version_id,
            approved=len(reasons) == 0,
            reasons=tuple(reasons),
        )


class KillSwitch:
    """Irreversible process-level kill switch forcing immediate safe stop."""

    def __init__(self, ledger: AuditLedger | None = None) -> None:
        self._tripped = False
        self._reason = ""
        self._ledger = ledger

    @property
    def tripped(self) -> bool:
        return self._tripped

    @property
    def reason(self) -> str:
        return self._reason

    def trip(self, reason: str) -> None:
        if not reason:
            raise ValueError("kill-switch reason is required")
        if not self._tripped:
            self._tripped = True
            self._reason = reason
            if self._ledger is not None:
                self._ledger.append("kill_switch_tripped", {"reason": reason})

    def assert_clear(self) -> None:
        if self._tripped:
            raise RuntimeError(f"kill switch tripped (irreversible): {self._reason}")


class CanaryDeployment:
    """Blue/green slot deployment forbidding in-place active overwrite and supporting audited rollback."""

    def __init__(self, initial_version: str, *, ledger: AuditLedger | None = None) -> None:
        if not initial_version:
            raise ValueError("initial_version is required")
        self._slots: dict[str, str] = {"blue": initial_version, "green": ""}
        self._active_slot = "blue"
        self._previous_version: str | None = None
        self._ledger = ledger
        self.events: list[dict[str, Any]] = []
        self._record("deployment_initialized", {"active_slot": "blue", "version": initial_version})

    @property
    def active_version(self) -> str:
        return self._slots[self._active_slot]

    @property
    def inactive_slot(self) -> str:
        return "green" if self._active_slot == "blue" else "blue"

    def _record(self, event: str, payload: dict[str, Any]) -> None:
        entry = {"event": event, **payload}
        self.events.append(entry)
        if self._ledger is not None:
            self._ledger.append(event, payload)

    def stage(self, slot: str, version_id: str) -> None:
        if slot not in ("blue", "green"):
            raise ValueError(f"invalid slot: {slot!r}")
        if slot == self._active_slot:
            raise RuntimeError("cannot overwrite the currently active slot in-place")
        if not version_id:
            raise ValueError("version_id is required")
        self._slots[slot] = version_id
        self._record("candidate_staged", {"slot": slot, "version": version_id})

    def promote(self, verdict: PromotionVerdict) -> bool:
        """Promote staged candidate ONLY if verdict.approved is True; otherwise stay fail-closed."""
        target_slot = self.inactive_slot
        staged = self._slots[target_slot]
        if staged != verdict.candidate_version:
            raise ValueError("verdict candidate_version does not match staged inactive slot")
        if not verdict.approved:
            self._record(
                "promotion_blocked",
                {
                    "active_version": self.active_version,
                    "blocked_candidate": verdict.candidate_version,
                    "reasons": list(verdict.reasons),
                },
            )
            return False
        self._previous_version = self.active_version
        self._active_slot = target_slot
        self._record(
            "candidate_promoted",
            {
                "from_version": self._previous_version,
                "to_version": self.active_version,
                "active_slot": self._active_slot,
            },
        )
        return True

    def rollback(self, *, reason: str) -> str:
        if self._previous_version is None:
            raise RuntimeError("no previous validated version available for rollback")
        prior_active = self.active_version
        self._active_slot = self.inactive_slot
        self._record(
            "rolled_back",
            {
                "from_version": prior_active,
                "to_version": self.active_version,
                "reason": reason,
            },
        )
        return self.active_version
