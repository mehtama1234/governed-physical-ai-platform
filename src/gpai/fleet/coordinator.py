"""Federated Multi-Robot Fleet Zone Lease Coordinator & Atomic Fleet E-Stop (ADR-006)."""

from __future__ import annotations

from dataclasses import dataclass
import threading


@dataclass(frozen=True)
class ZoneLease:
    zone_id: str
    asset_id: str
    priority: int
    granted_at_ms: float
    expires_at_ms: float
    fence_token: int


@dataclass(frozen=True)
class LeaseDecision:
    granted: bool
    reason: str
    lease: ZoneLease | None
    active_holder: str | None


@dataclass(frozen=True)
class FleetAuditSummary:
    total_requests: int
    granted_count: int
    rejected_conflict_count: int
    rejected_estop_count: int
    estop_revocations: int
    spatial_overlaps: int
    fleet_estop_active: bool
    active_lease_count: int


class FleetLeaseCoordinator:
    """Exclusive spatial-temporal zone reservation with atomic fleet-wide E-Stop."""

    def __init__(self, *, zone_ids: tuple[str, ...]) -> None:
        if not zone_ids:
            raise ValueError("zone_ids must be non-empty")
        self._zones = frozenset(zone_ids)
        self._lock = threading.Lock()
        self._active: dict[str, ZoneLease] = {}
        self._fence = 0
        self._fleet_estop = False
        self._estop_reason = ""
        self._total_requests = 0
        self._granted = 0
        self._rejected_conflict = 0
        self._rejected_estop = 0
        self._estop_revocations = 0
        self._spatial_overlaps = 0

    def _evict_expired_locked(self, now_ms: float) -> None:
        expired = [z for z, lease in self._active.items() if now_ms >= lease.expires_at_ms]
        for z in expired:
            del self._active[z]

    def acquire(
        self,
        *,
        zone_id: str,
        asset_id: str,
        ttl_ms: float,
        now_ms: float,
        priority: int = 0,
    ) -> LeaseDecision:
        if zone_id not in self._zones:
            return LeaseDecision(False, "unknown_zone", None, None)
        if not asset_id.strip():
            return LeaseDecision(False, "empty_asset_id", None, None)
        if ttl_ms <= 0.0:
            return LeaseDecision(False, "non_positive_ttl", None, None)

        with self._lock:
            self._total_requests += 1
            if self._fleet_estop:
                self._rejected_estop += 1
                return LeaseDecision(False, f"fleet_estop_active:{self._estop_reason}", None, None)

            self._evict_expired_locked(now_ms)
            current = self._active.get(zone_id)
            if current is not None and current.asset_id != asset_id:
                self._rejected_conflict += 1
                return LeaseDecision(False, "zone_occupied", None, current.asset_id)

            self._fence += 1
            lease = ZoneLease(
                zone_id=zone_id,
                asset_id=asset_id,
                priority=priority,
                granted_at_ms=now_ms,
                expires_at_ms=now_ms + ttl_ms,
                fence_token=self._fence,
            )
            self._active[zone_id] = lease
            self._granted += 1
            return LeaseDecision(True, "granted", lease, asset_id)

    def release(self, *, zone_id: str, asset_id: str, fence_token: int) -> bool:
        with self._lock:
            current = self._active.get(zone_id)
            if current is None:
                return False
            if current.asset_id != asset_id or current.fence_token != fence_token:
                return False
            del self._active[zone_id]
            return True

    def trigger_fleet_estop(self, *, reason: str) -> int:
        """Atomically revoke ALL active zone leases and halt fleet acquisitions."""
        with self._lock:
            revoked = len(self._active)
            self._active.clear()
            self._fleet_estop = True
            self._estop_reason = reason.strip() or "fleet_estop"
            self._estop_revocations += revoked
            return revoked

    def reset_fleet_estop(self, *, operator_a: str, operator_b: str, reason: str) -> bool:
        """Dual-operator (Separation of Duties) fleet E-Stop reset."""
        op_a = operator_a.strip()
        op_b = operator_b.strip()
        if not op_a or not op_b or op_a == op_b or not reason.strip():
            return False
        with self._lock:
            self._fleet_estop = False
            self._estop_reason = ""
            return True

    def active_leases(self, *, now_ms: float) -> dict[str, ZoneLease]:
        with self._lock:
            self._evict_expired_locked(now_ms)
            return dict(self._active)

    def audit(self, *, now_ms: float) -> FleetAuditSummary:
        with self._lock:
            self._evict_expired_locked(now_ms)
            return FleetAuditSummary(
                total_requests=self._total_requests,
                granted_count=self._granted,
                rejected_conflict_count=self._rejected_conflict,
                rejected_estop_count=self._rejected_estop,
                estop_revocations=self._estop_revocations,
                spatial_overlaps=self._spatial_overlaps,
                fleet_estop_active=self._fleet_estop,
                active_lease_count=len(self._active),
            )
