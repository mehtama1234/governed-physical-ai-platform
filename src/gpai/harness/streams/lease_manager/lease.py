"""Monotonic time-bounded CommandLeaseManager for physical asset actuation.

Enforces single-holder asset leases, monotonic renewal heartbeats, fail-closed
dead-man-switch expiry, explicit revocation, and monotonically increasing
per-asset fencing tokens that reject stale holders.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
import math


class LeaseStatus(StrEnum):
    """Lifecycle state of an asset command lease."""

    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    RELEASED = "released"


@dataclass(frozen=True)
class Lease:
    """Immutable snapshot of a single-holder, time-bounded asset command lease."""

    lease_id: str
    asset_id: str
    holder_id: str
    fence_token: int
    granted_at_ms: float
    last_heartbeat_ms: float
    ttl_ms: float
    expires_at_ms: float
    status: LeaseStatus = LeaseStatus.ACTIVE
    revoked_at_ms: float | None = None
    revocation_reason: str | None = None

    def is_expired(self, now_ms: float) -> bool:
        """Return True fail-closed if the clock is non-finite or past expiry."""
        if not math.isfinite(now_ms):
            return True
        if self.status == LeaseStatus.EXPIRED:
            return True
        return now_ms > self.expires_at_ms

    def is_active(self, now_ms: float) -> bool:
        """Return True iff the lease is active and valid at monotonic time now_ms."""
        if self.status != LeaseStatus.ACTIVE:
            return False
        if not math.isfinite(now_ms):
            return False
        return self.last_heartbeat_ms <= now_ms <= self.expires_at_ms


@dataclass(frozen=True)
class LeaseDecision:
    """Fail-closed authorization verdict for an actuation command under a lease."""

    allowed: bool
    reason: str
    asset_id: str
    holder_id: str
    fence_token: int
    lease_status: LeaseStatus | None
    checked_at_ms: float


class CommandLeaseManager:
    """Monotonic time-bounded lease manager enforcing exclusive asset actuation.

    Invariants:
    - At most one ACTIVE lease may exist per asset at any monotonic instant.
    - Every new grant for an asset increments its per-asset ``fence_token``
      strictly monotonically (1, 2, 3, ...), even across expiry or revocation.
    - Dead-man switch: any active lease automatically expires fail-closed when
      ``now_ms > lease.expires_at_ms`` or ``not math.isfinite(now_ms)``.
    - Monotonic clock: clock regressions (``now_ms < last_seen_ms``) are
      rejected fail-closed so an expired lease can never be un-expired.
    - Explicit revocation immediately transitions the lease to ``REVOKED`` and
      blocks all subsequent commands and renewals for that lease.
    """

    def __init__(
        self,
        *,
        default_ttl_ms: float = 1_000.0,
        max_ttl_ms: float = 60_000.0,
    ) -> None:
        if not math.isfinite(default_ttl_ms) or default_ttl_ms <= 0.0:
            raise ValueError("default_ttl_ms must be finite and positive")
        if not math.isfinite(max_ttl_ms) or max_ttl_ms <= 0.0:
            raise ValueError("max_ttl_ms must be finite and positive")
        if default_ttl_ms > max_ttl_ms:
            raise ValueError("default_ttl_ms cannot exceed max_ttl_ms")

        self.default_ttl_ms = float(default_ttl_ms)
        self.max_ttl_ms = float(max_ttl_ms)
        self._leases: dict[str, Lease] = {}
        self._fence_tokens: dict[str, int] = {}
        self._last_clock_ms: dict[str, float] = {}

    def _validate_ttl(self, ttl_ms: float | None, fallback: float) -> float:
        effective = fallback if ttl_ms is None else float(ttl_ms)
        if not math.isfinite(effective) or effective <= 0.0:
            raise ValueError("ttl_ms must be finite and positive")
        if effective > self.max_ttl_ms:
            raise ValueError(f"ttl_ms {effective} exceeds max_ttl_ms {self.max_ttl_ms}")
        return effective

    def _validate_monotonic_clock(self, asset_id: str, now_ms: float) -> None:
        if not math.isfinite(now_ms):
            raise ValueError("non_finite_clock")
        prev = self._last_clock_ms.get(asset_id)
        if prev is not None and now_ms < prev:
            raise ValueError(f"clock_regression: now_ms={now_ms} < last_clock_ms={prev}")

    def _advance_clock(self, asset_id: str, now_ms: float) -> None:
        prev = self._last_clock_ms.get(asset_id)
        if prev is None or now_ms > prev:
            self._last_clock_ms[asset_id] = float(now_ms)

    def _expire_if_needed(self, asset_id: str, now_ms: float) -> Lease | None:
        lease = self._leases.get(asset_id)
        if lease is None:
            return None
        if lease.status == LeaseStatus.ACTIVE and (
            not math.isfinite(now_ms) or now_ms > lease.expires_at_ms
        ):
            expired = replace(lease, status=LeaseStatus.EXPIRED)
            self._leases[asset_id] = expired
            return expired
        return lease

    def current_fence_token(self, asset_id: str) -> int:
        """Return the latest issued fencing token for an asset (0 if never leased)."""
        return self._fence_tokens.get(asset_id, 0)

    def get_lease(self, asset_id: str, *, now_ms: float | None = None) -> Lease | None:
        """Return the latest lease snapshot for an asset, updating expiry if now_ms is given."""
        if now_ms is not None:
            if not math.isfinite(now_ms):
                return self._expire_if_needed(asset_id, now_ms)
            prev = self._last_clock_ms.get(asset_id)
            if prev is None or now_ms >= prev:
                self._advance_clock(asset_id, now_ms)
                return self._expire_if_needed(asset_id, now_ms)
        return self._leases.get(asset_id)

    def acquire(
        self,
        *,
        asset_id: str,
        holder_id: str,
        now_ms: float,
        ttl_ms: float | None = None,
    ) -> Lease:
        """Grant an exclusive lease for ``asset_id`` and increment its fencing token."""
        if not asset_id:
            raise ValueError("asset_id must be non-empty")
        if not holder_id:
            raise ValueError("holder_id must be non-empty")
        self._validate_monotonic_clock(asset_id, now_ms)
        effective_ttl = self._validate_ttl(ttl_ms, self.default_ttl_ms)

        expires_at_ms = float(now_ms) + effective_ttl
        if not math.isfinite(expires_at_ms):
            raise ValueError("non_finite_expiry")

        self._advance_clock(asset_id, now_ms)
        current = self._expire_if_needed(asset_id, now_ms)
        if current is not None and current.status == LeaseStatus.ACTIVE:
            raise PermissionError(
                f"asset {asset_id!r} already leased by {current.holder_id!r} "
                f"(fence_token={current.fence_token})"
            )

        next_token = self._fence_tokens.get(asset_id, 0) + 1
        self._fence_tokens[asset_id] = next_token

        lease = Lease(
            lease_id=f"lease-{asset_id}-{next_token}",
            asset_id=asset_id,
            holder_id=holder_id,
            fence_token=next_token,
            granted_at_ms=float(now_ms),
            last_heartbeat_ms=float(now_ms),
            ttl_ms=effective_ttl,
            expires_at_ms=expires_at_ms,
            status=LeaseStatus.ACTIVE,
        )
        self._leases[asset_id] = lease
        return lease

    def renew(
        self,
        *,
        asset_id: str,
        holder_id: str,
        fence_token: int,
        now_ms: float,
        ttl_ms: float | None = None,
    ) -> Lease:
        """Extend an active lease via a monotonic renewal heartbeat."""
        if not asset_id:
            raise ValueError("asset_id must be non-empty")
        if not holder_id:
            raise ValueError("holder_id must be non-empty")
        if not isinstance(fence_token, int) or isinstance(fence_token, bool) or fence_token <= 0:
            raise PermissionError("invalid_fence_token")

        self._validate_monotonic_clock(asset_id, now_ms)
        self._advance_clock(asset_id, now_ms)
        current = self._expire_if_needed(asset_id, now_ms)

        if current is None:
            raise PermissionError("no_active_lease")
        if fence_token < current.fence_token:
            raise PermissionError("stale_fence_token")
        if fence_token > current.fence_token:
            raise PermissionError("unknown_fence_token")
        if current.status == LeaseStatus.REVOKED:
            raise PermissionError("lease_revoked")
        if current.status == LeaseStatus.EXPIRED:
            raise PermissionError("lease_expired")
        if current.status == LeaseStatus.RELEASED:
            raise PermissionError("lease_released")
        if current.holder_id != holder_id:
            raise PermissionError("holder_mismatch")
        if now_ms < current.last_heartbeat_ms:
            raise ValueError("non_monotonic_heartbeat")

        effective_ttl = self._validate_ttl(ttl_ms, current.ttl_ms)
        new_expires_at_ms = float(now_ms) + effective_ttl
        if not math.isfinite(new_expires_at_ms):
            raise ValueError("non_finite_expiry")

        renewed = replace(
            current,
            last_heartbeat_ms=float(now_ms),
            ttl_ms=effective_ttl,
            expires_at_ms=new_expires_at_ms,
        )
        self._leases[asset_id] = renewed
        return renewed

    def revoke(
        self,
        *,
        asset_id: str,
        now_ms: float,
        reason: str = "explicit_revocation",
    ) -> Lease | None:
        """Immediately revoke any lease on ``asset_id``, blocking further commands."""
        if not asset_id:
            raise ValueError("asset_id must be non-empty")
        if not reason:
            raise ValueError("revocation reason must be non-empty")

        current = self._leases.get(asset_id)
        if current is None:
            return None

        if math.isfinite(now_ms):
            prev = self._last_clock_ms.get(asset_id)
            if prev is None or now_ms >= prev:
                self._advance_clock(asset_id, now_ms)
            revoked_at = float(now_ms)
        else:
            revoked_at = -1.0

        if current.status == LeaseStatus.REVOKED:
            return current

        revoked = replace(
            current,
            status=LeaseStatus.REVOKED,
            revoked_at_ms=revoked_at,
            revocation_reason=reason,
        )
        self._leases[asset_id] = revoked
        return revoked

    def release(
        self,
        *,
        asset_id: str,
        holder_id: str,
        fence_token: int,
        now_ms: float,
    ) -> Lease:
        """Voluntarily release an active lease by its current holder."""
        if not asset_id:
            raise ValueError("asset_id must be non-empty")
        if not holder_id:
            raise ValueError("holder_id must be non-empty")
        if not isinstance(fence_token, int) or isinstance(fence_token, bool) or fence_token <= 0:
            raise PermissionError("invalid_fence_token")

        self._validate_monotonic_clock(asset_id, now_ms)
        self._advance_clock(asset_id, now_ms)
        current = self._expire_if_needed(asset_id, now_ms)

        if current is None:
            raise PermissionError("no_active_lease")
        if fence_token != current.fence_token:
            raise PermissionError("stale_fence_token")
        if current.status != LeaseStatus.ACTIVE:
            raise PermissionError(f"lease_{current.status.value}")
        if current.holder_id != holder_id:
            raise PermissionError("holder_mismatch")

        released = replace(current, status=LeaseStatus.RELEASED)
        self._leases[asset_id] = released
        return released

    def authorize_command(
        self,
        *,
        asset_id: str,
        holder_id: str,
        fence_token: int,
        now_ms: float,
    ) -> LeaseDecision:
        """Evaluate whether a command is authorized under an active lease (fail-closed)."""

        def _decide(
            allowed: bool,
            reason: str,
            status: LeaseStatus | None,
        ) -> LeaseDecision:
            return LeaseDecision(
                allowed=allowed,
                reason=reason,
                asset_id=asset_id,
                holder_id=holder_id,
                fence_token=fence_token if isinstance(fence_token, int) else -1,
                lease_status=status,
                checked_at_ms=float(now_ms) if math.isfinite(now_ms) else -1.0,
            )

        if not math.isfinite(now_ms):
            current = self._leases.get(asset_id)
            return _decide(False, "non_finite_clock", current.status if current else None)

        if not asset_id or not holder_id:
            current = self._leases.get(asset_id)
            return _decide(False, "invalid_identity", current.status if current else None)

        if not isinstance(fence_token, int) or isinstance(fence_token, bool) or fence_token <= 0:
            current = self._leases.get(asset_id)
            return _decide(False, "invalid_fence_token", current.status if current else None)

        prev = self._last_clock_ms.get(asset_id)
        if prev is not None and now_ms < prev:
            current = self._leases.get(asset_id)
            return _decide(False, "clock_regression", current.status if current else None)

        self._advance_clock(asset_id, now_ms)
        current = self._expire_if_needed(asset_id, now_ms)

        if current is None:
            return _decide(False, "no_lease", None)
        if fence_token < current.fence_token:
            return _decide(False, "stale_fence_token", current.status)
        if fence_token > current.fence_token:
            return _decide(False, "unknown_fence_token", current.status)
        if current.status == LeaseStatus.REVOKED:
            return _decide(False, "lease_revoked", current.status)
        if current.status == LeaseStatus.EXPIRED:
            return _decide(False, "lease_expired", current.status)
        if current.status == LeaseStatus.RELEASED:
            return _decide(False, "lease_released", current.status)
        if current.holder_id != holder_id:
            return _decide(False, "holder_mismatch", current.status)
        if now_ms > current.expires_at_ms:
            expired = self._expire_if_needed(asset_id, now_ms)
            return _decide(False, "lease_expired", expired.status if expired else LeaseStatus.EXPIRED)

        return _decide(True, "authorized", LeaseStatus.ACTIVE)

    def sweep_expired(self, *, now_ms: float) -> tuple[Lease, ...]:
        """Expire all active leases whose deadline has passed at monotonic time now_ms."""
        if not math.isfinite(now_ms):
            raise ValueError("non_finite_clock")

        newly_expired: list[Lease] = []
        for asset_id, lease in list(self._leases.items()):
            if lease.status != LeaseStatus.ACTIVE:
                continue
            prev = self._last_clock_ms.get(asset_id)
            if prev is not None and now_ms < prev:
                continue
            self._advance_clock(asset_id, now_ms)
            updated = self._expire_if_needed(asset_id, now_ms)
            if updated is not None and updated.status == LeaseStatus.EXPIRED:
                newly_expired.append(updated)
        return tuple(newly_expired)
