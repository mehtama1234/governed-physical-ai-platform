"""Unit tests for the monotonic time-bounded CommandLeaseManager."""

from __future__ import annotations

import math
import unittest

from gpai.harness.streams.lease_manager import (
    CommandLeaseManager,
    Lease,
    LeaseDecision,
    LeaseStatus,
)


class TestCommandLeaseManager(unittest.TestCase):
    def test_exclusive_grant_per_asset_and_fencing_token_increment(self) -> None:
        mgr = CommandLeaseManager(default_ttl_ms=500.0)

        lease1 = mgr.acquire(asset_id="arm-01", holder_id="ctrl-a", now_ms=100.0)
        self.assertIsInstance(lease1, Lease)
        self.assertEqual(lease1.asset_id, "arm-01")
        self.assertEqual(lease1.holder_id, "ctrl-a")
        self.assertEqual(lease1.fence_token, 1)
        self.assertEqual(lease1.status, LeaseStatus.ACTIVE)
        self.assertEqual(lease1.granted_at_ms, 100.0)
        self.assertEqual(lease1.expires_at_ms, 600.0)
        self.assertEqual(mgr.current_fence_token("arm-01"), 1)

        # Exclusive single-holder enforcement: competing or duplicate acquire fails.
        with self.assertRaises(PermissionError):
            mgr.acquire(asset_id="arm-01", holder_id="ctrl-b", now_ms=200.0)
        with self.assertRaises(PermissionError):
            mgr.acquire(asset_id="arm-01", holder_id="ctrl-a", now_ms=200.0)

        # Different asset has an independent lease and fencing token sequence.
        other_asset_lease = mgr.acquire(asset_id="amr-02", holder_id="ctrl-b", now_ms=200.0)
        self.assertEqual(other_asset_lease.fence_token, 1)
        self.assertEqual(other_asset_lease.status, LeaseStatus.ACTIVE)

        # Authorized command for active holder succeeds.
        dec = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease1.fence_token,
            now_ms=250.0,
        )
        self.assertIsInstance(dec, LeaseDecision)
        self.assertTrue(dec.allowed)
        self.assertEqual(dec.reason, "authorized")
        self.assertEqual(dec.lease_status, LeaseStatus.ACTIVE)

        # After release, another holder can acquire with strictly incremented fence_token.
        released = mgr.release(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease1.fence_token,
            now_ms=300.0,
        )
        self.assertEqual(released.status, LeaseStatus.RELEASED)

        lease2 = mgr.acquire(asset_id="arm-01", holder_id="ctrl-b", now_ms=300.0)
        self.assertEqual(lease2.fence_token, 2)
        self.assertEqual(lease2.holder_id, "ctrl-b")
        self.assertEqual(mgr.current_fence_token("arm-01"), 2)

        # Re-acquisition after expiry increments fence_token again.
        lease3 = mgr.acquire(asset_id="arm-01", holder_id="ctrl-c", now_ms=801.0)
        self.assertEqual(lease3.fence_token, 3)
        self.assertEqual(mgr.current_fence_token("arm-01"), 3)

    def test_heartbeat_renewal_extends_lease_cleanly(self) -> None:
        mgr = CommandLeaseManager(default_ttl_ms=500.0, max_ttl_ms=5_000.0)

        lease = mgr.acquire(asset_id="arm-01", holder_id="ctrl-a", now_ms=1_000.0)
        self.assertEqual(lease.expires_at_ms, 1_500.0)

        # Renew before expiry extends deadline cleanly while preserving fence_token.
        renewed = mgr.renew(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease.fence_token,
            now_ms=1_400.0,
        )
        self.assertEqual(renewed.fence_token, lease.fence_token)
        self.assertEqual(renewed.granted_at_ms, 1_000.0)
        self.assertEqual(renewed.last_heartbeat_ms, 1_400.0)
        self.assertEqual(renewed.expires_at_ms, 1_900.0)
        self.assertEqual(renewed.status, LeaseStatus.ACTIVE)

        # Command past original expiry (1500.0) is now authorized under renewed lease.
        dec = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=renewed.fence_token,
            now_ms=1_850.0,
        )
        self.assertTrue(dec.allowed)
        self.assertEqual(dec.reason, "authorized")

        # Non-monotonic heartbeat (clock regression) is rejected.
        with self.assertRaises(ValueError):
            mgr.renew(
                asset_id="arm-01",
                holder_id="ctrl-a",
                fence_token=renewed.fence_token,
                now_ms=1_800.0,
            )

        # Wrong holder cannot renew another holder's lease.
        with self.assertRaises(PermissionError):
            mgr.renew(
                asset_id="arm-01",
                holder_id="ctrl-b",
                fence_token=renewed.fence_token,
                now_ms=1_860.0,
            )

    def test_missed_heartbeat_auto_expires_fail_closed(self) -> None:
        mgr = CommandLeaseManager(default_ttl_ms=250.0)

        lease = mgr.acquire(asset_id="arm-01", holder_id="ctrl-a", now_ms=100.0)
        self.assertEqual(lease.expires_at_ms, 350.0)

        # Exact boundary now_ms == expires_at_ms is still active.
        self.assertFalse(lease.is_expired(350.0))
        self.assertTrue(lease.is_active(350.0))
        at_boundary = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease.fence_token,
            now_ms=350.0,
        )
        self.assertTrue(at_boundary.allowed)

        # Strictly past expires_at_ms trips dead-man switch fail-closed.
        self.assertTrue(lease.is_expired(350.001))
        self.assertFalse(lease.is_active(350.001))
        after_expiry = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease.fence_token,
            now_ms=350.001,
        )
        self.assertFalse(after_expiry.allowed)
        self.assertEqual(after_expiry.reason, "lease_expired")
        self.assertEqual(after_expiry.lease_status, LeaseStatus.EXPIRED)

        # Renewing an expired lease is rejected.
        with self.assertRaises(PermissionError):
            mgr.renew(
                asset_id="arm-01",
                holder_id="ctrl-a",
                fence_token=lease.fence_token,
                now_ms=360.0,
            )

        # Rewinding clock cannot resurrect an expired lease.
        rewound = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease.fence_token,
            now_ms=200.0,
        )
        self.assertFalse(rewound.allowed)
        self.assertEqual(rewound.reason, "clock_regression")

        # sweep_expired transitions active expired leases cleanly.
        lease2 = mgr.acquire(asset_id="amr-02", holder_id="ctrl-b", now_ms=400.0, ttl_ms=100.0)
        self.assertEqual(lease2.expires_at_ms, 500.0)
        expired_batch = mgr.sweep_expired(now_ms=501.0)
        self.assertEqual(len(expired_batch), 1)
        self.assertEqual(expired_batch[0].asset_id, "amr-02")
        self.assertEqual(expired_batch[0].status, LeaseStatus.EXPIRED)

    def test_non_finite_clock_and_stale_fencing_token_rejected(self) -> None:
        mgr = CommandLeaseManager(default_ttl_ms=500.0)

        # Non-finite clocks rejected on acquire.
        for bad_clock in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                mgr.acquire(asset_id="arm-01", holder_id="ctrl-a", now_ms=bad_clock)

        lease1 = mgr.acquire(asset_id="arm-01", holder_id="ctrl-a", now_ms=100.0)

        # Non-finite clocks fail closed on Lease helpers, authorize_command, and renew.
        for bad_clock in (math.nan, math.inf, -math.inf):
            self.assertTrue(lease1.is_expired(bad_clock))
            self.assertFalse(lease1.is_active(bad_clock))

            dec = mgr.authorize_command(
                asset_id="arm-01",
                holder_id="ctrl-a",
                fence_token=lease1.fence_token,
                now_ms=bad_clock,
            )
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.reason, "non_finite_clock")
            self.assertEqual(dec.checked_at_ms, -1.0)

            with self.assertRaises(ValueError):
                mgr.renew(
                    asset_id="arm-01",
                    holder_id="ctrl-a",
                    fence_token=lease1.fence_token,
                    now_ms=bad_clock,
                )

        # Expire lease1 and grant lease2 to ctrl-b with fence_token=2.
        lease2 = mgr.acquire(asset_id="arm-01", holder_id="ctrl-b", now_ms=700.0)
        self.assertEqual(lease2.fence_token, 2)

        # Stale fencing token (token=1) from old holder is rejected on authorize & renew.
        stale_dec = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease1.fence_token,
            now_ms=750.0,
        )
        self.assertFalse(stale_dec.allowed)
        self.assertEqual(stale_dec.reason, "stale_fence_token")

        # Even current holder passing a stale fencing token is rejected.
        stale_same_holder = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-b",
            fence_token=lease1.fence_token,
            now_ms=750.0,
        )
        self.assertFalse(stale_same_holder.allowed)
        self.assertEqual(stale_same_holder.reason, "stale_fence_token")

        with self.assertRaises(PermissionError):
            mgr.renew(
                asset_id="arm-01",
                holder_id="ctrl-a",
                fence_token=lease1.fence_token,
                now_ms=750.0,
            )

        # Invalid/unknown fencing tokens are also rejected fail-closed.
        invalid_dec = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-b",
            fence_token=0,
            now_ms=750.0,
        )
        self.assertFalse(invalid_dec.allowed)
        self.assertEqual(invalid_dec.reason, "invalid_fence_token")

        future_dec = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-b",
            fence_token=99,
            now_ms=750.0,
        )
        self.assertFalse(future_dec.allowed)
        self.assertEqual(future_dec.reason, "unknown_fence_token")

    def test_revocation_immediately_blocks_further_commands(self) -> None:
        mgr = CommandLeaseManager(default_ttl_ms=1_000.0)

        lease1 = mgr.acquire(asset_id="arm-01", holder_id="ctrl-a", now_ms=100.0)
        pre_revoke = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease1.fence_token,
            now_ms=150.0,
        )
        self.assertTrue(pre_revoke.allowed)

        revoked = mgr.revoke(
            asset_id="arm-01",
            now_ms=200.0,
            reason="operator_estop",
        )
        self.assertIsNotNone(revoked)
        assert revoked is not None
        self.assertEqual(revoked.status, LeaseStatus.REVOKED)
        self.assertEqual(revoked.revoked_at_ms, 200.0)
        self.assertEqual(revoked.revocation_reason, "operator_estop")
        self.assertFalse(revoked.is_active(200.0))

        # Commands at the exact revocation instant and afterwards are immediately blocked.
        post_revoke = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease1.fence_token,
            now_ms=200.0,
        )
        self.assertFalse(post_revoke.allowed)
        self.assertEqual(post_revoke.reason, "lease_revoked")
        self.assertEqual(post_revoke.lease_status, LeaseStatus.REVOKED)

        # Renewal after revocation is rejected.
        with self.assertRaises(PermissionError):
            mgr.renew(
                asset_id="arm-01",
                holder_id="ctrl-a",
                fence_token=lease1.fence_token,
                now_ms=210.0,
            )

        # A replacement holder can acquire with incremented fence_token while old token stays rejected.
        lease2 = mgr.acquire(asset_id="arm-01", holder_id="ctrl-safe", now_ms=250.0)
        self.assertEqual(lease2.fence_token, 2)
        self.assertTrue(
            mgr.authorize_command(
                asset_id="arm-01",
                holder_id="ctrl-safe",
                fence_token=lease2.fence_token,
                now_ms=260.0,
            ).allowed
        )
        stale_old = mgr.authorize_command(
            asset_id="arm-01",
            holder_id="ctrl-a",
            fence_token=lease1.fence_token,
            now_ms=260.0,
        )
        self.assertFalse(stale_old.allowed)
        self.assertEqual(stale_old.reason, "stale_fence_token")


if __name__ == "__main__":
    unittest.main()
