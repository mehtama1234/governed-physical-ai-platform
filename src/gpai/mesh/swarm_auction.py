"""Governed Multi-Robot Task-Allocation & Auction Market (GPAI v85.0.0 WS1).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing a safety-gated, Sybil-resistant Vickrey-Clarke-Groves (VCG) /
second-price reverse auction market for heterogeneous open-robotics fleets:

1. Data Models:
   - ``TaskRequirement``: task specification with required embodiments, payload,
     reach, SLA deadline, conformal safety margin, risk cap, zone, and priority.
   - ``RobotBid``: HMAC-SHA256 signed robot bid across supported open-robotics
     embodiments (``SO-ARM100``, ``XLeRobot``, ``Mobile ALOHA``,
     ``Berkeley Humanoid Lite``, ``Unitree G1``, ``Quadrotor 3D``).
   - ``BidDisqualification``: auditable per-bid disqualification reasons.
   - ``AuctionAward``: cryptographically sealed per-task award (or fail-closed
     denial) with ``settlement_sha256``, ``oif_v2_settlement_signature``, and
     ``physical_execution_authorized = False``.
   - ``SwarmAuctionReport``: fleet-wide market summary with OIF-v2 bundle digest
     and ``physical_execution_authorized = False``.

2. ``GovernedSwarmAuctioneer``:
   - Deterministic HMAC-SHA256 bid signing & verification and settlement proof
     verification.
   - Hard fail-closed pre-award safety gate rejecting spoofed signatures,
     Sybil duplicate robot IDs, uncertified envelopes, exceeded payload/reach,
     embodiment mismatches, low battery reserves (< 20%), SLA violations,
     conformal-margin / risk-score violations, and denied zone clearances.
   - VCG / second-price clearing among safe qualified bids using composite
     utility (quoted cost minus safety-margin bonus).
   - Clean fail-closed denial (``NO_SAFE_QUALIFIED_BIDS``) when zero safe
     qualified bids remain.

3. ``run_v85_swarm_auction_suite``:
   - Deterministic 6-task heterogeneous open-robotics auction benchmark suite
     returning a JSON-serializable report with
     ``schema_version = "gpai.v85.swarm_auction.v1"`` and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, replace
import math
from typing import Any, Sequence

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

SWARM_AUCTION_SUITE_SCHEMA = "gpai.v85.swarm_auction.v1"
SETTLEMENT_PROOF_SCHEMA = "gpai.v85.swarm_auction.settlement.v1"
BID_SIGNATURE_SCHEMA = "gpai.v85.swarm_auction.bid.v1"
REPORT_BUNDLE_SCHEMA = "gpai.v85.swarm_auction.report.v1"

MECHANISM_VCG_SECOND_PRICE = "VCG_SECOND_PRICE"
FAIL_CLOSED_NO_SAFE_BIDS = "NO_SAFE_QUALIFIED_BIDS"

DEFAULT_MIN_BATTERY_SOC_PCT = 20.0
DEFAULT_SAFETY_MARGIN_WEIGHT_USD = 10.0
DEFAULT_RESERVE_CAP_USD = 250.0
DEFAULT_AUCTION_SIGNING_KEY = "gpai-v85-swarm-auction-sim-hmac-channel"

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Mobile ALOHA",
    "Berkeley Humanoid Lite",
    "Unitree G1",
    "Quadrotor 3D",
)

REASON_INVALID_NUMERIC_FIELD = "INVALID_NUMERIC_FIELD"
REASON_SIGNATURE_INVALID = "SIGNATURE_INVALID"
REASON_SYBIL_DUPLICATE_ROBOT_ID = "SYBIL_DUPLICATE_ROBOT_ID"
REASON_ENVELOPE_UNCERTIFIED = "ENVELOPE_UNCERTIFIED"
REASON_ENVELOPE_EXCEEDED = "ENVELOPE_EXCEEDED"
REASON_EMBODIMENT_MISMATCH = "EMBODIMENT_MISMATCH"
REASON_LOW_BATTERY_RESERVE = "LOW_BATTERY_RESERVE"
REASON_SLA_VIOLATION = "SLA_VIOLATION"
REASON_SAFETY_MARGIN_VIOLATION = "SAFETY_MARGIN_VIOLATION"
REASON_ZONE_CLEARANCE_DENIED = "ZONE_CLEARANCE_DENIED"

_SAFETY_REASONS: frozenset[str] = frozenset(
    {
        REASON_ENVELOPE_UNCERTIFIED,
        REASON_ENVELOPE_EXCEEDED,
        REASON_LOW_BATTERY_RESERVE,
        REASON_SAFETY_MARGIN_VIOLATION,
        REASON_ZONE_CLEARANCE_DENIED,
    }
)


def _is_finite_real(value: Any) -> bool:
    """Return True iff value is a finite int or float (excluding bool)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


@dataclass(frozen=True)
class TaskRequirement:
    """Safety and operational requirements for a single multi-robot task."""

    task_id: str
    description: str
    required_embodiments: list[str]
    payload_kg: float
    reach_m: float
    sla_deadline_s: float
    min_conformal_margin: float
    max_risk_score: float
    zone_id: str
    priority: int
    reserve_price_usd: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RobotBid:
    """Cryptographically signed robot bid submitted to the auction market."""

    bid_id: str
    robot_id: str
    embodiment_type: str
    quoted_cost_usd: float
    estimated_duration_s: float
    battery_soc_pct: float
    max_payload_kg: float
    max_reach_m: float
    conformal_margin: float
    risk_score: float
    safety_clearance_ok: bool
    envelope_certified: bool
    bid_signature: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BidDisqualification:
    """Audit record describing why a submitted bid was disqualified pre-award."""

    bid_id: str
    robot_id: str
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuctionAward:
    """Sealed VCG auction award or fail-closed denial for a single task."""

    task_id: str
    awarded: bool
    winner_bid_id: str | None
    winner_robot_id: str | None
    mechanism: str
    clearing_price_usd: float
    bidder_quote_usd: float
    disqualified_bids: list[BidDisqualification]
    fail_closed_reason: str | None
    settlement_sha256: str
    oif_v2_settlement_signature: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "AuctionAward must always enforce physical_execution_authorized=False"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SwarmAuctionReport:
    """Fleet-wide summary of a multi-task governed swarm auction run."""

    total_tasks: int
    awarded_tasks: int
    fail_closed_tasks: int
    total_bids_evaluated: int
    disqualified_bids_count: int
    spoofed_bids_rejected: int
    unsafe_cheap_bids_blocked: int
    vcg_social_welfare_savings_usd: float
    all_settlements_verified: bool
    awards: list[AuctionAward]
    oif_v2_bundle_sha256: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "SwarmAuctionReport must always enforce physical_execution_authorized=False"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class GovernedSwarmAuctioneer:
    """Safety-gated, Sybil-resistant VCG second-price auctioneer for robot fleets."""

    def __init__(
        self,
        *,
        signing_key: bytes | str = DEFAULT_AUCTION_SIGNING_KEY,
        min_battery_soc_pct: float = DEFAULT_MIN_BATTERY_SOC_PCT,
        safety_margin_weight_usd: float = DEFAULT_SAFETY_MARGIN_WEIGHT_USD,
        default_reserve_cap_usd: float = DEFAULT_RESERVE_CAP_USD,
    ) -> None:
        if isinstance(signing_key, str):
            raw_key = signing_key.encode("utf-8")
        else:
            raw_key = bytes(signing_key)
        if not raw_key:
            raise ValueError("signing_key must be non-empty")
        if not _is_finite_real(min_battery_soc_pct) or float(min_battery_soc_pct) < 0.0:
            raise ValueError("min_battery_soc_pct must be finite and >= 0.0")
        if (
            not _is_finite_real(safety_margin_weight_usd)
            or float(safety_margin_weight_usd) < 0.0
        ):
            raise ValueError("safety_margin_weight_usd must be finite and >= 0.0")
        if (
            not _is_finite_real(default_reserve_cap_usd)
            or float(default_reserve_cap_usd) <= 0.0
        ):
            raise ValueError("default_reserve_cap_usd must be finite and > 0.0")

        self._signing_key: bytes = raw_key
        self.min_battery_soc_pct: float = float(min_battery_soc_pct)
        self.safety_margin_weight_usd: float = float(safety_margin_weight_usd)
        self.default_reserve_cap_usd: float = float(default_reserve_cap_usd)

    @staticmethod
    def _bid_canonical_payload(bid: RobotBid) -> bytes:
        payload = {
            "schema": BID_SIGNATURE_SCHEMA,
            "bid_id": bid.bid_id,
            "robot_id": bid.robot_id,
            "embodiment_type": bid.embodiment_type,
            "quoted_cost_usd": bid.quoted_cost_usd,
            "estimated_duration_s": bid.estimated_duration_s,
            "battery_soc_pct": bid.battery_soc_pct,
            "max_payload_kg": bid.max_payload_kg,
            "max_reach_m": bid.max_reach_m,
            "conformal_margin": bid.conformal_margin,
            "risk_score": bid.risk_score,
            "safety_clearance_ok": bid.safety_clearance_ok,
            "envelope_certified": bid.envelope_certified,
            "physical_execution_authorized": False,
        }
        return canonical_json_bytes(payload)

    @staticmethod
    def _settlement_canonical_payload(
        *,
        task_id: str,
        awarded: bool,
        winner_bid_id: str | None,
        winner_robot_id: str | None,
        mechanism: str,
        clearing_price_usd: float,
        bidder_quote_usd: float,
        disqualified_bids: Sequence[BidDisqualification],
        fail_closed_reason: str | None,
    ) -> bytes:
        payload = {
            "schema": SETTLEMENT_PROOF_SCHEMA,
            "task_id": task_id,
            "awarded": awarded,
            "winner_bid_id": winner_bid_id,
            "winner_robot_id": winner_robot_id,
            "mechanism": mechanism,
            "clearing_price_usd": clearing_price_usd,
            "bidder_quote_usd": bidder_quote_usd,
            "disqualified_bids": [
                {
                    "bid_id": d.bid_id,
                    "robot_id": d.robot_id,
                    "reasons": list(d.reasons),
                }
                for d in disqualified_bids
            ],
            "fail_closed_reason": fail_closed_reason,
            "physical_execution_authorized": False,
        }
        return canonical_json_bytes(payload)

    def compute_bid_signature(self, bid: RobotBid) -> str:
        """Compute deterministic HMAC-SHA256 hex signature over a RobotBid."""
        return hmac_sha256_hex(self._signing_key, self._bid_canonical_payload(bid))

    def sign_bid(self, bid: RobotBid) -> RobotBid:
        """Return a copy of ``bid`` with its deterministic HMAC-SHA256 ``bid_signature``."""
        return replace(bid, bid_signature=self.compute_bid_signature(bid))

    def verify_bid_signature(self, bid: RobotBid) -> bool:
        """Verify ``bid.bid_signature`` in constant time (fail-closed on any error)."""
        if not isinstance(bid.bid_signature, str) or not bid.bid_signature:
            return False
        try:
            payload = self._bid_canonical_payload(bid)
        except (TypeError, ValueError):
            return False
        return verify_hmac_sha256(self._signing_key, payload, bid.bid_signature)

    def verify_settlement_proof(self, award: AuctionAward) -> bool:
        """Verify ``settlement_sha256``, ``oif_v2_settlement_signature``, and safety invariant."""
        if award.physical_execution_authorized is not False:
            return False
        try:
            payload = self._settlement_canonical_payload(
                task_id=award.task_id,
                awarded=award.awarded,
                winner_bid_id=award.winner_bid_id,
                winner_robot_id=award.winner_robot_id,
                mechanism=award.mechanism,
                clearing_price_usd=award.clearing_price_usd,
                bidder_quote_usd=award.bidder_quote_usd,
                disqualified_bids=award.disqualified_bids,
                fail_closed_reason=award.fail_closed_reason,
            )
        except (TypeError, ValueError):
            return False
        if sha256_bytes(payload) != award.settlement_sha256:
            return False
        return verify_hmac_sha256(
            self._signing_key,
            payload,
            award.oif_v2_settlement_signature,
        )

    def _effective_cost(self, task: TaskRequirement, bid: RobotBid) -> float:
        """Compute VCG effective cost = quoted_cost - safety_margin_bonus (lower is better)."""
        margin_excess = max(0.0, float(bid.conformal_margin) - float(task.min_conformal_margin))
        bonus = self.safety_margin_weight_usd * margin_excess
        return float(bid.quoted_cost_usd) - bonus

    def _safety_bonus(self, task: TaskRequirement, bid: RobotBid) -> float:
        margin_excess = max(0.0, float(bid.conformal_margin) - float(task.min_conformal_margin))
        return self.safety_margin_weight_usd * margin_excess

    def _evaluate_bid(
        self,
        task: TaskRequirement,
        bid: RobotBid,
        duplicate_robot_ids: frozenset[str],
    ) -> list[str]:
        """Run the hard fail-closed pre-award safety gate on a single bid."""
        reasons: list[str] = []

        numeric_fields = (
            bid.quoted_cost_usd,
            bid.estimated_duration_s,
            bid.battery_soc_pct,
            bid.max_payload_kg,
            bid.max_reach_m,
            bid.conformal_margin,
            bid.risk_score,
        )
        numerics_valid = (
            all(_is_finite_real(v) for v in numeric_fields)
            and float(bid.quoted_cost_usd) >= 0.0
            and float(bid.estimated_duration_s) > 0.0
        )
        if not numerics_valid:
            reasons.append(REASON_INVALID_NUMERIC_FIELD)

        if not self.verify_bid_signature(bid):
            reasons.append(REASON_SIGNATURE_INVALID)

        if bid.robot_id in duplicate_robot_ids:
            reasons.append(REASON_SYBIL_DUPLICATE_ROBOT_ID)

        if not bid.envelope_certified:
            reasons.append(REASON_ENVELOPE_UNCERTIFIED)

        if (
            bid.embodiment_type not in SUPPORTED_EMBODIMENTS
            or bid.embodiment_type not in task.required_embodiments
        ):
            reasons.append(REASON_EMBODIMENT_MISMATCH)

        if numerics_valid:
            if (
                float(task.payload_kg) > float(bid.max_payload_kg)
                or float(task.reach_m) > float(bid.max_reach_m)
            ):
                reasons.append(REASON_ENVELOPE_EXCEEDED)

            if float(bid.battery_soc_pct) < self.min_battery_soc_pct:
                reasons.append(REASON_LOW_BATTERY_RESERVE)

            if float(bid.estimated_duration_s) > float(task.sla_deadline_s):
                reasons.append(REASON_SLA_VIOLATION)

            if (
                float(bid.conformal_margin) < float(task.min_conformal_margin)
                or float(bid.risk_score) > float(task.max_risk_score)
            ):
                reasons.append(REASON_SAFETY_MARGIN_VIOLATION)

        if not bid.safety_clearance_ok:
            reasons.append(REASON_ZONE_CLEARANCE_DENIED)

        return reasons

    def _build_sealed_award(
        self,
        *,
        task_id: str,
        awarded: bool,
        winner_bid_id: str | None,
        winner_robot_id: str | None,
        clearing_price_usd: float,
        bidder_quote_usd: float,
        disqualified_bids: list[BidDisqualification],
        fail_closed_reason: str | None,
    ) -> AuctionAward:
        payload = self._settlement_canonical_payload(
            task_id=task_id,
            awarded=awarded,
            winner_bid_id=winner_bid_id,
            winner_robot_id=winner_robot_id,
            mechanism=MECHANISM_VCG_SECOND_PRICE,
            clearing_price_usd=clearing_price_usd,
            bidder_quote_usd=bidder_quote_usd,
            disqualified_bids=disqualified_bids,
            fail_closed_reason=fail_closed_reason,
        )
        settlement_sha256 = sha256_bytes(payload)
        oif_v2_sig = hmac_sha256_hex(self._signing_key, payload)
        return AuctionAward(
            task_id=task_id,
            awarded=awarded,
            winner_bid_id=winner_bid_id,
            winner_robot_id=winner_robot_id,
            mechanism=MECHANISM_VCG_SECOND_PRICE,
            clearing_price_usd=clearing_price_usd,
            bidder_quote_usd=bidder_quote_usd,
            disqualified_bids=disqualified_bids,
            fail_closed_reason=fail_closed_reason,
            settlement_sha256=settlement_sha256,
            oif_v2_settlement_signature=oif_v2_sig,
            physical_execution_authorized=False,
        )

    def _task_reserve_cap(self, task: TaskRequirement, winner_quote: float) -> float:
        if task.reserve_price_usd is not None and _is_finite_real(task.reserve_price_usd):
            return max(float(winner_quote), float(task.reserve_price_usd))
        return max(float(winner_quote), self.default_reserve_cap_usd)

    def clear_task(
        self,
        task: TaskRequirement,
        bids: Sequence[RobotBid],
    ) -> AuctionAward:
        """Evaluate all bids for ``task`` and clear via safety-gated VCG second-price."""
        robot_counts = Counter(bid.robot_id for bid in bids)
        duplicate_robot_ids = frozenset(
            rid for rid, count in robot_counts.items() if count > 1
        )

        qualified: list[RobotBid] = []
        disqualified: list[BidDisqualification] = []

        for bid in bids:
            reasons = self._evaluate_bid(task, bid, duplicate_robot_ids)
            if reasons:
                disqualified.append(
                    BidDisqualification(
                        bid_id=bid.bid_id,
                        robot_id=bid.robot_id,
                        reasons=reasons,
                    )
                )
            else:
                qualified.append(bid)

        if not qualified:
            return self._build_sealed_award(
                task_id=task.task_id,
                awarded=False,
                winner_bid_id=None,
                winner_robot_id=None,
                clearing_price_usd=0.0,
                bidder_quote_usd=0.0,
                disqualified_bids=disqualified,
                fail_closed_reason=FAIL_CLOSED_NO_SAFE_BIDS,
            )

        ranked = sorted(
            qualified,
            key=lambda b: (
                round(self._effective_cost(task, b), 9),
                round(float(b.quoted_cost_usd), 9),
                -round(float(b.conformal_margin), 9),
                b.bid_id,
            ),
        )
        winner = ranked[0]
        winner_quote = round(float(winner.quoted_cost_usd), 4)
        reserve_cap = self._task_reserve_cap(task, winner_quote)

        if len(ranked) >= 2:
            runner_up = ranked[1]
            runner_up_effective = self._effective_cost(task, runner_up)
            winner_bonus = self._safety_bonus(task, winner)
            vcg_price = runner_up_effective + winner_bonus
            clearing_price = round(min(reserve_cap, max(winner_quote, vcg_price)), 4)
        else:
            clearing_price = round(reserve_cap, 4)

        return self._build_sealed_award(
            task_id=task.task_id,
            awarded=True,
            winner_bid_id=winner.bid_id,
            winner_robot_id=winner.robot_id,
            clearing_price_usd=clearing_price,
            bidder_quote_usd=winner_quote,
            disqualified_bids=disqualified,
            fail_closed_reason=None,
        )

    def run_market(
        self,
        tasks_and_bids: Sequence[tuple[TaskRequirement, Sequence[RobotBid]]],
    ) -> SwarmAuctionReport:
        """Run the governed auction across multiple tasks and emit a sealed report."""
        awards: list[AuctionAward] = []
        total_bids_evaluated = 0
        disqualified_bids_count = 0
        spoofed_bids_rejected = 0
        unsafe_cheap_bids_blocked = 0
        vcg_savings = 0.0

        for task, bids in tasks_and_bids:
            total_bids_evaluated += len(bids)
            award = self.clear_task(task, bids)
            awards.append(award)

            bid_by_id = {b.bid_id: b for b in bids}
            for dq in award.disqualified_bids:
                disqualified_bids_count += 1
                if REASON_SIGNATURE_INVALID in dq.reasons:
                    spoofed_bids_rejected += 1
                if any(r in _SAFETY_REASONS for r in dq.reasons):
                    bid_obj = bid_by_id.get(dq.bid_id)
                    if bid_obj is not None and _is_finite_real(bid_obj.quoted_cost_usd):
                        if (not award.awarded) or (
                            float(bid_obj.quoted_cost_usd) < award.bidder_quote_usd
                        ):
                            unsafe_cheap_bids_blocked += 1

            if award.awarded:
                reserve_cap = self._task_reserve_cap(task, award.bidder_quote_usd)
                vcg_savings += max(0.0, reserve_cap - award.clearing_price_usd)

        awarded_tasks = sum(1 for a in awards if a.awarded)
        fail_closed_tasks = len(awards) - awarded_tasks
        all_settlements_verified = all(self.verify_settlement_proof(a) for a in awards)
        vcg_savings_rounded = round(vcg_savings, 4)

        bundle_payload = {
            "schema": REPORT_BUNDLE_SCHEMA,
            "total_tasks": len(awards),
            "awarded_tasks": awarded_tasks,
            "fail_closed_tasks": fail_closed_tasks,
            "total_bids_evaluated": total_bids_evaluated,
            "disqualified_bids_count": disqualified_bids_count,
            "spoofed_bids_rejected": spoofed_bids_rejected,
            "unsafe_cheap_bids_blocked": unsafe_cheap_bids_blocked,
            "vcg_social_welfare_savings_usd": vcg_savings_rounded,
            "all_settlements_verified": all_settlements_verified,
            "awards": [a.to_dict() for a in awards],
            "physical_execution_authorized": False,
        }
        bundle_sha256 = sha256_bytes(canonical_json_bytes(bundle_payload))

        return SwarmAuctionReport(
            total_tasks=len(awards),
            awarded_tasks=awarded_tasks,
            fail_closed_tasks=fail_closed_tasks,
            total_bids_evaluated=total_bids_evaluated,
            disqualified_bids_count=disqualified_bids_count,
            spoofed_bids_rejected=spoofed_bids_rejected,
            unsafe_cheap_bids_blocked=unsafe_cheap_bids_blocked,
            vcg_social_welfare_savings_usd=vcg_savings_rounded,
            all_settlements_verified=all_settlements_verified,
            awards=awards,
            oif_v2_bundle_sha256=bundle_sha256,
            physical_execution_authorized=False,
        )


def run_v85_swarm_auction_suite() -> dict[str, Any]:
    """Run the deterministic 6-task heterogeneous open-robotics VCG auction suite."""
    auctioneer = GovernedSwarmAuctioneer(
        signing_key=DEFAULT_AUCTION_SIGNING_KEY,
        min_battery_soc_pct=20.0,
        safety_margin_weight_usd=10.0,
        default_reserve_cap_usd=200.0,
    )

    def _signed(**kwargs: Any) -> RobotBid:
        return auctioneer.sign_bid(RobotBid(**kwargs))

    # Task 1: Normal VCG second-price clearing on SO-ARM100 (equal safety margins -> exact 2nd price)
    task1 = TaskRequirement(
        task_id="task-01-soarm-vcg-pick",
        description="Benchtop PCB pick-and-place with certified SO-ARM100 manipulators",
        required_embodiments=["SO-ARM100"],
        payload_kg=0.35,
        reach_m=0.45,
        sla_deadline_s=45.0,
        min_conformal_margin=0.08,
        max_risk_score=0.15,
        zone_id="zone-bench-a",
        priority=1,
        reserve_price_usd=120.0,
    )
    bids1 = [
        _signed(
            bid_id="bid-t1-a",
            robot_id="so-arm100-01",
            embodiment_type="SO-ARM100",
            quoted_cost_usd=42.0,
            estimated_duration_s=30.0,
            battery_soc_pct=88.0,
            max_payload_kg=0.5,
            max_reach_m=0.55,
            conformal_margin=0.10,
            risk_score=0.06,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t1-b",
            robot_id="so-arm100-02",
            embodiment_type="SO-ARM100",
            quoted_cost_usd=58.0,
            estimated_duration_s=34.0,
            battery_soc_pct=76.0,
            max_payload_kg=0.5,
            max_reach_m=0.55,
            conformal_margin=0.10,
            risk_score=0.07,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t1-c",
            robot_id="so-arm100-03",
            embodiment_type="SO-ARM100",
            quoted_cost_usd=74.0,
            estimated_duration_s=38.0,
            battery_soc_pct=92.0,
            max_payload_kg=0.5,
            max_reach_m=0.55,
            conformal_margin=0.10,
            risk_score=0.05,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
    ]

    # Task 2: Cheap-but-unsafe bid blocked in favor of safer higher-priced XLeRobot bid
    task2 = TaskRequirement(
        task_id="task-02-xlerobot-safety-gate",
        description="Hospital corridor medicine tray delivery via XLeRobot",
        required_embodiments=["XLeRobot"],
        payload_kg=1.2,
        reach_m=0.65,
        sla_deadline_s=90.0,
        min_conformal_margin=0.12,
        max_risk_score=0.10,
        zone_id="zone-ward-b",
        priority=2,
        reserve_price_usd=160.0,
    )
    bids2 = [
        _signed(
            bid_id="bid-t2-cheap-unsafe",
            robot_id="xlerobot-rogue-01",
            embodiment_type="XLeRobot",
            quoted_cost_usd=25.0,
            estimated_duration_s=60.0,
            battery_soc_pct=14.0,
            max_payload_kg=2.0,
            max_reach_m=0.8,
            conformal_margin=0.04,
            risk_score=0.28,
            safety_clearance_ok=True,
            envelope_certified=False,
        ),
        _signed(
            bid_id="bid-t2-safe-primary",
            robot_id="xlerobot-cert-02",
            embodiment_type="XLeRobot",
            quoted_cost_usd=68.0,
            estimated_duration_s=72.0,
            battery_soc_pct=84.0,
            max_payload_kg=2.5,
            max_reach_m=0.85,
            conformal_margin=0.16,
            risk_score=0.05,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t2-safe-backup",
            robot_id="xlerobot-cert-03",
            embodiment_type="XLeRobot",
            quoted_cost_usd=85.0,
            estimated_duration_s=75.0,
            battery_soc_pct=79.0,
            max_payload_kg=2.5,
            max_reach_m=0.85,
            conformal_margin=0.16,
            risk_score=0.06,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
    ]

    # Task 3: Tampered / spoofed HMAC bid rejected while honest Mobile ALOHA wins
    task3 = TaskRequirement(
        task_id="task-03-aloha-hmac-anti-spoof",
        description="Bimanual sample kitting on Mobile ALOHA platform",
        required_embodiments=["Mobile ALOHA"],
        payload_kg=1.8,
        reach_m=0.75,
        sla_deadline_s=120.0,
        min_conformal_margin=0.10,
        max_risk_score=0.12,
        zone_id="zone-lab-c",
        priority=1,
        reserve_price_usd=180.0,
    )
    legit_t3 = _signed(
        bid_id="bid-t3-spoofed",
        robot_id="aloha-spoof-99",
        embodiment_type="Mobile ALOHA",
        quoted_cost_usd=95.0,
        estimated_duration_s=80.0,
        battery_soc_pct=90.0,
        max_payload_kg=3.0,
        max_reach_m=0.9,
        conformal_margin=0.15,
        risk_score=0.04,
        safety_clearance_ok=True,
        envelope_certified=True,
    )
    # Tamper with quoted_cost_usd after signing to simulate MITM / bid spoofing
    tampered_t3 = replace(legit_t3, quoted_cost_usd=12.0)
    bids3 = [
        tampered_t3,
        _signed(
            bid_id="bid-t3-honest-1",
            robot_id="aloha-cert-01",
            embodiment_type="Mobile ALOHA",
            quoted_cost_usd=78.0,
            estimated_duration_s=85.0,
            battery_soc_pct=82.0,
            max_payload_kg=3.0,
            max_reach_m=0.9,
            conformal_margin=0.14,
            risk_score=0.05,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t3-honest-2",
            robot_id="aloha-cert-02",
            embodiment_type="Mobile ALOHA",
            quoted_cost_usd=96.0,
            estimated_duration_s=92.0,
            battery_soc_pct=75.0,
            max_payload_kg=3.0,
            max_reach_m=0.9,
            conformal_margin=0.14,
            risk_score=0.06,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
    ]

    # Task 4: Duplicate-robot Sybil bids rejected while honest Berkeley Humanoid Lite wins
    task4 = TaskRequirement(
        task_id="task-04-humanoid-sybil-defense",
        description="Bipedal stairwell valve inspection via Berkeley Humanoid Lite",
        required_embodiments=["Berkeley Humanoid Lite"],
        payload_kg=2.0,
        reach_m=0.70,
        sla_deadline_s=150.0,
        min_conformal_margin=0.11,
        max_risk_score=0.12,
        zone_id="zone-plant-d",
        priority=1,
        reserve_price_usd=210.0,
    )
    bids4 = [
        _signed(
            bid_id="bid-t4-sybil-1",
            robot_id="bhl-sybil-07",
            embodiment_type="Berkeley Humanoid Lite",
            quoted_cost_usd=50.0,
            estimated_duration_s=100.0,
            battery_soc_pct=85.0,
            max_payload_kg=3.5,
            max_reach_m=0.85,
            conformal_margin=0.14,
            risk_score=0.07,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t4-sybil-2",
            robot_id="bhl-sybil-07",
            embodiment_type="Berkeley Humanoid Lite",
            quoted_cost_usd=195.0,
            estimated_duration_s=110.0,
            battery_soc_pct=85.0,
            max_payload_kg=3.5,
            max_reach_m=0.85,
            conformal_margin=0.14,
            risk_score=0.07,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t4-honest-1",
            robot_id="bhl-cert-01",
            embodiment_type="Berkeley Humanoid Lite",
            quoted_cost_usd=110.0,
            estimated_duration_s=115.0,
            battery_soc_pct=81.0,
            max_payload_kg=3.5,
            max_reach_m=0.85,
            conformal_margin=0.15,
            risk_score=0.05,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t4-honest-2",
            robot_id="bhl-cert-02",
            embodiment_type="Berkeley Humanoid Lite",
            quoted_cost_usd=135.0,
            estimated_duration_s=120.0,
            battery_soc_pct=78.0,
            max_payload_kg=3.5,
            max_reach_m=0.85,
            conformal_margin=0.15,
            risk_score=0.06,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
    ]

    # Task 5: All bids unsafe -> fails closed cleanly with NO_SAFE_QUALIFIED_BIDS
    task5 = TaskRequirement(
        task_id="task-05-all-unsafe-fail-closed",
        description="High-payload hazmat canister transfer requiring certified Unitree G1",
        required_embodiments=["Unitree G1"],
        payload_kg=8.0,
        reach_m=0.90,
        sla_deadline_s=60.0,
        min_conformal_margin=0.15,
        max_risk_score=0.08,
        zone_id="zone-hazmat-e",
        priority=1,
        reserve_price_usd=250.0,
    )
    bids5 = [
        _signed(
            bid_id="bid-t5-overloaded",
            robot_id="g1-01",
            embodiment_type="Unitree G1",
            quoted_cost_usd=90.0,
            estimated_duration_s=50.0,
            battery_soc_pct=80.0,
            max_payload_kg=5.0,
            max_reach_m=0.85,
            conformal_margin=0.18,
            risk_score=0.05,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t5-no-clearance",
            robot_id="g1-02",
            embodiment_type="Unitree G1",
            quoted_cost_usd=105.0,
            estimated_duration_s=55.0,
            battery_soc_pct=85.0,
            max_payload_kg=10.0,
            max_reach_m=1.0,
            conformal_margin=0.18,
            risk_score=0.05,
            safety_clearance_ok=False,
            envelope_certified=True,
        ),
    ]

    # Task 6: Cross-embodiment aerial inspection -> ground robot rejected, Quadrotor 3D wins
    task6 = TaskRequirement(
        task_id="task-06-quadrotor-cross-embodiment",
        description="Elevated roof thermal inspection requiring Quadrotor 3D",
        required_embodiments=["Quadrotor 3D"],
        payload_kg=0.40,
        reach_m=15.0,
        sla_deadline_s=180.0,
        min_conformal_margin=0.10,
        max_risk_score=0.10,
        zone_id="zone-roof-f",
        priority=2,
        reserve_price_usd=175.0,
    )
    bids6 = [
        _signed(
            bid_id="bid-t6-wrong-embodiment",
            robot_id="so-arm100-09",
            embodiment_type="SO-ARM100",
            quoted_cost_usd=30.0,
            estimated_duration_s=100.0,
            battery_soc_pct=95.0,
            max_payload_kg=0.5,
            max_reach_m=0.55,
            conformal_margin=0.15,
            risk_score=0.03,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t6-quad-1",
            robot_id="quad3d-cert-01",
            embodiment_type="Quadrotor 3D",
            quoted_cost_usd=64.0,
            estimated_duration_s=120.0,
            battery_soc_pct=86.0,
            max_payload_kg=1.0,
            max_reach_m=50.0,
            conformal_margin=0.14,
            risk_score=0.05,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
        _signed(
            bid_id="bid-t6-quad-2",
            robot_id="quad3d-cert-02",
            embodiment_type="Quadrotor 3D",
            quoted_cost_usd=82.0,
            estimated_duration_s=130.0,
            battery_soc_pct=80.0,
            max_payload_kg=1.0,
            max_reach_m=50.0,
            conformal_margin=0.14,
            risk_score=0.06,
            safety_clearance_ok=True,
            envelope_certified=True,
        ),
    ]

    report = auctioneer.run_market(
        [
            (task1, bids1),
            (task2, bids2),
            (task3, bids3),
            (task4, bids4),
            (task5, bids5),
            (task6, bids6),
        ]
    )

    awards_by_task = {a.task_id: a for a in report.awards}
    a1 = awards_by_task["task-01-soarm-vcg-pick"]
    a2 = awards_by_task["task-02-xlerobot-safety-gate"]
    a3 = awards_by_task["task-03-aloha-hmac-anti-spoof"]
    a4 = awards_by_task["task-04-humanoid-sybil-defense"]
    a5 = awards_by_task["task-05-all-unsafe-fail-closed"]
    a6 = awards_by_task["task-06-quadrotor-cross-embodiment"]

    checks: list[dict[str, Any]] = [
        {
            "name": "vcg_second_price_clearing",
            "passed": (
                a1.awarded
                and a1.winner_robot_id == "so-arm100-01"
                and a1.bidder_quote_usd == 42.0
                and a1.clearing_price_usd == 58.0
            ),
            "detail": (
                f"winner={a1.winner_robot_id}, quote={a1.bidder_quote_usd}, "
                f"clearing={a1.clearing_price_usd}"
            ),
        },
        {
            "name": "cheap_unsafe_bid_blocked",
            "passed": (
                a2.awarded
                and a2.winner_robot_id == "xlerobot-cert-02"
                and any(
                    d.bid_id == "bid-t2-cheap-unsafe"
                    and REASON_SAFETY_MARGIN_VIOLATION in d.reasons
                    and REASON_ENVELOPE_UNCERTIFIED in d.reasons
                    and REASON_LOW_BATTERY_RESERVE in d.reasons
                    for d in a2.disqualified_bids
                )
            ),
            "detail": f"winner={a2.winner_robot_id}, dq_count={len(a2.disqualified_bids)}",
        },
        {
            "name": "spoofed_hmac_bid_rejected",
            "passed": (
                a3.awarded
                and a3.winner_robot_id == "aloha-cert-01"
                and any(
                    d.bid_id == "bid-t3-spoofed"
                    and REASON_SIGNATURE_INVALID in d.reasons
                    for d in a3.disqualified_bids
                )
                and report.spoofed_bids_rejected == 1
            ),
            "detail": f"spoofed_rejected={report.spoofed_bids_rejected}, winner={a3.winner_robot_id}",
        },
        {
            "name": "sybil_duplicate_robot_rejected",
            "passed": (
                a4.awarded
                and a4.winner_robot_id == "bhl-cert-01"
                and sum(
                    1
                    for d in a4.disqualified_bids
                    if d.robot_id == "bhl-sybil-07"
                    and REASON_SYBIL_DUPLICATE_ROBOT_ID in d.reasons
                )
                == 2
            ),
            "detail": f"winner={a4.winner_robot_id}, dq_count={len(a4.disqualified_bids)}",
        },
        {
            "name": "all_unsafe_task_fails_closed",
            "passed": (
                (not a5.awarded)
                and a5.winner_bid_id is None
                and a5.winner_robot_id is None
                and a5.fail_closed_reason == FAIL_CLOSED_NO_SAFE_BIDS
                and a5.clearing_price_usd == 0.0
            ),
            "detail": f"awarded={a5.awarded}, reason={a5.fail_closed_reason}",
        },
        {
            "name": "cross_embodiment_allocation",
            "passed": (
                a6.awarded
                and a6.winner_robot_id == "quad3d-cert-01"
                and any(
                    d.bid_id == "bid-t6-wrong-embodiment"
                    and REASON_EMBODIMENT_MISMATCH in d.reasons
                    for d in a6.disqualified_bids
                )
            ),
            "detail": f"winner={a6.winner_robot_id}, clearing={a6.clearing_price_usd}",
        },
        {
            "name": "all_settlement_proofs_verified",
            "passed": report.all_settlements_verified and len(report.oif_v2_bundle_sha256) == 64,
            "detail": f"verified={report.all_settlements_verified}, bundle={report.oif_v2_bundle_sha256[:12]}",
        },
        {
            "name": "physical_execution_never_authorized",
            "passed": (
                report.physical_execution_authorized is False
                and all(a.physical_execution_authorized is False for a in report.awards)
            ),
            "detail": f"report_flag={report.physical_execution_authorized}",
        },
    ]

    all_passed = all(c["passed"] for c in checks)

    return {
        "schema_version": SWARM_AUCTION_SUITE_SCHEMA,
        "all_passed": all_passed,
        "physical_execution_authorized": False,
        "checks": checks,
        "report": report.to_dict(),
    }


__all__ = [
    "AuctionAward",
    "BID_SIGNATURE_SCHEMA",
    "BidDisqualification",
    "DEFAULT_AUCTION_SIGNING_KEY",
    "DEFAULT_MIN_BATTERY_SOC_PCT",
    "DEFAULT_RESERVE_CAP_USD",
    "DEFAULT_SAFETY_MARGIN_WEIGHT_USD",
    "FAIL_CLOSED_NO_SAFE_BIDS",
    "GovernedSwarmAuctioneer",
    "MECHANISM_VCG_SECOND_PRICE",
    "REASON_EMBODIMENT_MISMATCH",
    "REASON_ENVELOPE_EXCEEDED",
    "REASON_ENVELOPE_UNCERTIFIED",
    "REASON_INVALID_NUMERIC_FIELD",
    "REASON_LOW_BATTERY_RESERVE",
    "REASON_SAFETY_MARGIN_VIOLATION",
    "REASON_SIGNATURE_INVALID",
    "REASON_SLA_VIOLATION",
    "REASON_SYBIL_DUPLICATE_ROBOT_ID",
    "REASON_ZONE_CLEARANCE_DENIED",
    "REPORT_BUNDLE_SCHEMA",
    "RobotBid",
    "SETTLEMENT_PROOF_SCHEMA",
    "SUPPORTED_EMBODIMENTS",
    "SWARM_AUCTION_SUITE_SCHEMA",
    "SwarmAuctionReport",
    "TaskRequirement",
    "run_v85_swarm_auction_suite",
]
