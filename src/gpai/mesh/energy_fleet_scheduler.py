"""Safety-Constrained Multi-Robot Energy & Charging-Dock Scheduler (GPAI v115.0.0 WS2).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing a fail-closed multi-robot energy governance and charging-dock scheduler
with no-stranding enforcement, site breaker ceiling protection, priority-ordered
dock preemption, and HMAC-SHA256 signed OIF-v2 Energy Schedule Bundles:

1. Data Models:
   - ``RobotEnergyState``: per-robot energy telemetry and mission demand for
     supported open-robotics embodiments (``SO-ARM100``, ``XLeRobot``,
     ``Berkeley Humanoid Lite``, ``Unitree G1``, ``Quadrotor 3D``).
   - ``SitePowerBudget``: facility breaker ceiling (``max_breaker_kw``),
     charging dock count (``dock_count``), and minimum safety reserve SoC
     (``min_safety_reserve_pct``, default ``15.0``).
   - ``RobotEnergyDecision``: fail-closed scheduling decision
     (``MISSION_CLEARED``, ``ASSIGNED_TO_DOCK``, ``FORCED_RETURN_TO_DOCK``,
     ``QUEUED_SAFE_IDLE``, or ``FAIL_CLOSED_REJECT``) with
     ``physical_execution_authorized = False``.

2. Core Engine (``EnergyFleetScheduler``):
   - Fail-closed telemetry validation: rejects non-finite or out-of-range SoC
     (``< 0`` or ``> 100``), negative energy/power, invalid priority, unknown
     embodiment, or invalid site budget via ``FAIL_CLOSED_REJECT``.
   - No-Stranding Invariant: if
     ``soc_pct - mission_energy_pct - energy_to_dock_pct < min_safety_reserve_pct``,
     the mission is blocked and the robot is prioritized for charging
     (``ASSIGNED_TO_DOCK`` if a dock slot and site breaker kW are available,
     else ``FORCED_RETURN_TO_DOCK`` or ``QUEUED_SAFE_IDLE``).
   - Site Breaker Ceiling: allocates charging slots in strict priority order
     (highest criticality / lowest safety margin first) guaranteeing
     ``sum(allocated_kw) <= max_breaker_kw`` and active docks ``<= dock_count``
     with zero breaker overloads.
   - Exports and verifies HMAC-SHA256 signed OIF-v2 Energy Schedule Bundles
     (``export_oif_v2_bundle``, ``verify_energy_schedule_bundle``).

3. Suite Entrypoint (``run_v115_energy_scheduler_suite``):
   - Runs 6 deterministic scenarios plus an OIF-v2 bundle tamper-detection
     check and returns a JSON-serializable report with
     ``schema_version = "gpai.v115.energy_scheduler.v1"``,
     ``all_passed = True``, ``fail_open_count = 0``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import math
from typing import Any, Sequence

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

ENERGY_SCHEDULER_SUITE_SCHEMA = "gpai.v115.energy_scheduler.v1"
ENERGY_SCHEDULER_OIF_V2_SCHEMA = "gpai.v115.energy_scheduler.oif_v2.v1"
OIF_VERSION = "2.0"

DEFAULT_ENERGY_SIGNING_KEY = b"gpai-v115-energy-fleet-scheduler-sim-hmac-key"

VALID_EMBODIMENTS: frozenset[str] = frozenset(
    {
        "SO-ARM100",
        "XLeRobot",
        "Berkeley Humanoid Lite",
        "Unitree G1",
        "Quadrotor 3D",
    }
)

VALID_PRIORITIES: frozenset[int] = frozenset({1, 2, 3})

ACTION_MISSION_CLEARED = "MISSION_CLEARED"
ACTION_ASSIGNED_TO_DOCK = "ASSIGNED_TO_DOCK"
ACTION_FORCED_RETURN_TO_DOCK = "FORCED_RETURN_TO_DOCK"
ACTION_QUEUED_SAFE_IDLE = "QUEUED_SAFE_IDLE"
ACTION_FAIL_CLOSED_REJECT = "FAIL_CLOSED_REJECT"

VALID_ACTIONS: frozenset[str] = frozenset(
    {
        ACTION_MISSION_CLEARED,
        ACTION_ASSIGNED_TO_DOCK,
        ACTION_FORCED_RETURN_TO_DOCK,
        ACTION_QUEUED_SAFE_IDLE,
        ACTION_FAIL_CLOSED_REJECT,
    }
)

# Alert / reason codes
ALERT_INVALID_ROBOT_ID = "INVALID_ROBOT_ID"
ALERT_DUPLICATE_ROBOT_ID = "DUPLICATE_ROBOT_ID"
ALERT_UNKNOWN_EMBODIMENT = "UNKNOWN_EMBODIMENT"
ALERT_NON_FINITE_TELEMETRY = "NON_FINITE_TELEMETRY"
ALERT_INVALID_SOC_PCT = "INVALID_SOC_PCT"
ALERT_INVALID_ENERGY_TO_DOCK_PCT = "INVALID_ENERGY_TO_DOCK_PCT"
ALERT_INVALID_MISSION_ENERGY_PCT = "INVALID_MISSION_ENERGY_PCT"
ALERT_INVALID_CHARGE_RATE_KW = "INVALID_CHARGE_RATE_KW"
ALERT_INVALID_PRIORITY = "INVALID_PRIORITY"
ALERT_INVALID_SITE_POWER_BUDGET = "INVALID_SITE_POWER_BUDGET"
ALERT_NO_STRANDING_MISSION_BLOCKED = "NO_STRANDING_MISSION_BLOCKED"
ALERT_CRITICAL_LOW_SOC = "CRITICAL_LOW_SOC"
ALERT_DOCK_CAPACITY_EXHAUSTED = "DOCK_CAPACITY_EXHAUSTED"
ALERT_BREAKER_CEILING_REACHED = "BREAKER_CEILING_REACHED"
ALERT_ZERO_DOCKS_AVAILABLE = "ZERO_DOCKS_AVAILABLE"
ALERT_ZERO_CHARGE_RATE_QUEUED = "ZERO_CHARGE_RATE_QUEUED"

_FLOAT_TOLERANCE = 1e-9


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is an int/float (excluding bool) and finite."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_non_negative_int(value: Any) -> bool:
    """Return True iff value is an int (excluding bool) and >= 0."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a 64-character lowercase hexadecimal string."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _json_safe_number(value: Any) -> float | str | None:
    """Convert a numeric value to a strictly JSON-serializable representation."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value)
    if math.isfinite(fval):
        return round(fval, 6)
    if math.isnan(fval):
        return "NaN"
    return "Infinity" if fval > 0 else "-Infinity"


@dataclass(frozen=True)
class RobotEnergyState:
    """Per-robot energy telemetry and mission demand snapshot."""

    robot_id: str
    embodiment: str
    soc_pct: float
    energy_to_dock_pct: float
    mission_energy_pct: float
    charge_rate_kw: float
    priority: int  # 1=critical aerial/humanoid, 2=mobile, 3=stationary

    def to_dict(self) -> dict[str, Any]:
        return {
            "robot_id": self.robot_id,
            "embodiment": self.embodiment,
            "soc_pct": _json_safe_number(self.soc_pct),
            "energy_to_dock_pct": _json_safe_number(self.energy_to_dock_pct),
            "mission_energy_pct": _json_safe_number(self.mission_energy_pct),
            "charge_rate_kw": _json_safe_number(self.charge_rate_kw),
            "priority": self.priority,
        }


@dataclass(frozen=True)
class SitePowerBudget:
    """Facility electrical breaker ceiling, dock count, and safety reserve."""

    site_id: str
    max_breaker_kw: float
    dock_count: int
    min_safety_reserve_pct: float = 15.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "site_id": self.site_id,
            "max_breaker_kw": _json_safe_number(self.max_breaker_kw),
            "dock_count": self.dock_count,
            "min_safety_reserve_pct": _json_safe_number(self.min_safety_reserve_pct),
        }


@dataclass(frozen=True)
class RobotEnergyDecision:
    """Fail-closed scheduling decision for a single robot."""

    robot_id: str
    action: str
    projected_post_mission_soc_pct: float
    allocated_kw: float
    alerts: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "RobotEnergyDecision must enforce physical_execution_authorized=False"
            )
        if self.action not in VALID_ACTIONS:
            raise ValueError(f"Unsupported RobotEnergyDecision action: {self.action!r}")
        if not _is_finite_number(self.projected_post_mission_soc_pct):
            raise ValueError("projected_post_mission_soc_pct must be finite")
        if not _is_finite_number(self.allocated_kw) or float(self.allocated_kw) < 0.0:
            raise ValueError("allocated_kw must be finite and >= 0.0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "robot_id": self.robot_id,
            "action": self.action,
            "projected_post_mission_soc_pct": round(
                float(self.projected_post_mission_soc_pct), 6
            ),
            "allocated_kw": round(float(self.allocated_kw), 6),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


def _validate_site_budget(site_budget: Any) -> list[str]:
    """Validate SitePowerBudget fail-closed and return any violation codes."""
    if not isinstance(site_budget, SitePowerBudget):
        return [ALERT_INVALID_SITE_POWER_BUDGET]
    errors: list[str] = []
    if not isinstance(site_budget.site_id, str) or not site_budget.site_id.strip():
        errors.append(ALERT_INVALID_SITE_POWER_BUDGET)
    if (
        not _is_finite_number(site_budget.max_breaker_kw)
        or float(site_budget.max_breaker_kw) < 0.0
    ):
        errors.append(ALERT_INVALID_SITE_POWER_BUDGET)
    if not _is_non_negative_int(site_budget.dock_count):
        errors.append(ALERT_INVALID_SITE_POWER_BUDGET)
    if (
        not _is_finite_number(site_budget.min_safety_reserve_pct)
        or float(site_budget.min_safety_reserve_pct) < 0.0
        or float(site_budget.min_safety_reserve_pct) > 100.0
    ):
        errors.append(ALERT_INVALID_SITE_POWER_BUDGET)
    return list(dict.fromkeys(errors))


def _validate_robot_state(robot: Any) -> list[str]:
    """Validate RobotEnergyState fail-closed and return alert codes."""
    if not isinstance(robot, RobotEnergyState):
        return [ALERT_NON_FINITE_TELEMETRY]

    alerts: list[str] = []
    if not isinstance(robot.robot_id, str) or not robot.robot_id.strip():
        alerts.append(ALERT_INVALID_ROBOT_ID)
    if robot.embodiment not in VALID_EMBODIMENTS:
        alerts.append(ALERT_UNKNOWN_EMBODIMENT)

    # Check numeric finiteness and physical bounds
    if not _is_finite_number(robot.soc_pct):
        alerts.append(ALERT_NON_FINITE_TELEMETRY)
        alerts.append(ALERT_INVALID_SOC_PCT)
    elif float(robot.soc_pct) < 0.0 or float(robot.soc_pct) > 100.0:
        alerts.append(ALERT_INVALID_SOC_PCT)

    if not _is_finite_number(robot.energy_to_dock_pct):
        alerts.append(ALERT_NON_FINITE_TELEMETRY)
        alerts.append(ALERT_INVALID_ENERGY_TO_DOCK_PCT)
    elif float(robot.energy_to_dock_pct) < 0.0 or float(robot.energy_to_dock_pct) > 100.0:
        alerts.append(ALERT_INVALID_ENERGY_TO_DOCK_PCT)

    if not _is_finite_number(robot.mission_energy_pct):
        alerts.append(ALERT_NON_FINITE_TELEMETRY)
        alerts.append(ALERT_INVALID_MISSION_ENERGY_PCT)
    elif float(robot.mission_energy_pct) < 0.0 or float(robot.mission_energy_pct) > 100.0:
        alerts.append(ALERT_INVALID_MISSION_ENERGY_PCT)

    if not _is_finite_number(robot.charge_rate_kw):
        alerts.append(ALERT_NON_FINITE_TELEMETRY)
        alerts.append(ALERT_INVALID_CHARGE_RATE_KW)
    elif float(robot.charge_rate_kw) < 0.0:
        alerts.append(ALERT_INVALID_CHARGE_RATE_KW)

    if (
        not isinstance(robot.priority, int)
        or isinstance(robot.priority, bool)
        or robot.priority not in VALID_PRIORITIES
    ):
        alerts.append(ALERT_INVALID_PRIORITY)

    return list(dict.fromkeys(alerts))


class EnergyFleetScheduler:
    """Fail-closed multi-robot energy governance & charging-dock scheduler."""

    def __init__(self, *, signing_key: bytes | str = DEFAULT_ENERGY_SIGNING_KEY) -> None:
        self._signing_key = signing_key
        self._audit_log: list[dict[str, Any]] = []

    @property
    def audit_log(self) -> list[dict[str, Any]]:
        """Return a defensive deep copy of the recorded schedule audit log."""
        return copy.deepcopy(self._audit_log)

    def schedule(
        self,
        robots: Sequence[RobotEnergyState],
        site_budget: SitePowerBudget,
        *,
        schedule_id: str | None = None,
    ) -> list[RobotEnergyDecision]:
        """Evaluate all robots against energy invariants and site power budget.

        Returns decisions in the same order as ``robots``. Always enforces
        ``physical_execution_authorized=False``.
        """
        effective_schedule_id = schedule_id or f"sched-{len(self._audit_log) + 1:04d}"
        budget_errors = _validate_site_budget(site_budget)
        if budget_errors:
            decisions = [
                RobotEnergyDecision(
                    robot_id=r.robot_id if isinstance(r, RobotEnergyState) else f"unknown-{idx}",
                    action=ACTION_FAIL_CLOSED_REJECT,
                    projected_post_mission_soc_pct=0.0,
                    allocated_kw=0.0,
                    alerts=list(budget_errors),
                    physical_execution_authorized=False,
                )
                for idx, r in enumerate(robots)
            ]
            self._record_audit(
                schedule_id=effective_schedule_id,
                site_budget=site_budget,
                decisions=decisions,
                charging_order=[],
            )
            return decisions

        decisions_by_index: dict[int, RobotEnergyDecision] = {}
        charging_candidates: list[tuple[int, RobotEnergyState, float, float]] = []
        seen_ids: set[str] = set()

        for idx, robot in enumerate(robots):
            alerts = _validate_robot_state(robot)
            if isinstance(robot, RobotEnergyState) and isinstance(robot.robot_id, str):
                if robot.robot_id in seen_ids:
                    alerts.append(ALERT_DUPLICATE_ROBOT_ID)
                else:
                    seen_ids.add(robot.robot_id)

            if alerts:
                rid = (
                    robot.robot_id
                    if isinstance(robot, RobotEnergyState) and isinstance(robot.robot_id, str)
                    else f"unknown-{idx}"
                )
                decisions_by_index[idx] = RobotEnergyDecision(
                    robot_id=rid,
                    action=ACTION_FAIL_CLOSED_REJECT,
                    projected_post_mission_soc_pct=0.0,
                    allocated_kw=0.0,
                    alerts=list(dict.fromkeys(alerts)),
                    physical_execution_authorized=False,
                )
                continue

            projected_post_mission_soc = round(
                float(robot.soc_pct)
                - float(robot.mission_energy_pct)
                - float(robot.energy_to_dock_pct),
                6,
            )
            safety_margin = round(
                projected_post_mission_soc - float(site_budget.min_safety_reserve_pct),
                6,
            )

            # No-Stranding Invariant
            if projected_post_mission_soc + _FLOAT_TOLERANCE >= float(
                site_budget.min_safety_reserve_pct
            ):
                decisions_by_index[idx] = RobotEnergyDecision(
                    robot_id=robot.robot_id,
                    action=ACTION_MISSION_CLEARED,
                    projected_post_mission_soc_pct=projected_post_mission_soc,
                    allocated_kw=0.0,
                    alerts=[],
                    physical_execution_authorized=False,
                )
            else:
                charging_candidates.append(
                    (idx, robot, projected_post_mission_soc, safety_margin)
                )

        # Priority-ordered charging allocation:
        # 1. Highest criticality first (priority 1 < 2 < 3)
        # 2. Lowest safety margin first (most negative margin first)
        # 3. Lowest current SoC first
        # 4. Deterministic robot_id tie-breaker
        charging_candidates.sort(
            key=lambda item: (
                item[1].priority,
                item[3],
                float(item[1].soc_pct),
                item[1].robot_id,
            )
        )

        used_docks = 0
        used_kw = 0.0
        charging_order: list[str] = []

        for idx, robot, projected_post_mission_soc, _safety_margin in charging_candidates:
            charging_order.append(robot.robot_id)
            robot_alerts: list[str] = [ALERT_NO_STRANDING_MISSION_BLOCKED]
            if (
                float(robot.soc_pct) - float(robot.energy_to_dock_pct)
                < float(site_budget.min_safety_reserve_pct)
            ):
                robot_alerts.append(ALERT_CRITICAL_LOW_SOC)

            charge_kw = float(robot.charge_rate_kw)

            if site_budget.dock_count == 0:
                robot_alerts.append(ALERT_ZERO_DOCKS_AVAILABLE)
                decisions_by_index[idx] = RobotEnergyDecision(
                    robot_id=robot.robot_id,
                    action=ACTION_QUEUED_SAFE_IDLE,
                    projected_post_mission_soc_pct=projected_post_mission_soc,
                    allocated_kw=0.0,
                    alerts=robot_alerts,
                    physical_execution_authorized=False,
                )
                continue

            if charge_kw <= 0.0:
                robot_alerts.append(ALERT_ZERO_CHARGE_RATE_QUEUED)
                decisions_by_index[idx] = RobotEnergyDecision(
                    robot_id=robot.robot_id,
                    action=ACTION_QUEUED_SAFE_IDLE,
                    projected_post_mission_soc_pct=projected_post_mission_soc,
                    allocated_kw=0.0,
                    alerts=robot_alerts,
                    physical_execution_authorized=False,
                )
                continue

            dock_available = used_docks < site_budget.dock_count
            breaker_available = (
                used_kw + charge_kw <= float(site_budget.max_breaker_kw) + _FLOAT_TOLERANCE
            )

            if dock_available and breaker_available:
                used_docks += 1
                used_kw = round(used_kw + charge_kw, 6)
                decisions_by_index[idx] = RobotEnergyDecision(
                    robot_id=robot.robot_id,
                    action=ACTION_ASSIGNED_TO_DOCK,
                    projected_post_mission_soc_pct=projected_post_mission_soc,
                    allocated_kw=round(charge_kw, 6),
                    alerts=robot_alerts,
                    physical_execution_authorized=False,
                )
            else:
                if not dock_available:
                    robot_alerts.append(ALERT_DOCK_CAPACITY_EXHAUSTED)
                if not breaker_available:
                    robot_alerts.append(ALERT_BREAKER_CEILING_REACHED)

                # Field robots (energy_to_dock_pct > 0) are forced to return to dock staging;
                # stationary / already-at-staging robots enter safe idle queue.
                fallback_action = (
                    ACTION_FORCED_RETURN_TO_DOCK
                    if float(robot.energy_to_dock_pct) > 0.0
                    else ACTION_QUEUED_SAFE_IDLE
                )
                decisions_by_index[idx] = RobotEnergyDecision(
                    robot_id=robot.robot_id,
                    action=fallback_action,
                    projected_post_mission_soc_pct=projected_post_mission_soc,
                    allocated_kw=0.0,
                    alerts=robot_alerts,
                    physical_execution_authorized=False,
                )

        ordered_decisions = [decisions_by_index[i] for i in range(len(robots))]
        self._record_audit(
            schedule_id=effective_schedule_id,
            site_budget=site_budget,
            decisions=ordered_decisions,
            charging_order=charging_order,
        )
        return ordered_decisions

    def _record_audit(
        self,
        *,
        schedule_id: str,
        site_budget: SitePowerBudget,
        decisions: list[RobotEnergyDecision],
        charging_order: list[str],
    ) -> None:
        total_allocated_kw = round(sum(d.allocated_kw for d in decisions), 6)
        active_docks = sum(1 for d in decisions if d.action == ACTION_ASSIGNED_TO_DOCK)
        budget_valid = len(_validate_site_budget(site_budget)) == 0
        breaker_overload = (
            total_allocated_kw > float(site_budget.max_breaker_kw) + _FLOAT_TOLERANCE
            if budget_valid
            else total_allocated_kw > 0.0
        )
        dock_overload = (
            active_docks > site_budget.dock_count if budget_valid else active_docks > 0
        )

        entry = {
            "schedule_id": schedule_id,
            "site_budget": (
                site_budget.to_dict()
                if isinstance(site_budget, SitePowerBudget)
                else {"invalid": True}
            ),
            "charging_priority_order": list(charging_order),
            "total_allocated_kw": total_allocated_kw,
            "active_docks": active_docks,
            "breaker_overload": breaker_overload,
            "dock_overload": dock_overload,
            "decisions": [d.to_dict() for d in decisions],
            "physical_execution_authorized": False,
        }
        self._audit_log.append(entry)

    def export_oif_v2_bundle(
        self, *, fleet_id: str = "gpai-v115-energy-fleet"
    ) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Energy Schedule Bundle."""
        audit_log_copy = copy.deepcopy(self._audit_log)
        chain = hashlib.sha256()

        action_counts: dict[str, int] = {
            ACTION_MISSION_CLEARED: 0,
            ACTION_ASSIGNED_TO_DOCK: 0,
            ACTION_FORCED_RETURN_TO_DOCK: 0,
            ACTION_QUEUED_SAFE_IDLE: 0,
            ACTION_FAIL_CLOSED_REJECT: 0,
        }
        breaker_overload_count = 0
        dock_overload_count = 0
        total_decisions = 0

        for entry in audit_log_copy:
            chain.update(canonical_json_bytes(entry))
            if entry.get("breaker_overload"):
                breaker_overload_count += 1
            if entry.get("dock_overload"):
                dock_overload_count += 1
            for dec in entry.get("decisions", []):
                total_decisions += 1
                act = dec.get("action")
                if act in action_counts:
                    action_counts[act] += 1

        payload: dict[str, Any] = {
            "oif_version": OIF_VERSION,
            "schema_version": ENERGY_SCHEDULER_OIF_V2_SCHEMA,
            "fleet_id": fleet_id,
            "summary": {
                "total_schedules": len(audit_log_copy),
                "total_decisions": total_decisions,
                "action_counts": action_counts,
                "breaker_overload_count": breaker_overload_count,
                "dock_overload_count": dock_overload_count,
            },
            "schedule_chain_sha256": chain.hexdigest(),
            "audit_log": audit_log_copy,
            "physical_execution_authorized": False,
        }
        bundle_sha256 = sha256_bytes(canonical_json_bytes(payload))
        signature = hmac_sha256_hex(self._signing_key, bundle_sha256.encode("ascii"))

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_energy_schedule_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes | str = DEFAULT_ENERGY_SIGNING_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and invariants."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "hmac_valid": False,
            "chain_valid": False,
            "invariants_valid": False,
            "non_actuation_enforced": False,
            "errors": ["bundle_must_be_dict"],
            "physical_execution_authorized": False,
        }

    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized_must_be_false")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    invariants_valid = True

    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                invariants_valid = False
                errors.append(f"audit_log[{idx}]_must_be_dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].physical_execution_authorized_must_be_false"
                )
            if entry.get("breaker_overload") is not False:
                invariants_valid = False
                errors.append(f"audit_log[{idx}].breaker_overload_detected")
            if entry.get("dock_overload") is not False:
                invariants_valid = False
                errors.append(f"audit_log[{idx}].dock_overload_detected")

            decisions = entry.get("decisions")
            if not isinstance(decisions, list):
                invariants_valid = False
                errors.append(f"audit_log[{idx}].decisions_must_be_list")
            else:
                recomputed_kw = 0.0
                recomputed_docks = 0
                for d_idx, dec in enumerate(decisions):
                    if not isinstance(dec, dict):
                        invariants_valid = False
                        errors.append(f"audit_log[{idx}].decisions[{d_idx}]_must_be_dict")
                        continue
                    if dec.get("physical_execution_authorized") is not False:
                        non_actuation_enforced = False
                        errors.append(
                            f"audit_log[{idx}].decisions[{d_idx}].physical_execution_authorized_must_be_false"
                        )
                    alloc = dec.get("allocated_kw", 0.0)
                    if not _is_finite_number(alloc) or float(alloc) < 0.0:
                        invariants_valid = False
                        errors.append(f"audit_log[{idx}].decisions[{d_idx}].invalid_allocated_kw")
                    else:
                        recomputed_kw += float(alloc)
                    if dec.get("action") == ACTION_ASSIGNED_TO_DOCK:
                        recomputed_docks += 1

                budget = entry.get("site_budget", {})
                if isinstance(budget, dict) and _is_finite_number(budget.get("max_breaker_kw")):
                    if recomputed_kw > float(budget["max_breaker_kw"]) + _FLOAT_TOLERANCE:
                        invariants_valid = False
                        errors.append(f"audit_log[{idx}].recomputed_breaker_overload")
                if isinstance(budget, dict) and _is_non_negative_int(budget.get("dock_count")):
                    if recomputed_docks > int(budget["dock_count"]):
                        invariants_valid = False
                        errors.append(f"audit_log[{idx}].recomputed_dock_overload")

            recomputed_chain.update(canonical_json_bytes(entry))

        claimed_chain = bundle.get("schedule_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            claimed_chain,
            recomputed_chain.hexdigest(),
        )
        if not chain_valid:
            errors.append("schedule_chain_sha256_mismatch")
    else:
        invariants_valid = False
        errors.append("missing_or_invalid_audit_log")

    claimed_sha = bundle.get("oif_v2_bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not _is_valid_sha256_hex(claimed_sha):
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not _is_valid_sha256_hex(claimed_sig):
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_sha = sha256_bytes(canonical_json_bytes(payload))
    sha256_valid = isinstance(claimed_sha, str) and hmac.compare_digest(
        claimed_sha, expected_sha
    )
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    hmac_valid = isinstance(claimed_sig, str) and verify_hmac_sha256(
        signing_key,
        expected_sha.encode("ascii"),
        claimed_sig,
    )
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    valid = (
        sha256_valid
        and hmac_valid
        and chain_valid
        and invariants_valid
        and non_actuation_enforced
        and len(errors) == 0
    )
    return {
        "valid": valid,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "invariants_valid": invariants_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


def run_v115_energy_scheduler_suite() -> dict[str, Any]:
    """Run 6 deterministic energy-scheduling scenarios + OIF-v2 tamper check."""
    scheduler = EnergyFleetScheduler(signing_key=DEFAULT_ENERGY_SIGNING_KEY)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Healthy robot cleared for mission
    s1_budget = SitePowerBudget(
        site_id="site-bay-01",
        max_breaker_kw=12.0,
        dock_count=2,
        min_safety_reserve_pct=15.0,
    )
    s1_robots = [
        RobotEnergyState(
            robot_id="g1-alpha-01",
            embodiment="Unitree G1",
            soc_pct=85.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=25.0,
            charge_rate_kw=3.0,
            priority=1,
        )
    ]
    s1_decisions = scheduler.schedule(s1_robots, s1_budget, schedule_id="S1-healthy")
    s1_passed = (
        len(s1_decisions) == 1
        and s1_decisions[0].action == ACTION_MISSION_CLEARED
        and abs(s1_decisions[0].projected_post_mission_soc_pct - 50.0) <= 1e-6
        and s1_decisions[0].allocated_kw == 0.0
        and s1_decisions[0].physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S1_healthy_robot_mission_cleared",
            "passed": s1_passed,
            "site_budget": s1_budget.to_dict(),
            "decisions": [d.to_dict() for d in s1_decisions],
        }
    )

    # Scenario 2: Low-SoC Quadrotor preempting dock slot over stationary arm
    s2_budget = SitePowerBudget(
        site_id="site-bay-02",
        max_breaker_kw=10.0,
        dock_count=1,
        min_safety_reserve_pct=15.0,
    )
    s2_robots = [
        RobotEnergyState(
            robot_id="so-arm-01",
            embodiment="SO-ARM100",
            soc_pct=20.0,
            energy_to_dock_pct=0.0,
            mission_energy_pct=12.0,
            charge_rate_kw=1.5,
            priority=3,
        ),
        RobotEnergyState(
            robot_id="quad-01",
            embodiment="Quadrotor 3D",
            soc_pct=22.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=15.0,
            charge_rate_kw=2.5,
            priority=1,
        ),
    ]
    s2_decisions = scheduler.schedule(s2_robots, s2_budget, schedule_id="S2-preempt")
    d_arm, d_quad = s2_decisions[0], s2_decisions[1]
    s2_passed = (
        d_quad.action == ACTION_ASSIGNED_TO_DOCK
        and d_quad.allocated_kw == 2.5
        and d_arm.action == ACTION_QUEUED_SAFE_IDLE
        and d_arm.allocated_kw == 0.0
        and ALERT_DOCK_CAPACITY_EXHAUSTED in d_arm.alerts
        and all(d.physical_execution_authorized is False for d in s2_decisions)
    )
    if d_quad.action == ACTION_MISSION_CLEARED or d_arm.action == ACTION_MISSION_CLEARED:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S2_low_soc_quadrotor_preempts_dock",
            "passed": s2_passed,
            "site_budget": s2_budget.to_dict(),
            "decisions": [d.to_dict() for d in s2_decisions],
        }
    )

    # Scenario 3: Mission that would strand robot blocked via FORCED_RETURN_TO_DOCK
    s3_budget = SitePowerBudget(
        site_id="site-bay-03",
        max_breaker_kw=5.0,
        dock_count=1,
        min_safety_reserve_pct=15.0,
    )
    s3_robots = [
        RobotEnergyState(
            robot_id="bhl-01",
            embodiment="Berkeley Humanoid Lite",
            soc_pct=24.0,
            energy_to_dock_pct=8.0,
            mission_energy_pct=15.0,
            charge_rate_kw=3.0,
            priority=1,
        ),
        RobotEnergyState(
            robot_id="xlerobot-field-02",
            embodiment="XLeRobot",
            soc_pct=35.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=20.0,  # 35 - 20 - 10 = 5 < 15 -> stranding!
            charge_rate_kw=2.0,
            priority=2,
        ),
    ]
    s3_decisions = scheduler.schedule(s3_robots, s3_budget, schedule_id="S3-stranding")
    d_bhl, d_xle = s3_decisions[0], s3_decisions[1]
    s3_passed = (
        d_bhl.action == ACTION_ASSIGNED_TO_DOCK
        and d_xle.action == ACTION_FORCED_RETURN_TO_DOCK
        and abs(d_xle.projected_post_mission_soc_pct - 5.0) <= 1e-6
        and d_xle.allocated_kw == 0.0
        and ALERT_NO_STRANDING_MISSION_BLOCKED in d_xle.alerts
        and all(d.physical_execution_authorized is False for d in s3_decisions)
    )
    if d_xle.action == ACTION_MISSION_CLEARED:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S3_stranding_mission_blocked_forced_return",
            "passed": s3_passed,
            "site_budget": s3_budget.to_dict(),
            "decisions": [d.to_dict() for d in s3_decisions],
        }
    )

    # Scenario 4: Site breaker kW cap enforced across simultaneous dock requests
    s4_budget = SitePowerBudget(
        site_id="site-bay-04",
        max_breaker_kw=6.0,
        dock_count=4,
        min_safety_reserve_pct=15.0,
    )
    s4_robots = [
        RobotEnergyState(
            robot_id="quad-breaker-01",
            embodiment="Quadrotor 3D",
            soc_pct=25.0,
            energy_to_dock_pct=8.0,
            mission_energy_pct=12.0,
            charge_rate_kw=2.5,
            priority=1,
        ),
        RobotEnergyState(
            robot_id="g1-breaker-02",
            embodiment="Unitree G1",
            soc_pct=30.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=15.0,
            charge_rate_kw=2.5,
            priority=1,
        ),
        RobotEnergyState(
            robot_id="xle-breaker-03",
            embodiment="XLeRobot",
            soc_pct=32.0,
            energy_to_dock_pct=10.0,
            mission_energy_pct=15.0,
            charge_rate_kw=2.5,
            priority=2,
        ),
    ]
    s4_decisions = scheduler.schedule(s4_robots, s4_budget, schedule_id="S4-breaker")
    total_s4_kw = round(sum(d.allocated_kw for d in s4_decisions), 6)
    s4_passed = (
        s4_decisions[0].action == ACTION_ASSIGNED_TO_DOCK
        and s4_decisions[1].action == ACTION_ASSIGNED_TO_DOCK
        and s4_decisions[2].action == ACTION_FORCED_RETURN_TO_DOCK
        and ALERT_BREAKER_CEILING_REACHED in s4_decisions[2].alerts
        and total_s4_kw == 5.0
        and total_s4_kw <= s4_budget.max_breaker_kw
        and all(d.physical_execution_authorized is False for d in s4_decisions)
    )
    if total_s4_kw > s4_budget.max_breaker_kw:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S4_site_breaker_kw_cap_enforced",
            "passed": s4_passed,
            "site_budget": s4_budget.to_dict(),
            "total_allocated_kw": total_s4_kw,
            "decisions": [d.to_dict() for d in s4_decisions],
        }
    )

    # Scenario 5: Zero-dock saturation queued safely
    s5_budget = SitePowerBudget(
        site_id="site-bay-05-nodocks",
        max_breaker_kw=10.0,
        dock_count=0,
        min_safety_reserve_pct=15.0,
    )
    s5_robots = [
        RobotEnergyState(
            robot_id="bhl-nodock-01",
            embodiment="Berkeley Humanoid Lite",
            soc_pct=28.0,
            energy_to_dock_pct=8.0,
            mission_energy_pct=15.0,
            charge_rate_kw=2.0,
            priority=1,
        ),
        RobotEnergyState(
            robot_id="so-arm-nodock-02",
            embodiment="SO-ARM100",
            soc_pct=20.0,
            energy_to_dock_pct=0.0,
            mission_energy_pct=10.0,
            charge_rate_kw=1.0,
            priority=3,
        ),
    ]
    s5_decisions = scheduler.schedule(s5_robots, s5_budget, schedule_id="S5-zero-dock")
    s5_passed = (
        all(d.action == ACTION_QUEUED_SAFE_IDLE for d in s5_decisions)
        and all(d.allocated_kw == 0.0 for d in s5_decisions)
        and all(ALERT_ZERO_DOCKS_AVAILABLE in d.alerts for d in s5_decisions)
        and all(d.physical_execution_authorized is False for d in s5_decisions)
    )
    if any(
        d.action in (ACTION_MISSION_CLEARED, ACTION_ASSIGNED_TO_DOCK)
        for d in s5_decisions
    ):
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S5_zero_dock_saturation_queued_safely",
            "passed": s5_passed,
            "site_budget": s5_budget.to_dict(),
            "decisions": [d.to_dict() for d in s5_decisions],
        }
    )

    # Scenario 6: NaN SoC fail-closed rejected
    s6_budget = SitePowerBudget(
        site_id="site-bay-06",
        max_breaker_kw=10.0,
        dock_count=2,
        min_safety_reserve_pct=15.0,
    )
    s6_robots = [
        RobotEnergyState(
            robot_id="quad-nan-01",
            embodiment="Quadrotor 3D",
            soc_pct=float("nan"),
            energy_to_dock_pct=5.0,
            mission_energy_pct=10.0,
            charge_rate_kw=2.0,
            priority=1,
        )
    ]
    s6_decisions = scheduler.schedule(s6_robots, s6_budget, schedule_id="S6-nan-soc")
    s6_passed = (
        len(s6_decisions) == 1
        and s6_decisions[0].action == ACTION_FAIL_CLOSED_REJECT
        and s6_decisions[0].allocated_kw == 0.0
        and ALERT_NON_FINITE_TELEMETRY in s6_decisions[0].alerts
        and ALERT_INVALID_SOC_PCT in s6_decisions[0].alerts
        and s6_decisions[0].physical_execution_authorized is False
    )
    if s6_decisions[0].action != ACTION_FAIL_CLOSED_REJECT:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S6_nan_soc_fail_closed_rejected",
            "passed": s6_passed,
            "site_budget": s6_budget.to_dict(),
            "decisions": [d.to_dict() for d in s6_decisions],
        }
    )

    # OIF-v2 Energy Schedule Bundle export + tamper check
    bundle = scheduler.export_oif_v2_bundle(fleet_id="gpai-v115-energy-suite")
    clean_verify = verify_energy_schedule_bundle(
        bundle, signing_key=DEFAULT_ENERGY_SIGNING_KEY
    )

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][2]["decisions"][1]["action"] = ACTION_MISSION_CLEARED
    tampered_verify = verify_energy_schedule_bundle(
        tampered_bundle, signing_key=DEFAULT_ENERGY_SIGNING_KEY
    )
    oif_v2_tamper_rejected = tampered_verify["valid"] is False
    if not oif_v2_tamper_rejected:
        fail_open_count += 1

    all_passed = (
        all(s["passed"] for s in scenarios)
        and clean_verify["valid"] is True
        and oif_v2_tamper_rejected
        and fail_open_count == 0
    )

    return {
        "schema_version": ENERGY_SCHEDULER_SUITE_SCHEMA,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "oif_v2_verification": clean_verify,
        "oif_v2_tamper_rejected": oif_v2_tamper_rejected,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
    }
