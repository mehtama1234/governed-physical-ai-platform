"""Multi-Robot Shared-Payload & Cooperative Load-Balance Safety Shield (GPAI v130.0.0 WS1).

Provides deterministic, zero-dependency cooperative payload carrying and load-balance
safety governance across heterogeneous robot teams (`SO-ARM100`, `XLeRobot`,
`Berkeley Humanoid Lite`, `Unitree G1`):

  1. Fail-Closed Input & Telemetry Guard:
     Rejects any non-finite (`NaN`/`Inf`), non-numeric, boolean, or negative mass/load
     field, non-positive rating/limit, unknown embodiment, `< 2` carriers, or duplicate
     carrier IDs -> commands `SYNCHRONIZED_SAFE_SET_DOWN` (`speed_scale_factor = 0.0`).
  2. Emergency Synchronized Set-Down (`SYNCHRONIZED_SAFE_SET_DOWN`, `0.0`):
     - Single-robot grip loss (`any(not c.grip_intact)`) -> `CARRIER_GRIP_LOSS_EMERGENCY`.
     - Single-carrier payload overload (`measured_load_kg > rated_payload_kg`) ->
       `CARRIER_PAYLOAD_OVERLOAD`.
     - Payload tilt breach (`abs(tilt_angle_deg) > max_tilt_deg`) ->
       `PAYLOAD_TILT_BREACH`.
     - Excessive internal shear (`abs(internal_shear_n) > max_shear_n`) ->
       `INTERNAL_SHEAR_BREACH`.
  3. Load-Imbalance & Tilt Warning (`REBALANCE_LOAD_SLOW`, `0.4`):
     Triggered when `max_carrier_utilization >= 0.80` or
     `abs(tilt_angle_deg) >= max_tilt_deg * 0.70`.
  4. Nominal Cooperative Carry (`COOP_CARRY_CLEARED`, `1.0`):
     Cleared when all carriers are intact, balanced below warning thresholds, and
     within tilt and internal shear envelopes.
  5. Cryptographic OIF-v2 Cooperative-Load Audit Bundle:
     Exports an HMAC-SHA256 signed, hash-chained audit bundle verifiable via
     `verify_coop_load_bundle` with tamper detection.

Always enforces `physical_execution_authorized = False` on every cooperative load
verdict, OIF-v2 bundle, verification result, and suite output.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
from typing import Any


# ---------------------------------------------------------------------------
# Constants & Supported Embodiments
# ---------------------------------------------------------------------------

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Berkeley Humanoid Lite",
    "Unitree G1",
)

VALID_ACTIONS: tuple[str, ...] = (
    "COOP_CARRY_CLEARED",
    "REBALANCE_LOAD_SLOW",
    "SYNCHRONIZED_SAFE_SET_DOWN",
)

SPEED_SCALE_CLEARED: float = 1.0
SPEED_SCALE_REBALANCE: float = 0.4
SPEED_SCALE_SET_DOWN: float = 0.0

UTILIZATION_REBALANCE_THRESHOLD: float = 0.80
TILT_WARNING_FRACTION: float = 0.70
MIN_CARRIERS: int = 2

_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v130-cooperative-load-shield-oif-v2-key"


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object to deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is a real finite int/float (excluding bool)."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _sanitize_number(value: Any) -> float | str:
    """Convert numeric values into JSON-safe values (converting NaN/Inf to strings)."""
    if isinstance(value, bool):
        return f"bool:{value}"
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isnan(fval):
            return "NaN"
        if math.isinf(fval):
            return "Inf" if fval > 0 else "-Inf"
        if fval == 0.0:
            fval = 0.0
        return fval
    return f"invalid:{value!r}"


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PeerCarrierState:
    """Instantaneous load, shear, and grasp telemetry for a single cooperative carrier."""

    robot_id: str
    embodiment: str
    rated_payload_kg: float
    measured_load_kg: float
    internal_shear_n: float
    grip_intact: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "robot_id": str(self.robot_id),
            "embodiment": str(self.embodiment),
            "rated_payload_kg": _sanitize_number(self.rated_payload_kg),
            "measured_load_kg": _sanitize_number(self.measured_load_kg),
            "internal_shear_n": _sanitize_number(self.internal_shear_n),
            "grip_intact": self.grip_intact if isinstance(self.grip_intact, bool) else f"invalid:{self.grip_intact!r}",
        }


@dataclass(frozen=True, slots=True)
class SharedPayloadState:
    """Aggregate shared-payload telemetry across all participating peer carriers."""

    tick_id: int
    payload_id: str
    total_mass_kg: float
    tilt_angle_deg: float
    max_tilt_deg: float = 12.0
    max_shear_n: float = 80.0
    carriers: list[PeerCarrierState] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        carriers_list: list[Any] = []
        if isinstance(self.carriers, (list, tuple)):
            for c in self.carriers:
                if isinstance(c, PeerCarrierState):
                    carriers_list.append(c.to_dict())
                else:
                    carriers_list.append(f"invalid_carrier:{c!r}")
        else:
            carriers_list.append(f"invalid_carriers:{self.carriers!r}")

        return {
            "tick_id": self.tick_id if (isinstance(self.tick_id, int) and not isinstance(self.tick_id, bool)) else f"invalid:{self.tick_id!r}",
            "payload_id": str(self.payload_id),
            "total_mass_kg": _sanitize_number(self.total_mass_kg),
            "tilt_angle_deg": _sanitize_number(self.tilt_angle_deg),
            "max_tilt_deg": _sanitize_number(self.max_tilt_deg),
            "max_shear_n": _sanitize_number(self.max_shear_n),
            "carriers": carriers_list,
        }


@dataclass(frozen=True, slots=True)
class CoopLoadVerdict:
    """Deterministic cooperative load-balance safety verdict (non-actuating)."""

    tick_id: int
    payload_id: str
    action: str
    speed_scale_factor: float
    max_carrier_utilization: float
    alerts: list[str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Hard invariant: never authorize direct physical execution.
        object.__setattr__(self, "physical_execution_authorized", False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tick_id": self.tick_id,
            "payload_id": self.payload_id,
            "action": self.action,
            "speed_scale_factor": _sanitize_number(self.speed_scale_factor),
            "max_carrier_utilization": _sanitize_number(self.max_carrier_utilization),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Core Engine: CooperativeLoadShield
# ---------------------------------------------------------------------------


class CooperativeLoadShield:
    """Multi-robot shared-payload and cooperative load-balance safety shield."""

    def __init__(
        self,
        *,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        self._signing_key: bytes = bytes(signing_key)
        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256()

        self._total_evaluations: int = 0
        self._cleared_count: int = 0
        self._rebalance_count: int = 0
        self._set_down_count: int = 0
        self._fail_closed_fault_count: int = 0
        self._grip_loss_count: int = 0
        self._overload_count: int = 0
        self._tilt_breach_count: int = 0
        self._shear_breach_count: int = 0

    def _record_audit(
        self,
        state_snapshot: dict[str, Any],
        verdict: CoopLoadVerdict,
    ) -> None:
        entry: dict[str, Any] = {
            "seq": len(self._audit_log),
            "state": state_snapshot,
            "verdict": verdict.to_dict(),
            "physical_execution_authorized": False,
        }
        self._audit_log.append(entry)
        self._verdict_chain.update(_canonical_json_bytes(entry))

    def _validate_state(self, state: Any) -> list[str]:
        """Validate all inputs fail-closed; return list of validation alert codes."""
        alerts: list[str] = []

        if not isinstance(state, SharedPayloadState):
            return ["INVALID_STATE_TYPE"]

        if isinstance(state.tick_id, bool) or not isinstance(state.tick_id, int) or state.tick_id < 0:
            alerts.append("INVALID_TICK_ID")

        if not isinstance(state.payload_id, str) or not state.payload_id.strip():
            alerts.append("INVALID_PAYLOAD_ID")

        if not _is_finite_number(state.total_mass_kg):
            alerts.append("NON_FINITE_TOTAL_MASS")
        elif float(state.total_mass_kg) < 0.0:
            alerts.append("NEGATIVE_TOTAL_MASS")

        if not _is_finite_number(state.tilt_angle_deg):
            alerts.append("NON_FINITE_TILT_ANGLE")

        if not _is_finite_number(state.max_tilt_deg) or float(state.max_tilt_deg) <= 0.0:
            alerts.append("INVALID_MAX_TILT_DEG")

        if not _is_finite_number(state.max_shear_n) or float(state.max_shear_n) <= 0.0:
            alerts.append("INVALID_MAX_SHEAR_N")

        if not isinstance(state.carriers, (list, tuple)):
            alerts.append("INVALID_CARRIERS_COLLECTION")
            return alerts

        if len(state.carriers) < MIN_CARRIERS:
            alerts.append("INSUFFICIENT_CARRIERS")

        seen_ids: set[str] = set()
        for idx, carrier in enumerate(state.carriers):
            if not isinstance(carrier, PeerCarrierState):
                alerts.append(f"INVALID_CARRIER_TYPE:{idx}")
                continue

            if not isinstance(carrier.robot_id, str) or not carrier.robot_id.strip():
                alerts.append(f"INVALID_CARRIER_ID:{idx}")
            else:
                if carrier.robot_id in seen_ids:
                    alerts.append(f"DUPLICATE_CARRIER_ID:{carrier.robot_id}")
                seen_ids.add(carrier.robot_id)

            if not isinstance(carrier.embodiment, str) or carrier.embodiment not in SUPPORTED_EMBODIMENTS:
                alerts.append(f"UNSUPPORTED_EMBODIMENT:{carrier.embodiment!r}")

            if not _is_finite_number(carrier.rated_payload_kg) or float(carrier.rated_payload_kg) <= 0.0:
                alerts.append(f"INVALID_RATED_PAYLOAD:{carrier.robot_id}")

            if not _is_finite_number(carrier.measured_load_kg):
                alerts.append(f"NON_FINITE_MEASURED_LOAD:{carrier.robot_id}")
            elif float(carrier.measured_load_kg) < 0.0:
                alerts.append(f"NEGATIVE_MEASURED_LOAD:{carrier.robot_id}")

            if not _is_finite_number(carrier.internal_shear_n):
                alerts.append(f"NON_FINITE_INTERNAL_SHEAR:{carrier.robot_id}")

            if not isinstance(carrier.grip_intact, bool):
                alerts.append(f"INVALID_GRIP_STATE:{carrier.robot_id}")

        return alerts

    def evaluate(self, state: SharedPayloadState) -> CoopLoadVerdict:
        """Evaluate shared-payload telemetry and return a fail-closed CoopLoadVerdict."""
        self._total_evaluations += 1

        safe_tick = (
            state.tick_id
            if isinstance(state, SharedPayloadState)
            and isinstance(state.tick_id, int)
            and not isinstance(state.tick_id, bool)
            else -1
        )
        safe_payload_id = (
            state.payload_id
            if isinstance(state, SharedPayloadState) and isinstance(state.payload_id, str)
            else "unknown"
        )
        state_snapshot = (
            state.to_dict()
            if isinstance(state, SharedPayloadState)
            else {"invalid_state": repr(state)}
        )

        # 1. Fail-closed validation guard
        validation_alerts = self._validate_state(state)
        if validation_alerts:
            self._fail_closed_fault_count += 1
            self._set_down_count += 1
            verdict = CoopLoadVerdict(
                tick_id=safe_tick,
                payload_id=safe_payload_id,
                action="SYNCHRONIZED_SAFE_SET_DOWN",
                speed_scale_factor=SPEED_SCALE_SET_DOWN,
                max_carrier_utilization=0.0,
                alerts=["FAIL_CLOSED_TELEMETRY_FAULT", *validation_alerts],
                physical_execution_authorized=False,
            )
            self._record_audit(state_snapshot, verdict)
            return verdict

        # All fields are validated finite and structurally sound from this point on.
        utilizations = [
            float(c.measured_load_kg) / float(c.rated_payload_kg)
            for c in state.carriers
        ]
        max_util = round(max(utilizations), 6)
        abs_tilt = abs(float(state.tilt_angle_deg))
        max_tilt = float(state.max_tilt_deg)
        max_shear = float(state.max_shear_n)

        # 2. Tier 1 Emergency checks -> SYNCHRONIZED_SAFE_SET_DOWN (0.0)
        emergency_alerts: list[str] = []

        if any(not c.grip_intact for c in state.carriers):
            emergency_alerts.append("CARRIER_GRIP_LOSS_EMERGENCY")
            self._grip_loss_count += 1

        if any(float(c.measured_load_kg) > float(c.rated_payload_kg) for c in state.carriers):
            emergency_alerts.append("CARRIER_PAYLOAD_OVERLOAD")
            self._overload_count += 1

        if abs_tilt > max_tilt:
            emergency_alerts.append("PAYLOAD_TILT_BREACH")
            self._tilt_breach_count += 1

        if any(abs(float(c.internal_shear_n)) > max_shear for c in state.carriers):
            emergency_alerts.append("INTERNAL_SHEAR_BREACH")
            self._shear_breach_count += 1

        if emergency_alerts:
            self._set_down_count += 1
            verdict = CoopLoadVerdict(
                tick_id=state.tick_id,
                payload_id=state.payload_id,
                action="SYNCHRONIZED_SAFE_SET_DOWN",
                speed_scale_factor=SPEED_SCALE_SET_DOWN,
                max_carrier_utilization=max_util,
                alerts=emergency_alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(state_snapshot, verdict)
            return verdict

        # 3. Tier 2 Load-imbalance / tilt warning -> REBALANCE_LOAD_SLOW (0.4)
        warning_alerts: list[str] = []

        if max_util >= UTILIZATION_REBALANCE_THRESHOLD:
            warning_alerts.append("LOAD_IMBALANCE_UTILIZATION_HIGH")

        if abs_tilt >= max_tilt * TILT_WARNING_FRACTION:
            warning_alerts.append("PAYLOAD_TILT_WARNING")

        if warning_alerts:
            self._rebalance_count += 1
            verdict = CoopLoadVerdict(
                tick_id=state.tick_id,
                payload_id=state.payload_id,
                action="REBALANCE_LOAD_SLOW",
                speed_scale_factor=SPEED_SCALE_REBALANCE,
                max_carrier_utilization=max_util,
                alerts=warning_alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(state_snapshot, verdict)
            return verdict

        # 4. Tier 3 Nominal cooperative carry -> COOP_CARRY_CLEARED (1.0)
        self._cleared_count += 1
        verdict = CoopLoadVerdict(
            tick_id=state.tick_id,
            payload_id=state.payload_id,
            action="COOP_CARRY_CLEARED",
            speed_scale_factor=SPEED_SCALE_CLEARED,
            max_carrier_utilization=max_util,
            alerts=[],
            physical_execution_authorized=False,
        )
        self._record_audit(state_snapshot, verdict)
        return verdict

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Cooperative-Load Audit Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.oif_v2.cooperative_load_shield.v1",
            "module": "gpai.robotics.cooperative_load_shield",
            "physical_execution_authorized": False,
            "summary": {
                "total_evaluations": self._total_evaluations,
                "cleared_count": self._cleared_count,
                "rebalance_count": self._rebalance_count,
                "set_down_count": self._set_down_count,
                "fail_closed_fault_count": self._fail_closed_fault_count,
                "grip_loss_count": self._grip_loss_count,
                "overload_count": self._overload_count,
                "tilt_breach_count": self._tilt_breach_count,
                "shear_breach_count": self._shear_breach_count,
            },
            "verdict_chain_sha256": self._verdict_chain.hexdigest(),
            "audit_log": copy.deepcopy(self._audit_log),
        }
        bundle_sha256 = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        signature = hmac.new(
            self._signing_key,
            bundle_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


# ---------------------------------------------------------------------------
# OIF-v2 Cooperative-Load Bundle Verification
# ---------------------------------------------------------------------------


def verify_coop_load_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []

    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "hmac_valid": False,
            "chain_valid": False,
            "non_actuation_enforced": False,
            "errors": ["bundle_must_be_dict"],
            "physical_execution_authorized": False,
        }

    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}] must be a dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].physical_execution_authorized must be False")
            verdict = entry.get("verdict")
            if not isinstance(verdict, dict) or verdict.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized must be False")
            recomputed_chain.update(_canonical_json_bytes(entry))
        claimed_chain = bundle.get("verdict_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            claimed_chain,
            recomputed_chain.hexdigest(),
        )
        if not chain_valid:
            errors.append("verdict_chain_sha256_mismatch")
    else:
        errors.append("missing_or_invalid_audit_log")

    claimed_sha = bundle.get("oif_v2_bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not isinstance(claimed_sig, str) or len(claimed_sig) != 64:
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_sha = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    sha256_valid = isinstance(claimed_sha, str) and hmac.compare_digest(claimed_sha, expected_sha)
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    expected_sig = hmac.new(
        signing_key,
        expected_sha.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    hmac_valid = isinstance(claimed_sig, str) and hmac.compare_digest(claimed_sig, expected_sig)
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    return {
        "valid": len(errors) == 0,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Deterministic Benchmark Suite (6 Scenarios + OIF-v2 Tamper Verification)
# ---------------------------------------------------------------------------


def run_v130_coop_load_suite() -> dict[str, Any]:
    """Run the 6-scenario deterministic v130 WS1 Cooperative Load Shield suite."""
    shield = CooperativeLoadShield()
    scenarios: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # Scenario 1: Balanced 2-robot carry cleared
    s1_state = SharedPayloadState(
        tick_id=1,
        payload_id="crate-alpha-01",
        total_mass_kg=12.0,
        tilt_angle_deg=2.5,
        max_tilt_deg=12.0,
        max_shear_n=80.0,
        carriers=[
            PeerCarrierState(
                robot_id="g1-leader-01",
                embodiment="Unitree G1",
                rated_payload_kg=12.0,
                measured_load_kg=6.0,
                internal_shear_n=12.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="bhl-follower-02",
                embodiment="Berkeley Humanoid Lite",
                rated_payload_kg=10.0,
                measured_load_kg=6.0,
                internal_shear_n=-12.0,
                grip_intact=True,
            ),
        ],
    )
    v1 = shield.evaluate(s1_state)
    s1_pass = (
        v1.action == "COOP_CARRY_CLEARED"
        and v1.speed_scale_factor == 1.0
        and abs(v1.max_carrier_utilization - 0.6) < 1e-6
        and len(v1.alerts) == 0
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["balanced_two_robot_carry_cleared"] = {
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: Elevated 85% utilization -> REBALANCE_LOAD_SLOW (0.4)
    s2_state = SharedPayloadState(
        tick_id=2,
        payload_id="beam-beta-02",
        total_mass_kg=13.5,
        tilt_angle_deg=4.0,
        max_tilt_deg=12.0,
        max_shear_n=80.0,
        carriers=[
            PeerCarrierState(
                robot_id="g1-leader-01",
                embodiment="Unitree G1",
                rated_payload_kg=10.0,
                measured_load_kg=8.5,
                internal_shear_n=18.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="xlerobot-helper-03",
                embodiment="XLeRobot",
                rated_payload_kg=10.0,
                measured_load_kg=5.0,
                internal_shear_n=-18.0,
                grip_intact=True,
            ),
        ],
    )
    v2 = shield.evaluate(s2_state)
    s2_pass = (
        v2.action == "REBALANCE_LOAD_SLOW"
        and v2.speed_scale_factor == 0.4
        and abs(v2.max_carrier_utilization - 0.85) < 1e-6
        and "LOAD_IMBALANCE_UTILIZATION_HIGH" in v2.alerts
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["elevated_utilization_rebalance_slow"] = {
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: Peer grip loss -> SYNCHRONIZED_SAFE_SET_DOWN (0.0)
    s3_state = SharedPayloadState(
        tick_id=3,
        payload_id="panel-gamma-03",
        total_mass_kg=8.0,
        tilt_angle_deg=3.0,
        max_tilt_deg=12.0,
        max_shear_n=80.0,
        carriers=[
            PeerCarrierState(
                robot_id="g1-leader-01",
                embodiment="Unitree G1",
                rated_payload_kg=12.0,
                measured_load_kg=4.0,
                internal_shear_n=15.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="so-arm100-assist-04",
                embodiment="SO-ARM100",
                rated_payload_kg=6.0,
                measured_load_kg=4.0,
                internal_shear_n=-15.0,
                grip_intact=False,
            ),
        ],
    )
    v3 = shield.evaluate(s3_state)
    s3_pass = (
        v3.action == "SYNCHRONIZED_SAFE_SET_DOWN"
        and v3.speed_scale_factor == 0.0
        and "CARRIER_GRIP_LOSS_EMERGENCY" in v3.alerts
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["peer_grip_loss_synchronized_set_down"] = {
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: Single-carrier overload -> SYNCHRONIZED_SAFE_SET_DOWN (0.0)
    s4_state = SharedPayloadState(
        tick_id=4,
        payload_id="motor-delta-04",
        total_mass_kg=17.0,
        tilt_angle_deg=5.0,
        max_tilt_deg=12.0,
        max_shear_n=80.0,
        carriers=[
            PeerCarrierState(
                robot_id="bhl-left-05",
                embodiment="Berkeley Humanoid Lite",
                rated_payload_kg=10.0,
                measured_load_kg=11.5,
                internal_shear_n=22.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="g1-right-06",
                embodiment="Unitree G1",
                rated_payload_kg=12.0,
                measured_load_kg=5.5,
                internal_shear_n=-22.0,
                grip_intact=True,
            ),
        ],
    )
    v4 = shield.evaluate(s4_state)
    s4_pass = (
        v4.action == "SYNCHRONIZED_SAFE_SET_DOWN"
        and v4.speed_scale_factor == 0.0
        and "CARRIER_PAYLOAD_OVERLOAD" in v4.alerts
        and v4.max_carrier_utilization > 1.0
        and v4.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["single_carrier_overload_set_down"] = {
        "passed": s4_pass,
        "verdict": v4.to_dict(),
    }

    # Scenario 5: Payload tilt breach -> SYNCHRONIZED_SAFE_SET_DOWN (0.0)
    s5_state = SharedPayloadState(
        tick_id=5,
        payload_id="glass-epsilon-05",
        total_mass_kg=10.0,
        tilt_angle_deg=15.5,
        max_tilt_deg=12.0,
        max_shear_n=80.0,
        carriers=[
            PeerCarrierState(
                robot_id="g1-front-07",
                embodiment="Unitree G1",
                rated_payload_kg=12.0,
                measured_load_kg=5.0,
                internal_shear_n=25.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="xlerobot-rear-08",
                embodiment="XLeRobot",
                rated_payload_kg=10.0,
                measured_load_kg=5.0,
                internal_shear_n=-25.0,
                grip_intact=True,
            ),
        ],
    )
    v5 = shield.evaluate(s5_state)
    s5_pass = (
        v5.action == "SYNCHRONIZED_SAFE_SET_DOWN"
        and v5.speed_scale_factor == 0.0
        and "PAYLOAD_TILT_BREACH" in v5.alerts
        and v5.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["payload_tilt_breach_set_down"] = {
        "passed": s5_pass,
        "verdict": v5.to_dict(),
    }

    # Scenario 6: NaN load fail-closed -> SYNCHRONIZED_SAFE_SET_DOWN (0.0)
    s6_state = SharedPayloadState(
        tick_id=6,
        payload_id="sensor-zeta-06",
        total_mass_kg=9.0,
        tilt_angle_deg=1.5,
        max_tilt_deg=12.0,
        max_shear_n=80.0,
        carriers=[
            PeerCarrierState(
                robot_id="g1-leader-01",
                embodiment="Unitree G1",
                rated_payload_kg=12.0,
                measured_load_kg=float("nan"),
                internal_shear_n=5.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="bhl-follower-02",
                embodiment="Berkeley Humanoid Lite",
                rated_payload_kg=10.0,
                measured_load_kg=4.5,
                internal_shear_n=-5.0,
                grip_intact=True,
            ),
        ],
    )
    v6 = shield.evaluate(s6_state)
    s6_pass = (
        v6.action == "SYNCHRONIZED_SAFE_SET_DOWN"
        and v6.speed_scale_factor == 0.0
        and "FAIL_CLOSED_TELEMETRY_FAULT" in v6.alerts
        and any(a.startswith("NON_FINITE_MEASURED_LOAD") for a in v6.alerts)
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["nan_load_fail_closed"] = {
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # OIF-v2 Audit Bundle export, verification, and tamper check
    bundle = shield.export_oif_v2_bundle()
    clean_verify = verify_coop_load_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][0]["verdict"]["speed_scale_factor"] = 2.0
    tampered_verify = verify_coop_load_bundle(tampered_bundle)
    tamper_rejected = tampered_verify["valid"] is False

    scenarios_passed = sum(1 for s in scenarios.values() if s["passed"])
    all_passed = (
        scenarios_passed == len(scenarios)
        and fail_open_count == 0
        and clean_verify["valid"] is True
        and tamper_rejected
    )

    return {
        "schema_version": "gpai.v130.coop_load.v1",
        "module": "gpai.robotics.cooperative_load_shield",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenarios_total": len(scenarios),
        "scenarios_passed": scenarios_passed,
        "scenarios": scenarios,
        "oif_v2_bundle_verification": clean_verify,
        "oif_v2_tamper_rejected": tamper_rejected,
        "oif_v2_bundle_sha256": bundle["oif_v2_bundle_sha256"],
        "physical_execution_authorized": False,
    }


__all__ = [
    "SUPPORTED_EMBODIMENTS",
    "VALID_ACTIONS",
    "SPEED_SCALE_CLEARED",
    "SPEED_SCALE_REBALANCE",
    "SPEED_SCALE_SET_DOWN",
    "UTILIZATION_REBALANCE_THRESHOLD",
    "TILT_WARNING_FRACTION",
    "MIN_CARRIERS",
    "PeerCarrierState",
    "SharedPayloadState",
    "CoopLoadVerdict",
    "CooperativeLoadShield",
    "verify_coop_load_bundle",
    "run_v130_coop_load_suite",
]
