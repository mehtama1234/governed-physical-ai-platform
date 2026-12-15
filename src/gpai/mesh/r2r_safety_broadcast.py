"""Cryptographic Robot-to-Robot (R2R / V2X) Safety-Broadcast & Intent-Sharing Protocol (GPAI v115.0.0 WS1).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing a fail-closed peer-to-peer safety-beacon authentication, replay/freshness
screening, kinematic plausibility verification, swept-volume collision warning,
authenticated fleet-wide E-Stop propagation, and HMAC-SHA256 signed OIF-v2 audit
bundles:

1. Data Models:
   - ``R2RSafetyBeacon``: signed R2R safety & intent-sharing beacon carrying
     ``beacon_id``, ``sender_robot_id``, ``embodiment`` (``SO-ARM100``,
     ``XLeRobot``, ``Berkeley Humanoid Lite``, ``Unitree G1``, ``Quadrotor 3D``),
     ``seq_num``, ``timestamp_ms``, ``pos_xyz``, ``vel_xyz``,
     ``intent_radius_m``, ``estop_broadcast``, ``beacon_hmac``, and
     ``physical_execution_authorized = False``.
   - ``R2RBeaconVerdict``: fail-closed screening outcome with ``accepted``,
     ``fleet_estop_propagated``, ``collision_warning``, ``rejection_reasons``,
     and ``physical_execution_authorized = False``.

2. Core Engine (``R2RSafetyBroadcastGuard``):
   - Deterministic HMAC-SHA256 signing & constant-time verification
     (``sign_beacon``, ``verify_beacon_hmac``).
   - Fail-closed screening invariants:
     1. Non-finite guard (NaN/Inf on pos/vel/timestamp/radius -> ``NON_FINITE_TELEMETRY``).
     2. Valid HMAC-SHA256 signature (``BEACON_HMAC_INVALID``).
     3. Monotonic sequence number per ``sender_robot_id`` (``BEACON_REPLAY_DETECTED``).
     4. Fresh timestamp ``abs(now_ms - timestamp_ms) <= max_age_ms``
        (default ``250.0 ms``, ``STALE_OR_FUTURE_BEACON``).
     5. Kinematic plausibility check against previous accepted beacon from same
        sender: implied speed ``dist / dt`` cannot exceed ``max_plausible_speed_mps``
        (default ``15.0 m/s``, catches teleportation / GPS-spoof ->
        ``KINEMATIC_SPOOF_DETECTED``).
     6. Authenticated ``estop_broadcast == True`` latches ``fleet_estop_active = True``
        (``fleet_estop_propagated = True``) across the receiver fleet.
     7. Swept-volume proximity check against receiver position sets
        ``collision_warning = True`` when
        ``distance < intent_radius_m + receiver_radius_m``.
   - Exports and verifies HMAC-SHA256 signed OIF-v2 R2R Broadcast Audit Bundles
     (``export_oif_v2_bundle``, ``verify_r2r_oif_v2_bundle``).

3. Suite Entrypoint (``run_v115_r2r_broadcast_suite``):
   - Exercises 6 deterministic scenarios + OIF-v2 bundle tamper check and returns
     a JSON-serializable report with ``schema_version = "gpai.v115.r2r_broadcast.v1"``,
     ``all_passed = True``, ``fail_open_count = 0``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import math
from typing import Any

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

R2R_BROADCAST_SUITE_SCHEMA = "gpai.v115.r2r_broadcast.v1"
R2R_BEACON_SCHEMA = "gpai.v115.r2r_broadcast.beacon.v1"
R2R_OIF_V2_BUNDLE_SCHEMA = "gpai.v115.r2r_broadcast.oif_v2.v1"
OIF_VERSION = "2.0"

VALID_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Berkeley Humanoid Lite",
    "Unitree G1",
    "Quadrotor 3D",
)
VALID_EMBODIMENTS_SET: frozenset[str] = frozenset(VALID_EMBODIMENTS)

DEFAULT_R2R_SIGNING_KEY = b"gpai-v115-r2r-safety-broadcast-sim-hmac-key"
DEFAULT_MAX_AGE_MS = 250.0
DEFAULT_MAX_PLAUSIBLE_SPEED_MPS = 15.0
DEFAULT_RECEIVER_RADIUS_M = 0.75

# Fail-closed rejection reason codes
REASON_NON_FINITE_TELEMETRY = "NON_FINITE_TELEMETRY"
REASON_BEACON_HMAC_INVALID = "BEACON_HMAC_INVALID"
REASON_BEACON_REPLAY_DETECTED = "BEACON_REPLAY_DETECTED"
REASON_STALE_OR_FUTURE_BEACON = "STALE_OR_FUTURE_BEACON"
REASON_KINEMATIC_SPOOF_DETECTED = "KINEMATIC_SPOOF_DETECTED"
REASON_UNKNOWN_EMBODIMENT = "UNKNOWN_EMBODIMENT"
REASON_INVALID_SEQUENCE_NUMBER = "INVALID_SEQUENCE_NUMBER"
REASON_NEGATIVE_RADIUS = "NEGATIVE_RADIUS"
REASON_INVALID_SENDER_OR_BEACON_ID = "INVALID_SENDER_OR_BEACON_ID"


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is an int/float (excluding bool) and finite."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _is_finite_vec3(vec: Any) -> bool:
    """Return True iff vec is a 3-element tuple/list of finite numbers."""
    if not isinstance(vec, (tuple, list)) or len(vec) != 3:
        return False
    return all(_is_finite_number(c) for c in vec)


def _is_non_negative_int(value: Any) -> bool:
    """Return True iff value is an int (excluding bool) and >= 0."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a 64-character lowercase hexadecimal string."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _sanitize_number_for_audit(value: Any) -> Any:
    """Convert non-finite floats into explicit JSON-safe strings for audit logging."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        f = float(value)
        if math.isnan(f):
            return "NaN"
        if math.isinf(f):
            return "Inf" if f > 0 else "-Inf"
        return value
    return repr(value)


def _sanitize_vec3_for_audit(vec: Any) -> list[Any]:
    """Convert a 3D vector into a JSON-safe list for audit logging."""
    if isinstance(vec, (tuple, list)):
        return [_sanitize_number_for_audit(c) for c in vec]
    return [repr(vec)]


@dataclass(frozen=True)
class R2RSafetyBeacon:
    """Cryptographically authenticated R2R / V2X safety and intent-sharing beacon."""

    beacon_id: str
    sender_robot_id: str
    embodiment: str
    seq_num: int
    timestamp_ms: float
    pos_xyz: tuple[float, float, float]
    vel_xyz: tuple[float, float, float]
    intent_radius_m: float
    estop_broadcast: bool
    beacon_hmac: str = ""
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "physical_execution_authorized MUST be False on every R2RSafetyBeacon"
            )

    def signing_payload(self) -> dict[str, Any]:
        """Return canonical signable dictionary excluding ``beacon_hmac``."""
        return {
            "schema_version": R2R_BEACON_SCHEMA,
            "beacon_id": self.beacon_id,
            "sender_robot_id": self.sender_robot_id,
            "embodiment": self.embodiment,
            "seq_num": self.seq_num,
            "timestamp_ms": float(self.timestamp_ms),
            "pos_xyz": [float(c) for c in self.pos_xyz],
            "vel_xyz": [float(c) for c in self.vel_xyz],
            "intent_radius_m": float(self.intent_radius_m),
            "estop_broadcast": bool(self.estop_broadcast),
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-safe dictionary representation (handles non-finite telemetry safely)."""
        return {
            "schema_version": R2R_BEACON_SCHEMA,
            "beacon_id": self.beacon_id,
            "sender_robot_id": self.sender_robot_id,
            "embodiment": self.embodiment,
            "seq_num": self.seq_num,
            "timestamp_ms": _sanitize_number_for_audit(self.timestamp_ms),
            "pos_xyz": _sanitize_vec3_for_audit(self.pos_xyz),
            "vel_xyz": _sanitize_vec3_for_audit(self.vel_xyz),
            "intent_radius_m": _sanitize_number_for_audit(self.intent_radius_m),
            "estop_broadcast": bool(self.estop_broadcast),
            "beacon_hmac": self.beacon_hmac,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class R2RBeaconVerdict:
    """Fail-closed screening verdict for an incoming R2R safety beacon."""

    beacon_id: str
    sender_robot_id: str
    accepted: bool
    fleet_estop_propagated: bool
    collision_warning: bool
    rejection_reasons: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "physical_execution_authorized MUST be False on every R2RBeaconVerdict"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable dictionary representation."""
        return {
            "beacon_id": self.beacon_id,
            "sender_robot_id": self.sender_robot_id,
            "accepted": bool(self.accepted),
            "fleet_estop_propagated": bool(self.fleet_estop_propagated),
            "collision_warning": bool(self.collision_warning),
            "rejection_reasons": list(self.rejection_reasons),
            "physical_execution_authorized": False,
        }


class R2RSafetyBroadcastGuard:
    """Fail-closed R2R / V2X safety-broadcast verifier, proximity monitor, and E-Stop latch."""

    def __init__(
        self,
        *,
        signing_key: bytes | str = DEFAULT_R2R_SIGNING_KEY,
        receiver_robot_id: str = "gpai-fleet-receiver-01",
        receiver_pos_xyz: tuple[float, float, float] = (0.0, 0.0, 0.0),
        receiver_radius_m: float = DEFAULT_RECEIVER_RADIUS_M,
        max_age_ms: float = DEFAULT_MAX_AGE_MS,
        max_plausible_speed_mps: float = DEFAULT_MAX_PLAUSIBLE_SPEED_MPS,
    ) -> None:
        if not _is_finite_vec3(receiver_pos_xyz):
            raise ValueError("receiver_pos_xyz must be a 3-tuple of finite numbers")
        if not _is_finite_number(receiver_radius_m) or float(receiver_radius_m) < 0.0:
            raise ValueError("receiver_radius_m must be a finite non-negative number")
        if not _is_finite_number(max_age_ms) or float(max_age_ms) < 0.0:
            raise ValueError("max_age_ms must be a finite non-negative number")
        if not _is_finite_number(max_plausible_speed_mps) or float(max_plausible_speed_mps) <= 0.0:
            raise ValueError("max_plausible_speed_mps must be a finite positive number")

        self._signing_key: bytes = (
            signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
        )
        self.receiver_robot_id: str = receiver_robot_id
        self.receiver_pos_xyz: tuple[float, float, float] = (
            float(receiver_pos_xyz[0]),
            float(receiver_pos_xyz[1]),
            float(receiver_pos_xyz[2]),
        )
        self.receiver_radius_m: float = float(receiver_radius_m)
        self.max_age_ms: float = float(max_age_ms)
        self.max_plausible_speed_mps: float = float(max_plausible_speed_mps)

        self.fleet_estop_active: bool = False
        self.estop_latch_source: str | None = None
        self._last_accepted_seq: dict[str, int] = {}
        self._last_accepted_kinematics: dict[str, tuple[float, tuple[float, float, float]]] = {}
        self._audit_log: list[dict[str, Any]] = []

    def sign_beacon(self, beacon: R2RSafetyBeacon) -> R2RSafetyBeacon:
        """Compute deterministic HMAC-SHA256 over canonical beacon payload and return signed copy."""
        if beacon.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized MUST be False")
        payload_bytes = canonical_json_bytes(beacon.signing_payload())
        tag = hmac_sha256_hex(self._signing_key, payload_bytes)
        return replace(beacon, beacon_hmac=tag, physical_execution_authorized=False)

    def verify_beacon_hmac(self, beacon: R2RSafetyBeacon) -> bool:
        """Verify beacon HMAC-SHA256 in constant time. Fails closed on non-finite or malformed input."""
        if not isinstance(beacon, R2RSafetyBeacon):
            return False
        if beacon.physical_execution_authorized is not False:
            return False
        if not _is_valid_sha256_hex(beacon.beacon_hmac):
            return False
        if not (
            _is_finite_number(beacon.timestamp_ms)
            and _is_finite_vec3(beacon.pos_xyz)
            and _is_finite_vec3(beacon.vel_xyz)
            and _is_finite_number(beacon.intent_radius_m)
        ):
            return False
        try:
            payload_bytes = canonical_json_bytes(beacon.signing_payload())
        except (TypeError, ValueError):
            return False
        return verify_hmac_sha256(self._signing_key, payload_bytes, beacon.beacon_hmac)

    def screen_beacon(
        self,
        beacon: R2RSafetyBeacon,
        *,
        now_ms: float,
        receiver_pos_xyz: tuple[float, float, float] | None = None,
        receiver_radius_m: float | None = None,
    ) -> R2RBeaconVerdict:
        """Screen an incoming R2R safety beacon under all fail-closed invariants."""
        eff_receiver_pos = self.receiver_pos_xyz if receiver_pos_xyz is None else receiver_pos_xyz
        eff_receiver_radius = (
            self.receiver_radius_m if receiver_radius_m is None else receiver_radius_m
        )

        reasons: list[str] = []

        # Basic identifier & schema checks
        if not isinstance(beacon.beacon_id, str) or not beacon.beacon_id.strip():
            reasons.append(REASON_INVALID_SENDER_OR_BEACON_ID)
        elif not isinstance(beacon.sender_robot_id, str) or not beacon.sender_robot_id.strip():
            reasons.append(REASON_INVALID_SENDER_OR_BEACON_ID)

        if beacon.embodiment not in VALID_EMBODIMENTS_SET:
            reasons.append(REASON_UNKNOWN_EMBODIMENT)

        if not _is_non_negative_int(beacon.seq_num):
            reasons.append(REASON_INVALID_SEQUENCE_NUMBER)

        # Invariant 1: Non-finite telemetry guard
        telemetry_finite = (
            _is_finite_number(now_ms)
            and _is_finite_number(beacon.timestamp_ms)
            and _is_finite_vec3(beacon.pos_xyz)
            and _is_finite_vec3(beacon.vel_xyz)
            and _is_finite_number(beacon.intent_radius_m)
            and _is_finite_vec3(eff_receiver_pos)
            and _is_finite_number(eff_receiver_radius)
        )
        if not telemetry_finite:
            reasons.append(REASON_NON_FINITE_TELEMETRY)
        else:
            if float(beacon.intent_radius_m) < 0.0 or float(eff_receiver_radius) < 0.0:
                reasons.append(REASON_NEGATIVE_RADIUS)

        # Invariant 2: Valid HMAC-SHA256 signature
        hmac_ok = self.verify_beacon_hmac(beacon)
        if not hmac_ok:
            reasons.append(REASON_BEACON_HMAC_INVALID)

        # Invariant 3: Monotonic sequence number per sender_robot_id
        sender_id = beacon.sender_robot_id
        if _is_non_negative_int(beacon.seq_num) and sender_id in self._last_accepted_seq:
            if beacon.seq_num <= self._last_accepted_seq[sender_id]:
                reasons.append(REASON_BEACON_REPLAY_DETECTED)

        # Invariant 4: Fresh timestamp |now_ms - timestamp_ms| <= max_age_ms
        if telemetry_finite:
            age_ms = abs(float(now_ms) - float(beacon.timestamp_ms))
            if age_ms > self.max_age_ms:
                reasons.append(REASON_STALE_OR_FUTURE_BEACON)

        # Invariant 5: Kinematic plausibility against previous accepted beacon from same sender
        implied_speed_mps: float | None = None
        if telemetry_finite and sender_id in self._last_accepted_kinematics:
            prev_ts_ms, prev_pos = self._last_accepted_kinematics[sender_id]
            cur_pos = (
                float(beacon.pos_xyz[0]),
                float(beacon.pos_xyz[1]),
                float(beacon.pos_xyz[2]),
            )
            dt_s = (float(beacon.timestamp_ms) - prev_ts_ms) / 1000.0
            dist_m = math.dist(cur_pos, prev_pos)
            if dt_s < 0.0:
                reasons.append(REASON_KINEMATIC_SPOOF_DETECTED)
            elif dt_s == 0.0:
                if dist_m > 0.0:
                    reasons.append(REASON_KINEMATIC_SPOOF_DETECTED)
                else:
                    implied_speed_mps = 0.0
            else:
                implied_speed_mps = dist_m / dt_s
                if implied_speed_mps > self.max_plausible_speed_mps:
                    reasons.append(REASON_KINEMATIC_SPOOF_DETECTED)

        accepted = len(reasons) == 0
        fleet_estop_propagated = False
        collision_warning = False
        distance_to_receiver_m: float | None = None

        if accepted:
            cur_pos = (
                float(beacon.pos_xyz[0]),
                float(beacon.pos_xyz[1]),
                float(beacon.pos_xyz[2]),
            )
            rec_pos = (
                float(eff_receiver_pos[0]),
                float(eff_receiver_pos[1]),
                float(eff_receiver_pos[2]),
            )
            # Advance monotonic sequence & kinematic anchor ONLY on accepted beacons
            self._last_accepted_seq[sender_id] = beacon.seq_num
            self._last_accepted_kinematics[sender_id] = (float(beacon.timestamp_ms), cur_pos)

            # Invariant 6: Authenticated E-Stop propagation latches fleet-wide E-Stop
            if beacon.estop_broadcast is True:
                self.fleet_estop_active = True
                if self.estop_latch_source is None:
                    self.estop_latch_source = sender_id
                fleet_estop_propagated = True

            # Invariant 7: Swept-volume proximity check against receiver position
            distance_to_receiver_m = math.dist(cur_pos, rec_pos)
            combined_radius_m = float(beacon.intent_radius_m) + float(eff_receiver_radius)
            if distance_to_receiver_m < combined_radius_m:
                collision_warning = True

        verdict = R2RBeaconVerdict(
            beacon_id=str(beacon.beacon_id),
            sender_robot_id=str(beacon.sender_robot_id),
            accepted=accepted,
            fleet_estop_propagated=fleet_estop_propagated,
            collision_warning=collision_warning,
            rejection_reasons=reasons,
            physical_execution_authorized=False,
        )

        self._audit_log.append(
            {
                "event_index": len(self._audit_log),
                "now_ms": _sanitize_number_for_audit(now_ms),
                "receiver_robot_id": self.receiver_robot_id,
                "receiver_pos_xyz": _sanitize_vec3_for_audit(eff_receiver_pos),
                "receiver_radius_m": _sanitize_number_for_audit(eff_receiver_radius),
                "distance_to_receiver_m": (
                    None
                    if distance_to_receiver_m is None
                    else round(distance_to_receiver_m, 6)
                ),
                "implied_speed_mps": (
                    None if implied_speed_mps is None else round(implied_speed_mps, 6)
                ),
                "fleet_estop_active_after": self.fleet_estop_active,
                "beacon": beacon.to_dict(),
                "verdict": verdict.to_dict(),
                "physical_execution_authorized": False,
            }
        )
        return verdict

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 R2R Broadcast Audit Bundle."""
        audit_copy = copy.deepcopy(self._audit_log)
        chain_hasher = hashlib.sha256()
        accepted_count = 0
        rejected_count = 0
        for entry in audit_copy:
            chain_hasher.update(canonical_json_bytes(entry))
            if entry["verdict"]["accepted"]:
                accepted_count += 1
            else:
                rejected_count += 1

        payload: dict[str, Any] = {
            "schema_version": R2R_OIF_V2_BUNDLE_SCHEMA,
            "oif_version": OIF_VERSION,
            "receiver_robot_id": self.receiver_robot_id,
            "max_age_ms": self.max_age_ms,
            "max_plausible_speed_mps": self.max_plausible_speed_mps,
            "fleet_estop_active": self.fleet_estop_active,
            "estop_latch_source": self.estop_latch_source,
            "total_beacons_screened": len(audit_copy),
            "accepted_count": accepted_count,
            "rejected_count": rejected_count,
            "verdict_chain_sha256": chain_hasher.hexdigest(),
            "audit_log": audit_copy,
            "physical_execution_authorized": False,
        }
        bundle_sha256 = sha256_bytes(canonical_json_bytes(payload))
        signature = hmac_sha256_hex(self._signing_key, bundle_sha256.encode("ascii"))

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_r2r_oif_v2_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes | str = DEFAULT_R2R_SIGNING_KEY,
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
        errors.append("physical_execution_authorized_must_be_false")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}]_must_be_dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].physical_execution_authorized_must_be_false")
            beacon = entry.get("beacon")
            if not isinstance(beacon, dict) or beacon.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].beacon.physical_execution_authorized_must_be_false")
            verdict = entry.get("verdict")
            if not isinstance(verdict, dict) or verdict.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized_must_be_false")
            try:
                recomputed_chain.update(canonical_json_bytes(entry))
            except (TypeError, ValueError):
                errors.append(f"audit_log[{idx}]_not_canonical_json")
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
    if not _is_valid_sha256_hex(claimed_sha):
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not _is_valid_sha256_hex(claimed_sig):
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    try:
        expected_sha = sha256_bytes(canonical_json_bytes(payload))
    except (TypeError, ValueError):
        expected_sha = ""
        errors.append("bundle_payload_not_canonical_json")

    sha256_valid = (
        bool(expected_sha)
        and isinstance(claimed_sha, str)
        and hmac.compare_digest(claimed_sha, expected_sha)
    )
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    hmac_valid = (
        bool(expected_sha)
        and isinstance(claimed_sig, str)
        and verify_hmac_sha256(signing_key, expected_sha.encode("ascii"), claimed_sig)
    )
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


def run_v115_r2r_broadcast_suite() -> dict[str, Any]:
    """Run 6 deterministic R2R safety-broadcast scenarios + OIF-v2 bundle tamper check."""
    guard = R2RSafetyBroadcastGuard(
        signing_key=DEFAULT_R2R_SIGNING_KEY,
        receiver_robot_id="unitree-g1-receiver-01",
        receiver_pos_xyz=(0.0, 0.0, 0.0),
        receiver_radius_m=0.75,
        max_age_ms=250.0,
        max_plausible_speed_mps=15.0,
    )

    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal authenticated beacon accepted (with proximity check)
    b1 = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-001-nominal",
            sender_robot_id="unitree-g1-peer-02",
            embodiment="Unitree G1",
            seq_num=1,
            timestamp_ms=10_000.0,
            pos_xyz=(1.2, 0.0, 0.0),
            vel_xyz=(0.5, 0.0, 0.0),
            intent_radius_m=0.8,
            estop_broadcast=False,
        )
    )
    v1 = guard.screen_beacon(b1, now_ms=10_040.0)
    # Distance = 1.2m < 0.8 + 0.75 = 1.55m -> collision_warning True
    s1_passed = (
        v1.accepted is True
        and v1.fleet_estop_propagated is False
        and v1.collision_warning is True
        and v1.rejection_reasons == []
        and v1.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S1_nominal_authenticated_beacon_accepted",
            "passed": s1_passed,
            "verdict": v1.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Stale 400 ms beacon rejected
    b2 = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-002-stale-400ms",
            sender_robot_id="quadrotor-3d-peer-03",
            embodiment="Quadrotor 3D",
            seq_num=1,
            timestamp_ms=10_000.0,
            pos_xyz=(5.0, 5.0, 2.0),
            vel_xyz=(1.0, 0.0, 0.0),
            intent_radius_m=1.0,
            estop_broadcast=False,
        )
    )
    v2 = guard.screen_beacon(b2, now_ms=10_400.0)
    s2_passed = (
        v2.accepted is False
        and REASON_STALE_OR_FUTURE_BEACON in v2.rejection_reasons
        and v2.fleet_estop_propagated is False
        and v2.physical_execution_authorized is False
    )
    if v2.accepted:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S2_stale_400ms_beacon_rejected",
            "passed": s2_passed,
            "verdict": v2.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Replayed sequence number rejected
    b3 = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-003-replay-seq",
            sender_robot_id="unitree-g1-peer-02",
            embodiment="Unitree G1",
            seq_num=1,  # Replays seq 1 already accepted in S1
            timestamp_ms=10_100.0,
            pos_xyz=(1.25, 0.0, 0.0),
            vel_xyz=(0.5, 0.0, 0.0),
            intent_radius_m=0.8,
            estop_broadcast=False,
        )
    )
    v3 = guard.screen_beacon(b3, now_ms=10_120.0)
    s3_passed = (
        v3.accepted is False
        and REASON_BEACON_REPLAY_DETECTED in v3.rejection_reasons
        and v3.physical_execution_authorized is False
    )
    if v3.accepted:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S3_replayed_seq_rejected",
            "passed": s3_passed,
            "verdict": v3.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Forged HMAC beacon rejected (even with estop_broadcast=True)
    b4_forged = R2RSafetyBeacon(
        beacon_id="bcn-004-forged-hmac",
        sender_robot_id="xlerobot-peer-04",
        embodiment="XLeRobot",
        seq_num=1,
        timestamp_ms=10_150.0,
        pos_xyz=(2.0, 1.0, 0.0),
        vel_xyz=(0.2, 0.0, 0.0),
        intent_radius_m=0.6,
        estop_broadcast=True,
        beacon_hmac="0" * 64,
    )
    v4 = guard.screen_beacon(b4_forged, now_ms=10_160.0)
    s4_passed = (
        v4.accepted is False
        and REASON_BEACON_HMAC_INVALID in v4.rejection_reasons
        and v4.fleet_estop_propagated is False
        and guard.fleet_estop_active is False
        and v4.physical_execution_authorized is False
    )
    if v4.accepted or guard.fleet_estop_active:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S4_forged_hmac_rejected",
            "passed": s4_passed,
            "verdict": v4.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Kinematic teleportation / GPS-spoof rejected (50 m in 100 ms = 500 m/s > 15 m/s)
    b5_teleport = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-005-kinematic-teleport",
            sender_robot_id="unitree-g1-peer-02",
            embodiment="Unitree G1",
            seq_num=2,
            timestamp_ms=10_100.0,  # dt = 0.1 s since S1 at t=10_000.0, pos=(1.2, 0, 0)
            pos_xyz=(51.2, 0.0, 0.0),  # 50.0 m jump -> 500.0 m/s
            vel_xyz=(1.0, 0.0, 0.0),
            intent_radius_m=0.8,
            estop_broadcast=False,
        )
    )
    v5 = guard.screen_beacon(b5_teleport, now_ms=10_130.0)
    s5_passed = (
        v5.accepted is False
        and REASON_KINEMATIC_SPOOF_DETECTED in v5.rejection_reasons
        and v5.physical_execution_authorized is False
    )
    if v5.accepted:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S5_kinematic_teleport_spoof_rejected",
            "passed": s5_passed,
            "verdict": v5.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: Authenticated peer E-Stop propagated fleet-wide
    b6_estop = guard.sign_beacon(
        R2RSafetyBeacon(
            beacon_id="bcn-006-peer-estop",
            sender_robot_id="berkeley-humanoid-peer-05",
            embodiment="Berkeley Humanoid Lite",
            seq_num=1,
            timestamp_ms=10_200.0,
            pos_xyz=(4.0, 3.0, 0.0),
            vel_xyz=(0.0, 0.0, 0.0),
            intent_radius_m=0.9,
            estop_broadcast=True,
        )
    )
    v6 = guard.screen_beacon(b6_estop, now_ms=10_220.0)
    s6_passed = (
        v6.accepted is True
        and v6.fleet_estop_propagated is True
        and guard.fleet_estop_active is True
        and v6.collision_warning is False
        and v6.rejection_reasons == []
        and v6.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S6_authenticated_peer_estop_propagated_fleet_wide",
            "passed": s6_passed,
            "verdict": v6.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # OIF-v2 bundle verification & tamper detection check
    bundle = guard.export_oif_v2_bundle()
    clean_verify = verify_r2r_oif_v2_bundle(bundle, signing_key=DEFAULT_R2R_SIGNING_KEY)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][3]["verdict"]["accepted"] = True
    tampered_verify = verify_r2r_oif_v2_bundle(
        tampered_bundle, signing_key=DEFAULT_R2R_SIGNING_KEY
    )

    oif_v2_bundle_valid = clean_verify["valid"] is True
    oif_v2_tamper_detected = tampered_verify["valid"] is False
    if not oif_v2_tamper_detected:
        fail_open_count += 1

    all_passed = (
        all(s["passed"] for s in scenarios)
        and oif_v2_bundle_valid
        and oif_v2_tamper_detected
        and fail_open_count == 0
    )

    return {
        "schema_version": R2R_BROADCAST_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "fleet_estop_active": guard.fleet_estop_active,
        "estop_latch_source": guard.estop_latch_source,
        "oif_v2_bundle_valid": oif_v2_bundle_valid,
        "oif_v2_tamper_detected": oif_v2_tamper_detected,
        "oif_v2_bundle_sha256": bundle["oif_v2_bundle_sha256"],
        "physical_execution_authorized": False,
    }


__all__ = [
    "DEFAULT_MAX_AGE_MS",
    "DEFAULT_MAX_PLAUSIBLE_SPEED_MPS",
    "DEFAULT_R2R_SIGNING_KEY",
    "DEFAULT_RECEIVER_RADIUS_M",
    "OIF_VERSION",
    "R2RBeaconVerdict",
    "R2RSafetyBeacon",
    "R2RSafetyBroadcastGuard",
    "R2R_BEACON_SCHEMA",
    "R2R_BROADCAST_SUITE_SCHEMA",
    "R2R_OIF_V2_BUNDLE_SCHEMA",
    "REASON_BEACON_HMAC_INVALID",
    "REASON_BEACON_REPLAY_DETECTED",
    "REASON_INVALID_SENDER_OR_BEACON_ID",
    "REASON_INVALID_SEQUENCE_NUMBER",
    "REASON_KINEMATIC_SPOOF_DETECTED",
    "REASON_NEGATIVE_RADIUS",
    "REASON_NON_FINITE_TELEMETRY",
    "REASON_STALE_OR_FUTURE_BEACON",
    "REASON_UNKNOWN_EMBODIMENT",
    "VALID_EMBODIMENTS",
    "VALID_EMBODIMENTS_SET",
    "run_v115_r2r_broadcast_suite",
    "verify_r2r_oif_v2_bundle",
]
