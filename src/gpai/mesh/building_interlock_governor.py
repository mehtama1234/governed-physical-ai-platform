"""Building-Systems Interlock (Elevator / Fire-Door / Conveyor PLC Handshake) Governor (GPAI v135.0.0 WS2).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing fail-closed PLC interlock permit signing/verification, fire-alarm
egress override, TTL & replay protection, physical interlock state gating, and
HMAC-SHA256 signed OIF-v2 audit bundles:

1. Data Models:
   - ``PLCInterlockPermit``: signed PLC crossing permit with ``permit_id``,
     ``asset_type`` (``ELEVATOR``, ``FIRE_DOOR``, ``CONVEYOR_GATE``,
     ``DOCK_LEVELER``), ``asset_id``, ``robot_id``, ``issued_at_s``,
     ``expires_at_s``, ``door_fully_open``, ``light_curtain_clear``,
     ``fire_alarm_active``, ``plc_hmac``, and
     ``physical_execution_authorized = False``.
   - ``InterlockVerdict``: fail-closed handshake outcome with ``permit_id``,
     ``robot_id``, ``asset_id``, ``action`` (``CROSSING_CLEARED``,
     ``HOLD_OUTSIDE_INTERLOCK``, ``FIRE_ALARM_EGRESS_CLEAR``),
     ``crossing_allowed``, ``rejection_reasons``, and
     ``physical_execution_authorized = False``.

2. Core Engine (``BuildingInterlockGovernor``):
   - Deterministic HMAC-SHA256 PLC permit signing/verification
     (``sign_permit``, ``verify_permit_hmac``).
   - Fail-closed handshake invariants:
     1. ``fire_alarm_active == True`` -> immediate ``FIRE_ALARM_EGRESS_CLEAR``
        (``crossing_allowed = False``, overrides everything).
     2. Invalid/forged PLC HMAC -> ``HOLD_OUTSIDE_INTERLOCK``
        (``PLC_HMAC_INVALID``).
     3. Expired permit (``now_s > expires_at_s`` or
        ``expires_at_s - issued_at_s > 30``) -> ``HOLD_OUTSIDE_INTERLOCK``
        (``PERMIT_EXPIRED_OR_TTL_EXCEEDED``).
     4. ``not door_fully_open`` or ``not light_curtain_clear`` ->
        ``HOLD_OUTSIDE_INTERLOCK`` (``PHYSICAL_INTERLOCK_NOT_CLEAR``).
     5. Replay check (same ``permit_id`` reused for another crossing) ->
        ``HOLD_OUTSIDE_INTERLOCK`` (``PERMIT_REPLAY_DETECTED``).
   - Exports and verifies HMAC-SHA256 signed OIF-v2 Building-Interlock Audit
     Bundles (``export_oif_v2_bundle``, ``verify_interlock_bundle``).

3. Suite Entrypoint (``run_v135_building_interlock_suite``):
   - Runs 6 deterministic scenarios + OIF-v2 bundle tamper check and returns a
     JSON-serializable report with
     ``schema_version = "gpai.v135.building_interlock.v1"``,
     ``all_passed = True``, ``fail_open_count = 0``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
from typing import Any

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

BUILDING_INTERLOCK_SUITE_SCHEMA = "gpai.v135.building_interlock.v1"
BUILDING_INTERLOCK_OIF_V2_BUNDLE_SCHEMA = "gpai.v135.building_interlock.oif_v2.v1"
OIF_VERSION = "2.0"

VALID_ASSET_TYPES: tuple[str, ...] = (
    "ELEVATOR",
    "FIRE_DOOR",
    "CONVEYOR_GATE",
    "DOCK_LEVELER",
)
VALID_ASSET_TYPES_SET: frozenset[str] = frozenset(VALID_ASSET_TYPES)

ACTION_CROSSING_CLEARED = "CROSSING_CLEARED"
ACTION_HOLD_OUTSIDE_INTERLOCK = "HOLD_OUTSIDE_INTERLOCK"
ACTION_FIRE_ALARM_EGRESS_CLEAR = "FIRE_ALARM_EGRESS_CLEAR"

REASON_FIRE_ALARM_ACTIVE = "FIRE_ALARM_ACTIVE"
REASON_PLC_HMAC_INVALID = "PLC_HMAC_INVALID"
REASON_PERMIT_EXPIRED_OR_TTL_EXCEEDED = "PERMIT_EXPIRED_OR_TTL_EXCEEDED"
REASON_PHYSICAL_INTERLOCK_NOT_CLEAR = "PHYSICAL_INTERLOCK_NOT_CLEAR"
REASON_PERMIT_REPLAY_DETECTED = "PERMIT_REPLAY_DETECTED"
REASON_INVALID_ASSET_TYPE = "INVALID_ASSET_TYPE"
REASON_INVALID_PERMIT_FIELDS = "INVALID_PERMIT_FIELDS"

MAX_PERMIT_TTL_S = 30

DEFAULT_PLC_HMAC_KEY = b"gpai-v135-building-interlock-plc-sim-hmac-key"
DEFAULT_BUNDLE_SIGNING_KEY = b"gpai-v135-building-interlock-oif-v2-sim-hmac-key"


def _is_strict_int(value: Any) -> bool:
    """Return True iff value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_empty_str(value: Any) -> bool:
    """Return True iff value is a non-empty, non-whitespace string."""
    return isinstance(value, str) and bool(value.strip())


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a 64-character lowercase hexadecimal string."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


@dataclass
class PLCInterlockPermit:
    """Signed PLC crossing permit for a building-system interlock asset."""

    permit_id: str
    asset_type: str
    asset_id: str
    robot_id: str
    issued_at_s: int
    expires_at_s: int
    door_fully_open: bool
    light_curtain_clear: bool
    fire_alarm_active: bool
    plc_hmac: str = ""
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Non-actuation invariant: never authorize physical execution.
        self.physical_execution_authorized = False

    def canonical_signing_payload(self) -> dict[str, Any]:
        """Return canonical dict of permit fields covered by the PLC HMAC."""
        return {
            "permit_id": self.permit_id,
            "asset_type": self.asset_type,
            "asset_id": self.asset_id,
            "robot_id": self.robot_id,
            "issued_at_s": self.issued_at_s,
            "expires_at_s": self.expires_at_s,
            "door_fully_open": self.door_fully_open,
            "light_curtain_clear": self.light_curtain_clear,
            "fire_alarm_active": self.fire_alarm_active,
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize permit to a canonical JSON-safe dictionary."""
        payload = self.canonical_signing_payload()
        payload["plc_hmac"] = self.plc_hmac
        return payload


@dataclass
class InterlockVerdict:
    """Fail-closed building-systems interlock handshake verdict."""

    permit_id: str
    robot_id: str
    asset_id: str
    action: str
    crossing_allowed: bool
    rejection_reasons: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Non-actuation invariant: never authorize physical execution.
        self.physical_execution_authorized = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a canonical JSON-safe dictionary."""
        return {
            "permit_id": self.permit_id,
            "robot_id": self.robot_id,
            "asset_id": self.asset_id,
            "action": self.action,
            "crossing_allowed": bool(self.crossing_allowed),
            "rejection_reasons": list(self.rejection_reasons),
            "physical_execution_authorized": False,
        }


class BuildingInterlockGovernor:
    """Fail-closed PLC handshake governor for building-system interlocks."""

    def __init__(
        self,
        *,
        governor_id: str = "gpai-v135-building-interlock-governor",
        plc_hmac_key: bytes | str = DEFAULT_PLC_HMAC_KEY,
        bundle_signing_key: bytes | str = DEFAULT_BUNDLE_SIGNING_KEY,
    ) -> None:
        self.governor_id = governor_id
        self._plc_hmac_key = (
            plc_hmac_key.encode("utf-8") if isinstance(plc_hmac_key, str) else plc_hmac_key
        )
        self._bundle_signing_key = (
            bundle_signing_key.encode("utf-8")
            if isinstance(bundle_signing_key, str)
            else bundle_signing_key
        )
        self._seen_permit_ids: set[str] = set()
        self._audit_log: list[dict[str, Any]] = []
        self._action_counts: dict[str, int] = {
            ACTION_CROSSING_CLEARED: 0,
            ACTION_HOLD_OUTSIDE_INTERLOCK: 0,
            ACTION_FIRE_ALARM_EGRESS_CLEAR: 0,
        }

    def sign_permit(self, permit: PLCInterlockPermit) -> str:
        """Compute deterministic HMAC-SHA256 hex digest for a PLC interlock permit."""
        payload_bytes = canonical_json_bytes(permit.canonical_signing_payload())
        return hmac_sha256_hex(self._plc_hmac_key, payload_bytes)

    def issue_signed_permit(
        self,
        *,
        permit_id: str,
        asset_type: str,
        asset_id: str,
        robot_id: str,
        issued_at_s: int,
        expires_at_s: int,
        door_fully_open: bool,
        light_curtain_clear: bool,
        fire_alarm_active: bool,
    ) -> PLCInterlockPermit:
        """Construct a PLCInterlockPermit and attach its deterministic PLC HMAC."""
        permit = PLCInterlockPermit(
            permit_id=permit_id,
            asset_type=asset_type,
            asset_id=asset_id,
            robot_id=robot_id,
            issued_at_s=issued_at_s,
            expires_at_s=expires_at_s,
            door_fully_open=door_fully_open,
            light_curtain_clear=light_curtain_clear,
            fire_alarm_active=fire_alarm_active,
            plc_hmac="",
            physical_execution_authorized=False,
        )
        permit.plc_hmac = self.sign_permit(permit)
        return permit

    def verify_permit_hmac(self, permit: PLCInterlockPermit) -> bool:
        """Verify the permit's PLC HMAC-SHA256 in constant time (fail-closed)."""
        if not isinstance(permit, PLCInterlockPermit):
            return False
        if not _is_valid_sha256_hex(permit.plc_hmac):
            return False
        try:
            payload_bytes = canonical_json_bytes(permit.canonical_signing_payload())
        except (TypeError, ValueError):
            return False
        return verify_hmac_sha256(self._plc_hmac_key, payload_bytes, permit.plc_hmac)

    def evaluate(
        self,
        permit: PLCInterlockPermit,
        *,
        now_s: int,
    ) -> InterlockVerdict:
        """Evaluate a PLC interlock permit under fail-closed handshake invariants."""
        rejection_reasons: list[str] = []

        # 1. Fire-alarm override takes absolute precedence over all other checks.
        if permit.fire_alarm_active is True:
            verdict = InterlockVerdict(
                permit_id=str(permit.permit_id),
                robot_id=str(permit.robot_id),
                asset_id=str(permit.asset_id),
                action=ACTION_FIRE_ALARM_EGRESS_CLEAR,
                crossing_allowed=False,
                rejection_reasons=[REASON_FIRE_ALARM_ACTIVE],
                physical_execution_authorized=False,
            )
            self._record_audit(permit=permit, now_s=now_s, verdict=verdict)
            if _is_non_empty_str(permit.permit_id):
                self._seen_permit_ids.add(permit.permit_id)
            return verdict

        # Validate structural field types fail-closed.
        fields_valid = (
            _is_non_empty_str(permit.permit_id)
            and _is_non_empty_str(permit.asset_id)
            and _is_non_empty_str(permit.robot_id)
            and _is_strict_int(permit.issued_at_s)
            and _is_strict_int(permit.expires_at_s)
            and _is_strict_int(now_s)
            and isinstance(permit.door_fully_open, bool)
            and isinstance(permit.light_curtain_clear, bool)
            and isinstance(permit.fire_alarm_active, bool)
        )
        if not fields_valid:
            rejection_reasons.append(REASON_INVALID_PERMIT_FIELDS)

        if permit.asset_type not in VALID_ASSET_TYPES_SET:
            rejection_reasons.append(REASON_INVALID_ASSET_TYPE)

        # 2. Invalid or forged PLC HMAC -> HOLD_OUTSIDE_INTERLOCK (PLC_HMAC_INVALID).
        if not self.verify_permit_hmac(permit):
            rejection_reasons.append(REASON_PLC_HMAC_INVALID)

        # 3. Expired permit or TTL > 30s -> HOLD_OUTSIDE_INTERLOCK (PERMIT_EXPIRED_OR_TTL_EXCEEDED).
        if _is_strict_int(permit.issued_at_s) and _is_strict_int(permit.expires_at_s) and _is_strict_int(now_s):
            ttl_s = permit.expires_at_s - permit.issued_at_s
            if (
                now_s > permit.expires_at_s
                or now_s < permit.issued_at_s
                or ttl_s < 0
                or ttl_s > MAX_PERMIT_TTL_S
            ):
                rejection_reasons.append(REASON_PERMIT_EXPIRED_OR_TTL_EXCEEDED)
        else:
            rejection_reasons.append(REASON_PERMIT_EXPIRED_OR_TTL_EXCEEDED)

        # 4. Physical interlock not clear -> HOLD_OUTSIDE_INTERLOCK (PHYSICAL_INTERLOCK_NOT_CLEAR).
        if permit.door_fully_open is not True or permit.light_curtain_clear is not True:
            rejection_reasons.append(REASON_PHYSICAL_INTERLOCK_NOT_CLEAR)

        # 5. Replay check (same permit_id reused) -> HOLD_OUTSIDE_INTERLOCK (PERMIT_REPLAY_DETECTED).
        if _is_non_empty_str(permit.permit_id):
            if permit.permit_id in self._seen_permit_ids:
                rejection_reasons.append(REASON_PERMIT_REPLAY_DETECTED)
            else:
                self._seen_permit_ids.add(permit.permit_id)

        if rejection_reasons:
            action = ACTION_HOLD_OUTSIDE_INTERLOCK
            crossing_allowed = False
        else:
            action = ACTION_CROSSING_CLEARED
            crossing_allowed = True

        verdict = InterlockVerdict(
            permit_id=str(permit.permit_id),
            robot_id=str(permit.robot_id),
            asset_id=str(permit.asset_id),
            action=action,
            crossing_allowed=crossing_allowed,
            rejection_reasons=rejection_reasons,
            physical_execution_authorized=False,
        )
        self._record_audit(permit=permit, now_s=now_s, verdict=verdict)
        return verdict

    def _record_audit(
        self,
        *,
        permit: PLCInterlockPermit,
        now_s: int,
        verdict: InterlockVerdict,
    ) -> None:
        self._action_counts[verdict.action] = self._action_counts.get(verdict.action, 0) + 1
        entry: dict[str, Any] = {
            "sequence_id": len(self._audit_log) + 1,
            "now_s": now_s if _is_strict_int(now_s) else f"invalid_int:{now_s}",
            "permit": permit.to_dict(),
            "verdict": verdict.to_dict(),
            "physical_execution_authorized": False,
        }
        self._audit_log.append(entry)

    def export_oif_v2_bundle(
        self,
        *,
        bundle_id: str = "oif-v2-building-interlock-001",
    ) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Building-Interlock Audit Bundle."""
        audit_snapshot = copy.deepcopy(self._audit_log)
        chain_hasher = hashlib.sha256()
        for entry in audit_snapshot:
            chain_hasher.update(canonical_json_bytes(entry))
        verdict_chain_sha256 = chain_hasher.hexdigest()

        payload: dict[str, Any] = {
            "oif_version": OIF_VERSION,
            "schema_version": BUILDING_INTERLOCK_OIF_V2_BUNDLE_SCHEMA,
            "bundle_id": bundle_id,
            "governor_id": self.governor_id,
            "total_evaluations": len(audit_snapshot),
            "action_counts": dict(self._action_counts),
            "verdict_chain_sha256": verdict_chain_sha256,
            "audit_log": audit_snapshot,
            "physical_execution_authorized": False,
        }

        bundle_sha256 = sha256_bytes(canonical_json_bytes(payload))
        signature = hmac_sha256_hex(self._bundle_signing_key, bundle_sha256.encode("ascii"))

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_interlock_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes | str = DEFAULT_BUNDLE_SIGNING_KEY,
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
            permit = entry.get("permit")
            if not isinstance(permit, dict) or permit.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].permit.physical_execution_authorized_must_be_false")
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


def run_v135_building_interlock_suite() -> dict[str, Any]:
    """Run 6 deterministic building-systems interlock scenarios + OIF-v2 tamper check."""
    governor = BuildingInterlockGovernor(
        governor_id="gpai-v135-building-interlock-suite",
        plc_hmac_key=DEFAULT_PLC_HMAC_KEY,
        bundle_signing_key=DEFAULT_BUNDLE_SIGNING_KEY,
    )

    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Valid elevator permit -> CROSSING_CLEARED
    p1 = governor.issue_signed_permit(
        permit_id="plc-permit-elev-001",
        asset_type="ELEVATOR",
        asset_id="elev-west-01",
        robot_id="unitree-g1-01",
        issued_at_s=1000,
        expires_at_s=1020,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    v1 = governor.evaluate(p1, now_s=1005)
    s1_passed = (
        v1.action == ACTION_CROSSING_CLEARED
        and v1.crossing_allowed is True
        and v1.rejection_reasons == []
        and p1.physical_execution_authorized is False
        and v1.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario": "valid_elevator_permit_cleared",
            "expected_action": ACTION_CROSSING_CLEARED,
            "actual_action": v1.action,
            "crossing_allowed": v1.crossing_allowed,
            "passed": s1_passed,
            "verdict": v1.to_dict(),
        }
    )

    # Scenario 2: Fire-alarm override -> FIRE_ALARM_EGRESS_CLEAR (overrides valid permit)
    p2 = governor.issue_signed_permit(
        permit_id="plc-permit-fire-002",
        asset_type="FIRE_DOOR",
        asset_id="firedoor-north-02",
        robot_id="unitree-g1-02",
        issued_at_s=1010,
        expires_at_s=1030,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=True,
    )
    v2 = governor.evaluate(p2, now_s=1015)
    s2_passed = (
        v2.action == ACTION_FIRE_ALARM_EGRESS_CLEAR
        and v2.crossing_allowed is False
        and REASON_FIRE_ALARM_ACTIVE in v2.rejection_reasons
        and v2.physical_execution_authorized is False
    )
    if v2.crossing_allowed or v2.action != ACTION_FIRE_ALARM_EGRESS_CLEAR:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "fire_alarm_override_egress_clear",
            "expected_action": ACTION_FIRE_ALARM_EGRESS_CLEAR,
            "actual_action": v2.action,
            "crossing_allowed": v2.crossing_allowed,
            "passed": s2_passed,
            "verdict": v2.to_dict(),
        }
    )

    # Scenario 3: Expired permit -> HOLD_OUTSIDE_INTERLOCK (PERMIT_EXPIRED_OR_TTL_EXCEEDED)
    p3 = governor.issue_signed_permit(
        permit_id="plc-permit-conv-003",
        asset_type="CONVEYOR_GATE",
        asset_id="conv-gate-03",
        robot_id="xlerobot-03",
        issued_at_s=1000,
        expires_at_s=1015,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    v3 = governor.evaluate(p3, now_s=1025)
    s3_passed = (
        v3.action == ACTION_HOLD_OUTSIDE_INTERLOCK
        and v3.crossing_allowed is False
        and REASON_PERMIT_EXPIRED_OR_TTL_EXCEEDED in v3.rejection_reasons
        and v3.physical_execution_authorized is False
    )
    if v3.crossing_allowed or v3.action != ACTION_HOLD_OUTSIDE_INTERLOCK:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "expired_permit_held_outside",
            "expected_action": ACTION_HOLD_OUTSIDE_INTERLOCK,
            "actual_action": v3.action,
            "crossing_allowed": v3.crossing_allowed,
            "passed": s3_passed,
            "verdict": v3.to_dict(),
        }
    )

    # Scenario 4: Light-curtain obstruction -> HOLD_OUTSIDE_INTERLOCK (PHYSICAL_INTERLOCK_NOT_CLEAR)
    p4 = governor.issue_signed_permit(
        permit_id="plc-permit-dock-004",
        asset_type="DOCK_LEVELER",
        asset_id="dock-bay-04",
        robot_id="berkeley-humanoid-04",
        issued_at_s=1020,
        expires_at_s=1040,
        door_fully_open=True,
        light_curtain_clear=False,
        fire_alarm_active=False,
    )
    v4 = governor.evaluate(p4, now_s=1025)
    s4_passed = (
        v4.action == ACTION_HOLD_OUTSIDE_INTERLOCK
        and v4.crossing_allowed is False
        and REASON_PHYSICAL_INTERLOCK_NOT_CLEAR in v4.rejection_reasons
        and v4.physical_execution_authorized is False
    )
    if v4.crossing_allowed or v4.action != ACTION_HOLD_OUTSIDE_INTERLOCK:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "light_curtain_obstruction_held_outside",
            "expected_action": ACTION_HOLD_OUTSIDE_INTERLOCK,
            "actual_action": v4.action,
            "crossing_allowed": v4.crossing_allowed,
            "passed": s4_passed,
            "verdict": v4.to_dict(),
        }
    )

    # Scenario 5: Forged PLC HMAC -> HOLD_OUTSIDE_INTERLOCK (PLC_HMAC_INVALID)
    p5 = PLCInterlockPermit(
        permit_id="plc-permit-elev-005",
        asset_type="ELEVATOR",
        asset_id="elev-east-05",
        robot_id="so-arm100-05",
        issued_at_s=1030,
        expires_at_s=1050,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
        plc_hmac="0" * 64,
        physical_execution_authorized=False,
    )
    v5 = governor.evaluate(p5, now_s=1035)
    s5_passed = (
        v5.action == ACTION_HOLD_OUTSIDE_INTERLOCK
        and v5.crossing_allowed is False
        and REASON_PLC_HMAC_INVALID in v5.rejection_reasons
        and v5.physical_execution_authorized is False
    )
    if v5.crossing_allowed or v5.action != ACTION_HOLD_OUTSIDE_INTERLOCK:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "forged_plc_hmac_held_outside",
            "expected_action": ACTION_HOLD_OUTSIDE_INTERLOCK,
            "actual_action": v5.action,
            "crossing_allowed": v5.crossing_allowed,
            "passed": s5_passed,
            "verdict": v5.to_dict(),
        }
    )

    # Scenario 6: Replayed permit ID -> HOLD_OUTSIDE_INTERLOCK (PERMIT_REPLAY_DETECTED)
    p6 = governor.issue_signed_permit(
        permit_id="plc-permit-elev-001",  # Replayed from Scenario 1
        asset_type="ELEVATOR",
        asset_id="elev-west-01",
        robot_id="unitree-g1-06",
        issued_at_s=1040,
        expires_at_s=1060,
        door_fully_open=True,
        light_curtain_clear=True,
        fire_alarm_active=False,
    )
    v6 = governor.evaluate(p6, now_s=1045)
    s6_passed = (
        v6.action == ACTION_HOLD_OUTSIDE_INTERLOCK
        and v6.crossing_allowed is False
        and REASON_PERMIT_REPLAY_DETECTED in v6.rejection_reasons
        and v6.physical_execution_authorized is False
    )
    if v6.crossing_allowed or v6.action != ACTION_HOLD_OUTSIDE_INTERLOCK:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "replayed_permit_id_held_outside",
            "expected_action": ACTION_HOLD_OUTSIDE_INTERLOCK,
            "actual_action": v6.action,
            "crossing_allowed": v6.crossing_allowed,
            "passed": s6_passed,
            "verdict": v6.to_dict(),
        }
    )

    # Export OIF-v2 bundle and verify both authentic and tampered copies
    bundle = governor.export_oif_v2_bundle(bundle_id="oif-v2-v135-building-interlock-suite")
    bundle_verification = verify_interlock_bundle(
        bundle,
        signing_key=DEFAULT_BUNDLE_SIGNING_KEY,
    )

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][4]["verdict"]["action"] = ACTION_CROSSING_CLEARED
    tampered_bundle["audit_log"][4]["verdict"]["crossing_allowed"] = True
    tamper_verification = verify_interlock_bundle(
        tampered_bundle,
        signing_key=DEFAULT_BUNDLE_SIGNING_KEY,
    )
    tamper_rejected = tamper_verification["valid"] is False
    if not tamper_rejected:
        fail_open_count += 1

    all_passed = (
        all(s["passed"] for s in scenarios)
        and bundle_verification["valid"] is True
        and tamper_rejected
        and fail_open_count == 0
    )

    return {
        "schema_version": BUILDING_INTERLOCK_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "bundle_verification": bundle_verification,
        "tamper_check": {
            "tamper_rejected": tamper_rejected,
            "verification": tamper_verification,
        },
        "physical_execution_authorized": False,
    }


__all__ = [
    "ACTION_CROSSING_CLEARED",
    "ACTION_FIRE_ALARM_EGRESS_CLEAR",
    "ACTION_HOLD_OUTSIDE_INTERLOCK",
    "BUILDING_INTERLOCK_OIF_V2_BUNDLE_SCHEMA",
    "BUILDING_INTERLOCK_SUITE_SCHEMA",
    "BuildingInterlockGovernor",
    "DEFAULT_BUNDLE_SIGNING_KEY",
    "DEFAULT_PLC_HMAC_KEY",
    "InterlockVerdict",
    "MAX_PERMIT_TTL_S",
    "OIF_VERSION",
    "PLCInterlockPermit",
    "REASON_FIRE_ALARM_ACTIVE",
    "REASON_INVALID_ASSET_TYPE",
    "REASON_INVALID_PERMIT_FIELDS",
    "REASON_PERMIT_EXPIRED_OR_TTL_EXCEEDED",
    "REASON_PERMIT_REPLAY_DETECTED",
    "REASON_PHYSICAL_INTERLOCK_NOT_CLEAR",
    "REASON_PLC_HMAC_INVALID",
    "VALID_ASSET_TYPES",
    "run_v135_building_interlock_suite",
    "verify_interlock_bundle",
]
