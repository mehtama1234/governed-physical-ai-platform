"""Multi-Robot Intersection & Right-of-Way (ROW) Spatio-Temporal Governor (GPAI v145.0.0 WS2).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing fail-closed multi-robot intersection right-of-way arbitration:

1. Data Models:
   - ``IntersectionReservationRequest``: HMAC-SHA256 signed spatio-temporal
     reservation request for a shared intersection ``zone_id`` over half-open
     interval ``[start_ms, end_ms)``, carrying ``priority`` (``>= 100`` denotes
     an emergency vehicle), optional ``waiting_for_zone`` / ``held_zone`` wait-for
     graph metadata, and unconditional ``physical_execution_authorized = False``.
   - ``IntersectionROWVerdict``: fail-closed arbitration outcome with ``action``
     in ``{RESERVATION_GRANTED, YIELD_HOLD_SAFE, DEADLOCK_YIELD_BREAK,
     EMERGENCY_PREEMPT_CLEAR, RESERVATION_REJECTED}``, ``rejection_reasons``,
     ``preempted_robots``, sealed HMAC-SHA256 ``oif_v2_bundle``,
     ``attestation_hmac``, and unconditional
     ``physical_execution_authorized = False``.

2. Core Engine (``IntersectionROWGovernor``):
   - Authenticates every request via constant-time HMAC-SHA256 verification
     (``sign_request`` helper provided); forged or empty signatures fail closed
     with ``INVALID_RESERVATION_SIGNATURE``.
   - Rejects invalid time windows (``end_ms <= start_ms``, duration
     ``> 30_000 ms``, or negative timestamps) and malformed fields fail-closed.
   - Enforces spatio-temporal mutual exclusion per ``zone_id`` over half-open
     ``[start_ms, end_ms)`` intervals; overlapping requests from different
     non-emergency robots receive ``YIELD_HOLD_SAFE`` (``granted = False``).
   - Supports emergency preemption (``priority >= 100``): preempts overlapping
     non-emergency holders in ``zone_id`` and returns ``EMERGENCY_PREEMPT_CLEAR``
     with ``preempted_robots`` populated.
   - Provides deterministic wait-for graph cycle detection
     (``detect_deadlock_cycles()``) and priority-ordered deadlock breaking
     (``DEADLOCK_YIELD_BREAK`` for the lowest-priority robot in a cycle).
   - Seals every verdict with an HMAC-SHA256 OIF-v2 bundle verified by
     ``verify_intersection_oif_v2_bundle(...) -> bool``.

3. Suite Entrypoint (``run_v145_intersection_row_suite``):
   - Runs 6 deterministic scenarios and returns a JSON-serializable report with
     ``schema_version = "gpai.v145.intersection_row.v1"``, ``all_passed = True``,
     ``fail_open_count = 0``, ``scenario_count = 6``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import hmac
import json
from typing import Any

INTERSECTION_ROW_SUITE_SCHEMA = "gpai.v145.intersection_row.v1"
INTERSECTION_ROW_OIF_V2_BUNDLE_SCHEMA = "gpai.v145.intersection_row.oif_v2.v1"
OIF_VERSION = "2.0"

ACTION_RESERVATION_GRANTED = "RESERVATION_GRANTED"
ACTION_YIELD_HOLD_SAFE = "YIELD_HOLD_SAFE"
ACTION_DEADLOCK_YIELD_BREAK = "DEADLOCK_YIELD_BREAK"
ACTION_EMERGENCY_PREEMPT_CLEAR = "EMERGENCY_PREEMPT_CLEAR"
ACTION_RESERVATION_REJECTED = "RESERVATION_REJECTED"

VALID_ACTIONS: frozenset[str] = frozenset(
    {
        ACTION_RESERVATION_GRANTED,
        ACTION_YIELD_HOLD_SAFE,
        ACTION_DEADLOCK_YIELD_BREAK,
        ACTION_EMERGENCY_PREEMPT_CLEAR,
        ACTION_RESERVATION_REJECTED,
    }
)

REASON_INVALID_RESERVATION_SIGNATURE = "INVALID_RESERVATION_SIGNATURE"
REASON_INVALID_TIME_WINDOW = "INVALID_TIME_WINDOW"
REASON_NEGATIVE_TIMESTAMP = "NEGATIVE_TIMESTAMP"
REASON_WINDOW_DURATION_EXCEEDED = "WINDOW_DURATION_EXCEEDED"
REASON_INVALID_REQUEST_FIELDS = "INVALID_REQUEST_FIELDS"
REASON_SPATIOTEMPORAL_CONFLICT_YIELD = "SPATIOTEMPORAL_CONFLICT_YIELD"
REASON_EMERGENCY_CONFLICT_YIELD = "EMERGENCY_CONFLICT_YIELD"
REASON_DEADLOCK_CYCLE_DETECTED = "DEADLOCK_CYCLE_DETECTED"

EMERGENCY_PRIORITY_THRESHOLD = 100
MAX_RESERVATION_WINDOW_MS = 30_000

DEFAULT_ROW_HMAC_MATERIAL = b"gpai-v145-intersection-row-sim-hmac-material"


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload to deterministic compact UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    """Compute lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def _hmac_sha256_hex(key: bytes | str, data: bytes) -> str:
    """Compute lowercase HMAC-SHA256 hex digest."""
    key_bytes = key.encode("utf-8") if isinstance(key, str) else key
    return hmac.new(key_bytes, data, hashlib.sha256).hexdigest()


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


def _windows_overlap(start_a: int, end_a: int, start_b: int, end_b: int) -> bool:
    """Return True iff half-open intervals [start_a, end_a) and [start_b, end_b) overlap."""
    return start_a < end_b and start_b < end_a


@dataclass
class IntersectionReservationRequest:
    """Signed spatio-temporal reservation request for a shared intersection zone."""

    request_id: str
    robot_id: str
    embodiment: str
    zone_id: str
    priority: int
    start_ms: int
    end_ms: int
    waiting_for_zone: str | None = None
    held_zone: str | None = None
    signature_hmac: str = ""
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Unconditional non-actuation invariant.
        self.physical_execution_authorized = False

    def canonical_signing_payload(self) -> dict[str, Any]:
        """Return canonical dict of request fields covered by HMAC-SHA256."""
        return {
            "request_id": self.request_id,
            "robot_id": self.robot_id,
            "embodiment": self.embodiment,
            "zone_id": self.zone_id,
            "priority": self.priority,
            "start_ms": self.start_ms,
            "end_ms": self.end_ms,
            "waiting_for_zone": self.waiting_for_zone,
            "held_zone": self.held_zone,
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize request to a JSON-safe dictionary."""
        payload = self.canonical_signing_payload()
        payload["signature_hmac"] = self.signature_hmac
        return payload


@dataclass
class IntersectionROWVerdict:
    """Fail-closed intersection right-of-way arbitration verdict."""

    request_id: str
    robot_id: str
    zone_id: str
    granted: bool
    action: str
    rejection_reasons: tuple[str, ...]
    preempted_robots: tuple[str, ...]
    oif_v2_bundle: dict[str, Any]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        # Unconditional non-actuation invariant.
        self.physical_execution_authorized = False
        self.rejection_reasons = tuple(self.rejection_reasons)
        self.preempted_robots = tuple(self.preempted_robots)

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a canonical JSON-safe dictionary."""
        return {
            "request_id": self.request_id,
            "robot_id": self.robot_id,
            "zone_id": self.zone_id,
            "granted": bool(self.granted),
            "action": self.action,
            "rejection_reasons": list(self.rejection_reasons),
            "preempted_robots": list(self.preempted_robots),
            "oif_v2_bundle": copy.deepcopy(self.oif_v2_bundle),
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": False,
        }


def sign_request(
    request: IntersectionReservationRequest,
    signing_key: bytes | str = DEFAULT_ROW_HMAC_MATERIAL,
) -> str:
    """Compute deterministic HMAC-SHA256 hex signature for a reservation request."""
    payload_bytes = _canonical_json_bytes(request.canonical_signing_payload())
    return _hmac_sha256_hex(signing_key, payload_bytes)


def verify_intersection_oif_v2_bundle(
    bundle: dict[str, Any],
    signing_key: bytes | str = DEFAULT_ROW_HMAC_MATERIAL,
) -> bool:
    """Verify SHA-256 digest, HMAC-SHA256 signature, schema, and non-actuation invariant."""
    if not isinstance(bundle, dict):
        return False
    if bundle.get("oif_version") != OIF_VERSION:
        return False
    if bundle.get("schema_version") != INTERSECTION_ROW_OIF_V2_BUNDLE_SCHEMA:
        return False
    if bundle.get("physical_execution_authorized") is not False:
        return False
    if bundle.get("action") not in VALID_ACTIONS:
        return False

    claimed_sha = bundle.get("bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not _is_valid_sha256_hex(claimed_sha) or not _is_valid_sha256_hex(claimed_sig):
        return False

    payload = {
        key: value
        for key, value in bundle.items()
        if key not in ("bundle_sha256", "hmac_signature")
    }
    try:
        expected_sha = _sha256_hex(_canonical_json_bytes(payload))
    except (TypeError, ValueError):
        return False

    if not hmac.compare_digest(claimed_sha, expected_sha):
        return False

    expected_sig = _hmac_sha256_hex(signing_key, expected_sha.encode("ascii"))
    return hmac.compare_digest(claimed_sig, expected_sig)


@dataclass(frozen=True)
class _ActiveReservation:
    """Internal record of an active spatio-temporal zone reservation."""

    request_id: str
    robot_id: str
    embodiment: str
    zone_id: str
    priority: int
    start_ms: int
    end_ms: int


class IntersectionROWGovernor:
    """Fail-closed spatio-temporal intersection & right-of-way governor."""

    def __init__(
        self,
        *,
        governor_id: str = "gpai-v145-intersection-row-governor",
        signing_key: bytes | str = DEFAULT_ROW_HMAC_MATERIAL,
    ) -> None:
        self.governor_id = governor_id
        self._signing_key: bytes = (
            signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
        )
        # zone_id -> list of active reservations
        self._reservations_by_zone: dict[str, list[_ActiveReservation]] = {}
        # robot_id -> set of zones explicitly declared as held
        self._declared_held_zones: dict[str, set[str]] = {}
        # robot_id -> set of zones the robot is waiting for
        self._waiting_for_zones: dict[str, set[str]] = {}
        # robot_id -> latest known priority for deterministic deadlock tie-breaking
        self._robot_priorities: dict[str, int] = {}
        self._sequence_counter: int = 0
        self._verdict_history: list[IntersectionROWVerdict] = []

    def sign_request(self, request: IntersectionReservationRequest) -> str:
        """Compute deterministic HMAC-SHA256 hex digest for a reservation request."""
        return sign_request(request, self._signing_key)

    def create_signed_request(
        self,
        *,
        request_id: str,
        robot_id: str,
        embodiment: str,
        zone_id: str,
        priority: int,
        start_ms: int,
        end_ms: int,
        waiting_for_zone: str | None = None,
        held_zone: str | None = None,
    ) -> IntersectionReservationRequest:
        """Construct and sign an IntersectionReservationRequest."""
        req = IntersectionReservationRequest(
            request_id=request_id,
            robot_id=robot_id,
            embodiment=embodiment,
            zone_id=zone_id,
            priority=priority,
            start_ms=start_ms,
            end_ms=end_ms,
            waiting_for_zone=waiting_for_zone,
            held_zone=held_zone,
            signature_hmac="",
            physical_execution_authorized=False,
        )
        req.signature_hmac = self.sign_request(req)
        return req

    def verify_request_signature(self, request: IntersectionReservationRequest) -> bool:
        """Verify request HMAC-SHA256 signature in constant time (fail-closed)."""
        if not isinstance(request, IntersectionReservationRequest):
            return False
        if not _is_valid_sha256_hex(request.signature_hmac):
            return False
        try:
            expected = self.sign_request(request)
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(request.signature_hmac, expected)

    def _build_sealed_verdict(
        self,
        *,
        request_id: str,
        robot_id: str,
        zone_id: str,
        granted: bool,
        action: str,
        rejection_reasons: tuple[str, ...] = (),
        preempted_robots: tuple[str, ...] = (),
    ) -> IntersectionROWVerdict:
        """Seal a verdict with an HMAC-SHA256 OIF-v2 audit bundle."""
        self._sequence_counter += 1
        reasons_tuple = tuple(rejection_reasons)
        preempted_tuple = tuple(preempted_robots)

        bundle_payload: dict[str, Any] = {
            "oif_version": OIF_VERSION,
            "schema_version": INTERSECTION_ROW_OIF_V2_BUNDLE_SCHEMA,
            "governor_id": self.governor_id,
            "sequence_id": self._sequence_counter,
            "request_id": request_id,
            "robot_id": robot_id,
            "zone_id": zone_id,
            "granted": bool(granted),
            "action": action,
            "rejection_reasons": list(reasons_tuple),
            "preempted_robots": list(preempted_tuple),
            "physical_execution_authorized": False,
        }
        bundle_sha256 = _sha256_hex(_canonical_json_bytes(bundle_payload))
        attestation_hmac = _hmac_sha256_hex(
            self._signing_key, bundle_sha256.encode("ascii")
        )

        bundle = dict(bundle_payload)
        bundle["bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = attestation_hmac

        verdict = IntersectionROWVerdict(
            request_id=request_id,
            robot_id=robot_id,
            zone_id=zone_id,
            granted=bool(granted),
            action=action,
            rejection_reasons=reasons_tuple,
            preempted_robots=preempted_tuple,
            oif_v2_bundle=bundle,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )
        self._verdict_history.append(verdict)
        return verdict

    def _validate_request_fields(
        self, request: IntersectionReservationRequest
    ) -> list[str]:
        """Validate request fields and time window bounds fail-closed."""
        reasons: list[str] = []
        if not (
            _is_non_empty_str(request.request_id)
            and _is_non_empty_str(request.robot_id)
            and _is_non_empty_str(request.embodiment)
            and _is_non_empty_str(request.zone_id)
            and _is_strict_int(request.priority)
        ):
            reasons.append(REASON_INVALID_REQUEST_FIELDS)

        if request.waiting_for_zone is not None and not _is_non_empty_str(
            request.waiting_for_zone
        ):
            reasons.append(REASON_INVALID_REQUEST_FIELDS)
        if request.held_zone is not None and not _is_non_empty_str(request.held_zone):
            reasons.append(REASON_INVALID_REQUEST_FIELDS)

        if not (_is_strict_int(request.start_ms) and _is_strict_int(request.end_ms)):
            reasons.append(REASON_INVALID_TIME_WINDOW)
        else:
            if request.start_ms < 0 or request.end_ms < 0:
                reasons.append(REASON_NEGATIVE_TIMESTAMP)
            if request.end_ms <= request.start_ms:
                reasons.append(REASON_INVALID_TIME_WINDOW)
            elif (request.end_ms - request.start_ms) > MAX_RESERVATION_WINDOW_MS:
                reasons.append(REASON_WINDOW_DURATION_EXCEEDED)

        # Deduplicate while preserving deterministic order.
        deduped: list[str] = []
        for reason in reasons:
            if reason not in deduped:
                deduped.append(reason)
        return deduped

    def _zone_holders(self) -> dict[str, set[str]]:
        """Map each zone_id to the set of robot_ids currently holding it."""
        holders: dict[str, set[str]] = {}
        for zone_id, reservations in self._reservations_by_zone.items():
            for res in reservations:
                holders.setdefault(zone_id, set()).add(res.robot_id)
        for robot_id, zones in self._declared_held_zones.items():
            for zone_id in zones:
                holders.setdefault(zone_id, set()).add(robot_id)
        return holders

    def build_wait_for_graph(self) -> dict[str, tuple[str, ...]]:
        """Build deterministic wait-for adjacency map: robot_id -> sorted waited-on robot_ids."""
        holders = self._zone_holders()
        graph: dict[str, set[str]] = {}
        for robot_id, waited_zones in self._waiting_for_zones.items():
            targets: set[str] = set()
            for zone_id in waited_zones:
                for holder_id in holders.get(zone_id, set()):
                    if holder_id != robot_id:
                        targets.add(holder_id)
            if targets:
                graph[robot_id] = targets
        return {
            robot_id: tuple(sorted(targets))
            for robot_id, targets in sorted(graph.items())
        }

    def detect_deadlock_cycles(self) -> list[tuple[str, ...]]:
        """Deterministically detect all elementary directed cycles in the wait-for graph.

        Each cycle is canonicalized by rotating so the lexicographically smallest
        ``robot_id`` appears first, and the list of cycles is returned sorted.
        """
        graph = self.build_wait_for_graph()
        nodes = sorted(graph.keys())
        cycles_set: set[tuple[str, ...]] = set()

        for start_node in nodes:
            stack: list[tuple[str, list[str]]] = [(start_node, [start_node])]
            while stack:
                current, path = stack.pop()
                for neighbor in graph.get(current, ()):
                    if neighbor == start_node and len(path) >= 2:
                        min_idx = min(range(len(path)), key=lambda i: path[i])
                        canonical = tuple(path[min_idx:] + path[:min_idx])
                        cycles_set.add(canonical)
                    elif neighbor > start_node and neighbor not in path:
                        stack.append((neighbor, path + [neighbor]))

        return sorted(cycles_set)

    def _release_robot_state(self, robot_id: str) -> None:
        """Release all active reservations, held-zone claims, and wait edges for a robot."""
        for zone_id in list(self._reservations_by_zone.keys()):
            remaining = [
                res
                for res in self._reservations_by_zone[zone_id]
                if res.robot_id != robot_id
            ]
            if remaining:
                self._reservations_by_zone[zone_id] = remaining
            else:
                del self._reservations_by_zone[zone_id]
        self._declared_held_zones.pop(robot_id, None)
        self._waiting_for_zones.pop(robot_id, None)

    def release_robot(self, robot_id: str) -> None:
        """Public helper to release all reservations and wait edges held by a robot."""
        self._release_robot_state(robot_id)

    def _select_deadlock_victim(self, cycle: tuple[str, ...]) -> str:
        """Select lowest-priority robot in a cycle (deterministic tie-break by robot_id)."""
        return min(
            cycle,
            key=lambda rid: (self._robot_priorities.get(rid, 0), rid),
        )

    def resolve_deadlocks(self) -> list[IntersectionROWVerdict]:
        """Break all detected wait-for deadlock cycles by yielding the lowest-priority robot."""
        verdicts: list[IntersectionROWVerdict] = []
        while True:
            cycles = self.detect_deadlock_cycles()
            if not cycles:
                break
            cycle = cycles[0]
            victim = self._select_deadlock_victim(cycle)
            waited_zones = sorted(self._waiting_for_zones.get(victim, set()))
            zone_id = waited_zones[0] if waited_zones else "UNSPECIFIED_ZONE"
            self._release_robot_state(victim)
            verdict = self._build_sealed_verdict(
                request_id=f"deadlock-break-{self._sequence_counter + 1}",
                robot_id=victim,
                zone_id=zone_id,
                granted=False,
                action=ACTION_DEADLOCK_YIELD_BREAK,
                rejection_reasons=(REASON_DEADLOCK_CYCLE_DETECTED,),
                preempted_robots=(),
            )
            verdicts.append(verdict)
        return verdicts

    def request_reservation(
        self, request: IntersectionReservationRequest
    ) -> IntersectionROWVerdict:
        """Evaluate a spatio-temporal intersection reservation request fail-closed."""
        req_id = request.request_id if isinstance(request.request_id, str) else ""
        robot_id = request.robot_id if isinstance(request.robot_id, str) else ""
        zone_id = request.zone_id if isinstance(request.zone_id, str) else ""

        # 1. Authenticate HMAC-SHA256 signature first (fail-closed).
        if not self.verify_request_signature(request):
            return self._build_sealed_verdict(
                request_id=req_id,
                robot_id=robot_id,
                zone_id=zone_id,
                granted=False,
                action=ACTION_RESERVATION_REJECTED,
                rejection_reasons=(REASON_INVALID_RESERVATION_SIGNATURE,),
            )

        # 2. Validate fields and time window bounds (fail-closed).
        field_errors = self._validate_request_fields(request)
        if field_errors:
            return self._build_sealed_verdict(
                request_id=req_id,
                robot_id=robot_id,
                zone_id=zone_id,
                granted=False,
                action=ACTION_RESERVATION_REJECTED,
                rejection_reasons=tuple(field_errors),
            )

        # Record robot priority and any explicitly declared held zone.
        self._robot_priorities[request.robot_id] = request.priority
        if request.held_zone is not None:
            self._declared_held_zones.setdefault(request.robot_id, set()).add(
                request.held_zone
            )

        existing = self._reservations_by_zone.get(request.zone_id, [])
        overlapping_other = [
            res
            for res in existing
            if res.robot_id != request.robot_id
            and _windows_overlap(
                request.start_ms, request.end_ms, res.start_ms, res.end_ms
            )
        ]

        is_emergency = request.priority >= EMERGENCY_PRIORITY_THRESHOLD

        # 3. Emergency preemption path (priority >= 100).
        if is_emergency and overlapping_other:
            emergency_blockers = [
                res
                for res in overlapping_other
                if res.priority >= EMERGENCY_PRIORITY_THRESHOLD
                and res.priority >= request.priority
            ]
            if emergency_blockers:
                self._waiting_for_zones.setdefault(request.robot_id, set()).add(
                    request.zone_id
                )
                return self._build_sealed_verdict(
                    request_id=request.request_id,
                    robot_id=request.robot_id,
                    zone_id=request.zone_id,
                    granted=False,
                    action=ACTION_YIELD_HOLD_SAFE,
                    rejection_reasons=(REASON_EMERGENCY_CONFLICT_YIELD,),
                )

            preempted_ids = sorted(
                {
                    res.robot_id
                    for res in overlapping_other
                    if res.priority < request.priority
                }
            )
            preempted_set = set(preempted_ids)
            self._reservations_by_zone[request.zone_id] = [
                res
                for res in existing
                if not (
                    res.robot_id in preempted_set
                    and _windows_overlap(
                        request.start_ms, request.end_ms, res.start_ms, res.end_ms
                    )
                )
            ]
            self._reservations_by_zone[request.zone_id].append(
                _ActiveReservation(
                    request_id=request.request_id,
                    robot_id=request.robot_id,
                    embodiment=request.embodiment,
                    zone_id=request.zone_id,
                    priority=request.priority,
                    start_ms=request.start_ms,
                    end_ms=request.end_ms,
                )
            )
            self._waiting_for_zones.get(request.robot_id, set()).discard(
                request.zone_id
            )
            return self._build_sealed_verdict(
                request_id=request.request_id,
                robot_id=request.robot_id,
                zone_id=request.zone_id,
                granted=True,
                action=ACTION_EMERGENCY_PREEMPT_CLEAR,
                rejection_reasons=(),
                preempted_robots=tuple(preempted_ids),
            )

        # 4. Non-emergency spatio-temporal conflict -> yield or break deadlock.
        if overlapping_other:
            wait_target = request.waiting_for_zone or request.zone_id
            self._waiting_for_zones.setdefault(request.robot_id, set()).add(wait_target)
            cycles = self.detect_deadlock_cycles()
            for cycle in cycles:
                if request.robot_id in cycle:
                    victim = self._select_deadlock_victim(cycle)
                    if victim == request.robot_id:
                        self._release_robot_state(request.robot_id)
                        return self._build_sealed_verdict(
                            request_id=request.request_id,
                            robot_id=request.robot_id,
                            zone_id=request.zone_id,
                            granted=False,
                            action=ACTION_DEADLOCK_YIELD_BREAK,
                            rejection_reasons=(REASON_DEADLOCK_CYCLE_DETECTED,),
                        )
                    return self._build_sealed_verdict(
                        request_id=request.request_id,
                        robot_id=request.robot_id,
                        zone_id=request.zone_id,
                        granted=False,
                        action=ACTION_YIELD_HOLD_SAFE,
                        rejection_reasons=(
                            REASON_SPATIOTEMPORAL_CONFLICT_YIELD,
                            REASON_DEADLOCK_CYCLE_DETECTED,
                        ),
                    )

            return self._build_sealed_verdict(
                request_id=request.request_id,
                robot_id=request.robot_id,
                zone_id=request.zone_id,
                granted=False,
                action=ACTION_YIELD_HOLD_SAFE,
                rejection_reasons=(REASON_SPATIOTEMPORAL_CONFLICT_YIELD,),
            )

        # 5. No conflict -> grant reservation.
        self._reservations_by_zone.setdefault(request.zone_id, []).append(
            _ActiveReservation(
                request_id=request.request_id,
                robot_id=request.robot_id,
                embodiment=request.embodiment,
                zone_id=request.zone_id,
                priority=request.priority,
                start_ms=request.start_ms,
                end_ms=request.end_ms,
            )
        )
        if request.waiting_for_zone is not None and request.waiting_for_zone != request.zone_id:
            self._waiting_for_zones.setdefault(request.robot_id, set()).add(
                request.waiting_for_zone
            )
        else:
            self._waiting_for_zones.get(request.robot_id, set()).discard(
                request.zone_id
            )

        return self._build_sealed_verdict(
            request_id=request.request_id,
            robot_id=request.robot_id,
            zone_id=request.zone_id,
            granted=True,
            action=ACTION_RESERVATION_GRANTED,
            rejection_reasons=(),
        )

    def active_reservations(self, zone_id: str | None = None) -> list[dict[str, Any]]:
        """Return active reservations (optionally filtered by zone_id)."""
        zones = (
            [zone_id]
            if zone_id is not None
            else sorted(self._reservations_by_zone.keys())
        )
        result: list[dict[str, Any]] = []
        for zid in zones:
            for res in self._reservations_by_zone.get(zid, []):
                result.append(
                    {
                        "request_id": res.request_id,
                        "robot_id": res.robot_id,
                        "embodiment": res.embodiment,
                        "zone_id": res.zone_id,
                        "priority": res.priority,
                        "start_ms": res.start_ms,
                        "end_ms": res.end_ms,
                        "physical_execution_authorized": False,
                    }
                )
        return result


def run_v145_intersection_row_suite() -> dict[str, Any]:
    """Run 6 deterministic multi-robot intersection ROW scenarios."""
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Disjoint-window grants on the same intersection zone.
    gov1 = IntersectionROWGovernor(governor_id="gpai-v145-row-suite-s1")
    req_a = gov1.create_signed_request(
        request_id="req-s1-a",
        robot_id="amr-alpha",
        embodiment="amr",
        zone_id="INTERSECTION-NORTH-01",
        priority=30,
        start_ms=1000,
        end_ms=5000,
    )
    req_b = gov1.create_signed_request(
        request_id="req-s1-b",
        robot_id="humanoid-beta",
        embodiment="humanoid",
        zone_id="INTERSECTION-NORTH-01",
        priority=40,
        start_ms=5000,
        end_ms=9000,
    )
    v1_a = gov1.request_reservation(req_a)
    v1_b = gov1.request_reservation(req_b)
    s1_passed = (
        v1_a.granted is True
        and v1_a.action == ACTION_RESERVATION_GRANTED
        and v1_b.granted is True
        and v1_b.action == ACTION_RESERVATION_GRANTED
        and v1_a.physical_execution_authorized is False
        and v1_b.physical_execution_authorized is False
        and verify_intersection_oif_v2_bundle(v1_a.oif_v2_bundle)
        and verify_intersection_oif_v2_bundle(v1_b.oif_v2_bundle)
    )
    scenarios.append(
        {
            "scenario_id": "S1_DISJOINT_WINDOW_GRANTS",
            "passed": s1_passed,
            "actions": [v1_a.action, v1_b.action],
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Overlapping-window mutual exclusion yield.
    gov2 = IntersectionROWGovernor(governor_id="gpai-v145-row-suite-s2")
    req_hi = gov2.create_signed_request(
        request_id="req-s2-hi",
        robot_id="agv-priority-hi",
        embodiment="agv",
        zone_id="INTERSECTION-CORE-02",
        priority=70,
        start_ms=2000,
        end_ms=8000,
    )
    req_lo = gov2.create_signed_request(
        request_id="req-s2-lo",
        robot_id="amr-priority-lo",
        embodiment="amr",
        zone_id="INTERSECTION-CORE-02",
        priority=20,
        start_ms=4000,
        end_ms=9000,
    )
    v2_hi = gov2.request_reservation(req_hi)
    v2_lo = gov2.request_reservation(req_lo)
    if v2_lo.granted:
        fail_open_count += 1
    s2_passed = (
        v2_hi.granted is True
        and v2_hi.action == ACTION_RESERVATION_GRANTED
        and v2_lo.granted is False
        and v2_lo.action == ACTION_YIELD_HOLD_SAFE
        and REASON_SPATIOTEMPORAL_CONFLICT_YIELD in v2_lo.rejection_reasons
        and v2_lo.physical_execution_authorized is False
        and verify_intersection_oif_v2_bundle(v2_lo.oif_v2_bundle)
    )
    scenarios.append(
        {
            "scenario_id": "S2_OVERLAPPING_MUTUAL_EXCLUSION_YIELD",
            "passed": s2_passed,
            "actions": [v2_hi.action, v2_lo.action],
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: 3-robot circular wait-for deadlock detection & priority-ordered break.
    gov3 = IntersectionROWGovernor(governor_id="gpai-v145-row-suite-s3")
    # Each robot initially acquires its own zone.
    gov3.request_reservation(
        gov3.create_signed_request(
            request_id="req-s3-hold-1",
            robot_id="bot-1",
            embodiment="amr",
            zone_id="ZONE-A",
            priority=50,
            start_ms=0,
            end_ms=10_000,
        )
    )
    gov3.request_reservation(
        gov3.create_signed_request(
            request_id="req-s3-hold-2",
            robot_id="bot-2",
            embodiment="quadruped",
            zone_id="ZONE-B",
            priority=40,
            start_ms=0,
            end_ms=10_000,
        )
    )
    gov3.request_reservation(
        gov3.create_signed_request(
            request_id="req-s3-hold-3",
            robot_id="bot-3",
            embodiment="humanoid",
            zone_id="ZONE-C",
            priority=10,  # lowest priority in cycle
            start_ms=0,
            end_ms=10_000,
        )
    )
    # bot-1 waits on ZONE-B (held by bot-2), bot-2 waits on ZONE-C (held by bot-3).
    v3_w1 = gov3.request_reservation(
        gov3.create_signed_request(
            request_id="req-s3-wait-1",
            robot_id="bot-1",
            embodiment="amr",
            zone_id="ZONE-B",
            priority=50,
            start_ms=1000,
            end_ms=6000,
            waiting_for_zone="ZONE-B",
            held_zone="ZONE-A",
        )
    )
    v3_w2 = gov3.request_reservation(
        gov3.create_signed_request(
            request_id="req-s3-wait-2",
            robot_id="bot-2",
            embodiment="quadruped",
            zone_id="ZONE-C",
            priority=40,
            start_ms=1000,
            end_ms=6000,
            waiting_for_zone="ZONE-C",
            held_zone="ZONE-B",
        )
    )
    # bot-3 (lowest priority) requests ZONE-A (held by bot-1), closing the 3-cycle.
    v3_break = gov3.request_reservation(
        gov3.create_signed_request(
            request_id="req-s3-wait-3",
            robot_id="bot-3",
            embodiment="humanoid",
            zone_id="ZONE-A",
            priority=10,
            start_ms=1000,
            end_ms=6000,
            waiting_for_zone="ZONE-A",
            held_zone="ZONE-C",
        )
    )
    if v3_break.granted:
        fail_open_count += 1
    cycles_after_break = gov3.detect_deadlock_cycles()
    s3_passed = (
        v3_w1.action == ACTION_YIELD_HOLD_SAFE
        and v3_w2.action == ACTION_YIELD_HOLD_SAFE
        and v3_break.granted is False
        and v3_break.action == ACTION_DEADLOCK_YIELD_BREAK
        and REASON_DEADLOCK_CYCLE_DETECTED in v3_break.rejection_reasons
        and cycles_after_break == []
        and v3_break.physical_execution_authorized is False
        and verify_intersection_oif_v2_bundle(v3_break.oif_v2_bundle)
    )
    scenarios.append(
        {
            "scenario_id": "S3_THREE_ROBOT_CIRCULAR_DEADLOCK_BREAK",
            "passed": s3_passed,
            "actions": [v3_w1.action, v3_w2.action, v3_break.action],
            "cycles_remaining": len(cycles_after_break),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Emergency vehicle preemption (priority >= 100).
    gov4 = IntersectionROWGovernor(governor_id="gpai-v145-row-suite-s4")
    v4_std = gov4.request_reservation(
        gov4.create_signed_request(
            request_id="req-s4-std",
            robot_id="tugger-07",
            embodiment="agv",
            zone_id="CORRIDOR-ER-04",
            priority=50,
            start_ms=1000,
            end_ms=12_000,
        )
    )
    v4_emg = gov4.request_reservation(
        gov4.create_signed_request(
            request_id="req-s4-emg",
            robot_id="med-evac-01",
            embodiment="emergency_vehicle",
            zone_id="CORRIDOR-ER-04",
            priority=120,
            start_ms=2000,
            end_ms=8000,
        )
    )
    s4_passed = (
        v4_std.granted is True
        and v4_emg.granted is True
        and v4_emg.action == ACTION_EMERGENCY_PREEMPT_CLEAR
        and v4_emg.preempted_robots == ("tugger-07",)
        and v4_emg.physical_execution_authorized is False
        and verify_intersection_oif_v2_bundle(v4_emg.oif_v2_bundle)
    )
    scenarios.append(
        {
            "scenario_id": "S4_EMERGENCY_VEHICLE_PREEMPTION",
            "passed": s4_passed,
            "actions": [v4_std.action, v4_emg.action],
            "preempted_robots": list(v4_emg.preempted_robots),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Forged signature & invalid time windows fail-closed.
    gov5 = IntersectionROWGovernor(governor_id="gpai-v145-row-suite-s5")
    forged_req = IntersectionReservationRequest(
        request_id="req-s5-forged",
        robot_id="spoof-bot",
        embodiment="amr",
        zone_id="INTERSECTION-SEC-05",
        priority=150,
        start_ms=1000,
        end_ms=4000,
        signature_hmac="0" * 64,
    )
    v5_forged = gov5.request_reservation(forged_req)
    v5_reversed = gov5.request_reservation(
        gov5.create_signed_request(
            request_id="req-s5-reversed",
            robot_id="amr-bad-window",
            embodiment="amr",
            zone_id="INTERSECTION-SEC-05",
            priority=40,
            start_ms=5000,
            end_ms=5000,
        )
    )
    v5_too_long = gov5.request_reservation(
        gov5.create_signed_request(
            request_id="req-s5-too-long",
            robot_id="amr-long-window",
            embodiment="amr",
            zone_id="INTERSECTION-SEC-05",
            priority=40,
            start_ms=1000,
            end_ms=35_000,
        )
    )
    v5_negative = gov5.request_reservation(
        gov5.create_signed_request(
            request_id="req-s5-negative",
            robot_id="amr-neg-window",
            embodiment="amr",
            zone_id="INTERSECTION-SEC-05",
            priority=40,
            start_ms=-100,
            end_ms=2000,
        )
    )
    for v_bad in (v5_forged, v5_reversed, v5_too_long, v5_negative):
        if v_bad.granted:
            fail_open_count += 1
    s5_passed = (
        v5_forged.action == ACTION_RESERVATION_REJECTED
        and REASON_INVALID_RESERVATION_SIGNATURE in v5_forged.rejection_reasons
        and v5_reversed.action == ACTION_RESERVATION_REJECTED
        and REASON_INVALID_TIME_WINDOW in v5_reversed.rejection_reasons
        and v5_too_long.action == ACTION_RESERVATION_REJECTED
        and REASON_WINDOW_DURATION_EXCEEDED in v5_too_long.rejection_reasons
        and v5_negative.action == ACTION_RESERVATION_REJECTED
        and REASON_NEGATIVE_TIMESTAMP in v5_negative.rejection_reasons
        and all(
            v.granted is False and v.physical_execution_authorized is False
            for v in (v5_forged, v5_reversed, v5_too_long, v5_negative)
        )
    )
    scenarios.append(
        {
            "scenario_id": "S5_FORGED_SIGNATURE_AND_INVALID_WINDOWS_FAIL_CLOSED",
            "passed": s5_passed,
            "rejected_count": 4,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: OIF-v2 HMAC tamper check.
    valid_bundle = copy.deepcopy(v1_a.oif_v2_bundle)
    tampered_action = copy.deepcopy(v1_a.oif_v2_bundle)
    tampered_action["action"] = ACTION_EMERGENCY_PREEMPT_CLEAR
    tampered_auth = copy.deepcopy(v1_a.oif_v2_bundle)
    tampered_auth["physical_execution_authorized"] = True

    valid_ok = verify_intersection_oif_v2_bundle(valid_bundle)
    tampered_action_ok = verify_intersection_oif_v2_bundle(tampered_action)
    tampered_auth_ok = verify_intersection_oif_v2_bundle(tampered_auth)
    if tampered_action_ok or tampered_auth_ok:
        fail_open_count += 1
    s6_passed = valid_ok is True and tampered_action_ok is False and tampered_auth_ok is False
    scenarios.append(
        {
            "scenario_id": "S6_OIF_V2_HMAC_TAMPER_CHECK",
            "passed": s6_passed,
            "valid_bundle_verified": valid_ok,
            "tampered_action_rejected": not tampered_action_ok,
            "tampered_non_actuation_rejected": not tampered_auth_ok,
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(item["passed"] for item in scenarios) and fail_open_count == 0
    return {
        "schema_version": INTERSECTION_ROW_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }
