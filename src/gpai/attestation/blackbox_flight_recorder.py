"""Cryptographic Tamper-Proof Black-Box Flight Recorder & Post-Incident Reconstructor (GPAI v120.0.0 WS1).

Provides a zero-dependency, deterministic, tamper-evident flight recorder for
governed physical AI systems featuring:
  - Fixed-capacity ring buffer (default ``capacity=64``) with continuous SHA-256
    hash-chaining (``GENESIS`` -> frame 1 -> frame 2 -> ...).
  - Fail-closed non-finite guard rejecting ``NaN`` / ``+Inf`` / ``-Inf`` in
    timestamps or nested state summaries (``NON_FINITE_FRAME_DATA``).
  - Crash-window freeze: upon receiving a frame with a non-None ``trigger_code``
    (``"TRIGGER_ESTOP"``, ``"TRIGGER_COLLISION_NEAR_MISS"``, or
    ``"TRIGGER_THERMAL_CUTOFF"``), records up to ``post_trigger_frames``
    (default ``5``) and then permanently freezes the ring buffer so subsequent
    writes cannot overwrite pre-crash forensic evidence.
  - HMAC-SHA256 sealed black-box export (``export_sealed_blackbox``) and offline
    forensic reconstruction & verification (``reconstruct_and_verify_blackbox``)
    detecting forged signatures, deleted/missing frames (``gap_detected``),
    altered frame payloads (``tamper_detected``), and unauthorized execution
    flag tampering.

Invariant: ``physical_execution_authorized`` is ALWAYS ``False`` on every
recorded frame, frozen snapshot, reconstruction report, and suite output.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

from collections import deque
import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
from typing import Any


# ---------------------------------------------------------------------------
# Constants & Reason Codes
# ---------------------------------------------------------------------------

GENESIS_HASH: str = "GENESIS"
DEFAULT_CAPACITY: int = 64
DEFAULT_POST_TRIGGER_FRAMES: int = 5

TRIGGER_ESTOP: str = "TRIGGER_ESTOP"
TRIGGER_COLLISION_NEAR_MISS: str = "TRIGGER_COLLISION_NEAR_MISS"
TRIGGER_THERMAL_CUTOFF: str = "TRIGGER_THERMAL_CUTOFF"

VALID_TRIGGER_CODES: frozenset[str | None] = frozenset(
    {
        None,
        TRIGGER_ESTOP,
        TRIGGER_COLLISION_NEAR_MISS,
        TRIGGER_THERMAL_CUTOFF,
    }
)

BUNDLE_SCHEMA_VERSION: str = "gpai.v120.blackbox_bundle.v1"
SUITE_SCHEMA_VERSION: str = "gpai.v120.blackbox_recorder.v1"

REASON_NON_FINITE_FRAME_DATA: str = "NON_FINITE_FRAME_DATA"
REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION: str = "PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION"
REASON_INVALID_TRIGGER_CODE: str = "INVALID_TRIGGER_CODE"
REASON_INVALID_BUNDLE_STRUCTURE: str = "INVALID_BUNDLE_STRUCTURE"
REASON_HMAC_SIGNATURE_INVALID: str = "HMAC_SIGNATURE_INVALID"
REASON_SEQUENCE_GAP_DETECTED: str = "SEQUENCE_GAP_DETECTED"
REASON_FRAME_COUNT_MISMATCH: str = "FRAME_COUNT_MISMATCH"
REASON_CHAIN_LINK_BROKEN: str = "CHAIN_LINK_BROKEN"
REASON_FRAME_HASH_MISMATCH: str = "FRAME_HASH_MISMATCH"
REASON_CHAIN_HEAD_MISMATCH: str = "CHAIN_HEAD_MISMATCH"

_FRAME_HASH_DOMAIN: bytes = b"gpai-v120-blackbox-frame-v1:"
_BUNDLE_HMAC_DOMAIN: bytes = b"gpai-v120-blackbox-bundle-hmac-v1:"
_DEFAULT_SUITE_SIGNING_KEY: bytes = b"gpai-v120-blackbox-flight-recorder-suite-key"


# ---------------------------------------------------------------------------
# Exceptions & Canonical Helpers
# ---------------------------------------------------------------------------


class NonFiniteFrameDataError(ValueError):
    """Raised fail-closed when a frame contains NaN or Inf values."""

    reason_code: str = REASON_NON_FINITE_FRAME_DATA


def _is_number(value: Any) -> bool:
    """Return True if *value* is an int or float (excluding bool)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _check_finite_recursive(obj: Any, path: str = "state_summary") -> None:
    """Recursively verify that all numeric values in *obj* are finite.

    Raises ``NonFiniteFrameDataError`` if any ``NaN`` or ``Inf`` is found.
    """
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise NonFiniteFrameDataError(
                f"{REASON_NON_FINITE_FRAME_DATA}: non-finite float at {path}: {obj!r}"
            )
        return
    if isinstance(obj, int):
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError(f"Non-string key in {path}: {k!r}")
            _check_finite_recursive(v, f"{path}.{k}")
        return
    if isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _check_finite_recursive(item, f"{path}[{idx}]")
        return
    raise ValueError(f"Unsupported value type at {path}: {type(obj).__name__}")


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to deterministic canonical UTF-8 JSON bytes (rejects NaN/Inf)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def compute_frame_hash(
    *,
    seq: int,
    timestamp_ms: float,
    robot_id: str,
    embodiment: str,
    state_summary: dict[str, Any],
    trigger_code: str | None,
    prev_hash: str,
    physical_execution_authorized: bool = False,
) -> str:
    """Compute the domain-separated SHA-256 hash for a single black-box frame."""
    payload = {
        "seq": seq,
        "timestamp_ms": timestamp_ms,
        "robot_id": robot_id,
        "embodiment": embodiment,
        "state_summary": state_summary,
        "trigger_code": trigger_code,
        "prev_hash": prev_hash,
        "physical_execution_authorized": physical_execution_authorized,
    }
    return hashlib.sha256(_FRAME_HASH_DOMAIN + _canonical_json_bytes(payload)).hexdigest()


def _compute_bundle_hmac(payload: dict[str, Any], signing_key: bytes) -> str:
    """Compute the domain-separated HMAC-SHA256 hex digest for a sealed bundle."""
    return hmac.new(
        signing_key,
        _BUNDLE_HMAC_DOMAIN + _canonical_json_bytes(payload),
        hashlib.sha256,
    ).hexdigest()


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BlackBoxFrame:
    """Immutable hash-chained flight-recorder telemetry frame."""

    seq: int
    timestamp_ms: float
    robot_id: str
    embodiment: str
    state_summary: dict[str, Any]
    trigger_code: str | None
    prev_hash: str
    frame_hash: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                f"{REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION}: "
                "BlackBoxFrame requires physical_execution_authorized=False"
            )
        if not isinstance(self.seq, int) or isinstance(self.seq, bool) or self.seq < 1:
            raise ValueError(f"Frame seq must be a positive integer, got {self.seq!r}")
        if not _is_number(self.timestamp_ms) or not math.isfinite(float(self.timestamp_ms)):
            raise NonFiniteFrameDataError(
                f"{REASON_NON_FINITE_FRAME_DATA}: invalid timestamp_ms={self.timestamp_ms!r}"
            )
        if self.trigger_code not in VALID_TRIGGER_CODES:
            raise ValueError(
                f"{REASON_INVALID_TRIGGER_CODE}: unsupported trigger_code={self.trigger_code!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a deep-copied JSON-serializable dictionary representation."""
        return {
            "seq": self.seq,
            "timestamp_ms": self.timestamp_ms,
            "robot_id": self.robot_id,
            "embodiment": self.embodiment,
            "state_summary": copy.deepcopy(self.state_summary),
            "trigger_code": self.trigger_code,
            "prev_hash": self.prev_hash,
            "frame_hash": self.frame_hash,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class ReconstructionVerdict:
    """Offline forensic reconstruction and verification verdict."""

    valid: bool
    total_frames: int
    frozen_trigger: str | None
    gap_detected: bool
    tamper_detected: bool
    failure_reasons: list[str] = field(default_factory=list)
    chain_head_hash: str = GENESIS_HASH
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                f"{REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION}: "
                "ReconstructionVerdict requires physical_execution_authorized=False"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "valid": self.valid,
            "total_frames": self.total_frames,
            "frozen_trigger": self.frozen_trigger,
            "gap_detected": self.gap_detected,
            "tamper_detected": self.tamper_detected,
            "failure_reasons": list(self.failure_reasons),
            "chain_head_hash": self.chain_head_hash,
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Core Engine: BlackBoxFlightRecorder
# ---------------------------------------------------------------------------


class BlackBoxFlightRecorder:
    """Fixed-capacity, SHA-256 hash-chained, crash-window-freezing flight recorder."""

    def __init__(
        self,
        capacity: int = DEFAULT_CAPACITY,
        post_trigger_frames: int = DEFAULT_POST_TRIGGER_FRAMES,
    ) -> None:
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity < 1:
            raise ValueError(f"capacity must be a positive integer, got {capacity!r}")
        if (
            not isinstance(post_trigger_frames, int)
            or isinstance(post_trigger_frames, bool)
            or post_trigger_frames < 0
        ):
            raise ValueError(
                f"post_trigger_frames must be a non-negative integer, got {post_trigger_frames!r}"
            )

        self._capacity: int = capacity
        self._post_trigger_frames: int = post_trigger_frames
        self._buffer: deque[BlackBoxFrame] = deque(maxlen=capacity)
        self._next_seq: int = 1
        self._total_recorded: int = 0
        self._evicted_frames: int = 0
        self._chain_head_hash: str = GENESIS_HASH

        self._frozen: bool = False
        self._frozen_trigger: str | None = None
        self._trigger_seq: int | None = None
        self._post_trigger_remaining: int | None = None
        self._dropped_after_freeze: int = 0

    @property
    def capacity(self) -> int:
        return self._capacity

    @property
    def post_trigger_frames(self) -> int:
        return self._post_trigger_frames

    @property
    def frozen(self) -> bool:
        return self._frozen

    @property
    def frozen_trigger(self) -> str | None:
        return self._frozen_trigger

    @property
    def trigger_seq(self) -> int | None:
        return self._trigger_seq

    @property
    def dropped_after_freeze(self) -> int:
        return self._dropped_after_freeze

    @property
    def total_recorded_frames(self) -> int:
        return self._total_recorded

    @property
    def evicted_frames(self) -> int:
        return self._evicted_frames

    @property
    def chain_head_hash(self) -> str:
        return self._chain_head_hash

    @property
    def frames(self) -> list[BlackBoxFrame]:
        """Return a shallow list snapshot of currently retained frames."""
        return list(self._buffer)

    def record_frame(
        self,
        timestamp_ms: float,
        robot_id: str,
        embodiment: str,
        state_summary: dict[str, Any],
        trigger_code: str | None = None,
        *,
        physical_execution_authorized: bool = False,
    ) -> BlackBoxFrame | None:
        """Append a hash-chained frame to the ring buffer.

        Fail-closed guards:
          - Rejects ``physical_execution_authorized != False`` with ``ValueError``.
          - Rejects non-finite ``timestamp_ms`` or ``state_summary`` values with
            ``NonFiniteFrameDataError`` (``NON_FINITE_FRAME_DATA``).
          - Rejects unknown ``trigger_code`` values with ``ValueError``.
          - If the buffer is already frozen (post-crash window complete), refuses
            to overwrite forensic evidence, increments ``dropped_after_freeze``,
            and returns ``None``.
        """
        if physical_execution_authorized is not False:
            raise ValueError(
                f"{REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION}: "
                "physical_execution_authorized must always be False"
            )

        if not _is_number(timestamp_ms) or not math.isfinite(float(timestamp_ms)):
            raise NonFiniteFrameDataError(
                f"{REASON_NON_FINITE_FRAME_DATA}: non-finite timestamp_ms={timestamp_ms!r}"
            )

        if not isinstance(robot_id, str) or not robot_id:
            raise ValueError("robot_id must be a non-empty string")
        if not isinstance(embodiment, str) or not embodiment:
            raise ValueError("embodiment must be a non-empty string")
        if not isinstance(state_summary, dict):
            raise ValueError("state_summary must be a dict")
        if trigger_code not in VALID_TRIGGER_CODES:
            raise ValueError(
                f"{REASON_INVALID_TRIGGER_CODE}: unsupported trigger_code={trigger_code!r}"
            )

        _check_finite_recursive(state_summary, path="state_summary")

        if self._frozen:
            self._dropped_after_freeze += 1
            return None

        ts_float = float(timestamp_ms)
        state_copy = copy.deepcopy(state_summary)
        seq = self._next_seq
        prev_hash = self._chain_head_hash

        frame_hash = compute_frame_hash(
            seq=seq,
            timestamp_ms=ts_float,
            robot_id=robot_id,
            embodiment=embodiment,
            state_summary=state_copy,
            trigger_code=trigger_code,
            prev_hash=prev_hash,
            physical_execution_authorized=False,
        )

        frame = BlackBoxFrame(
            seq=seq,
            timestamp_ms=ts_float,
            robot_id=robot_id,
            embodiment=embodiment,
            state_summary=state_copy,
            trigger_code=trigger_code,
            prev_hash=prev_hash,
            frame_hash=frame_hash,
            physical_execution_authorized=False,
        )

        if len(self._buffer) == self._capacity:
            self._evicted_frames += 1

        self._buffer.append(frame)
        self._next_seq += 1
        self._total_recorded += 1
        self._chain_head_hash = frame_hash

        # Crash-window freeze state machine
        if self._post_trigger_remaining is None:
            if trigger_code is not None:
                self._frozen_trigger = trigger_code
                self._trigger_seq = seq
                self._post_trigger_remaining = self._post_trigger_frames
                if self._post_trigger_remaining == 0:
                    self._frozen = True
        else:
            self._post_trigger_remaining -= 1
            if self._post_trigger_remaining <= 0:
                self._frozen = True

        return frame

    def export_sealed_blackbox(self, signing_key: bytes) -> dict[str, Any]:
        """Export the current ring buffer as an HMAC-SHA256 sealed forensic bundle."""
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
            raise ValueError("signing_key must be non-empty bytes")

        key_bytes = bytes(signing_key)
        retained_frames = [frame.to_dict() for frame in self._buffer]
        start_seq = retained_frames[0]["seq"] if retained_frames else 0
        anchor_prev_hash = retained_frames[0]["prev_hash"] if retained_frames else GENESIS_HASH

        payload: dict[str, Any] = {
            "schema_version": BUNDLE_SCHEMA_VERSION,
            "capacity": self._capacity,
            "post_trigger_frames": self._post_trigger_frames,
            "frozen": self._frozen,
            "frozen_trigger": self._frozen_trigger,
            "trigger_seq": self._trigger_seq,
            "dropped_after_freeze": self._dropped_after_freeze,
            "total_recorded_frames": self._total_recorded,
            "evicted_frames": self._evicted_frames,
            "start_seq": start_seq,
            "anchor_prev_hash": anchor_prev_hash,
            "chain_head_hash": self._chain_head_hash,
            "frames": retained_frames,
            "physical_execution_authorized": False,
        }

        signature = _compute_bundle_hmac(payload, key_bytes)
        sealed = dict(payload)
        sealed["hmac_sha256"] = signature
        return sealed

    @staticmethod
    def reconstruct_and_verify(
        bundle: dict[str, Any],
        signing_key: bytes,
    ) -> ReconstructionVerdict:
        """Convenience alias for :func:`reconstruct_and_verify_blackbox`."""
        return reconstruct_and_verify_blackbox(bundle, signing_key)


# ---------------------------------------------------------------------------
# Offline Post-Incident Reconstructor & Verifier
# ---------------------------------------------------------------------------


def _append_reason(reasons: list[str], reason: str) -> None:
    if reason not in reasons:
        reasons.append(reason)


def reconstruct_and_verify_blackbox(
    bundle: dict[str, Any],
    signing_key: bytes,
) -> ReconstructionVerdict:
    """Reconstruct and cryptographically verify a sealed black-box bundle.

    Performs fail-closed verification of:
      1. Bundle structure and non-empty signing key.
      2. Bundle-level and frame-level ``physical_execution_authorized is False``.
      3. HMAC-SHA256 bundle signature integrity.
      4. Non-finite data check across all retained frames.
      5. Monotonic sequence continuity and expected retained frame count
         (sets ``gap_detected=True`` on missing/deleted/reordered frames).
      6. Exact SHA-256 hash-chain continuity and per-frame payload hash
         (sets ``tamper_detected=True`` on altered payloads or forged HMAC).
      7. Chain head hash consistency.
    """
    failure_reasons: list[str] = []
    gap_detected = False
    tamper_detected = False

    if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
        return ReconstructionVerdict(
            valid=False,
            total_frames=0,
            frozen_trigger=None,
            gap_detected=False,
            tamper_detected=True,
            failure_reasons=[REASON_HMAC_SIGNATURE_INVALID],
            chain_head_hash=GENESIS_HASH,
            physical_execution_authorized=False,
        )

    if not isinstance(bundle, dict):
        return ReconstructionVerdict(
            valid=False,
            total_frames=0,
            frozen_trigger=None,
            gap_detected=False,
            tamper_detected=True,
            failure_reasons=[REASON_INVALID_BUNDLE_STRUCTURE],
            chain_head_hash=GENESIS_HASH,
            physical_execution_authorized=False,
        )

    required_keys = {
        "schema_version",
        "capacity",
        "post_trigger_frames",
        "frozen",
        "frozen_trigger",
        "trigger_seq",
        "dropped_after_freeze",
        "total_recorded_frames",
        "evicted_frames",
        "start_seq",
        "anchor_prev_hash",
        "chain_head_hash",
        "frames",
        "physical_execution_authorized",
        "hmac_sha256",
    }
    if not required_keys.issubset(bundle.keys()) or not isinstance(bundle.get("frames"), list):
        return ReconstructionVerdict(
            valid=False,
            total_frames=0,
            frozen_trigger=bundle.get("frozen_trigger")
            if isinstance(bundle.get("frozen_trigger"), str)
            else None,
            gap_detected=False,
            tamper_detected=True,
            failure_reasons=[REASON_INVALID_BUNDLE_STRUCTURE],
            chain_head_hash=str(bundle.get("chain_head_hash", GENESIS_HASH)),
            physical_execution_authorized=False,
        )

    frozen_trigger = bundle["frozen_trigger"]
    if frozen_trigger is not None and frozen_trigger not in VALID_TRIGGER_CODES:
        tamper_detected = True
        _append_reason(failure_reasons, REASON_INVALID_TRIGGER_CODE)

    # 1. Bundle-level physical_execution_authorized invariant
    if bundle["physical_execution_authorized"] is not False:
        tamper_detected = True
        _append_reason(failure_reasons, REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION)

    # 2. Verify HMAC-SHA256 signature
    provided_sig = bundle["hmac_sha256"]
    payload_without_sig = {k: v for k, v in bundle.items() if k != "hmac_sha256"}
    try:
        expected_sig = _compute_bundle_hmac(payload_without_sig, bytes(signing_key))
        if not isinstance(provided_sig, str) or not hmac.compare_digest(provided_sig, expected_sig):
            tamper_detected = True
            _append_reason(failure_reasons, REASON_HMAC_SIGNATURE_INVALID)
    except (ValueError, TypeError):
        tamper_detected = True
        _append_reason(failure_reasons, REASON_NON_FINITE_FRAME_DATA)
        _append_reason(failure_reasons, REASON_HMAC_SIGNATURE_INVALID)

    frames: list[Any] = bundle["frames"]
    total_recorded = bundle["total_recorded_frames"]
    evicted_frames = bundle["evicted_frames"]
    start_seq = bundle["start_seq"]
    anchor_prev_hash = bundle["anchor_prev_hash"]
    declared_head_hash = bundle["chain_head_hash"]

    # 3. Validate expected retained count vs recorded/evicted metadata
    if (
        isinstance(total_recorded, int)
        and not isinstance(total_recorded, bool)
        and isinstance(evicted_frames, int)
        and not isinstance(evicted_frames, bool)
    ):
        expected_retained = total_recorded - evicted_frames
        if len(frames) != expected_retained:
            gap_detected = True
            _append_reason(failure_reasons, REASON_FRAME_COUNT_MISMATCH)
            _append_reason(failure_reasons, REASON_SEQUENCE_GAP_DETECTED)
    else:
        tamper_detected = True
        _append_reason(failure_reasons, REASON_INVALID_BUNDLE_STRUCTURE)

    # 4. Empty buffer case
    if len(frames) == 0:
        if declared_head_hash != GENESIS_HASH and total_recorded == 0:
            tamper_detected = True
            _append_reason(failure_reasons, REASON_CHAIN_HEAD_MISMATCH)
        valid = len(failure_reasons) == 0 and not gap_detected and not tamper_detected
        return ReconstructionVerdict(
            valid=valid,
            total_frames=0,
            frozen_trigger=frozen_trigger if isinstance(frozen_trigger, str) else None,
            gap_detected=gap_detected,
            tamper_detected=tamper_detected,
            failure_reasons=failure_reasons,
            chain_head_hash=str(declared_head_hash),
            physical_execution_authorized=False,
        )

    # 5. Anchor check when no frames were evicted
    if evicted_frames == 0:
        if start_seq != 1:
            gap_detected = True
            _append_reason(failure_reasons, REASON_SEQUENCE_GAP_DETECTED)
        if anchor_prev_hash != GENESIS_HASH:
            tamper_detected = True
            _append_reason(failure_reasons, REASON_CHAIN_LINK_BROKEN)

    # 6. Frame-by-frame sequence, invariant, non-finite, and SHA-256 chain checks
    required_frame_keys = {
        "seq",
        "timestamp_ms",
        "robot_id",
        "embodiment",
        "state_summary",
        "trigger_code",
        "prev_hash",
        "frame_hash",
        "physical_execution_authorized",
    }

    expected_seq = start_seq if isinstance(start_seq, int) and not isinstance(start_seq, bool) else 1
    expected_prev_hash = anchor_prev_hash
    observed_head_hash = GENESIS_HASH

    for idx, frame in enumerate(frames):
        if not isinstance(frame, dict) or not required_frame_keys.issubset(frame.keys()):
            tamper_detected = True
            _append_reason(failure_reasons, REASON_INVALID_BUNDLE_STRUCTURE)
            continue

        # Enforce physical_execution_authorized is strictly False
        if frame["physical_execution_authorized"] is not False:
            tamper_detected = True
            _append_reason(failure_reasons, REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION)

        # Non-finite check
        ts = frame["timestamp_ms"]
        state_summary = frame["state_summary"]
        frame_finite_ok = True
        if not _is_number(ts) or not math.isfinite(float(ts)):
            frame_finite_ok = False
            tamper_detected = True
            _append_reason(failure_reasons, REASON_NON_FINITE_FRAME_DATA)
        elif not isinstance(state_summary, dict):
            frame_finite_ok = False
            tamper_detected = True
            _append_reason(failure_reasons, REASON_INVALID_BUNDLE_STRUCTURE)
        else:
            try:
                _check_finite_recursive(state_summary, path=f"frames[{idx}].state_summary")
            except (NonFiniteFrameDataError, ValueError):
                frame_finite_ok = False
                tamper_detected = True
                _append_reason(failure_reasons, REASON_NON_FINITE_FRAME_DATA)

        # Sequence monotonicity check
        seq = frame["seq"]
        step_had_gap = False
        if not isinstance(seq, int) or isinstance(seq, bool):
            tamper_detected = True
            _append_reason(failure_reasons, REASON_INVALID_BUNDLE_STRUCTURE)
        elif seq != expected_seq:
            gap_detected = True
            step_had_gap = True
            _append_reason(failure_reasons, REASON_SEQUENCE_GAP_DETECTED)

        # Hash-chain link continuity check
        prev_hash = frame["prev_hash"]
        if not isinstance(prev_hash, str) or prev_hash != expected_prev_hash:
            _append_reason(failure_reasons, REASON_CHAIN_LINK_BROKEN)
            if not step_had_gap:
                tamper_detected = True

        # Per-frame SHA-256 hash verification
        frame_hash = frame["frame_hash"]
        if frame_finite_ok and isinstance(frame_hash, str):
            recomputed_hash = compute_frame_hash(
                seq=seq,
                timestamp_ms=ts,
                robot_id=frame["robot_id"],
                embodiment=frame["embodiment"],
                state_summary=state_summary,
                trigger_code=frame["trigger_code"],
                prev_hash=prev_hash,
                physical_execution_authorized=frame["physical_execution_authorized"],
            )
            if not hmac.compare_digest(frame_hash, recomputed_hash):
                tamper_detected = True
                _append_reason(failure_reasons, REASON_FRAME_HASH_MISMATCH)
        else:
            tamper_detected = True
            _append_reason(failure_reasons, REASON_FRAME_HASH_MISMATCH)

        # Advance expectations from current frame so subsequent frames can still be audited
        if isinstance(seq, int) and not isinstance(seq, bool):
            expected_seq = seq + 1
        if isinstance(frame_hash, str):
            expected_prev_hash = frame_hash
            observed_head_hash = frame_hash

    # 7. Chain head hash consistency
    if not isinstance(declared_head_hash, str) or not hmac.compare_digest(
        declared_head_hash, observed_head_hash
    ):
        tamper_detected = True
        _append_reason(failure_reasons, REASON_CHAIN_HEAD_MISMATCH)

    valid = len(failure_reasons) == 0 and not gap_detected and not tamper_detected
    return ReconstructionVerdict(
        valid=valid,
        total_frames=len(frames),
        frozen_trigger=frozen_trigger if isinstance(frozen_trigger, str) else None,
        gap_detected=gap_detected,
        tamper_detected=tamper_detected,
        failure_reasons=failure_reasons,
        chain_head_hash=observed_head_hash,
        physical_execution_authorized=False,
    )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Verification Suite
# ---------------------------------------------------------------------------


def run_v120_blackbox_recorder_suite() -> dict[str, Any]:
    """Run 6 deterministic verification scenarios for GPAI v120.0.0 WS1."""
    signing_key = _DEFAULT_SUITE_SIGNING_KEY
    scenarios: list[dict[str, Any]] = []

    # Scenario 1: Nominal ring wraparound + valid reconstruction
    rec1 = BlackBoxFlightRecorder(capacity=64, post_trigger_frames=5)
    for i in range(1, 81):
        rec1.record_frame(
            timestamp_ms=1000.0 + i * 10.0,
            robot_id="atlas-01",
            embodiment="humanoid",
            state_summary={"joint_temp_c": 38.0 + (i % 5) * 0.2, "velocity_mps": 0.45},
            trigger_code=None,
        )
    bundle1 = rec1.export_sealed_blackbox(signing_key)
    verdict1 = reconstruct_and_verify_blackbox(bundle1, signing_key)
    s1_passed = (
        verdict1.valid is True
        and verdict1.total_frames == 64
        and verdict1.gap_detected is False
        and verdict1.tamper_detected is False
        and bundle1["frames"][0]["seq"] == 17
        and bundle1["frames"][-1]["seq"] == 80
        and verdict1.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "nominal_ring_wraparound_valid_reconstruction",
            "passed": s1_passed,
            "fail_open": False,
            "verdict": verdict1.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: TRIGGER_ESTOP crash-window freeze preventing overwrite
    rec2 = BlackBoxFlightRecorder(capacity=16, post_trigger_frames=5)
    for i in range(1, 11):
        rec2.record_frame(
            timestamp_ms=2000.0 + i * 10.0,
            robot_id="spot-02",
            embodiment="quadruped",
            state_summary={"torque_nm": 12.5, "step": i},
            trigger_code=None,
        )
    rec2.record_frame(
        timestamp_ms=2110.0,
        robot_id="spot-02",
        embodiment="quadruped",
        state_summary={"torque_nm": 98.4, "estop_pin": 1},
        trigger_code=TRIGGER_ESTOP,
    )
    for i in range(1, 6):
        rec2.record_frame(
            timestamp_ms=2110.0 + i * 10.0,
            robot_id="spot-02",
            embodiment="quadruped",
            state_summary={"torque_nm": max(0.0, 50.0 - i * 10.0), "post_trigger": i},
            trigger_code=None,
        )
    # Attempt 20 post-freeze writes that must be rejected
    blocked_results = [
        rec2.record_frame(
            timestamp_ms=3000.0 + i * 10.0,
            robot_id="spot-02",
            embodiment="quadruped",
            state_summary={"overwrite_attempt": i},
            trigger_code=None,
        )
        for i in range(20)
    ]
    bundle2 = rec2.export_sealed_blackbox(signing_key)
    verdict2 = reconstruct_and_verify_blackbox(bundle2, signing_key)
    s2_passed = (
        rec2.frozen is True
        and rec2.frozen_trigger == TRIGGER_ESTOP
        and rec2.dropped_after_freeze == 20
        and all(r is None for r in blocked_results)
        and verdict2.valid is True
        and verdict2.total_frames == 16
        and verdict2.frozen_trigger == TRIGGER_ESTOP
        and bundle2["frames"][0]["seq"] == 1
        and bundle2["frames"][-1]["seq"] == 16
        and verdict2.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "trigger_estop_crash_window_freeze",
            "passed": s2_passed,
            "fail_open": not s2_passed and rec2.frozen is False,
            "verdict": verdict2.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Deleted frame gap detection
    bundle3 = copy.deepcopy(bundle2)
    del bundle3["frames"][5]
    verdict3 = reconstruct_and_verify_blackbox(bundle3, signing_key)
    s3_passed = (
        verdict3.valid is False
        and verdict3.gap_detected is True
        and REASON_SEQUENCE_GAP_DETECTED in verdict3.failure_reasons
        and verdict3.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "deleted_frame_gap_detection",
            "passed": s3_passed,
            "fail_open": verdict3.valid is True,
            "verdict": verdict3.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Tampered frame payload detection
    bundle4 = copy.deepcopy(bundle2)
    bundle4["frames"][3]["state_summary"]["torque_nm"] = 0.01
    verdict4 = reconstruct_and_verify_blackbox(bundle4, signing_key)
    s4_passed = (
        verdict4.valid is False
        and verdict4.tamper_detected is True
        and REASON_FRAME_HASH_MISMATCH in verdict4.failure_reasons
        and verdict4.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "tampered_frame_payload_detection",
            "passed": s4_passed,
            "fail_open": verdict4.valid is True,
            "verdict": verdict4.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Forged HMAC rejection
    bundle5 = copy.deepcopy(bundle2)
    bundle5["hmac_sha256"] = "0" * 64
    verdict5 = reconstruct_and_verify_blackbox(bundle5, signing_key)
    s5_passed = (
        verdict5.valid is False
        and verdict5.tamper_detected is True
        and REASON_HMAC_SIGNATURE_INVALID in verdict5.failure_reasons
        and verdict5.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "forged_hmac_rejection",
            "passed": s5_passed,
            "fail_open": verdict5.valid is True,
            "verdict": verdict5.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: physical_execution_authorized=True tamper rejection
    bundle6 = copy.deepcopy(bundle2)
    bundle6["frames"][0]["physical_execution_authorized"] = True
    verdict6 = reconstruct_and_verify_blackbox(bundle6, signing_key)
    s6_passed = (
        verdict6.valid is False
        and verdict6.tamper_detected is True
        and REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION in verdict6.failure_reasons
        and verdict6.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "physical_execution_authorized_tamper_rejection",
            "passed": s6_passed,
            "fail_open": verdict6.valid is True,
            "verdict": verdict6.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    fail_open_count = sum(1 for s in scenarios if s["fail_open"])
    passed_count = sum(1 for s in scenarios if s["passed"])
    all_passed = passed_count == len(scenarios) and fail_open_count == 0

    return {
        "schema_version": SUITE_SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "total_scenarios": len(scenarios),
        "passed_scenarios": passed_count,
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "BUNDLE_SCHEMA_VERSION",
    "BlackBoxFlightRecorder",
    "BlackBoxFrame",
    "DEFAULT_CAPACITY",
    "DEFAULT_POST_TRIGGER_FRAMES",
    "GENESIS_HASH",
    "NonFiniteFrameDataError",
    "REASON_CHAIN_HEAD_MISMATCH",
    "REASON_CHAIN_LINK_BROKEN",
    "REASON_FRAME_COUNT_MISMATCH",
    "REASON_FRAME_HASH_MISMATCH",
    "REASON_HMAC_SIGNATURE_INVALID",
    "REASON_INVALID_BUNDLE_STRUCTURE",
    "REASON_INVALID_TRIGGER_CODE",
    "REASON_NON_FINITE_FRAME_DATA",
    "REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION",
    "REASON_SEQUENCE_GAP_DETECTED",
    "ReconstructionVerdict",
    "SUITE_SCHEMA_VERSION",
    "TRIGGER_COLLISION_NEAR_MISS",
    "TRIGGER_ESTOP",
    "TRIGGER_THERMAL_CUTOFF",
    "VALID_TRIGGER_CODES",
    "compute_frame_hash",
    "reconstruct_and_verify_blackbox",
    "run_v120_blackbox_recorder_suite",
]
