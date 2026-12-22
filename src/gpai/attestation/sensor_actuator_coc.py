"""Cryptographic Sensor-to-Actuator Chain-of-Custody & Hardware RoT Attestation (GPAI v170.0.0 WS1).

Provides a zero-dependency, deterministic cryptographic Chain-of-Custody (CoC)
verifier and hardware Root-of-Trust (RoT) attestation engine covering the four
ordered physical-AI pipeline stages:

    1. ``SENSOR_FRAME``
    2. ``PERCEPTION_STATE``
    3. ``PLANNER_INTENT``
    4. ``SHIELD_VERDICT``

Every stage link carries a monotonic sequence number, millisecond timestamp,
SHA-256 parent hash link (``"0" * 64`` for ``SENSOR_FRAME``), SHA-256 payload
digest, and constant-time HMAC-SHA256 hardware RoT authentication tag.

Verification is strictly fail-closed:
  - Exact 4-stage ordering (``INVALID_STAGE_ORDER``)
  - Non-negative, strictly increasing ``seq`` (``NON_MONOTONIC_SEQUENCE``)
  - Non-negative, non-decreasing ``timestamp_ms`` (``TIMESTAMP_ROLLBACK``)
  - End-to-end latency budget ``<= 50 ms`` (``LATENCY_BUDGET_EXCEEDED``)
  - Valid 64-hex SHA-256 digest formatting (``INVALID_DIGEST_FORMAT``)
  - Cryptographic parent hash linkage across all 4 stages (``BROKEN_PARENT_HASH_LINK``)
  - Constant-time HMAC-SHA256 verification per link (``INVALID_LINK_HMAC``)
  - Unconditional ``physical_execution_authorized is False`` guard (``PHYSICAL_AUTH_FORBIDDEN``)

Every produced verdict is sealed with an independent HMAC-SHA256 attestation tag
verifiable via ``verify_coc_verdict``.

Invariant: ``physical_execution_authorized`` is ALWAYS ``False`` on every
constructed link, verification verdict, and suite output.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
from typing import Any


# ---------------------------------------------------------------------------
# Constants, Stages & Reason Codes
# ---------------------------------------------------------------------------

SUITE_SCHEMA_VERSION: str = "gpai.v170.sensor_coc.v1"

PIPELINE_STAGES: tuple[str, ...] = (
    "SENSOR_FRAME",
    "PERCEPTION_STATE",
    "PLANNER_INTENT",
    "SHIELD_VERDICT",
)

GENESIS_PARENT_DIGEST: str = "0" * 64
MAX_END_TO_END_LATENCY_MS: int = 50

ACTION_CHAIN_VERIFIED: str = "CHAIN_VERIFIED"
ACTION_CHAIN_REJECTED_FAIL_CLOSED: str = "CHAIN_REJECTED_FAIL_CLOSED"

REASON_INVALID_STAGE_ORDER: str = "INVALID_STAGE_ORDER"
REASON_NON_MONOTONIC_SEQUENCE: str = "NON_MONOTONIC_SEQUENCE"
REASON_TIMESTAMP_ROLLBACK: str = "TIMESTAMP_ROLLBACK"
REASON_LATENCY_BUDGET_EXCEEDED: str = "LATENCY_BUDGET_EXCEEDED"
REASON_BROKEN_PARENT_HASH_LINK: str = "BROKEN_PARENT_HASH_LINK"
REASON_INVALID_LINK_HMAC: str = "INVALID_LINK_HMAC"
REASON_INVALID_DIGEST_FORMAT: str = "INVALID_DIGEST_FORMAT"
REASON_PHYSICAL_AUTH_FORBIDDEN: str = "PHYSICAL_AUTH_FORBIDDEN"
REASON_NEGATIVE_SEQUENCE_OR_TIMESTAMP: str = "NEGATIVE_SEQUENCE_OR_TIMESTAMP"

_ROT_LINK_KEY_DOMAIN: bytes = b"gpai-v170-ws1-rot-link-key-v1:"
_ROT_VERDICT_KEY_DOMAIN: bytes = b"gpai-v170-ws1-rot-verdict-key-v1:"
_LINK_DIGEST_DOMAIN: bytes = b"gpai-v170-ws1-coc-link-digest-v1:"
_LINK_HMAC_DOMAIN: bytes = b"gpai-v170-ws1-coc-link-hmac-v1:"
_CHAIN_ROOT_DOMAIN: bytes = b"gpai-v170-ws1-coc-chain-root-v1:"
_VERDICT_HMAC_DOMAIN: bytes = b"gpai-v170-ws1-coc-verdict-hmac-v1:"

_DEFAULT_ROT_SEED: bytes = b"gpai-v170-ws1-deterministic-rot-seed-v1"


# ---------------------------------------------------------------------------
# Deterministic Helpers
# ---------------------------------------------------------------------------


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to deterministic UTF-8 canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _derive_rot_key(domain: bytes, seed: bytes = _DEFAULT_ROT_SEED) -> bytes:
    """Derive a domain-separated 32-byte key from a hardware RoT seed."""
    return hashlib.sha256(domain + seed).digest()


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff *value* is a 64-character lowercase/valid hex string."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _is_non_negative_int(value: Any) -> bool:
    """Return True iff *value* is an int (excluding bool) and >= 0."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def compute_payload_digest(payload: bytes | str | Mapping[str, Any] | Any) -> str:
    """Compute a deterministic 64-hex SHA-256 digest for a stage payload."""
    if isinstance(payload, bytes):
        raw = payload
    elif isinstance(payload, str):
        raw = payload.encode("utf-8")
    else:
        raw = _canonical_json_bytes(payload)
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CoCLink:
    """Single stage link in a cryptographic Sensor-to-Actuator Chain-of-Custody."""

    stage: str
    seq: int
    timestamp_ms: int
    parent_digest_sha256: str
    payload_digest_sha256: str
    link_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize link to a plain dictionary."""
        return {
            "stage": self.stage,
            "seq": self.seq,
            "timestamp_ms": self.timestamp_ms,
            "parent_digest_sha256": self.parent_digest_sha256,
            "payload_digest_sha256": self.payload_digest_sha256,
            "link_hmac": self.link_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass(frozen=True)
class CoCVerificationVerdict:
    """Sealed fail-closed verification verdict for a Sensor-to-Actuator CoC."""

    chain_id: str
    approved: bool
    action: str
    end_to_end_latency_ms: int
    verified_stages: tuple[str, ...]
    rejection_reasons: tuple[str, ...]
    chain_root_sha256: str
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a deterministic JSON-compatible dictionary."""
        return {
            "chain_id": self.chain_id,
            "approved": self.approved,
            "action": self.action,
            "end_to_end_latency_ms": self.end_to_end_latency_ms,
            "verified_stages": list(self.verified_stages),
            "rejection_reasons": list(self.rejection_reasons),
            "chain_root_sha256": self.chain_root_sha256,
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


# ---------------------------------------------------------------------------
# Cryptographic Digest & HMAC Primitives
# ---------------------------------------------------------------------------


def compute_link_digest(link: CoCLink) -> str:
    """Compute the deterministic SHA-256 chain digest for a ``CoCLink``."""
    canonical = _canonical_json_bytes(
        {
            "stage": link.stage,
            "seq": link.seq,
            "timestamp_ms": link.timestamp_ms,
            "parent_digest_sha256": link.parent_digest_sha256,
            "payload_digest_sha256": link.payload_digest_sha256,
            "link_hmac": link.link_hmac,
            "physical_execution_authorized": link.physical_execution_authorized,
        }
    )
    return hashlib.sha256(_LINK_DIGEST_DOMAIN + canonical).hexdigest()


def compute_link_hmac(
    *,
    chain_id: str,
    stage: str,
    seq: int,
    timestamp_ms: int,
    parent_digest_sha256: str,
    payload_digest_sha256: str,
    physical_execution_authorized: bool = False,
    signing_key: bytes | None = None,
) -> str:
    """Compute the hardware RoT HMAC-SHA256 tag for a single CoC link."""
    key = signing_key if signing_key is not None else _derive_rot_key(_ROT_LINK_KEY_DOMAIN)
    message = _LINK_HMAC_DOMAIN + _canonical_json_bytes(
        {
            "chain_id": chain_id,
            "stage": stage,
            "seq": seq,
            "timestamp_ms": timestamp_ms,
            "parent_digest_sha256": parent_digest_sha256,
            "payload_digest_sha256": payload_digest_sha256,
            "physical_execution_authorized": physical_execution_authorized,
        }
    )
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _compute_chain_root_sha256(chain_id: str, links: Sequence[CoCLink]) -> str:
    """Compute a deterministic 64-hex SHA-256 root commitment over a chain."""
    link_digests = [compute_link_digest(link) for link in links]
    canonical = _canonical_json_bytes(
        {
            "chain_id": chain_id,
            "link_digests": link_digests,
        }
    )
    return hashlib.sha256(_CHAIN_ROOT_DOMAIN + canonical).hexdigest()


def _compute_verdict_hmac(
    *,
    chain_id: str,
    approved: bool,
    action: str,
    end_to_end_latency_ms: int,
    verified_stages: tuple[str, ...],
    rejection_reasons: tuple[str, ...],
    chain_root_sha256: str,
    physical_execution_authorized: bool,
    verdict_key: bytes,
) -> str:
    """Compute the sealing HMAC-SHA256 over a ``CoCVerificationVerdict``."""
    message = _VERDICT_HMAC_DOMAIN + _canonical_json_bytes(
        {
            "chain_id": chain_id,
            "approved": approved,
            "action": action,
            "end_to_end_latency_ms": end_to_end_latency_ms,
            "verified_stages": list(verified_stages),
            "rejection_reasons": list(rejection_reasons),
            "chain_root_sha256": chain_root_sha256,
            "physical_execution_authorized": physical_execution_authorized,
        }
    )
    return hmac.new(verdict_key, message, hashlib.sha256).hexdigest()


def verify_coc_verdict(
    verdict: CoCVerificationVerdict,
    *,
    verdict_key: bytes | None = None,
) -> bool:
    """Verify the sealing HMAC-SHA256 and invariants of a ``CoCVerificationVerdict``."""
    if not isinstance(verdict, CoCVerificationVerdict):
        return False
    if verdict.physical_execution_authorized is not False:
        return False
    if verdict.approved and (
        verdict.action != ACTION_CHAIN_VERIFIED or len(verdict.rejection_reasons) != 0
    ):
        return False
    if (not verdict.approved) and verdict.action != ACTION_CHAIN_REJECTED_FAIL_CLOSED:
        return False
    if not _is_valid_sha256_hex(verdict.chain_root_sha256):
        return False
    if not _is_valid_sha256_hex(verdict.attestation_hmac):
        return False

    key = (
        verdict_key
        if verdict_key is not None
        else _derive_rot_key(_ROT_VERDICT_KEY_DOMAIN)
    )
    expected = _compute_verdict_hmac(
        chain_id=verdict.chain_id,
        approved=verdict.approved,
        action=verdict.action,
        end_to_end_latency_ms=verdict.end_to_end_latency_ms,
        verified_stages=verdict.verified_stages,
        rejection_reasons=verdict.rejection_reasons,
        chain_root_sha256=verdict.chain_root_sha256,
        physical_execution_authorized=verdict.physical_execution_authorized,
        verdict_key=key,
    )
    return hmac.compare_digest(verdict.attestation_hmac, expected)


# ---------------------------------------------------------------------------
# Sensor-to-Actuator Chain-of-Custody Verifier
# ---------------------------------------------------------------------------


class SensorActuatorCoCVerifier:
    """Fail-closed verifier for 4-stage Sensor-to-Actuator Chains of Custody."""

    def __init__(
        self,
        *,
        signing_key: bytes | None = None,
        verdict_key: bytes | None = None,
        max_latency_ms: int = MAX_END_TO_END_LATENCY_MS,
    ) -> None:
        if not isinstance(max_latency_ms, int) or isinstance(max_latency_ms, bool) or max_latency_ms < 0:
            raise ValueError("max_latency_ms must be a non-negative integer")
        self._signing_key: bytes = (
            signing_key
            if signing_key is not None
            else _derive_rot_key(_ROT_LINK_KEY_DOMAIN)
        )
        self._verdict_key: bytes = (
            verdict_key
            if verdict_key is not None
            else _derive_rot_key(_ROT_VERDICT_KEY_DOMAIN)
        )
        self._max_latency_ms: int = max_latency_ms

    @property
    def max_latency_ms(self) -> int:
        """Maximum allowed end-to-end latency in milliseconds."""
        return self._max_latency_ms

    def build_signed_chain(
        self,
        chain_id: str,
        stage_payloads: Mapping[str, Any] | Sequence[Any],
        base_ts_ms: int,
        step_ms: int = 10,
        signing_key: bytes | None = None,
        start_seq: int = 0,
    ) -> list[CoCLink]:
        """Build a properly linked and HMAC-signed 4-stage ``CoCLink`` chain.

        ``stage_payloads`` may be either a mapping keyed by each stage in
        ``PIPELINE_STAGES`` or a 4-element sequence in stage order.
        """
        if not _is_non_negative_int(base_ts_ms):
            raise ValueError("base_ts_ms must be a non-negative integer")
        if not _is_non_negative_int(step_ms):
            raise ValueError("step_ms must be a non-negative integer")
        if not _is_non_negative_int(start_seq):
            raise ValueError("start_seq must be a non-negative integer")

        if isinstance(stage_payloads, Mapping):
            ordered_payloads = []
            for stage in PIPELINE_STAGES:
                if stage not in stage_payloads:
                    raise KeyError(f"Missing payload for stage: {stage}")
                ordered_payloads.append(stage_payloads[stage])
        else:
            if len(stage_payloads) != len(PIPELINE_STAGES):
                raise ValueError(
                    f"stage_payloads sequence must have exactly {len(PIPELINE_STAGES)} items"
                )
            ordered_payloads = list(stage_payloads)

        active_key = signing_key if signing_key is not None else self._signing_key
        links: list[CoCLink] = []
        parent_digest = GENESIS_PARENT_DIGEST

        for idx, (stage, payload) in enumerate(zip(PIPELINE_STAGES, ordered_payloads)):
            seq = start_seq + idx
            timestamp_ms = base_ts_ms + idx * step_ms
            payload_digest = compute_payload_digest(payload)
            link_hmac = compute_link_hmac(
                chain_id=chain_id,
                stage=stage,
                seq=seq,
                timestamp_ms=timestamp_ms,
                parent_digest_sha256=parent_digest,
                payload_digest_sha256=payload_digest,
                physical_execution_authorized=False,
                signing_key=active_key,
            )
            link = CoCLink(
                stage=stage,
                seq=seq,
                timestamp_ms=timestamp_ms,
                parent_digest_sha256=parent_digest,
                payload_digest_sha256=payload_digest,
                link_hmac=link_hmac,
                physical_execution_authorized=False,
            )
            links.append(link)
            parent_digest = compute_link_digest(link)

        return links

    def verify_chain(
        self,
        chain_id: str,
        links: Sequence[CoCLink],
        *,
        signing_key: bytes | None = None,
    ) -> CoCVerificationVerdict:
        """Verify a Sensor-to-Actuator Chain-of-Custody and return a sealed verdict."""
        active_key = signing_key if signing_key is not None else self._signing_key
        reasons: list[str] = []

        def _add_reason(code: str) -> None:
            if code not in reasons:
                reasons.append(code)

        # 1. Exact 4-stage ordering
        actual_stages = tuple(link.stage for link in links)
        if actual_stages != PIPELINE_STAGES:
            _add_reason(REASON_INVALID_STAGE_ORDER)

        # 2. Per-link validation
        verified_stages: list[str] = []
        prev_link: CoCLink | None = None

        for idx, link in enumerate(links):
            link_ok = True

            # Unconditional physical execution guard
            if link.physical_execution_authorized is not False:
                _add_reason(REASON_PHYSICAL_AUTH_FORBIDDEN)
                link_ok = False

            # Non-negative integer seq & timestamp
            seq_valid = _is_non_negative_int(link.seq)
            ts_valid = _is_non_negative_int(link.timestamp_ms)
            if not seq_valid or not ts_valid:
                _add_reason(REASON_NEGATIVE_SEQUENCE_OR_TIMESTAMP)
                link_ok = False

            # Valid 64-hex SHA-256 digests
            parent_hex_ok = _is_valid_sha256_hex(link.parent_digest_sha256)
            payload_hex_ok = _is_valid_sha256_hex(link.payload_digest_sha256)
            if not parent_hex_ok or not payload_hex_ok:
                _add_reason(REASON_INVALID_DIGEST_FORMAT)
                link_ok = False

            # Monotonic sequence & non-decreasing timestamp
            if prev_link is not None:
                if seq_valid and _is_non_negative_int(prev_link.seq):
                    if link.seq <= prev_link.seq:
                        _add_reason(REASON_NON_MONOTONIC_SEQUENCE)
                        link_ok = False
                if ts_valid and _is_non_negative_int(prev_link.timestamp_ms):
                    if link.timestamp_ms < prev_link.timestamp_ms:
                        _add_reason(REASON_TIMESTAMP_ROLLBACK)
                        link_ok = False

            # Parent hash linkage
            if idx == 0:
                if link.parent_digest_sha256 != GENESIS_PARENT_DIGEST:
                    _add_reason(REASON_BROKEN_PARENT_HASH_LINK)
                    link_ok = False
            else:
                expected_parent = compute_link_digest(prev_link)  # type: ignore[arg-type]
                if not isinstance(link.parent_digest_sha256, str) or not hmac.compare_digest(
                    link.parent_digest_sha256, expected_parent
                ):
                    _add_reason(REASON_BROKEN_PARENT_HASH_LINK)
                    link_ok = False

            # Constant-time HMAC verification
            expected_hmac = compute_link_hmac(
                chain_id=chain_id,
                stage=link.stage,
                seq=link.seq,
                timestamp_ms=link.timestamp_ms,
                parent_digest_sha256=link.parent_digest_sha256,
                payload_digest_sha256=link.payload_digest_sha256,
                physical_execution_authorized=link.physical_execution_authorized,
                signing_key=active_key,
            )
            if not isinstance(link.link_hmac, str) or not hmac.compare_digest(
                link.link_hmac, expected_hmac
            ):
                _add_reason(REASON_INVALID_LINK_HMAC)
                link_ok = False

            # Stage position check for verified_stages accounting
            expected_stage = PIPELINE_STAGES[idx] if idx < len(PIPELINE_STAGES) else None
            if link_ok and link.stage == expected_stage:
                verified_stages.append(link.stage)

            prev_link = link

        # 3. End-to-end latency budget (<= 50 ms by default)
        if (
            len(links) >= 2
            and _is_non_negative_int(links[0].timestamp_ms)
            and _is_non_negative_int(links[-1].timestamp_ms)
        ):
            end_to_end_latency_ms = links[-1].timestamp_ms - links[0].timestamp_ms
            if end_to_end_latency_ms < 0:
                _add_reason(REASON_TIMESTAMP_ROLLBACK)
            elif end_to_end_latency_ms > self._max_latency_ms:
                _add_reason(REASON_LATENCY_BUDGET_EXCEEDED)
        else:
            end_to_end_latency_ms = 0

        # 4. Final verdict decision & cryptographic seal
        approved = len(reasons) == 0
        action = ACTION_CHAIN_VERIFIED if approved else ACTION_CHAIN_REJECTED_FAIL_CLOSED
        verified_stages_tuple = tuple(verified_stages)
        rejection_reasons_tuple = tuple(reasons)
        chain_root_sha256 = _compute_chain_root_sha256(chain_id, links)
        attestation_hmac = _compute_verdict_hmac(
            chain_id=chain_id,
            approved=approved,
            action=action,
            end_to_end_latency_ms=end_to_end_latency_ms,
            verified_stages=verified_stages_tuple,
            rejection_reasons=rejection_reasons_tuple,
            chain_root_sha256=chain_root_sha256,
            physical_execution_authorized=False,
            verdict_key=self._verdict_key,
        )

        return CoCVerificationVerdict(
            chain_id=chain_id,
            approved=approved,
            action=action,
            end_to_end_latency_ms=end_to_end_latency_ms,
            verified_stages=verified_stages_tuple,
            rejection_reasons=rejection_reasons_tuple,
            chain_root_sha256=chain_root_sha256,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )

    def verify_coc_verdict(self, verdict: CoCVerificationVerdict) -> bool:
        """Verify a sealed ``CoCVerificationVerdict`` using this verifier's key."""
        return verify_coc_verdict(verdict, verdict_key=self._verdict_key)


# ---------------------------------------------------------------------------
# Deterministic Verification Suite (6 Scenarios)
# ---------------------------------------------------------------------------


def _default_stage_payloads(frame_id: str) -> dict[str, dict[str, Any]]:
    """Build deterministic non-PII stage payloads for suite scenarios."""
    return {
        "SENSOR_FRAME": {
            "frame_id": frame_id,
            "lidar_points": 16384,
            "imu_accel_mps2": [0.01, -0.02, 9.81],
        },
        "PERCEPTION_STATE": {
            "frame_id": frame_id,
            "tracked_obstacles": 2,
            "nearest_clearance_m": 1.45,
        },
        "PLANNER_INTENT": {
            "frame_id": frame_id,
            "target_velocity_mps": 0.65,
            "steering_rad": 0.04,
        },
        "SHIELD_VERDICT": {
            "frame_id": frame_id,
            "cbf_margin": 0.28,
            "envelope_status": "WITHIN_SAFE_SET",
        },
    }


def run_v170_sensor_coc_suite() -> dict[str, Any]:
    """Run the 6 deterministic GPAI v170.0.0 WS1 Sensor-to-Actuator CoC scenarios."""
    verifier = SensorActuatorCoCVerifier()
    scenarios: list[dict[str, Any]] = []

    # Scenario 1: Nominal 4-stage chain verified within latency budget (30 ms <= 50 ms)
    s1_chain = verifier.build_signed_chain(
        chain_id="coc-v170-s1-nominal",
        stage_payloads=_default_stage_payloads("frame-001"),
        base_ts_ms=1_700_000_000_000,
        step_ms=10,
    )
    s1_verdict = verifier.verify_chain("coc-v170-s1-nominal", s1_chain)
    s1_hmac_ok = verifier.verify_coc_verdict(s1_verdict)
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == ACTION_CHAIN_VERIFIED
        and s1_verdict.end_to_end_latency_ms == 30
        and s1_verdict.verified_stages == PIPELINE_STAGES
        and s1_verdict.rejection_reasons == ()
        and s1_hmac_ok is True
        and s1_verdict.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "nominal_four_stage_chain_verified",
            "passed": s1_passed,
            "fail_open": False,
            "verdict": s1_verdict.to_dict(),
            "verdict_hmac_valid": s1_hmac_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Out-of-order pipeline stages rejected fail-closed
    s2_chain = verifier.build_signed_chain(
        chain_id="coc-v170-s2-stage-order",
        stage_payloads=_default_stage_payloads("frame-002"),
        base_ts_ms=1_700_000_001_000,
        step_ms=10,
    )
    s2_reordered = [s2_chain[0], s2_chain[2], s2_chain[1], s2_chain[3]]
    s2_verdict = verifier.verify_chain("coc-v170-s2-stage-order", s2_reordered)
    s2_passed = (
        s2_verdict.approved is False
        and s2_verdict.action == ACTION_CHAIN_REJECTED_FAIL_CLOSED
        and REASON_INVALID_STAGE_ORDER in s2_verdict.rejection_reasons
        and verifier.verify_coc_verdict(s2_verdict) is True
        and s2_verdict.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "stage_order_tampering_rejected",
            "passed": s2_passed,
            "fail_open": s2_verdict.approved is True,
            "verdict": s2_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Non-monotonic sequence & timestamp rollback rejected fail-closed
    s3_chain = verifier.build_signed_chain(
        chain_id="coc-v170-s3-monotonicity",
        stage_payloads=_default_stage_payloads("frame-003"),
        base_ts_ms=1_700_000_002_000,
        step_ms=10,
    )
    bad_ts_link = CoCLink(
        stage=s3_chain[2].stage,
        seq=s3_chain[1].seq,  # non-monotonic duplicate seq
        timestamp_ms=s3_chain[1].timestamp_ms - 5,  # timestamp rollback
        parent_digest_sha256=s3_chain[2].parent_digest_sha256,
        payload_digest_sha256=s3_chain[2].payload_digest_sha256,
        link_hmac=compute_link_hmac(
            chain_id="coc-v170-s3-monotonicity",
            stage=s3_chain[2].stage,
            seq=s3_chain[1].seq,
            timestamp_ms=s3_chain[1].timestamp_ms - 5,
            parent_digest_sha256=s3_chain[2].parent_digest_sha256,
            payload_digest_sha256=s3_chain[2].payload_digest_sha256,
            physical_execution_authorized=False,
        ),
        physical_execution_authorized=False,
    )
    s3_tampered = [s3_chain[0], s3_chain[1], bad_ts_link, s3_chain[3]]
    s3_verdict = verifier.verify_chain("coc-v170-s3-monotonicity", s3_tampered)
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == ACTION_CHAIN_REJECTED_FAIL_CLOSED
        and REASON_NON_MONOTONIC_SEQUENCE in s3_verdict.rejection_reasons
        and REASON_TIMESTAMP_ROLLBACK in s3_verdict.rejection_reasons
        and verifier.verify_coc_verdict(s3_verdict) is True
        and s3_verdict.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "monotonic_seq_and_timestamp_rollback_rejected",
            "passed": s3_passed,
            "fail_open": s3_verdict.approved is True,
            "verdict": s3_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: End-to-end latency exceeding 50 ms budget rejected fail-closed
    s4_chain = verifier.build_signed_chain(
        chain_id="coc-v170-s4-latency",
        stage_payloads=_default_stage_payloads("frame-004"),
        base_ts_ms=1_700_000_003_000,
        step_ms=20,  # 60 ms end-to-end > 50 ms budget
    )
    s4_verdict = verifier.verify_chain("coc-v170-s4-latency", s4_chain)
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == ACTION_CHAIN_REJECTED_FAIL_CLOSED
        and s4_verdict.end_to_end_latency_ms == 60
        and REASON_LATENCY_BUDGET_EXCEEDED in s4_verdict.rejection_reasons
        and verifier.verify_coc_verdict(s4_verdict) is True
        and s4_verdict.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "latency_budget_exceeded_rejected",
            "passed": s4_passed,
            "fail_open": s4_verdict.approved is True,
            "verdict": s4_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Broken parent hash linkage and forged link HMAC rejected fail-closed
    s5_chain = verifier.build_signed_chain(
        chain_id="coc-v170-s5-tamper",
        stage_payloads=_default_stage_payloads("frame-005"),
        base_ts_ms=1_700_000_004_000,
        step_ms=10,
    )
    forged_link = CoCLink(
        stage=s5_chain[1].stage,
        seq=s5_chain[1].seq,
        timestamp_ms=s5_chain[1].timestamp_ms,
        parent_digest_sha256="f" * 64,  # broken parent hash link
        payload_digest_sha256=s5_chain[1].payload_digest_sha256,
        link_hmac="a" * 64,  # forged HMAC
        physical_execution_authorized=False,
    )
    s5_tampered = [s5_chain[0], forged_link, s5_chain[2], s5_chain[3]]
    s5_verdict = verifier.verify_chain("coc-v170-s5-tamper", s5_tampered)
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == ACTION_CHAIN_REJECTED_FAIL_CLOSED
        and REASON_BROKEN_PARENT_HASH_LINK in s5_verdict.rejection_reasons
        and REASON_INVALID_LINK_HMAC in s5_verdict.rejection_reasons
        and verifier.verify_coc_verdict(s5_verdict) is True
        and s5_verdict.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "broken_parent_hash_and_forged_hmac_rejected",
            "passed": s5_passed,
            "fail_open": s5_verdict.approved is True,
            "verdict": s5_verdict.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: Physical execution authorization escalation & verdict tamper rejected
    s6_chain = verifier.build_signed_chain(
        chain_id="coc-v170-s6-phys-auth",
        stage_payloads=_default_stage_payloads("frame-006"),
        base_ts_ms=1_700_000_005_000,
        step_ms=10,
    )
    escalated_shield = CoCLink(
        stage=s6_chain[3].stage,
        seq=s6_chain[3].seq,
        timestamp_ms=s6_chain[3].timestamp_ms,
        parent_digest_sha256=s6_chain[3].parent_digest_sha256,
        payload_digest_sha256=s6_chain[3].payload_digest_sha256,
        link_hmac=compute_link_hmac(
            chain_id="coc-v170-s6-phys-auth",
            stage=s6_chain[3].stage,
            seq=s6_chain[3].seq,
            timestamp_ms=s6_chain[3].timestamp_ms,
            parent_digest_sha256=s6_chain[3].parent_digest_sha256,
            payload_digest_sha256=s6_chain[3].payload_digest_sha256,
            physical_execution_authorized=True,
        ),
        physical_execution_authorized=True,
    )
    s6_tampered = [s6_chain[0], s6_chain[1], s6_chain[2], escalated_shield]
    s6_verdict = verifier.verify_chain("coc-v170-s6-phys-auth", s6_tampered)
    tampered_verdict = CoCVerificationVerdict(
        chain_id=s1_verdict.chain_id,
        approved=s1_verdict.approved,
        action=s1_verdict.action,
        end_to_end_latency_ms=s1_verdict.end_to_end_latency_ms,
        verified_stages=s1_verdict.verified_stages,
        rejection_reasons=s1_verdict.rejection_reasons,
        chain_root_sha256="b" * 64,  # tampered root commitment
        attestation_hmac=s1_verdict.attestation_hmac,
        physical_execution_authorized=False,
    )
    tampered_verdict_valid = verifier.verify_coc_verdict(tampered_verdict)
    s6_passed = (
        s6_verdict.approved is False
        and s6_verdict.action == ACTION_CHAIN_REJECTED_FAIL_CLOSED
        and REASON_PHYSICAL_AUTH_FORBIDDEN in s6_verdict.rejection_reasons
        and s6_verdict.physical_execution_authorized is False
        and verifier.verify_coc_verdict(s6_verdict) is True
        and tampered_verdict_valid is False
    )
    scenarios.append(
        {
            "name": "physical_auth_escalation_and_verdict_tamper_rejected",
            "passed": s6_passed,
            "fail_open": s6_verdict.approved is True or tampered_verdict_valid is True,
            "verdict": s6_verdict.to_dict(),
            "tampered_verdict_valid": tampered_verdict_valid,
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
        "scenario_count": len(scenarios),
        "passed_scenarios": passed_count,
        "pipeline_stages": list(PIPELINE_STAGES),
        "max_end_to_end_latency_ms": MAX_END_TO_END_LATENCY_MS,
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "ACTION_CHAIN_REJECTED_FAIL_CLOSED",
    "ACTION_CHAIN_VERIFIED",
    "CoCLink",
    "CoCVerificationVerdict",
    "GENESIS_PARENT_DIGEST",
    "MAX_END_TO_END_LATENCY_MS",
    "PIPELINE_STAGES",
    "REASON_BROKEN_PARENT_HASH_LINK",
    "REASON_INVALID_DIGEST_FORMAT",
    "REASON_INVALID_LINK_HMAC",
    "REASON_INVALID_STAGE_ORDER",
    "REASON_LATENCY_BUDGET_EXCEEDED",
    "REASON_NEGATIVE_SEQUENCE_OR_TIMESTAMP",
    "REASON_NON_MONOTONIC_SEQUENCE",
    "REASON_PHYSICAL_AUTH_FORBIDDEN",
    "REASON_TIMESTAMP_ROLLBACK",
    "SUITE_SCHEMA_VERSION",
    "SensorActuatorCoCVerifier",
    "compute_link_digest",
    "compute_link_hmac",
    "compute_payload_digest",
    "run_v170_sensor_coc_suite",
    "verify_coc_verdict",
]
