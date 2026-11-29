"""Zero-Trust HMAC-Authenticated, Nonce-Protected OT Mesh Envelope Protocol (ADR-010)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hmac
import threading
from typing import Any

from gpai.common import canonical_json_bytes


DEFAULT_MESH_CONTEXT = b"gpai.ot.mesh.auth.v1"


@dataclass(frozen=True)
class SignedMeshEnvelope:
    sender_id: str
    msg_type: str  # HEARTBEAT | ZONE_ACQUIRE | ESTOP | ACK | REJECT
    nonce: int
    timestamp_ms: float
    payload: dict[str, Any]
    hmac_sha256: str


def _compute_hmac(
    *,
    sender_id: str,
    msg_type: str,
    nonce: int,
    timestamp_ms: float,
    payload: dict[str, Any],
    shared_key: bytes,
) -> str:
    body = {
        "sender_id": sender_id,
        "msg_type": msg_type,
        "nonce": nonce,
        "timestamp_ms": timestamp_ms,
        "payload": payload,
    }
    return hmac.new(shared_key, canonical_json_bytes(body), "sha256").hexdigest()


def sign_mesh_envelope(
    *,
    sender_id: str,
    msg_type: str,
    nonce: int,
    timestamp_ms: float,
    payload: dict[str, Any],
    shared_key: bytes = DEFAULT_MESH_CONTEXT,
) -> SignedMeshEnvelope:
    sig = _compute_hmac(
        sender_id=sender_id,
        msg_type=msg_type,
        nonce=nonce,
        timestamp_ms=timestamp_ms,
        payload=payload,
        shared_key=shared_key,
    )
    return SignedMeshEnvelope(
        sender_id=sender_id,
        msg_type=msg_type,
        nonce=nonce,
        timestamp_ms=timestamp_ms,
        payload=payload,
        hmac_sha256=sig,
    )


def envelope_to_dict(env: SignedMeshEnvelope) -> dict[str, Any]:
    return asdict(env)


def envelope_from_dict(raw: dict[str, Any]) -> SignedMeshEnvelope:
    return SignedMeshEnvelope(
        sender_id=str(raw["sender_id"]),
        msg_type=str(raw["msg_type"]),
        nonce=int(raw["nonce"]),
        timestamp_ms=float(raw["timestamp_ms"]),
        payload=dict(raw.get("payload", {})),
        hmac_sha256=str(raw["hmac_sha256"]),
    )


class ReplayProtectedVerifier:
    """Verifies HMAC-SHA256 authenticity and strictly monotonic per-sender nonces."""

    def __init__(self, *, shared_key: bytes = DEFAULT_MESH_CONTEXT) -> None:
        self._key = shared_key
        self._lock = threading.Lock()
        self._last_nonce: dict[str, int] = {}

    def verify(self, env: SignedMeshEnvelope) -> tuple[bool, str]:
        if not env.sender_id.strip():
            return False, "empty_sender_id"
        expected = _compute_hmac(
            sender_id=env.sender_id,
            msg_type=env.msg_type,
            nonce=env.nonce,
            timestamp_ms=env.timestamp_ms,
            payload=env.payload,
            shared_key=self._key,
        )
        if not hmac.compare_digest(env.hmac_sha256, expected):
            return False, "hmac_mismatch_spoofed_or_tampered"
        with self._lock:
            prev = self._last_nonce.get(env.sender_id, -1)
            if env.nonce <= prev:
                return False, f"replay_nonce_rejected:{env.nonce}<={prev}"
            self._last_nonce[env.sender_id] = env.nonce
        return True, "verified"
