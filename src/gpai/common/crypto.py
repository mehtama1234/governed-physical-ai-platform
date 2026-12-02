"""Canonical hashing, JSON serialization, and constant-time HMAC helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj to deterministic canonical UTF-8 JSON bytes (NaN disallowed, literal UTF-8)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase 64-char SHA-256 hex digest of data."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file using streaming 64 KiB chunks."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _normalize_key(key: bytes | str) -> bytes:
    raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if not raw:
        raise ValueError("signing key must be non-empty")
    return raw


def hmac_sha256_hex(key: bytes | str, message: bytes) -> str:
    """Compute lowercase HMAC-SHA256 hex digest."""
    return hmac.new(_normalize_key(key), message, hashlib.sha256).hexdigest()


def verify_hmac_sha256(key: bytes | str, message: bytes, signature_hex: str) -> bool:
    """Constant-time HMAC-SHA256 verification."""
    expected = hmac_sha256_hex(key, message)
    return hmac.compare_digest(expected, signature_hex)
