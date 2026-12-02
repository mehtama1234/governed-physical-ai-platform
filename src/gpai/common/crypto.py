"""Canonical hashing, JSON serialization, and constant-time HMAC helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any


import math


def _canonical_number_str(val: int | float) -> str:
    """Deterministic cross-language JSON number formatting (matches Go gpai-oif-verify bit-for-bit).

    Rules:
      - Non-finite floats (NaN, +/-Inf) raise ValueError.
      - Exact integers (including -0.0, 0.0, 1.0, 1e2) with |x| < 1e15 emit base-10 integer digits without '.0'.
      - Non-integer floats with 1e-6 <= |x| < 1e15 emit shortest round-trip decimal without scientific notation.
      - All other finite floats emit shortest scientific notation with lowercase 'e' and explicit +/- exponent (e.g. 1e-07, 1e+21).
    """
    if isinstance(val, bool):
        raise TypeError("bool is not a JSON number")
    if isinstance(val, int) and abs(val) >= (1 << 53):
        return str(val)
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"Non-finite float not permitted in canonical JSON: {val!r}")
    if f == 0.0:
        return "0"
    af = abs(f)
    if af < 1e15 and math.trunc(f) == f:
        return str(int(f))
    if 1e-6 <= af < 1e15:
        s = repr(f)
        if "e" not in s and "E" not in s:
            return s
        # Expand Python's scientific notation (for 1e-6 <= |f| < 1e-4) to plain decimal
        sign = "-" if s.startswith("-") else ""
        body = s[1:] if sign else s
        mant, exp_str = body.lower().split("e")
        exp = int(exp_str)
        digits = mant.replace(".", "")
        return f"{sign}0.{'0' * (-exp - 1)}{digits}"
    # Scientific notation matching Go strconv.FormatFloat(f, 'e', -1, 64)
    s = repr(f).lower()
    if "e" not in s:
        # Format >= 1e15 integers/floats via shortest scientific
        s = f"{f:.16e}".lower()
        mant, exp_str = s.split("e")
        mant = mant.rstrip("0").rstrip(".")
        return f"{mant}e{exp_str}"
    return s


def _encode_canonical(obj: Any, out: list[str]) -> None:
    if obj is None:
        out.append("null")
    elif isinstance(obj, bool):
        out.append("true" if obj else "false")
    elif isinstance(obj, (int, float)):
        out.append(_canonical_number_str(obj))
    elif isinstance(obj, str):
        out.append(json.dumps(obj, ensure_ascii=False))
    elif isinstance(obj, (list, tuple)):
        out.append("[")
        for i, item in enumerate(obj):
            if i > 0:
                out.append(",")
            _encode_canonical(item, out)
        out.append("]")
    elif isinstance(obj, dict):
        out.append("{")
        for i, k in enumerate(sorted(obj.keys())):
            if i > 0:
                out.append(",")
            out.append(json.dumps(str(k), ensure_ascii=False))
            out.append(":")
            _encode_canonical(obj[k], out)
        out.append("}")
    else:
        raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj to deterministic canonical UTF-8 JSON bytes (NaN disallowed, literal UTF-8, normalized numbers)."""
    parts: list[str] = []
    _encode_canonical(obj, parts)
    return "".join(parts).encode("utf-8")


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
