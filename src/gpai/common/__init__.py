"""Layer 0: Shared foundation utilities (validation, math, crypto, network framing).

All higher platform layers may depend on ``gpai.common``; ``gpai.common`` MUST NOT
depend on any higher domain package (enforced by ``tests/test_architecture_boundaries.py``).
"""

from gpai.common.crypto import canonical_json_bytes, hmac_sha256_hex, sha256_bytes, sha256_file, verify_hmac_sha256
from gpai.common.math_utils import clamp, compute_percentile, dot, vec_norm
from gpai.common.net import recv_exact, send_all
from gpai.common.validation import (
    all_finite,
    is_finite_number,
    validate_positive_finite,
    validate_positive_int,
)

__all__ = [
    "all_finite",
    "canonical_json_bytes",
    "clamp",
    "compute_percentile",
    "dot",
    "hmac_sha256_hex",
    "is_finite_number",
    "recv_exact",
    "send_all",
    "sha256_bytes",
    "sha256_file",
    "validate_positive_finite",
    "validate_positive_int",
    "vec_norm",
    "verify_hmac_sha256",
]
