"""Wave 7 Stream 08: Deterministic policy artifact bundler and HMAC-SHA256 verifier.

Pure Python 3.12 stdlib implementation providing:
1. Canonical JSON serialization and SHA-256 hashing for policy weights and
   artifact manifests (`canonical_json_bytes`, `compute_weights_sha256`,
   `compute_dataset_sha256`).
2. Deterministic artifact bundling and HMAC-SHA256 signing
   (`sign_policy_artifact`) storing weights, architecture metadata,
   reproducible training seed, dataset SHA-256, canonical ``weights_sha256``,
   and constant-time verified HMAC-SHA256 signature.
3. Fail-closed verification and loading (`verify_and_load_policy_artifact`)
   that rejects path-traversal bundle/member paths, missing/invalid signatures,
   wrong keys, altered seeds/metadata, and tampered weights BEFORE any weight
   payload is deserialized or loaded.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
from pathlib import Path
from typing import Any, Callable, Mapping

SCHEMA_VERSION = "1.0"
SIGNATURE_ALGORITHM = "hmac-sha256"
MANIFEST_FILENAME = "manifest.json"
WEIGHTS_FILENAME = "weights.json"
_HEX_CHARS = frozenset("0123456789abcdef")
_REQUIRED_MANIFEST_FIELDS = frozenset(
    {
        "schema_version",
        "signature_algorithm",
        "architecture",
        "seed",
        "dataset_sha256",
        "weights_file",
        "weights_sha256",
        "signature",
    }
)


class ArtifactVerificationError(Exception):
    """Raised when policy artifact verification fails before loading weights."""


@dataclass(frozen=True)
class PolicyBundle:
    """Verified, deterministic policy artifact bundle."""

    schema_version: str
    architecture: dict[str, Any]
    seed: int
    dataset_sha256: str
    weights_sha256: str
    signature: str
    weights: dict[str, Any]
    weights_file: str = WEIGHTS_FILENAME
    signature_algorithm: str = SIGNATURE_ALGORITHM
    extra_metadata: dict[str, Any] | None = None


def _normalize_key(signing_key: bytes | str) -> bytes:
    if isinstance(signing_key, str):
        key_bytes = signing_key.encode("utf-8")
    elif isinstance(signing_key, (bytes, bytearray)):
        key_bytes = bytes(signing_key)
    else:
        raise ArtifactVerificationError(
            f"signing_key must be bytes or str, got {type(signing_key).__name__}"
        )
    if not key_bytes:
        raise ArtifactVerificationError("signing_key must be non-empty")
    return key_bytes


def _validate_sha256_hex(value: object, field_name: str, *, normalize: bool = False) -> str:
    if not isinstance(value, str):
        raise ArtifactVerificationError(
            f"{field_name} must be a 64-character hex string, got {type(value).__name__}"
        )
    candidate = value.lower() if normalize else value
    if len(candidate) != 64 or any(ch not in _HEX_CHARS for ch in candidate):
        raise ArtifactVerificationError(
            f"{field_name} must be a 64-character lowercase hex digest"
        )
    return candidate


def _validate_seed(seed: object) -> int:
    if not isinstance(seed, int) or isinstance(seed, bool) or seed < 0:
        raise ArtifactVerificationError(
            f"seed must be a non-negative integer, got {seed!r}"
        )
    return seed


def _sanitize_weight_value(value: object, path: str) -> Any:
    if isinstance(value, bool):
        raise ArtifactVerificationError(f"Weight at {path} cannot be bool")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ArtifactVerificationError(f"Weight at {path} must be finite, got {value!r}")
        return 0.0 if value == 0.0 else value
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_weight_value(item, f"{path}[{idx}]")
            for idx, item in enumerate(value)
        ]
    raise ArtifactVerificationError(
        f"Weight at {path} must be numeric or nested sequence of numbers, "
        f"got {type(value).__name__}"
    )


def _validate_and_normalize_weights(weights: object) -> dict[str, Any]:
    if not isinstance(weights, Mapping) or not weights:
        raise ArtifactVerificationError("weights must be a non-empty mapping")
    normalized: dict[str, Any] = {}
    for key in sorted(weights.keys()):
        if not isinstance(key, str) or not key:
            raise ArtifactVerificationError("All weight tensor keys must be non-empty strings")
        normalized[key] = _sanitize_weight_value(weights[key], key)
    return normalized


def _validate_json_mapping(mapping: object, field_name: str, *, allow_empty: bool = False) -> dict[str, Any]:
    if not isinstance(mapping, Mapping):
        raise ArtifactVerificationError(f"{field_name} must be a mapping")
    if not allow_empty and not mapping:
        raise ArtifactVerificationError(f"{field_name} must be non-empty")
    raw = dict(mapping)
    try:
        # Validate canonical JSON serializability (rejects NaN/Inf and non-JSON types).
        canonical_json_bytes(raw)
    except (TypeError, ValueError) as exc:
        raise ArtifactVerificationError(f"{field_name} is not canonically JSON-serializable: {exc}") from exc
    return raw


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize ``obj`` to deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    ).encode("utf-8")


def compute_weights_sha256(weights: Mapping[str, Any]) -> str:
    """Compute the canonical SHA-256 hex digest of a policy weights mapping."""
    normalized = _validate_and_normalize_weights(weights)
    return hashlib.sha256(canonical_json_bytes(normalized)).hexdigest()


def compute_dataset_sha256(data: bytes | bytearray | Path | str) -> str:
    """Compute the SHA-256 hex digest of raw dataset bytes or a dataset file."""
    if isinstance(data, (bytes, bytearray)):
        return hashlib.sha256(bytes(data)).hexdigest()
    path = Path(data)
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _validate_bundle_path(
    bundle_path: Path | str,
    *,
    allowed_root: Path | str | None = None,
    must_exist: bool = False,
) -> Path:
    if not isinstance(bundle_path, (str, Path)):
        raise ArtifactVerificationError(
            f"bundle_path must be str or Path, got {type(bundle_path).__name__}"
        )
    raw = str(bundle_path)
    if not raw or not raw.strip():
        raise ArtifactVerificationError("bundle_path must be non-empty")
    if "\x00" in raw or "\\" in raw:
        raise ArtifactVerificationError(f"Unsafe characters in bundle_path: {raw!r}")

    path = Path(raw)
    if ".." in path.parts:
        raise ArtifactVerificationError(f"Path traversal detected in bundle_path: {raw!r}")
    if path.is_symlink():
        raise ArtifactVerificationError(f"Symlink bundle_path is not permitted: {raw!r}")

    resolved_bundle = path.resolve()
    if allowed_root is not None:
        root_raw = str(allowed_root)
        if not root_raw or "\x00" in root_raw:
            raise ArtifactVerificationError("allowed_root must be a valid path")
        resolved_root = Path(allowed_root).resolve()
        if not resolved_bundle.is_relative_to(resolved_root):
            raise ArtifactVerificationError(
                f"bundle_path {raw!r} escapes allowed_root {root_raw!r}"
            )

    if must_exist:
        if not path.exists():
            raise ArtifactVerificationError(f"Bundle directory does not exist: {raw!r}")
        if not path.is_dir():
            raise ArtifactVerificationError(f"Bundle path is not a directory: {raw!r}")
    elif path.exists() and not path.is_dir():
        raise ArtifactVerificationError(f"Bundle path exists and is not a directory: {raw!r}")

    return path


def _validate_member_path(bundle_dir: Path, member_relpath: object) -> Path:
    if not isinstance(member_relpath, str) or not member_relpath:
        raise ArtifactVerificationError("Bundle member path must be a non-empty string")
    if "\x00" in member_relpath or "\\" in member_relpath:
        raise ArtifactVerificationError(f"Unsafe bundle member path: {member_relpath!r}")

    rel = Path(member_relpath)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts or rel.parts == (".",):
        raise ArtifactVerificationError(
            f"Path traversal or absolute path in bundle member: {member_relpath!r}"
        )

    resolved_dir = bundle_dir.resolve()
    current = bundle_dir
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ArtifactVerificationError(
                f"Symlink detected in bundle member path: {member_relpath!r}"
            )

    resolved_member = current.resolve()
    if not resolved_member.is_relative_to(resolved_dir) or resolved_member == resolved_dir:
        raise ArtifactVerificationError(
            f"Bundle member path escapes bundle directory: {member_relpath!r}"
        )
    return current


def _compute_manifest_hmac(payload: Mapping[str, Any], key_bytes: bytes) -> str:
    return hmac.new(key_bytes, canonical_json_bytes(payload), hashlib.sha256).hexdigest()


def _default_weight_loader(raw_bytes: bytes) -> dict[str, Any]:
    try:
        loaded = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactVerificationError(f"Failed to parse weights JSON: {exc}") from exc
    return _validate_and_normalize_weights(loaded)


def sign_policy_artifact(
    bundle_path: Path | str,
    *,
    weights: Mapping[str, Any],
    architecture: Mapping[str, Any],
    seed: int,
    dataset_sha256: str,
    signing_key: bytes | str,
    allowed_root: Path | str | None = None,
    extra_metadata: Mapping[str, Any] | None = None,
) -> PolicyBundle:
    """Bundle and deterministically sign a policy artifact directory.

    Writes canonical ``weights.json`` and HMAC-SHA256-signed ``manifest.json``
    inside ``bundle_path``. Identical inputs always produce byte-for-byte
    identical artifact files and signatures.
    """
    key_bytes = _normalize_key(signing_key)
    bundle_dir = _validate_bundle_path(bundle_path, allowed_root=allowed_root, must_exist=False)
    normalized_weights = _validate_and_normalize_weights(weights)
    validated_arch = _validate_json_mapping(architecture, "architecture", allow_empty=False)
    validated_seed = _validate_seed(seed)
    validated_dataset_sha256 = _validate_sha256_hex(
        dataset_sha256, "dataset_sha256", normalize=True
    )
    validated_extra: dict[str, Any] | None = None
    if extra_metadata is not None:
        validated_extra = _validate_json_mapping(
            extra_metadata, "extra_metadata", allow_empty=True
        )

    weights_bytes = canonical_json_bytes(normalized_weights)
    weights_sha256 = hashlib.sha256(weights_bytes).hexdigest()

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "signature_algorithm": SIGNATURE_ALGORITHM,
        "architecture": validated_arch,
        "seed": validated_seed,
        "dataset_sha256": validated_dataset_sha256,
        "weights_file": WEIGHTS_FILENAME,
        "weights_sha256": weights_sha256,
    }
    if validated_extra is not None:
        payload["extra_metadata"] = validated_extra

    signature = _compute_manifest_hmac(payload, key_bytes)
    manifest = {**payload, "signature": signature}
    manifest_bytes = canonical_json_bytes(manifest)

    bundle_dir.mkdir(parents=True, exist_ok=True)
    weights_path = _validate_member_path(bundle_dir, WEIGHTS_FILENAME)
    manifest_path = _validate_member_path(bundle_dir, MANIFEST_FILENAME)
    weights_path.write_bytes(weights_bytes)
    manifest_path.write_bytes(manifest_bytes)

    return PolicyBundle(
        schema_version=SCHEMA_VERSION,
        architecture=validated_arch,
        seed=validated_seed,
        dataset_sha256=validated_dataset_sha256,
        weights_sha256=weights_sha256,
        signature=signature,
        weights=normalized_weights,
        weights_file=WEIGHTS_FILENAME,
        signature_algorithm=SIGNATURE_ALGORITHM,
        extra_metadata=validated_extra,
    )


def verify_and_load_policy_artifact(
    bundle_path: Path | str,
    signing_key: bytes | str,
    *,
    allowed_root: Path | str | None = None,
    weight_loader: Callable[[bytes], dict[str, Any]] | None = None,
) -> PolicyBundle:
    """Verify manifest HMAC-SHA256 and raw weight SHA-256 before loading weights.

    Raises ``ArtifactVerificationError`` on any path traversal, missing/invalid
    signature, wrong key, tampered metadata/seed, or modified weight bytes
    before invoking ``weight_loader``.
    """
    key_bytes = _normalize_key(signing_key)
    bundle_dir = _validate_bundle_path(bundle_path, allowed_root=allowed_root, must_exist=True)

    manifest_path = _validate_member_path(bundle_dir, MANIFEST_FILENAME)
    if not manifest_path.exists() or not manifest_path.is_file():
        raise ArtifactVerificationError(f"Missing manifest file: {MANIFEST_FILENAME}")

    try:
        manifest_raw = json.loads(manifest_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactVerificationError(f"Failed to read manifest: {exc}") from exc

    if not isinstance(manifest_raw, dict):
        raise ArtifactVerificationError("Manifest must be a JSON object")

    if "signature" not in manifest_raw or not manifest_raw["signature"]:
        raise ArtifactVerificationError("Missing artifact signature in manifest")

    missing_fields = _REQUIRED_MANIFEST_FIELDS - set(manifest_raw.keys())
    if missing_fields:
        raise ArtifactVerificationError(
            f"Manifest missing required fields: {sorted(missing_fields)}"
        )

    signature = _validate_sha256_hex(manifest_raw["signature"], "signature", normalize=False)
    schema_version = manifest_raw["schema_version"]
    if schema_version != SCHEMA_VERSION:
        raise ArtifactVerificationError(f"Unsupported schema_version: {schema_version!r}")

    signature_algorithm = manifest_raw["signature_algorithm"]
    if signature_algorithm != SIGNATURE_ALGORITHM:
        raise ArtifactVerificationError(
            f"Unsupported signature_algorithm: {signature_algorithm!r}"
        )

    architecture = _validate_json_mapping(
        manifest_raw["architecture"], "architecture", allow_empty=False
    )
    seed = _validate_seed(manifest_raw["seed"])
    dataset_sha256 = _validate_sha256_hex(
        manifest_raw["dataset_sha256"], "dataset_sha256", normalize=False
    )
    weights_sha256 = _validate_sha256_hex(
        manifest_raw["weights_sha256"], "weights_sha256", normalize=False
    )
    extra_metadata: dict[str, Any] | None = None
    if "extra_metadata" in manifest_raw:
        extra_metadata = _validate_json_mapping(
            manifest_raw["extra_metadata"], "extra_metadata", allow_empty=True
        )

    # Verify HMAC-SHA256 over the full signed payload before touching any weight file.
    signed_payload = {k: v for k, v in manifest_raw.items() if k != "signature"}
    expected_signature = _compute_manifest_hmac(signed_payload, key_bytes)
    if not hmac.compare_digest(expected_signature, signature):
        raise ArtifactVerificationError("HMAC-SHA256 signature verification failed")

    # Validate weights member path and verify raw weight bytes SHA-256 before loading.
    weights_file = manifest_raw["weights_file"]
    weights_path = _validate_member_path(bundle_dir, weights_file)
    if not weights_path.exists() or not weights_path.is_file():
        raise ArtifactVerificationError(f"Missing weights file: {weights_file!r}")

    try:
        raw_weights = weights_path.read_bytes()
    except OSError as exc:
        raise ArtifactVerificationError(f"Failed to read weights file: {exc}") from exc

    actual_weights_sha256 = hashlib.sha256(raw_weights).hexdigest()
    if not hmac.compare_digest(actual_weights_sha256, weights_sha256):
        raise ArtifactVerificationError(
            "Weights SHA-256 digest mismatch; refusing to load tampered weights"
        )

    loader = weight_loader if weight_loader is not None else _default_weight_loader
    loaded_weights = _validate_and_normalize_weights(loader(raw_weights))

    return PolicyBundle(
        schema_version=schema_version,
        architecture=architecture,
        seed=seed,
        dataset_sha256=dataset_sha256,
        weights_sha256=weights_sha256,
        signature=signature,
        weights=loaded_weights,
        weights_file=weights_file,
        signature_algorithm=signature_algorithm,
        extra_metadata=extra_metadata,
    )
