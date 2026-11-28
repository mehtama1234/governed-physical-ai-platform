"""Stream 51: Deterministic Signed Release Bundle & HMAC-SHA256 Verification.

Builds a canonical, bit-identical release manifest over all tracked ``src/``
Python modules, ``artifacts/release_readiness.json``,
``artifacts/audit_ledger.jsonl``, and an explicit ``claim_boundary``, then
signs and verifies the bundle using HMAC-SHA256 with constant-time comparison.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
DEFAULT_RELEASE_VERSION = "1.0.0"
SIGNATURE_ALGORITHM = "HMAC-SHA256"

REQUIRED_ARTIFACTS: tuple[str, ...] = (
    "artifacts/audit_ledger.jsonl",
    "artifacts/release_readiness.json",
)

EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)


def _normalize_key(signing_key: bytes | str) -> bytes:
    if isinstance(signing_key, bytes):
        return signing_key
    if isinstance(signing_key, str):
        return signing_key.encode("utf-8")
    raise TypeError("signing_key must be bytes or str")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _clone_claim_boundary(claim_boundary: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(claim_boundary, Mapping) or len(claim_boundary) == 0:
        raise ValueError("claim_boundary must be a non-empty mapping")
    # Round-trip through canonical JSON to guarantee JSON-serializable, detached data.
    serialized = json.dumps(
        dict(claim_boundary),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    cloned = json.loads(serialized)
    if not isinstance(cloned, dict) or not cloned:
        raise ValueError("claim_boundary must serialize to a non-empty JSON object")
    return cloned


def collect_src_digests(repo_root: Path) -> dict[str, str]:
    """Return sorted ``{posix_rel_path: sha256_hex}`` for all tracked ``src/`` modules."""
    root = Path(repo_root).resolve()
    src_dir = root / "src"
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Source directory not found: {src_dir}")

    rel_paths: list[Path] = []
    for path in src_dir.rglob("*.py"):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(
            part in EXCLUDED_DIR_NAMES or part.startswith(".")
            for part in rel.parts[:-1]
        ):
            continue
        rel_paths.append(rel)

    if not rel_paths:
        raise ValueError(f"No tracked Python modules found under: {src_dir}")

    rel_paths.sort(key=lambda p: p.as_posix())
    return {rel.as_posix(): _sha256_file(root / rel) for rel in rel_paths}


def collect_artifact_digests(
    repo_root: Path,
    required_artifacts: tuple[str, ...] = REQUIRED_ARTIFACTS,
) -> dict[str, str]:
    """Return sorted ``{posix_rel_path: sha256_hex}`` for required release artifacts."""
    root = Path(repo_root).resolve()
    digests: dict[str, str] = {}
    for rel_str in sorted(required_artifacts):
        artifact_path = root / rel_str
        if not artifact_path.is_file():
            raise FileNotFoundError(f"Required release artifact missing: {artifact_path}")
        digests[rel_str] = _sha256_file(artifact_path)
    return digests


def load_claim_boundary(repo_root: Path) -> dict[str, Any]:
    """Load the explicit ``claim_boundary`` object from ``artifacts/release_readiness.json``."""
    readiness_path = Path(repo_root).resolve() / "artifacts" / "release_readiness.json"
    if not readiness_path.is_file():
        raise FileNotFoundError(f"Release readiness artifact missing: {readiness_path}")
    data = json.loads(readiness_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "claim_boundary" not in data:
        raise ValueError("artifacts/release_readiness.json is missing 'claim_boundary'")
    return _clone_claim_boundary(data["claim_boundary"])


def compute_bundle_sha256(
    *,
    schema_version: str,
    release_version: str,
    src_digests: Mapping[str, str],
    artifact_digests: Mapping[str, str],
    claim_boundary: Mapping[str, Any],
) -> str:
    """Compute the canonical SHA-256 hex digest of the release bundle payload."""
    canonical_payload = {
        "schema_version": schema_version,
        "release_version": release_version,
        "claim_boundary": dict(claim_boundary),
        "artifact_digests": {k: artifact_digests[k] for k in sorted(artifact_digests)},
        "src_digests": {k: src_digests[k] for k in sorted(src_digests)},
    }
    return hashlib.sha256(_canonical_json_bytes(canonical_payload)).hexdigest()


def sign_bundle_digest(bundle_sha256: str, signing_key: bytes | str) -> str:
    """Sign ``bundle_sha256`` with HMAC-SHA256 using an explicit key."""
    key_bytes = _normalize_key(signing_key)
    if not key_bytes:
        raise ValueError("signing_key must be non-empty")
    return hmac.new(
        key_bytes,
        bundle_sha256.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@dataclass(frozen=True)
class ReleaseManifest:
    """Deterministic signed release bundle manifest."""

    schema_version: str
    release_version: str
    src_digests: dict[str, str]
    artifact_digests: dict[str, str]
    claim_boundary: dict[str, Any]
    bundle_sha256: str
    signature_algorithm: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        """Return a canonical JSON-serializable dictionary representation."""
        return {
            "schema_version": self.schema_version,
            "release_version": self.release_version,
            "claim_boundary": dict(self.claim_boundary),
            "artifact_digests": {
                k: self.artifact_digests[k] for k in sorted(self.artifact_digests)
            },
            "src_digests": {k: self.src_digests[k] for k in sorted(self.src_digests)},
            "bundle_sha256": self.bundle_sha256,
            "signature_algorithm": self.signature_algorithm,
            "signature": self.signature,
        }

    def to_json(self) -> str:
        """Serialize the manifest to deterministic pretty-printed JSON."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReleaseManifest:
        """Construct a ``ReleaseManifest`` from a dictionary."""
        required_keys = (
            "schema_version",
            "release_version",
            "src_digests",
            "artifact_digests",
            "claim_boundary",
            "bundle_sha256",
            "signature_algorithm",
            "signature",
        )
        missing = [k for k in required_keys if k not in data]
        if missing:
            raise ValueError(f"ReleaseManifest missing required fields: {', '.join(missing)}")

        src_raw = data["src_digests"]
        art_raw = data["artifact_digests"]
        cb_raw = data["claim_boundary"]
        if not isinstance(src_raw, Mapping):
            raise ValueError("src_digests must be a mapping")
        if not isinstance(art_raw, Mapping):
            raise ValueError("artifact_digests must be a mapping")
        if not isinstance(cb_raw, Mapping):
            raise ValueError("claim_boundary must be a mapping")

        return cls(
            schema_version=str(data["schema_version"]),
            release_version=str(data["release_version"]),
            src_digests={str(k): str(v) for k, v in sorted(src_raw.items())},
            artifact_digests={str(k): str(v) for k, v in sorted(art_raw.items())},
            claim_boundary=json.loads(
                json.dumps(dict(cb_raw), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            ),
            bundle_sha256=str(data["bundle_sha256"]),
            signature_algorithm=str(data["signature_algorithm"]),
            signature=str(data["signature"]),
        )

    @classmethod
    def from_json(cls, raw: str) -> ReleaseManifest:
        """Deserialize a ``ReleaseManifest`` from a JSON string."""
        parsed = json.loads(raw)
        if not isinstance(parsed, Mapping):
            raise ValueError("ReleaseManifest JSON must decode to an object")
        return cls.from_dict(parsed)


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying a signed ``ReleaseManifest``."""

    valid: bool
    errors: tuple[str, ...]
    expected_bundle_sha256: str
    computed_bundle_sha256: str

    def __bool__(self) -> bool:
        return self.valid


def build_release_bundle(
    repo_root: Path | str,
    *,
    signing_key: bytes | str,
    claim_boundary: Mapping[str, Any] | None = None,
    release_version: str = DEFAULT_RELEASE_VERSION,
) -> ReleaseManifest:
    """Build and sign a deterministic ``ReleaseManifest`` for ``repo_root``."""
    key_bytes = _normalize_key(signing_key)
    if not key_bytes:
        raise ValueError("signing_key must be non-empty")

    root = Path(repo_root).resolve()
    src_digests = collect_src_digests(root)
    artifact_digests = collect_artifact_digests(root)
    resolved_claim_boundary = (
        load_claim_boundary(root)
        if claim_boundary is None
        else _clone_claim_boundary(claim_boundary)
    )

    bundle_sha256 = compute_bundle_sha256(
        schema_version=SCHEMA_VERSION,
        release_version=release_version,
        src_digests=src_digests,
        artifact_digests=artifact_digests,
        claim_boundary=resolved_claim_boundary,
    )
    signature = sign_bundle_digest(bundle_sha256, key_bytes)

    return ReleaseManifest(
        schema_version=SCHEMA_VERSION,
        release_version=release_version,
        src_digests=src_digests,
        artifact_digests=artifact_digests,
        claim_boundary=resolved_claim_boundary,
        bundle_sha256=bundle_sha256,
        signature_algorithm=SIGNATURE_ALGORITHM,
        signature=signature,
    )


def verify_release_bundle(
    manifest: ReleaseManifest | Mapping[str, Any],
    *,
    signing_key: bytes | str,
    repo_root: Path | str | None = None,
) -> VerificationResult:
    """Verify canonical digest, HMAC-SHA256 signature, and optional on-disk files.

    Uses constant-time ``hmac.compare_digest`` for all digest and signature checks.
    Never raises on tampering or signature mismatch; instead returns a
    ``VerificationResult`` with ``valid=False`` and descriptive ``errors``.
    """
    errors: list[str] = []

    if isinstance(manifest, ReleaseManifest):
        parsed = manifest
    elif isinstance(manifest, Mapping):
        try:
            parsed = ReleaseManifest.from_dict(manifest)
        except (TypeError, ValueError) as exc:
            return VerificationResult(
                valid=False,
                errors=(f"malformed_manifest:{exc}",),
                expected_bundle_sha256="",
                computed_bundle_sha256="",
            )
    else:
        return VerificationResult(
            valid=False,
            errors=("malformed_manifest:expected ReleaseManifest or mapping",),
            expected_bundle_sha256="",
            computed_bundle_sha256="",
        )

    try:
        key_bytes = _normalize_key(signing_key)
    except TypeError:
        return VerificationResult(
            valid=False,
            errors=("invalid_signing_key_type",),
            expected_bundle_sha256=parsed.bundle_sha256,
            computed_bundle_sha256="",
        )

    if not key_bytes:
        errors.append("empty_signing_key")

    if parsed.signature_algorithm != SIGNATURE_ALGORITHM:
        errors.append(f"unsupported_signature_algorithm:{parsed.signature_algorithm}")

    if not isinstance(parsed.claim_boundary, dict) or not parsed.claim_boundary:
        errors.append("invalid_claim_boundary")

    if not parsed.src_digests:
        errors.append("empty_src_digests")

    for req_artifact in REQUIRED_ARTIFACTS:
        if req_artifact not in parsed.artifact_digests:
            errors.append(f"missing_required_artifact_entry:{req_artifact}")

    computed_sha256 = compute_bundle_sha256(
        schema_version=parsed.schema_version,
        release_version=parsed.release_version,
        src_digests=parsed.src_digests,
        artifact_digests=parsed.artifact_digests,
        claim_boundary=parsed.claim_boundary,
    )

    if not hmac.compare_digest(parsed.bundle_sha256, computed_sha256):
        errors.append("bundle_sha256_mismatch")

    if key_bytes:
        expected_sig = sign_bundle_digest(computed_sha256, key_bytes)
        if not hmac.compare_digest(parsed.signature, expected_sig):
            errors.append("signature_mismatch")

    if repo_root is not None:
        root = Path(repo_root).resolve()
        try:
            actual_src = collect_src_digests(root)
        except (FileNotFoundError, ValueError) as exc:
            errors.append(f"src_collection_failed:{exc}")
            actual_src = {}

        if actual_src:
            expected_src_keys = set(parsed.src_digests.keys())
            actual_src_keys = set(actual_src.keys())
            for missing_src in sorted(expected_src_keys - actual_src_keys):
                errors.append(f"missing_src_file:{missing_src}")
            for extra_src in sorted(actual_src_keys - expected_src_keys):
                errors.append(f"untracked_src_file:{extra_src}")
            for shared_src in sorted(expected_src_keys & actual_src_keys):
                if not hmac.compare_digest(
                    parsed.src_digests[shared_src], actual_src[shared_src]
                ):
                    errors.append(f"src_digest_mismatch:{shared_src}")

        for rel_art, expected_art_hash in sorted(parsed.artifact_digests.items()):
            art_path = root / rel_art
            if not art_path.is_file():
                errors.append(f"missing_artifact_file:{rel_art}")
                continue
            actual_art_hash = _sha256_file(art_path)
            if not hmac.compare_digest(expected_art_hash, actual_art_hash):
                errors.append(f"artifact_digest_mismatch:{rel_art}")

    return VerificationResult(
        valid=len(errors) == 0,
        errors=tuple(errors),
        expected_bundle_sha256=parsed.bundle_sha256,
        computed_bundle_sha256=computed_sha256,
    )
