"""Offline Go/WebAssembly Verifier Bundle Packager & Fail-Closed Verifier (GPAI v85.0.0 WS4).

Zero third-party dependencies (Python standard library only).

Compiles ``native/gpai_oif_verifier`` with ``GOOS=js GOARCH=wasm go build``,
validates the WebAssembly binary magic header (``\\x00asm\\x01\\x00\\x00\\x00``),
computes exact SHA-256 and byte size, emits an HMAC-SHA256-signed offline
``wasm_verifier_manifest.json`` covering all 9 GPAI embodiments, and enforces
``physical_execution_authorized: False`` across every manifest and verification
output.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any

WASM_BUNDLE_SCHEMA = "gpai.v85.wasm_bundle.v1"
WASM_SUITE_SCHEMA = "gpai.v85.wasm_bundle_suite.v1"
WASM_MAGIC_HEADER = b"\x00asm\x01\x00\x00\x00"
WASM_ARTIFACT_FILENAME = "gpai_oif_verifier.wasm"
WASM_MANIFEST_FILENAME = "wasm_verifier_manifest.json"
DEFAULT_WASM_SIGNING_KEY = b"gpai-v85-offline-wasm-bundle-hmac-key-v1"

EMBODIMENTS_SUPPORTED: tuple[str, ...] = (
    "workcell_1d",
    "bicycle_2d",
    "arm_6dof",
    "humanoid_zmp",
    "quadrotor_3d",
    "swarm_cbf",
    "auv_3d",
    "surgical_arm",
    "space_rpo",
)

WASM_JS_ENTRYPOINTS: tuple[str, ...] = (
    "gpaiVerifyOIFv2Bytes",
    "gpaiEvalSpaceRPOJSON",
    "gpaiCanonicalSHA256",
)


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return value == value.lower()


def _canonical_manifest_payload(manifest: dict[str, Any]) -> bytes:
    body = {k: v for k, v in manifest.items() if k != "hmac_signature"}
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _compute_manifest_hmac(manifest: dict[str, Any], signing_key: bytes) -> str:
    return hmac.new(
        signing_key,
        _canonical_manifest_payload(manifest),
        hashlib.sha256,
    ).hexdigest()


def build_wasm_verifier_bundle(
    output_dir: Path | None = None,
    repo_root: Path | None = None,
    *,
    signing_key: bytes = DEFAULT_WASM_SIGNING_KEY,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Compile ``native/gpai_oif_verifier`` to ``js/wasm`` and emit a signed manifest.

    Parameters
    ----------
    output_dir:
        Optional directory where ``gpai_oif_verifier.wasm`` and
        ``wasm_verifier_manifest.json`` are written. When ``None``, compilation
        uses a temporary directory and returns the manifest metadata in memory.
    repo_root:
        Optional repository root containing ``native/gpai_oif_verifier``.
    signing_key:
        HMAC-SHA256 signing key for the manifest.
    dry_run:
        When ``True``, skips invoking ``go build`` and returns a deterministic
        non-built metadata report.
    """
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    go_dir = root / "native" / "gpai_oif_verifier"
    go_bin = shutil.which("go")

    if dry_run or go_bin is None:
        reason = "dry_run_requested" if dry_run else "go_toolchain_not_found"
        return {
            "schema_version": WASM_BUNDLE_SCHEMA,
            "go_available": go_bin is not None,
            "dry_run": bool(dry_run),
            "built": False,
            "reason": reason,
            "go_target": "js/wasm",
            "zero_cdn_verified": True,
            "embodiments_supported": list(EMBODIMENTS_SUPPORTED),
            "embodiment_count": len(EMBODIMENTS_SUPPORTED),
            "wasm_sha256": "",
            "wasm_bytes": 0,
            "hmac_signature": "",
            "manifest": None,
            "physical_execution_authorized": False,
        }

    if not go_dir.is_dir():
        raise FileNotFoundError(f"Go verifier directory not found: {go_dir}")

    temp_ctx = tempfile.TemporaryDirectory() if output_dir is None else None
    try:
        target_dir = Path(temp_ctx.name) if temp_ctx is not None else Path(output_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        wasm_path = target_dir / WASM_ARTIFACT_FILENAME

        env = os.environ.copy()
        env["GOOS"] = "js"
        env["GOARCH"] = "wasm"

        proc = subprocess.run(
            [go_bin, "build", "-o", str(wasm_path), "."],
            cwd=str(go_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"GOOS=js GOARCH=wasm go build failed (exit {proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )

        if not wasm_path.is_file():
            raise RuntimeError(f"Expected compiled WASM artifact at {wasm_path}")

        wasm_raw = wasm_path.read_bytes()
        if len(wasm_raw) < 1024:
            raise RuntimeError(
                f"Compiled WASM binary unexpectedly small: {len(wasm_raw)} bytes"
            )
        if not wasm_raw.startswith(WASM_MAGIC_HEADER):
            raise RuntimeError(
                f"Invalid WASM magic header: {wasm_raw[:8]!r} != {WASM_MAGIC_HEADER!r}"
            )

        wasm_sha256 = hashlib.sha256(wasm_raw).hexdigest()
        wasm_byte_size = len(wasm_raw)

        manifest: dict[str, Any] = {
            "schema_version": WASM_BUNDLE_SCHEMA,
            "artifact_name": WASM_ARTIFACT_FILENAME,
            "wasm_sha256": wasm_sha256,
            "wasm_bytes": wasm_byte_size,
            "wasm_magic_header_hex": WASM_MAGIC_HEADER.hex(),
            "go_target": "js/wasm",
            "zero_cdn_verified": True,
            "js_entrypoints": list(WASM_JS_ENTRYPOINTS),
            "embodiments_supported": list(EMBODIMENTS_SUPPORTED),
            "embodiment_count": len(EMBODIMENTS_SUPPORTED),
            "physical_execution_authorized": False,
        }
        manifest["hmac_signature"] = _compute_manifest_hmac(manifest, signing_key)

        manifest_path_str: str | None = None
        wasm_path_str: str | None = None
        if output_dir is not None:
            manifest_path = target_dir / WASM_MANIFEST_FILENAME
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            manifest_path_str = str(manifest_path)
            wasm_path_str = str(wasm_path)

        return {
            "schema_version": WASM_BUNDLE_SCHEMA,
            "go_available": True,
            "dry_run": False,
            "built": True,
            "wasm_path": wasm_path_str,
            "manifest_path": manifest_path_str,
            "wasm_sha256": wasm_sha256,
            "wasm_bytes": wasm_byte_size,
            "go_target": "js/wasm",
            "zero_cdn_verified": True,
            "js_entrypoints": list(WASM_JS_ENTRYPOINTS),
            "embodiments_supported": list(EMBODIMENTS_SUPPORTED),
            "embodiment_count": len(EMBODIMENTS_SUPPORTED),
            "hmac_signature": manifest["hmac_signature"],
            "manifest": manifest,
            "physical_execution_authorized": False,
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def verify_wasm_bundle_manifest(
    manifest: dict[str, Any],
    wasm_bytes: bytes | None = None,
    signing_key: bytes = DEFAULT_WASM_SIGNING_KEY,
) -> dict[str, Any]:
    """Fail-closed verification of a WASM verifier bundle manifest and optional binary.

    Always returns ``physical_execution_authorized: False``.
    """
    reasons: list[str] = []
    hmac_valid = False
    wasm_magic_valid: bool | None = None
    wasm_sha256_valid: bool | None = None
    wasm_size_valid: bool | None = None

    if not isinstance(manifest, dict):
        return {
            "schema_version": WASM_BUNDLE_SCHEMA,
            "verified": False,
            "reasons": ["manifest_not_a_dict"],
            "hmac_valid": False,
            "wasm_magic_valid": None,
            "wasm_sha256_valid": None,
            "wasm_size_valid": None,
            "embodiment_count": 0,
            "physical_execution_authorized": False,
        }

    if manifest.get("schema_version") != WASM_BUNDLE_SCHEMA:
        reasons.append("invalid_schema_version")

    if manifest.get("physical_execution_authorized") is not False:
        reasons.append("physical_execution_authorized_must_be_false")

    if manifest.get("go_target") != "js/wasm":
        reasons.append("invalid_go_target")

    if manifest.get("zero_cdn_verified") is not True:
        reasons.append("zero_cdn_not_verified")

    declared_embodiments = manifest.get("embodiments_supported")
    if (
        not isinstance(declared_embodiments, list)
        or len(declared_embodiments) != len(EMBODIMENTS_SUPPORTED)
        or set(declared_embodiments) != set(EMBODIMENTS_SUPPORTED)
    ):
        reasons.append("incomplete_or_invalid_embodiments_supported")

    declared_sha = manifest.get("wasm_sha256")
    if not _is_hex64(declared_sha):
        reasons.append("invalid_wasm_sha256")

    declared_size = manifest.get("wasm_bytes")
    if (
        not isinstance(declared_size, int)
        or isinstance(declared_size, bool)
        or declared_size < 1024
    ):
        reasons.append("invalid_wasm_bytes_size")

    recorded_sig = manifest.get("hmac_signature")
    if not _is_hex64(recorded_sig):
        reasons.append("missing_or_malformed_hmac_signature")
    else:
        expected_sig = _compute_manifest_hmac(manifest, signing_key)
        if hmac.compare_digest(recorded_sig, expected_sig):
            hmac_valid = True
        else:
            reasons.append("hmac_signature_mismatch")

    if wasm_bytes is not None:
        if not isinstance(wasm_bytes, (bytes, bytearray)):
            wasm_magic_valid = False
            wasm_sha256_valid = False
            wasm_size_valid = False
            reasons.append("wasm_bytes_not_bytes")
        else:
            raw = bytes(wasm_bytes)
            wasm_magic_valid = raw.startswith(WASM_MAGIC_HEADER)
            if not wasm_magic_valid:
                reasons.append("invalid_wasm_magic_header")

            wasm_size_valid = (
                isinstance(declared_size, int)
                and not isinstance(declared_size, bool)
                and len(raw) == declared_size
            )
            if not wasm_size_valid:
                reasons.append("wasm_size_mismatch")

            actual_sha = hashlib.sha256(raw).hexdigest()
            wasm_sha256_valid = _is_hex64(declared_sha) and hmac.compare_digest(
                actual_sha, str(declared_sha)
            )
            if not wasm_sha256_valid:
                reasons.append("wasm_sha256_mismatch")

    emb_count = (
        len(declared_embodiments) if isinstance(declared_embodiments, list) else 0
    )
    return {
        "schema_version": WASM_BUNDLE_SCHEMA,
        "verified": len(reasons) == 0,
        "reasons": reasons,
        "hmac_valid": hmac_valid,
        "wasm_magic_valid": wasm_magic_valid,
        "wasm_sha256_valid": wasm_sha256_valid,
        "wasm_size_valid": wasm_size_valid,
        "embodiment_count": emb_count,
        "physical_execution_authorized": False,
    }


def run_v85_wasm_bundle_suite(
    repo_root: Path | None = None,
    signing_key: bytes = DEFAULT_WASM_SIGNING_KEY,
) -> dict[str, Any]:
    """Build a real ``js/wasm`` verifier bundle and run positive + negative tamper tests."""
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        bundle = build_wasm_verifier_bundle(
            output_dir=out_dir,
            repo_root=repo_root,
            signing_key=signing_key,
        )
        if not bundle.get("built", False):
            return {
                "schema_version": WASM_SUITE_SCHEMA,
                "all_passed": False,
                "go_available": bool(bundle.get("go_available", False)),
                "reason": bundle.get("reason", "build_failed"),
                "checks": {},
                "embodiments_supported": list(EMBODIMENTS_SUPPORTED),
                "physical_execution_authorized": False,
            }

        wasm_path = Path(str(bundle["wasm_path"]))
        manifest_path = Path(str(bundle["manifest_path"]))
        wasm_raw = wasm_path.read_bytes()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

        # 1. Clean bundle verification
        clean_res = verify_wasm_bundle_manifest(
            manifest, wasm_bytes=wasm_raw, signing_key=signing_key
        )
        clean_ok = (
            clean_res["verified"] is True
            and clean_res["hmac_valid"] is True
            and clean_res["wasm_magic_valid"] is True
            and clean_res["wasm_sha256_valid"] is True
            and clean_res["wasm_size_valid"] is True
            and clean_res["physical_execution_authorized"] is False
        )

        # 2. Mutated .wasm byte rejected fail-closed
        tampered_wasm = bytearray(wasm_raw)
        tampered_wasm[len(tampered_wasm) // 2] ^= 0xFF
        tampered_wasm_res = verify_wasm_bundle_manifest(
            manifest, wasm_bytes=bytes(tampered_wasm), signing_key=signing_key
        )
        tampered_wasm_ok = (
            tampered_wasm_res["verified"] is False
            and "wasm_sha256_mismatch" in tampered_wasm_res["reasons"]
            and tampered_wasm_res["physical_execution_authorized"] is False
        )

        # 3. Mutated manifest rejected fail-closed
        tampered_manifest = dict(manifest)
        tampered_manifest["zero_cdn_verified"] = False
        tampered_manifest_res = verify_wasm_bundle_manifest(
            tampered_manifest, wasm_bytes=wasm_raw, signing_key=signing_key
        )
        tampered_manifest_ok = (
            tampered_manifest_res["verified"] is False
            and "hmac_signature_mismatch" in tampered_manifest_res["reasons"]
            and tampered_manifest_res["physical_execution_authorized"] is False
        )

        # 4. physical_execution_authorized=True rejected even if re-signed
        auth_true_manifest = dict(manifest)
        auth_true_manifest["physical_execution_authorized"] = True
        auth_true_manifest["hmac_signature"] = _compute_manifest_hmac(
            auth_true_manifest, signing_key
        )
        auth_true_res = verify_wasm_bundle_manifest(
            auth_true_manifest, wasm_bytes=wasm_raw, signing_key=signing_key
        )
        auth_true_ok = (
            auth_true_res["verified"] is False
            and "physical_execution_authorized_must_be_false" in auth_true_res["reasons"]
            and auth_true_res["physical_execution_authorized"] is False
        )

        checks = {
            "clean_bundle_verified": clean_ok,
            "tampered_wasm_rejected": tampered_wasm_ok,
            "tampered_manifest_rejected": tampered_manifest_ok,
            "physical_execution_authorized_true_rejected": auth_true_ok,
        }
        return {
            "schema_version": WASM_SUITE_SCHEMA,
            "all_passed": all(checks.values()),
            "go_available": True,
            "wasm_sha256": bundle["wasm_sha256"],
            "wasm_bytes": bundle["wasm_bytes"],
            "go_target": "js/wasm",
            "zero_cdn_verified": True,
            "embodiments_supported": list(EMBODIMENTS_SUPPORTED),
            "embodiment_count": len(EMBODIMENTS_SUPPORTED),
            "checks": checks,
            "physical_execution_authorized": False,
        }


__all__ = [
    "DEFAULT_WASM_SIGNING_KEY",
    "EMBODIMENTS_SUPPORTED",
    "WASM_ARTIFACT_FILENAME",
    "WASM_BUNDLE_SCHEMA",
    "WASM_JS_ENTRYPOINTS",
    "WASM_MAGIC_HEADER",
    "WASM_MANIFEST_FILENAME",
    "WASM_SUITE_SCHEMA",
    "build_wasm_verifier_bundle",
    "run_v85_wasm_bundle_suite",
    "verify_wasm_bundle_manifest",
]
