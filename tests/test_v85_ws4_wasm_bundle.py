"""GPAI v85.0.0 WS4 Tests: Live Go/WebAssembly Verifier Bundle & Fail-Closed Manifest."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gpai.release.wasm_bundle import (
    DEFAULT_WASM_SIGNING_KEY,
    EMBODIMENTS_SUPPORTED,
    WASM_ARTIFACT_FILENAME,
    WASM_BUNDLE_SCHEMA,
    WASM_MAGIC_HEADER,
    WASM_MANIFEST_FILENAME,
    WASM_SUITE_SCHEMA,
    _compute_manifest_hmac,
    build_wasm_verifier_bundle,
    run_v85_wasm_bundle_suite,
    verify_wasm_bundle_manifest,
)


@pytest.fixture(scope="module")
def built_wasm_bundle(tmp_path_factory: pytest.TempPathFactory) -> dict[str, object]:
    """Compile the real js/wasm verifier once for the module to keep tests fast."""
    out_dir = tmp_path_factory.mktemp("v85_wasm_bundle")
    bundle = build_wasm_verifier_bundle(output_dir=out_dir)
    wasm_raw = (out_dir / WASM_ARTIFACT_FILENAME).read_bytes()
    manifest = json.loads(
        (out_dir / WASM_MANIFEST_FILENAME).read_text(encoding="utf-8")
    )
    return {
        "out_dir": out_dir,
        "bundle": bundle,
        "wasm_bytes": wasm_raw,
        "manifest": manifest,
    }


def test_real_js_wasm_build_and_magic_header(built_wasm_bundle: dict[str, object]) -> None:
    bundle = built_wasm_bundle["bundle"]
    wasm_raw = built_wasm_bundle["wasm_bytes"]
    manifest = built_wasm_bundle["manifest"]
    assert isinstance(bundle, dict)
    assert isinstance(wasm_raw, bytes)
    assert isinstance(manifest, dict)

    assert bundle["go_available"] is True
    assert bundle["built"] is True
    assert bundle["schema_version"] == WASM_BUNDLE_SCHEMA
    assert bundle["go_target"] == "js/wasm"
    assert bundle["zero_cdn_verified"] is True
    assert bundle["physical_execution_authorized"] is False

    assert len(wasm_raw) > 1024
    assert wasm_raw[:8] == WASM_MAGIC_HEADER
    assert manifest["wasm_bytes"] == len(wasm_raw)
    assert len(manifest["wasm_sha256"]) == 64
    assert manifest["physical_execution_authorized"] is False


def test_manifest_hmac_verification_and_wrong_key_rejected(
    built_wasm_bundle: dict[str, object],
) -> None:
    manifest = built_wasm_bundle["manifest"]
    wasm_raw = built_wasm_bundle["wasm_bytes"]
    assert isinstance(manifest, dict)
    assert isinstance(wasm_raw, bytes)

    ok_res = verify_wasm_bundle_manifest(
        manifest, wasm_bytes=wasm_raw, signing_key=DEFAULT_WASM_SIGNING_KEY
    )
    assert ok_res["verified"] is True
    assert ok_res["hmac_valid"] is True
    assert ok_res["wasm_magic_valid"] is True
    assert ok_res["wasm_sha256_valid"] is True
    assert ok_res["wasm_size_valid"] is True
    assert ok_res["reasons"] == []
    assert ok_res["physical_execution_authorized"] is False

    bad_key_res = verify_wasm_bundle_manifest(
        manifest, wasm_bytes=wasm_raw, signing_key=b"wrong-signing-key"
    )
    assert bad_key_res["verified"] is False
    assert bad_key_res["hmac_valid"] is False
    assert "hmac_signature_mismatch" in bad_key_res["reasons"]
    assert bad_key_res["physical_execution_authorized"] is False


def test_mutated_wasm_byte_fail_closed_rejected(
    built_wasm_bundle: dict[str, object],
) -> None:
    manifest = built_wasm_bundle["manifest"]
    wasm_raw = built_wasm_bundle["wasm_bytes"]
    assert isinstance(manifest, dict)
    assert isinstance(wasm_raw, bytes)

    # Flip a byte in the middle of the .wasm binary
    mid_mutated = bytearray(wasm_raw)
    mid_mutated[len(mid_mutated) // 2] ^= 0xFF
    mid_res = verify_wasm_bundle_manifest(manifest, wasm_bytes=bytes(mid_mutated))
    assert mid_res["verified"] is False
    assert mid_res["wasm_magic_valid"] is True
    assert mid_res["wasm_sha256_valid"] is False
    assert "wasm_sha256_mismatch" in mid_res["reasons"]
    assert mid_res["physical_execution_authorized"] is False

    # Corrupt the WASM magic header itself
    hdr_mutated = bytearray(wasm_raw)
    hdr_mutated[0] ^= 0xFF
    hdr_res = verify_wasm_bundle_manifest(manifest, wasm_bytes=bytes(hdr_mutated))
    assert hdr_res["verified"] is False
    assert hdr_res["wasm_magic_valid"] is False
    assert "invalid_wasm_magic_header" in hdr_res["reasons"]
    assert "wasm_sha256_mismatch" in hdr_res["reasons"]
    assert hdr_res["physical_execution_authorized"] is False


def test_mutated_manifest_fail_closed_rejected(
    built_wasm_bundle: dict[str, object],
) -> None:
    manifest = built_wasm_bundle["manifest"]
    wasm_raw = built_wasm_bundle["wasm_bytes"]
    assert isinstance(manifest, dict)
    assert isinstance(wasm_raw, bytes)

    tampered = dict(manifest)
    tampered["zero_cdn_verified"] = False
    res = verify_wasm_bundle_manifest(tampered, wasm_bytes=wasm_raw)
    assert res["verified"] is False
    assert res["hmac_valid"] is False
    assert "hmac_signature_mismatch" in res["reasons"]
    assert "zero_cdn_not_verified" in res["reasons"]
    assert res["physical_execution_authorized"] is False


def test_physical_execution_authorized_true_rejected_even_if_resigned(
    built_wasm_bundle: dict[str, object],
) -> None:
    manifest = built_wasm_bundle["manifest"]
    wasm_raw = built_wasm_bundle["wasm_bytes"]
    assert isinstance(manifest, dict)
    assert isinstance(wasm_raw, bytes)

    forged = dict(manifest)
    forged["physical_execution_authorized"] = True
    forged["hmac_signature"] = _compute_manifest_hmac(forged, DEFAULT_WASM_SIGNING_KEY)

    res = verify_wasm_bundle_manifest(forged, wasm_bytes=wasm_raw)
    assert res["verified"] is False
    assert res["hmac_valid"] is True
    assert "physical_execution_authorized_must_be_false" in res["reasons"]
    assert res["physical_execution_authorized"] is False


def test_nine_embodiment_coverage_and_incomplete_rejected(
    built_wasm_bundle: dict[str, object],
) -> None:
    manifest = built_wasm_bundle["manifest"]
    wasm_raw = built_wasm_bundle["wasm_bytes"]
    assert isinstance(manifest, dict)
    assert isinstance(wasm_raw, bytes)

    assert len(EMBODIMENTS_SUPPORTED) == 9
    assert manifest["embodiments_supported"] == list(EMBODIMENTS_SUPPORTED)
    assert manifest["embodiment_count"] == 9

    incomplete = dict(manifest)
    incomplete["embodiments_supported"] = list(EMBODIMENTS_SUPPORTED[:-1])
    incomplete["hmac_signature"] = _compute_manifest_hmac(
        incomplete, DEFAULT_WASM_SIGNING_KEY
    )
    res = verify_wasm_bundle_manifest(incomplete, wasm_bytes=wasm_raw)
    assert res["verified"] is False
    assert "incomplete_or_invalid_embodiments_supported" in res["reasons"]
    assert res["physical_execution_authorized"] is False


def test_dry_run_and_missing_go_graceful_handling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dry = build_wasm_verifier_bundle(dry_run=True)
    assert dry["built"] is False
    assert dry["dry_run"] is True
    assert dry["reason"] == "dry_run_requested"
    assert dry["physical_execution_authorized"] is False
    assert len(dry["embodiments_supported"]) == 9

    monkeypatch.setattr("gpai.release.wasm_bundle.shutil.which", lambda _name: None)
    no_go = build_wasm_verifier_bundle()
    assert no_go["go_available"] is False
    assert no_go["built"] is False
    assert no_go["reason"] == "go_toolchain_not_found"
    assert no_go["physical_execution_authorized"] is False


def test_run_v85_wasm_bundle_suite() -> None:
    summary = run_v85_wasm_bundle_suite()
    # Must be cleanly JSON-serializable.
    encoded = json.dumps(summary)
    assert isinstance(encoded, str) and len(encoded) > 0

    assert summary["schema_version"] == WASM_SUITE_SCHEMA
    assert summary["all_passed"] is True
    assert summary["go_available"] is True
    assert summary["go_target"] == "js/wasm"
    assert summary["zero_cdn_verified"] is True
    assert summary["embodiment_count"] == 9
    assert summary["embodiments_supported"] == list(EMBODIMENTS_SUPPORTED)
    assert summary["physical_execution_authorized"] is False
    assert summary["checks"] == {
        "clean_bundle_verified": True,
        "tampered_wasm_rejected": True,
        "tampered_manifest_rejected": True,
        "physical_execution_authorized_true_rejected": True,
    }
