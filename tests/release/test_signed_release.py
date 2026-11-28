"""Unit tests for Stream 51: Deterministic Signed Release Bundle."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from gpai.release.streams.signed_release import (
    REQUIRED_ARTIFACTS,
    SCHEMA_VERSION,
    SIGNATURE_ALGORITHM,
    ReleaseManifest,
    build_release_bundle,
    verify_release_bundle,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_SIGNING_KEY = b"unit-test-hmac-signing-key-stream-51"
ALT_SIGNING_KEY = b"unit-test-hmac-signing-key-different"

SAMPLE_CLAIM_BOUNDARY = {
    "hil_loopback_verified": True,
    "offline_replay_verified": True,
    "physical_execution_authorized": False,
    "physics_twin_verified": True,
    "statement": "Deterministic simulation and HIL loopback only; no physical actuation.",
    "unit_and_property_verified": True,
}


def _create_temp_repo(root: Path, *, reverse_write_order: bool = False) -> Path:
    files: list[tuple[str, str]] = [
        ("src/gpai/__init__.py", '"""GPAI test package."""\n'),
        ("src/gpai/core.py", "def step(x: float) -> float:\n    return x * 0.5\n"),
        (
            "src/gpai/safety/guard.py",
            "def is_safe(val: float) -> bool:\n    return -1.0 <= val <= 1.0\n",
        ),
        (
            "artifacts/release_readiness.json",
            json.dumps(
                {"claim_boundary": SAMPLE_CLAIM_BOUNDARY, "status": "pass"},
                sort_keys=True,
                indent=2,
            )
            + "\n",
        ),
        (
            "artifacts/audit_ledger.jsonl",
            '{"event":"boot","seq":1}\n{"event":"verify","seq":2}\n',
        ),
    ]
    if reverse_write_order:
        files = list(reversed(files))

    for rel_path, content in files:
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    # Add __pycache__ noise that must be ignored deterministically.
    pycache = root / "src" / "gpai" / "__pycache__"
    pycache.mkdir(parents=True, exist_ok=True)
    (pycache / "core.cpython-312.pyc").write_bytes(b"\x00\x01\x02\x03")
    return root


class TestSignedReleaseBundle(unittest.TestCase):
    def test_identical_inputs_produce_bit_identical_digest_and_signature(self) -> None:
        with (
            tempfile.TemporaryDirectory() as dir_a,
            tempfile.TemporaryDirectory() as dir_b,
        ):
            repo_a = _create_temp_repo(Path(dir_a), reverse_write_order=False)
            repo_b = _create_temp_repo(Path(dir_b), reverse_write_order=True)

            bundle_a = build_release_bundle(repo_a, signing_key=TEST_SIGNING_KEY)
            bundle_b = build_release_bundle(repo_b, signing_key=TEST_SIGNING_KEY)

            self.assertEqual(bundle_a.schema_version, SCHEMA_VERSION)
            self.assertEqual(bundle_a.signature_algorithm, SIGNATURE_ALGORITHM)
            self.assertEqual(bundle_a.bundle_sha256, bundle_b.bundle_sha256)
            self.assertEqual(bundle_a.signature, bundle_b.signature)
            self.assertEqual(bundle_a.to_json(), bundle_b.to_json())

            # JSON round-trip preserves exact verification.
            round_tripped = ReleaseManifest.from_json(bundle_a.to_json())
            result = verify_release_bundle(
                round_tripped, signing_key=TEST_SIGNING_KEY, repo_root=repo_a
            )
            self.assertTrue(result.valid)
            self.assertTrue(bool(result))
            self.assertEqual(result.errors, ())

    def test_tampering_file_hash_fails_verification_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = _create_temp_repo(Path(tmp_dir))
            manifest = build_release_bundle(repo, signing_key=TEST_SIGNING_KEY)

            # Tamper with a tracked src/ file hash.
            tampered_src = manifest.to_dict()
            tampered_src["src_digests"]["src/gpai/core.py"] = "0" * 64
            res_src = verify_release_bundle(tampered_src, signing_key=TEST_SIGNING_KEY)
            self.assertFalse(res_src.valid)
            self.assertFalse(bool(res_src))
            self.assertIn("bundle_sha256_mismatch", res_src.errors)
            self.assertIn("signature_mismatch", res_src.errors)

            # Tamper with an artifact hash.
            tampered_art = manifest.to_dict()
            tampered_art["artifact_digests"]["artifacts/audit_ledger.jsonl"] = "f" * 64
            res_art = verify_release_bundle(tampered_art, signing_key=TEST_SIGNING_KEY)
            self.assertFalse(res_art.valid)
            self.assertIn("bundle_sha256_mismatch", res_art.errors)
            self.assertIn("signature_mismatch", res_art.errors)

    def test_tampering_claim_boundary_fails_verification_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = _create_temp_repo(Path(tmp_dir))
            manifest = build_release_bundle(repo, signing_key=TEST_SIGNING_KEY)

            tampered = manifest.to_dict()
            tampered["claim_boundary"]["physical_execution_authorized"] = True

            result = verify_release_bundle(tampered, signing_key=TEST_SIGNING_KEY)
            self.assertFalse(result.valid)
            self.assertIn("bundle_sha256_mismatch", result.errors)
            self.assertIn("signature_mismatch", result.errors)

    def test_tampering_signature_or_wrong_key_fails_verification_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = _create_temp_repo(Path(tmp_dir))
            manifest = build_release_bundle(repo, signing_key=TEST_SIGNING_KEY)

            # Flip a single hex character in the signature.
            bad_sig_dict = manifest.to_dict()
            first = "0" if manifest.signature[0] != "0" else "1"
            bad_sig_dict["signature"] = first + manifest.signature[1:]
            res_sig = verify_release_bundle(bad_sig_dict, signing_key=TEST_SIGNING_KEY)
            self.assertFalse(res_sig.valid)
            self.assertEqual(res_sig.errors, ("signature_mismatch",))

            # Verify with wrong key.
            res_wrong_key = verify_release_bundle(manifest, signing_key=ALT_SIGNING_KEY)
            self.assertFalse(res_wrong_key.valid)
            self.assertEqual(res_wrong_key.errors, ("signature_mismatch",))

            # Verify with empty key fails cleanly without raising.
            res_empty_key = verify_release_bundle(manifest, signing_key=b"")
            self.assertFalse(res_empty_key.valid)
            self.assertIn("empty_signing_key", res_empty_key.errors)

    def test_on_disk_tampering_detected_when_repo_root_supplied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = _create_temp_repo(Path(tmp_dir))
            manifest = build_release_bundle(repo, signing_key=TEST_SIGNING_KEY)

            # Modify tracked source file on disk after signing.
            (repo / "src" / "gpai" / "core.py").write_text(
                "def step(x: float) -> float:\n    return x * 99.0\n",
                encoding="utf-8",
            )
            res_mod = verify_release_bundle(
                manifest, signing_key=TEST_SIGNING_KEY, repo_root=repo
            )
            self.assertFalse(res_mod.valid)
            self.assertIn("src_digest_mismatch:src/gpai/core.py", res_mod.errors)

            # Add an untracked Python file under src/.
            (repo / "src" / "gpai" / "injected.py").write_text("X = 1\n", encoding="utf-8")
            res_extra = verify_release_bundle(
                manifest, signing_key=TEST_SIGNING_KEY, repo_root=repo
            )
            self.assertFalse(res_extra.valid)
            self.assertIn("untracked_src_file:src/gpai/injected.py", res_extra.errors)

    def test_explicit_claim_boundary_override_and_key_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = _create_temp_repo(Path(tmp_dir))
            custom_boundary = {
                "physical_execution_authorized": False,
                "scope": "explicit-override",
            }
            default_manifest = build_release_bundle(repo, signing_key=TEST_SIGNING_KEY)
            custom_manifest = build_release_bundle(
                repo,
                signing_key=TEST_SIGNING_KEY,
                claim_boundary=custom_boundary,
            )

            self.assertNotEqual(
                default_manifest.bundle_sha256, custom_manifest.bundle_sha256
            )
            self.assertEqual(custom_manifest.claim_boundary, custom_boundary)
            self.assertTrue(
                verify_release_bundle(custom_manifest, signing_key=TEST_SIGNING_KEY).valid
            )

            with self.assertRaises(ValueError):
                build_release_bundle(repo, signing_key=b"")

    def test_actual_repo_root_builds_and_verifies_deterministically(self) -> None:
        manifest_a = build_release_bundle(REPO_ROOT, signing_key=TEST_SIGNING_KEY)
        manifest_b = build_release_bundle(REPO_ROOT, signing_key=TEST_SIGNING_KEY)

        self.assertEqual(manifest_a.bundle_sha256, manifest_b.bundle_sha256)
        self.assertEqual(manifest_a.signature, manifest_b.signature)
        self.assertEqual(len(manifest_a.bundle_sha256), 64)
        self.assertEqual(len(manifest_a.signature), 64)

        # Confirm required artifacts and tracked src/ modules are present with exact hashes.
        self.assertEqual(tuple(sorted(manifest_a.artifact_digests.keys())), REQUIRED_ARTIFACTS)
        for rel_art in REQUIRED_ARTIFACTS:
            expected_hash = hashlib.sha256((REPO_ROOT / rel_art).read_bytes()).hexdigest()
            self.assertEqual(manifest_a.artifact_digests[rel_art], expected_hash)

        self.assertIn("src/gpai/__init__.py", manifest_a.src_digests)
        self.assertIn(
            "src/gpai/release/streams/signed_release/bundle.py",
            manifest_a.src_digests,
        )
        self.assertEqual(
            list(manifest_a.src_digests.keys()),
            sorted(manifest_a.src_digests.keys()),
        )

        # Confirm claim_boundary matches artifacts/release_readiness.json.
        readiness = json.loads(
            (REPO_ROOT / "artifacts" / "release_readiness.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest_a.claim_boundary, readiness["claim_boundary"])
        self.assertFalse(manifest_a.claim_boundary.get("physical_execution_authorized", True))

        # Full cryptographic + on-disk verification against the real repo root.
        result = verify_release_bundle(
            manifest_a, signing_key=TEST_SIGNING_KEY, repo_root=REPO_ROOT
        )
        self.assertTrue(result.valid)
        self.assertEqual(result.errors, ())


if __name__ == "__main__":
    unittest.main()
