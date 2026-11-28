"""Unit tests for Wave 7 Stream 08: Policy Artifact Signing & Verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import unittest

from gpai.policy.streams.artifact_signing import (
    MANIFEST_FILENAME,
    SCHEMA_VERSION,
    SIGNATURE_ALGORITHM,
    WEIGHTS_FILENAME,
    ArtifactVerificationError,
    PolicyBundle,
    canonical_json_bytes,
    compute_dataset_sha256,
    compute_weights_sha256,
    sign_policy_artifact,
    verify_and_load_policy_artifact,
)


class _SpyWeightLoader:
    """Callable weight loader that counts invocations to prove fail-before-load."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, raw_bytes: bytes) -> dict[str, object]:
        self.calls += 1
        return json.loads(raw_bytes.decode("utf-8"))


class TestPolicyArtifactSigning(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.key = b"gpai-signing-key-wave7-stream08"
        self.dataset_sha256 = compute_dataset_sha256(b"governed-physical-ai-dataset-v1")
        self.architecture = {
            "model_type": "mlp_actor",
            "obs_dim": 4,
            "hidden_dims": [4],
            "action_dim": 2,
            "activation": "tanh",
        }
        self.weights = {
            "layer1.weight": [
                [0.125, -0.5, 0.25, 0.75],
                [-0.25, 0.5, -0.125, 0.0],
            ],
            "layer1.bias": [0.0625, -0.0625],
        }
        self.seed = 20261128

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_deterministic_signing_and_round_trip(self) -> None:
        bundle_a_dir = self.root / "bundle_a"
        bundle_b_dir = self.root / "bundle_b"

        bundle_a = sign_policy_artifact(
            bundle_a_dir,
            weights=self.weights,
            architecture=self.architecture,
            seed=self.seed,
            dataset_sha256=self.dataset_sha256,
            signing_key=self.key,
            allowed_root=self.root,
            extra_metadata={"trainer": "ppo_clipped", "epoch": 12},
        )

        # Reorder dictionary keys and use -0.0 to verify canonical determinism.
        reordered_weights = {
            "layer1.bias": [0.0625, -0.0625],
            "layer1.weight": [
                [0.125, -0.5, 0.25, 0.75],
                [-0.25, 0.5, -0.125, -0.0],
            ],
        }
        reordered_arch = dict(reversed(list(self.architecture.items())))
        bundle_b = sign_policy_artifact(
            bundle_b_dir,
            weights=reordered_weights,
            architecture=reordered_arch,
            seed=self.seed,
            dataset_sha256=self.dataset_sha256.upper(),
            signing_key=self.key.decode("utf-8"),
            allowed_root=self.root,
            extra_metadata={"epoch": 12, "trainer": "ppo_clipped"},
        )

        self.assertIsInstance(bundle_a, PolicyBundle)
        self.assertEqual(bundle_a.schema_version, SCHEMA_VERSION)
        self.assertEqual(bundle_a.signature_algorithm, SIGNATURE_ALGORITHM)
        self.assertEqual(bundle_a.weights_sha256, bundle_b.weights_sha256)
        self.assertEqual(bundle_a.signature, bundle_b.signature)
        self.assertEqual(
            (bundle_a_dir / MANIFEST_FILENAME).read_bytes(),
            (bundle_b_dir / MANIFEST_FILENAME).read_bytes(),
        )
        self.assertEqual(
            (bundle_a_dir / WEIGHTS_FILENAME).read_bytes(),
            (bundle_b_dir / WEIGHTS_FILENAME).read_bytes(),
        )
        self.assertEqual(bundle_a.weights_sha256, compute_weights_sha256(self.weights))

        spy = _SpyWeightLoader()
        loaded = verify_and_load_policy_artifact(
            bundle_a_dir,
            self.key,
            allowed_root=self.root,
            weight_loader=spy,
        )
        self.assertEqual(spy.calls, 1)
        self.assertEqual(loaded, bundle_a)
        self.assertEqual(loaded.weights, self.weights)
        self.assertEqual(loaded.seed, self.seed)
        self.assertEqual(loaded.dataset_sha256, self.dataset_sha256)
        self.assertEqual(loaded.architecture, self.architecture)
        self.assertEqual(loaded.extra_metadata, {"trainer": "ppo_clipped", "epoch": 12})

    def test_tampered_single_weight_float_rejected_before_load(self) -> None:
        bundle_dir = self.root / "tampered_weight"
        sign_policy_artifact(
            bundle_dir,
            weights=self.weights,
            architecture=self.architecture,
            seed=self.seed,
            dataset_sha256=self.dataset_sha256,
            signing_key=self.key,
        )

        weights_path = bundle_dir / WEIGHTS_FILENAME
        tampered = json.loads(weights_path.read_text(encoding="utf-8"))
        tampered["layer1.weight"][0][0] = 0.1250001
        weights_path.write_bytes(canonical_json_bytes(tampered))

        spy = _SpyWeightLoader()
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(bundle_dir, self.key, weight_loader=spy)
        self.assertEqual(spy.calls, 0)

    def test_tampered_seed_rejected_before_load(self) -> None:
        bundle_dir = self.root / "tampered_seed"
        sign_policy_artifact(
            bundle_dir,
            weights=self.weights,
            architecture=self.architecture,
            seed=self.seed,
            dataset_sha256=self.dataset_sha256,
            signing_key=self.key,
        )

        manifest_path = bundle_dir / MANIFEST_FILENAME
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["seed"] = self.seed + 1
        manifest_path.write_bytes(canonical_json_bytes(manifest))

        spy = _SpyWeightLoader()
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(bundle_dir, self.key, weight_loader=spy)
        self.assertEqual(spy.calls, 0)

    def test_tampered_architecture_and_dataset_sha256_rejected_before_load(self) -> None:
        bundle_dir = self.root / "tampered_meta"
        sign_policy_artifact(
            bundle_dir,
            weights=self.weights,
            architecture=self.architecture,
            seed=self.seed,
            dataset_sha256=self.dataset_sha256,
            signing_key=self.key,
        )

        manifest_path = bundle_dir / MANIFEST_FILENAME
        original = json.loads(manifest_path.read_text(encoding="utf-8"))

        # Alter architecture metadata.
        bad_arch = dict(original)
        bad_arch["architecture"] = {**self.architecture, "activation": "relu"}
        manifest_path.write_bytes(canonical_json_bytes(bad_arch))
        spy_arch = _SpyWeightLoader()
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(bundle_dir, self.key, weight_loader=spy_arch)
        self.assertEqual(spy_arch.calls, 0)

        # Alter dataset SHA-256.
        bad_ds = dict(original)
        bad_ds["dataset_sha256"] = compute_dataset_sha256(b"different-dataset")
        manifest_path.write_bytes(canonical_json_bytes(bad_ds))
        spy_ds = _SpyWeightLoader()
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(bundle_dir, self.key, weight_loader=spy_ds)
        self.assertEqual(spy_ds.calls, 0)

    def test_tampered_and_missing_signature_rejected_before_load(self) -> None:
        bundle_dir = self.root / "tampered_sig"
        sign_policy_artifact(
            bundle_dir,
            weights=self.weights,
            architecture=self.architecture,
            seed=self.seed,
            dataset_sha256=self.dataset_sha256,
            signing_key=self.key,
        )

        manifest_path = bundle_dir / MANIFEST_FILENAME
        original = json.loads(manifest_path.read_text(encoding="utf-8"))

        # Flip one hex character in signature.
        sig = original["signature"]
        flipped = ("0" if sig[0] != "0" else "1") + sig[1:]
        tampered_sig = {**original, "signature": flipped}
        manifest_path.write_bytes(canonical_json_bytes(tampered_sig))
        spy_flip = _SpyWeightLoader()
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(bundle_dir, self.key, weight_loader=spy_flip)
        self.assertEqual(spy_flip.calls, 0)

        # Remove signature completely.
        missing_sig = {k: v for k, v in original.items() if k != "signature"}
        manifest_path.write_bytes(canonical_json_bytes(missing_sig))
        spy_missing = _SpyWeightLoader()
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(bundle_dir, self.key, weight_loader=spy_missing)
        self.assertEqual(spy_missing.calls, 0)

    def test_wrong_key_rejected_before_load(self) -> None:
        bundle_dir = self.root / "wrong_key"
        sign_policy_artifact(
            bundle_dir,
            weights=self.weights,
            architecture=self.architecture,
            seed=self.seed,
            dataset_sha256=self.dataset_sha256,
            signing_key=self.key,
        )

        spy = _SpyWeightLoader()
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(
                bundle_dir,
                b"completely-wrong-signing-key",
                weight_loader=spy,
            )
        self.assertEqual(spy.calls, 0)

    def test_path_traversal_bundle_and_member_paths_rejected(self) -> None:
        bundle_dir = self.root / "valid_bundle"
        sign_policy_artifact(
            bundle_dir,
            weights=self.weights,
            architecture=self.architecture,
            seed=self.seed,
            dataset_sha256=self.dataset_sha256,
            signing_key=self.key,
            allowed_root=self.root,
        )

        # 1. Explicit '..' traversal in bundle_path.
        spy = _SpyWeightLoader()
        traversal_path = bundle_dir / ".." / "valid_bundle"
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(traversal_path, self.key, weight_loader=spy)
        self.assertEqual(spy.calls, 0)

        with self.assertRaises(ArtifactVerificationError):
            sign_policy_artifact(
                self.root / "sub" / ".." / "escape",
                weights=self.weights,
                architecture=self.architecture,
                seed=self.seed,
                dataset_sha256=self.dataset_sha256,
                signing_key=self.key,
            )

        # 2. Bundle path outside allowed_root.
        with tempfile.TemporaryDirectory() as other_root:
            with self.assertRaises(ArtifactVerificationError):
                verify_and_load_policy_artifact(
                    bundle_dir,
                    self.key,
                    allowed_root=Path(other_root),
                    weight_loader=spy,
                )
            self.assertEqual(spy.calls, 0)

        # 3. Symlink bundle_path rejected.
        symlink_bundle = self.root / "symlink_bundle"
        symlink_bundle.symlink_to(bundle_dir)
        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(symlink_bundle, self.key, weight_loader=spy)
        self.assertEqual(spy.calls, 0)

        # 4. Path traversal inside manifest's weights_file (even if validly signed!).
        outside_weights = self.root / "outside_weights.json"
        outside_bytes = canonical_json_bytes(self.weights)
        outside_weights.write_bytes(outside_bytes)

        evil_dir = self.root / "evil_member"
        evil_dir.mkdir()
        evil_payload = {
            "schema_version": SCHEMA_VERSION,
            "signature_algorithm": SIGNATURE_ALGORITHM,
            "architecture": self.architecture,
            "seed": self.seed,
            "dataset_sha256": self.dataset_sha256,
            "weights_file": "../outside_weights.json",
            "weights_sha256": hashlib.sha256(outside_bytes).hexdigest(),
        }
        evil_sig = hmac.new(
            self.key, canonical_json_bytes(evil_payload), hashlib.sha256
        ).hexdigest()
        (evil_dir / MANIFEST_FILENAME).write_bytes(
            canonical_json_bytes({**evil_payload, "signature": evil_sig})
        )

        with self.assertRaises(ArtifactVerificationError):
            verify_and_load_policy_artifact(evil_dir, self.key, weight_loader=spy)
        self.assertEqual(spy.calls, 0)

    def test_invalid_inputs_rejected_on_sign(self) -> None:
        with self.assertRaises(ArtifactVerificationError):
            sign_policy_artifact(
                self.root / "nan_weight",
                weights={"w": [float("nan")]},
                architecture=self.architecture,
                seed=self.seed,
                dataset_sha256=self.dataset_sha256,
                signing_key=self.key,
            )

        with self.assertRaises(ArtifactVerificationError):
            sign_policy_artifact(
                self.root / "neg_seed",
                weights=self.weights,
                architecture=self.architecture,
                seed=-1,
                dataset_sha256=self.dataset_sha256,
                signing_key=self.key,
            )

        with self.assertRaises(ArtifactVerificationError):
            sign_policy_artifact(
                self.root / "bad_hash",
                weights=self.weights,
                architecture=self.architecture,
                seed=self.seed,
                dataset_sha256="not-a-sha256",
                signing_key=self.key,
            )

        with self.assertRaises(ArtifactVerificationError):
            sign_policy_artifact(
                self.root / "empty_key",
                weights=self.weights,
                architecture=self.architecture,
                seed=self.seed,
                dataset_sha256=self.dataset_sha256,
                signing_key=b"",
            )


if __name__ == "__main__":
    unittest.main()
