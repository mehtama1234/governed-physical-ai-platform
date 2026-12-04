"""v22.0.0 Tests: Production SDK (GPAIClient), Ergonomic CLI, Runnable Examples & Doc Hygiene."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from gpai import (
    Bicycle2DConfig,
    Bicycle2DInput,
    Bicycle2DTraceTick,
    BundleVerificationError,
    EnvelopeBlockedError,
    GPAIClient,
    OperatingEnvelopeContract,
    PolicyRegressionError,
    TraceTick,
    __version__,
)
from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.cli import generate_cli_reference_markdown


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV22ProductionSDKCLIAndDocs(unittest.TestCase):
    def test_gpai_client_1d_and_2d_end_to_end_and_typed_exceptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            priv, pub = generate_ed25519_keypair(p / "sdk_key")
            client = GPAIClient(trusted_pubkey=pub)

            # 1D bundle + verify + diff_policy raising PolicyRegressionError
            b1 = p / "b1.tar.gz"
            ticks1 = [
                TraceTick(step_index=k, obs_time_ms=1000.0 + k * 50.0, now_ms=1010.0 + k * 50.0, position=0.1 * k, velocity=0.1, target_position=0.5, prev_action=0.0)
                for k in range(4)
            ]
            client.export_1d_bundle(ticks1, b1, private_key_path=priv)
            ver = client.verify_bundle(b1, raise_on_failure=True)
            self.assertTrue(ver["verified"])

            # Tampered bundle raises BundleVerificationError
            bad_bundle = p / "corrupt.tar.gz"
            bad_bundle.write_bytes(b"not-a-valid-tar-gz")
            with self.assertRaises(BundleVerificationError):
                client.verify_bundle(bad_bundle, raise_on_failure=True)

            base1 = p / "base1.jsonl"
            bad1 = p / "bad1.jsonl"
            base1.write_text("\n".join(json.dumps({"step_index": k, "proposed_action": 0.2}) for k in range(4)) + "\n", encoding="utf-8")
            bad1.write_text("\n".join(json.dumps({"step_index": k, "proposed_action": 9.5 if k == 2 else 0.2}) for k in range(4)) + "\n", encoding="utf-8")
            with self.assertRaises(PolicyRegressionError) as reg_ctx:
                client.diff_policy(b1, base1, bad1, raise_on_regression=True)
            self.assertEqual(reg_ctx.exception.report.first_divergence.step_index, 2)

            # Envelope derate raises EnvelopeBlockedError
            with self.assertRaises(EnvelopeBlockedError):
                client.diff_envelope(
                    OperatingEnvelopeContract(action_low=-2.0),
                    OperatingEnvelopeContract(action_low=-1.2),
                    raise_on_block=True,
                )

            # 2D shield + 2D bundle
            out2d = client.shield_2d(
                Bicycle2DInput(x=12.0, y=1.35, yaw=0.18, v=8.0, prev_accel=0.0, prev_steer=0.0, proposed_accel=5.0, proposed_steer=0.4, obs_time_ms=1000.0, now_ms=1010.0),
                cfg=Bicycle2DConfig(),
            )
            self.assertTrue(out2d.intervened)

            b2 = p / "b2.tar.gz"
            ticks2 = [
                Bicycle2DTraceTick(step_index=k, obs_time_ms=1000.0 + k * 50.0, now_ms=1010.0 + k * 50.0, x=10.0 + k * 0.4, y=0.2, yaw=0.0, v=6.0, prev_accel=0.0, prev_steer=0.0)
                for k in range(4)
            ]
            client.export_2d_bundle(ticks2, b2, private_key_path=priv)
            self.assertTrue(client.verify_bundle(b2, raise_on_failure=True)["verified"])

            caps = client.native_capabilities(repo_root=REPO_ROOT)
            self.assertEqual(caps["gpai_version"], __version__)
            self.assertFalse(caps["physical_execution_authorized"])

    def test_cli_ergonomics_module_entrypoint_and_summary_formats(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))

        r_ver = subprocess.run([sys.executable, "-m", "gpai", "--version"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(r_ver.returncode, 0)
        self.assertIn(f"gpai {__version__}", r_ver.stdout)

        r_vjson = subprocess.run([sys.executable, "-m", "gpai", "version", "--json"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(r_vjson.returncode, 0)
        vdata = json.loads(r_vjson.stdout)
        self.assertEqual(vdata["gpai_version"], __version__)

        r_sum = subprocess.run([sys.executable, "-m", "gpai", "diff-policy", "--format", "summary"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(r_sum.returncode, 0)
        self.assertIn("GPAI Policy Diff: PASS", r_sum.stdout)

        r_env = subprocess.run([sys.executable, "-m", "gpai", "envelope-diff", "--format", "summary"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(r_env.returncode, 0)
        self.assertIn("GPAI Envelope Diff: BLOCKED", r_env.stdout)

        r_bash = subprocess.run([sys.executable, "-m", "gpai", "completion", "bash"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(r_bash.returncode, 0)
        self.assertIn("_gpai_complete", r_bash.stdout)

        r_zsh = subprocess.run([sys.executable, "-m", "gpai", "completion", "zsh"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(r_zsh.returncode, 0)
        self.assertIn("compdef _gpai gpai", r_zsh.stdout)

    def test_examples_05_and_06_run_cleanly(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))
        for ex in ("examples/05_oif_v1_policy_gate.py", "examples/06_bicycle_2d_sdk_and_ci.py"):
            res = subprocess.run([sys.executable, str(REPO_ROOT / ex)], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(res.returncode, 0, msg=f"{ex} failed: {res.stderr}")
            out = json.loads(res.stdout)
            self.assertFalse(out["physical_execution_authorized"])

    def test_cli_reference_zero_drift_and_zero_broken_internal_doc_links(self) -> None:
        cli_ref = REPO_ROOT / "docs" / "CLI_REFERENCE.md"
        self.assertTrue(cli_ref.is_file())
        self.assertEqual(cli_ref.read_text(encoding="utf-8"), generate_cli_reference_markdown())

        doc_files = [
            REPO_ROOT / "README.md",
            REPO_ROOT / "CONTRIBUTING.md",
            REPO_ROOT / "SECURITY.md",
            REPO_ROOT / "docs" / "README.md",
            REPO_ROOT / "docs" / "GETTING_STARTED.md",
            REPO_ROOT / "docs" / "SDK_GUIDE.md",
            REPO_ROOT / "docs" / "CI_ACTION_GUIDE.md",
            REPO_ROOT / "docs" / "REPO_LAYOUT.md",
        ]
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        broken: list[str] = []
        for md_file in doc_files:
            self.assertTrue(md_file.is_file(), f"Missing doc file: {md_file}")
            text = md_file.read_text(encoding="utf-8")
            for target in link_re.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                clean_target = target.split("#", 1)[0]
                if not clean_target:
                    continue
                resolved = (md_file.parent / clean_target).resolve()
                if not resolved.exists():
                    broken.append(f"{md_file.relative_to(REPO_ROOT)} -> {target}")
        self.assertEqual(broken, [], msg=f"Broken internal doc links: {broken}")


if __name__ == "__main__":
    unittest.main()
