"""v19.0.0 Tests: 2D Bicycle-Model 3-Way Bit-Exact Shield + 2D Prover, Zero-Install Browser Inspector, Ecosystem Ingestors (LeRobot/123D/ROS2) & pilot-init."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from gpai.qualification.oif_inspector import write_oif_inspector_html
from gpai.release.policy_diff import verify_incident_bundle
from gpai.release.trace_ingest import (
    ingest_123d_to_oif,
    ingest_lerobot_to_oif,
    ingest_ros2_twist_to_oif,
)
from gpai.systems.bicycle_2d import prove_bicycle2d_invariance, verify_bicycle2d_3way_parity


REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER = REPO_ROOT / "native" / "gpai_oif_verifier" / "gpai-oif-verify"


class TestV19Bicycle2DInspectorAndIngest(unittest.TestCase):
    def test_bicycle2d_3way_bit_exact_parity_and_2d_formal_certificate(self) -> None:
        parity = verify_bicycle2d_3way_parity(iterations=2000, seed=19)
        self.assertEqual(parity["disagreements"], 0)
        self.assertGreater(parity["interventions"], 0)
        if len(parity["backends"]) == 3:
            self.assertTrue(parity["bit_exact_3way_parity"])
        cert = prove_bicycle2d_invariance()
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["escape_cells"], 0)
        self.assertFalse(cert["physical_execution_authorized"])

    def test_ecosystem_ingestors_lerobot_123d_ros2_twist_verify_in_python_and_go(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)

            # 1. LeRobot episode JSON
            lr_in = p / "lerobot_ep0.json"
            lr_in.write_text(
                json.dumps(
                    {
                        "episode_index": 0,
                        "frames": [
                            {"frame_index": k, "timestamp": 1.0 + k * 0.05, "observation.state": [0.1 * k, 0.2], "action": [0.15]}
                            for k in range(5)
                        ],
                    }
                ),
                encoding="utf-8",
            )
            lr_out = p / "lerobot.tar.gz"
            lr_meta = ingest_lerobot_to_oif(episode_json_path=lr_in, output_path=lr_out)
            self.assertTrue(lr_meta["verified"])
            self.assertEqual(lr_meta["source_format"], "lerobot_episode")

            # 2. 123D ISO-8855 scene JSON
            s123_in = p / "scene_123d.json"
            s123_in.write_text(
                json.dumps(
                    {
                        "scene_id": "123d-scene-café",
                        "sensor_rig_digest": "a" * 64,
                        "frames": [
                            {"step_index": k, "timestamp_us": 1_000_000 + k * 50_000, "ego_pose": {"x": 0.1 * k}, "ego_velocity": {"vx": 0.3}, "prev_action": 0.1}
                            for k in range(5)
                        ],
                    }
                ),
                encoding="utf-8",
            )
            s123_out = p / "scene_123d.tar.gz"
            s123_meta = ingest_123d_to_oif(scene_json_path=s123_in, output_path=s123_out)
            self.assertTrue(s123_meta["verified"])
            self.assertEqual(s123_meta["source_format"], "123d_iso8855")

            # 3. ROS 2 Twist/Odometry NDJSON
            r2_in = p / "ros2_odom.jsonl"
            r2_in.write_text(
                "\n".join(
                    json.dumps(
                        {
                            "timestamp_ns": 1_000_000_000 + k * 50_000_000,
                            "msg": {"pose": {"position": {"x": 0.05 * k}}, "twist": {"linear": {"x": 0.25}}, "prev_action": 0.05},
                        }
                    )
                    for k in range(5)
                )
                + "\n",
                encoding="utf-8",
            )
            r2_out = p / "ros2_odom.tar.gz"
            r2_meta = ingest_ros2_twist_to_oif(ndjson_path=r2_in, output_path=r2_out)
            self.assertTrue(r2_meta["verified"])
            self.assertEqual(r2_meta["source_format"], "ros2_twist")

            # Verify ALL 3 bundles with Python AND independent Go binary
            for bundle in (lr_out, s123_out, r2_out):
                self.assertTrue(verify_incident_bundle(bundle).verified)
                if GO_VERIFIER.is_file():
                    proc = subprocess.run([str(GO_VERIFIER), str(bundle)], capture_output=True, text=True, check=False)
                    self.assertEqual(proc.returncode, 0, f"Go rejected {bundle.name}: {proc.stdout}")

    def test_offline_browser_inspector_is_zero_cdn_and_self_contained(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = write_oif_inspector_html(Path(tmp) / "inspector.html")
            txt = out.read_text(encoding="utf-8")
            self.assertIn("DecompressionStream", txt)
            self.assertIn("crypto.subtle.digest", txt)
            self.assertNotIn("https://cdn", txt)
            self.assertNotIn("unpkg.com", txt)

    def test_cli_pilot_init_and_bicycle2d(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
        p1 = subprocess.run([sys.executable, "-m", "gpai.cli", "bicycle2d", "--iterations", "500"], env=env, capture_output=True, text=True, check=False)
        self.assertEqual(p1.returncode, 0, f"stderr={p1.stderr}")
        self.assertTrue(json.loads(p1.stdout)["passed"])

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "my-pilot-cell"
            p2 = subprocess.run([sys.executable, "-m", "gpai.cli", "pilot-init", str(target)], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(p2.returncode, 0, f"stderr={p2.stderr}")
            self.assertTrue((target / ".github" / "workflows" / "gpai-policy-gate.yml").is_file())
            self.assertTrue((target / "incidents" / "sample_incident.tar.gz").is_file())
            self.assertTrue(verify_incident_bundle(target / "incidents" / "sample_incident.tar.gz").verified)


if __name__ == "__main__":
    unittest.main()
