"""v24.0.0 Tests: Real Public Dataset Ingestors (nuPlan .bin & F1TENTH/TUM Raceline CSV) & Distribution."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from gpai import (
    GPAIClient,
    PolicyRegressionError,
    ingest_opengigaflow_to_oif,
    ingest_raceline_csv_to_oif,
)
from gpai.attestation.measured_boot import generate_ed25519_keypair


REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER = REPO_ROOT / "native" / "gpai_oif_verifier" / "gpai-oif-verify"


def _write_minimal_opengigaflow_bin(path: Path, n_steps: int = 25) -> None:
    """Write a minimal valid OpenGigaflow/nuPlan .bin scenario file matching mirror_map_bin.py."""
    with path.open("wb") as f:
        f.write(struct.pack("<iiii", 1, 0, 0, 0))  # 1 agent, 0 roads/traffic/objects
        f.write(struct.pack("<ii", 0, 1))  # agent_id=0, agent_type=1
        f.write(struct.pack("<i", n_steps))
        xs = [100.0 + k * 0.5 for k in range(n_steps)]
        ys = [50.0 + 0.02 * k for k in range(n_steps)]
        zs = [0.0] * n_steps
        hs = [0.01] * n_steps
        vxs = [5.0] * n_steps
        vys = [0.1] * n_steps
        lens = [4.5] * n_steps
        wids = [2.0] * n_steps
        hgts = [1.5] * n_steps
        for arr in (xs, ys, zs, hs, vxs, vys, lens, wids, hgts):
            f.write(struct.pack(f"<{n_steps}f", *arr))
        f.write(struct.pack(f"<{n_steps}i", *([1] * n_steps)))  # valid
        f.write(struct.pack("<i", 0))  # route count
        f.write(struct.pack("<i", 0))  # route_gt_len
        f.write(struct.pack("<fff", 120.0, 50.5, 0.0))  # goal
        f.write(struct.pack("<i", 1))  # mark_as_expert=1


class TestV24RealDatasetsAndDistribution(unittest.TestCase):
    def test_opengigaflow_bin_and_raceline_csv_ingest_with_go_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            priv, pub = generate_ed25519_keypair(p / "root")
            client = GPAIClient(trusted_pubkey=pub)

            # 1. OpenGigaflow/nuPlan .bin
            bin_path = p / "nuplan_sample.bin"
            _write_minimal_opengigaflow_bin(bin_path, n_steps=25)
            b_bin = p / "nuplan.tar.gz"
            a_bin = p / "nuplan_base.jsonl"
            meta_bin = ingest_opengigaflow_to_oif(replay_path=bin_path, output_path=b_bin, private_key_path=priv, actions_out_path=a_bin)
            self.assertTrue(meta_bin["verified"])

            # 2. High-speed F1TENTH/TUM raceline CSV (42 m/s)
            csv_path = p / "berlin_sample.csv"
            csv_lines = ["# s_m;x_m;y_m;psi_rad;kappa_radpm;vx_mps;ax_mps2"]
            for k in range(25):
                csv_lines.append(f"{k*2.0:.4f};{200.0+k*1.5:.4f};{5.0+k*0.1:.4f};0.05;0.001;42.0;2.0")
            csv_path.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
            b_csv = p / "raceline.tar.gz"
            a_csv = p / "raceline_base.jsonl"
            meta_csv = ingest_raceline_csv_to_oif(csv_path=csv_path, output_path=b_csv, private_key_path=priv, actions_out_path=a_csv, wheelbase_m=2.97)
            self.assertTrue(meta_csv["verified"])

            # Regressed candidate blocked at step 5 identically in Python & Go
            rows = [json.loads(l) for l in a_csv.read_text(encoding="utf-8").splitlines() if l.strip()]
            bad_csv = p / "raceline_bad.jsonl"
            bad_csv.write_text(
                "\n".join(json.dumps(dict(r, proposed_accel=14.0 if i == 5 else r["proposed_accel"])) for i, r in enumerate(rows)) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(PolicyRegressionError) as ctx:
                client.diff_policy(b_csv, a_csv, bad_csv, raise_on_regression=True)
            self.assertEqual(ctx.exception.report.first_divergence.step_index, 5)

            if GO_VERIFIER.is_file():
                go_res = subprocess.run(
                    [str(GO_VERIFIER), "diff-policy", "--bundle", str(b_csv), "--baseline-outputs", str(a_csv), "--candidate-outputs", str(bad_csv), "--pubkey", str(pub)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(go_res.returncode, 1)
                self.assertEqual(json.loads(go_res.stdout)["first_divergence"]["step_index"], 5)

    def test_distribution_artifacts_and_validation_report_exist(self) -> None:
        installer = REPO_ROOT / "scripts" / "install_verifier.sh"
        pypi_wf = REPO_ROOT / ".github" / "workflows" / "publish-pypi.yml"
        report = REPO_ROOT / "docs" / "REAL_DATASET_VALIDATION.md"
        self.assertTrue(installer.is_file())
        self.assertTrue(pypi_wf.is_file())
        self.assertTrue(report.is_file())
        self.assertIn("SHA256SUMS.txt", installer.read_text(encoding="utf-8"))
        self.assertIn("gh-action-pypi-publish", pypi_wf.read_text(encoding="utf-8"))
        self.assertIn("nuplan", report.read_text(encoding="utf-8").lower())


if __name__ == "__main__":
    unittest.main()
