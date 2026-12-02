"""v16.0.0 External-Pilot Ready OIF-v1 Interop, Honest Ingestion Provenance, Non-Offsetting Policy Diff & Hub Restart Tests."""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from gpai.mesh.multi_site import MultiSiteFederationHub
from gpai.release.envelope_claims import ALL_SAFETY_CLAIMS, evaluate_envelope_change
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    diff_policies_on_bundle,
    diff_precomputed_outputs_on_bundle,
    export_incident_bundle,
    verify_incident_bundle,
)
from gpai.release.trace_ingest import ingest_csv_to_oif, ingest_ndjson_to_oif


REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER = REPO_ROOT / "native" / "gpai_oif_verifier" / "gpai-oif-verify"


class TestV16ExternalPilotAndOIFInterop(unittest.TestCase):
    def test_unicode_workcell_cafe_python_go_parity(self) -> None:
        """Codex v15.0.1 blocker: workcell_id='café' must verify identically in Python and Go."""
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "cafe_bundle.tar.gz"
            env = OperatingEnvelopeContract(workcell_id="café", model_digest_sha256="a" * 64)
            ticks = [
                TraceTick(
                    step_index=0,
                    obs_time_ms=1000.0,
                    now_ms=1010.0,
                    position=0.1,
                    velocity=0.05,
                    target_position=0.5,
                    prev_action=0.0,
                )
            ]
            export_incident_bundle(ticks=ticks, envelope=env, output_path=bundle)

            py_res = verify_incident_bundle(bundle)
            self.assertTrue(py_res.verified, f"Python verifier failed: {py_res}")

            proc = subprocess.run([str(GO_VERIFIER), str(bundle)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"Go verifier failed on café: {proc.stdout} {proc.stderr}")
            go_res = json.loads(proc.stdout)
            self.assertTrue(go_res["verified"])
            self.assertEqual(go_res["envelope_sha256"], py_res.envelope_sha256)

    def test_non_offsetting_regression_predicate_blocks_tradeoff(self) -> None:
        """A new intervention on tick 1 cannot be offset/canceled by clearing an intervention on tick 0."""
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tradeoff.tar.gz"
            env = OperatingEnvelopeContract(workcell_id="tradeoff-cell")
            ticks = [
                TraceTick(step_index=0, obs_time_ms=1000.0, now_ms=1010.0, position=0.0, velocity=0.0, target_position=0.5, prev_action=0.0),
                TraceTick(step_index=1, obs_time_ms=1050.0, now_ms=1060.0, position=0.1, velocity=0.0, target_position=0.5, prev_action=0.0),
            ]
            export_incident_bundle(ticks=ticks, envelope=env, output_path=bundle)

            # Baseline triggers slew/clamp on tick 0 (pos==0.0), clean on tick 1
            def baseline(pos: float, _vel: float, _target: float) -> float:
                return 9.0 if pos < 0.05 else 0.2

            # Candidate fixes tick 0, but introduces a NEW intervention on tick 1 (total count 1 == 1!)
            def candidate(pos: float, _vel: float, _target: float) -> float:
                return 0.2 if pos < 0.05 else 9.0

            rep = diff_policies_on_bundle(
                bundle_path=bundle,
                baseline_policy=baseline,
                candidate_policy=candidate,
            )
            self.assertEqual(rep.baseline_interventions, 1)
            self.assertEqual(rep.candidate_interventions, 1)
            self.assertEqual(rep.new_candidate_interventions, 1)
            self.assertTrue(rep.regression_detected)

    def test_external_precomputed_policy_outputs_diff_via_api_and_cli(self) -> None:
        """External controls team diffs precomputed C++/Rust/Simulink NDJSON outputs on their own bundle."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            bundle = tmp_p / "customer_incident.tar.gz"
            env = OperatingEnvelopeContract(workcell_id="external-team-cell")
            ticks = [
                TraceTick(step_index=k, obs_time_ms=1000.0 + k * 50.0, now_ms=1010.0 + k * 50.0, position=0.1 * k, velocity=0.1, target_position=0.5, prev_action=0.0)
                for k in range(4)
            ]
            export_incident_bundle(ticks=ticks, envelope=env, output_path=bundle)

            base_out = tmp_p / "base_outputs.jsonl"
            cand_ok = tmp_p / "cand_ok.jsonl"
            cand_bad = tmp_p / "cand_bad.jsonl"

            base_lines = [json.dumps({"step_index": k, "proposed_action": 0.2}) for k in range(4)]
            bad_lines = [json.dumps({"step_index": k, "proposed_action": 9.5 if k == 2 else 0.2}) for k in range(4)]
            base_out.write_text("\n".join(base_lines) + "\n", encoding="utf-8")
            cand_ok.write_text("\n".join(base_lines) + "\n", encoding="utf-8")
            cand_bad.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")

            rep_ok = diff_precomputed_outputs_on_bundle(
                bundle_path=bundle,
                baseline_outputs_path=base_out,
                candidate_outputs_path=cand_ok,
            )
            self.assertFalse(rep_ok.regression_detected)
            self.assertEqual(rep_ok.divergent_ticks, 0)

            rep_bad = diff_precomputed_outputs_on_bundle(
                bundle_path=bundle,
                baseline_outputs_path=base_out,
                candidate_outputs_path=cand_bad,
            )
            self.assertTrue(rep_bad.regression_detected)
            self.assertIsNotNone(rep_bad.first_divergence)
            assert rep_bad.first_divergence is not None
            self.assertEqual(rep_bad.first_divergence.step_index, 2)

            # Verify CLI exit code 1 on regression from an external working directory
            env_vars = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gpai.cli",
                    "diff-policy",
                    "--bundle",
                    str(bundle),
                    "--baseline-outputs",
                    str(base_out),
                    "--candidate-outputs",
                    str(cand_bad),
                ],
                cwd=str(tmp_p),
                env=env_vars,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["regression_detected"])

    def test_trace_ingestion_reports_provenance_and_strict_mode_fails_closed(self) -> None:
        """Missing replay-critical fields are flagged as unknown in non-strict mode and raise in strict mode."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            ndjson = tmp_p / "partial.jsonl"
            ndjson.write_text(json.dumps({"position": 0.2, "velocity": 0.1}) + "\n", encoding="utf-8")

            meta = ingest_ndjson_to_oif(ndjson_path=ndjson, output_path=tmp_p / "out.tar.gz", strict=False)
            self.assertEqual(meta["field_provenance"]["position"], "recorded")
            self.assertEqual(meta["field_provenance"]["now_ms"], "unknown")
            self.assertEqual(meta["field_provenance"]["prev_action"], "unknown")
            self.assertIn("now_ms", meta["insufficient_evidence_fields"])
            self.assertIn("prev_action", meta["insufficient_evidence_fields"])

            with self.assertRaises(ValueError):
                ingest_ndjson_to_oif(ndjson_path=ndjson, output_path=tmp_p / "out_strict.tar.gz", strict=True)

            csv_p = tmp_p / "partial.csv"
            csv_p.write_text("obs_time_ms,now_ms,position,velocity\n1000,1010,0.1,0.2\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_csv_to_oif(csv_path=csv_p, output_path=tmp_p / "csv_strict.tar.gz", strict=True)

    def test_envelope_schema_change_invalidates_all_claims(self) -> None:
        old = OperatingEnvelopeContract(workcell_id="cell-1")
        new = replace(old, schema="gpai.operating_envelope.v2")
        rep = evaluate_envelope_change(old, new)
        self.assertTrue(rep.promotion_blocked)
        self.assertIn("schema", rep.changed_fields)
        self.assertEqual(rep.invalidated_claims, ALL_SAFETY_CLAIMS)

    def test_multi_site_hub_persists_sender_nonce_across_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "mesh_state"
            hub1 = MultiSiteFederationHub(
                shared_secret=b"v16-test-secret",
                site_ids=("site-tokyo", "site-munich"),
                state_dir=state_dir,
            )
            d1 = hub1.broadcast_policy_revocation(policy_id="pol-bad-1", now_ms=100.0)
            self.assertEqual(d1, {"site-tokyo": True, "site-munich": True})

            # Restart hub from the same state_dir — next revocation must NOT be rejected as nonce replay!
            hub2 = MultiSiteFederationHub(
                shared_secret=b"v16-test-secret",
                site_ids=("site-tokyo", "site-munich"),
                state_dir=state_dir,
            )
            d2 = hub2.broadcast_policy_revocation(policy_id="pol-bad-2", now_ms=200.0)
            self.assertEqual(d2, {"site-tokyo": True, "site-munich": True})
            self.assertIn("pol-bad-2", hub2.sites["site-tokyo"].check_wan_watchdog(now_ms=250.0).revoked_policies)


if __name__ == "__main__":
    unittest.main()
