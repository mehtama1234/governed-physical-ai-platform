"""v17.0.0 Tests: Numeric Canonicalization Parity, Persisted Provenance Replay, 3-Part PolicyDivergence, Custom Envelope Diff & Mandatory ABI Handshake."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from gpai.common import canonical_json_bytes
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    diff_policies_on_bundle,
    export_incident_bundle,
)
from gpai.release.trace_ingest import ingest_ndjson_to_oif
from gpai.systems.n_version import RustRTBridge
from gpai.systems.native_rt import NativeRTBridge


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV17NumericProvenanceAndABI(unittest.TestCase):
    def test_canonical_numeric_normalization_edge_cases(self) -> None:
        self.assertEqual(canonical_json_bytes({"a": -0.0, "b": 1.0, "c": 1e2}), b'{"a":0,"b":1,"c":100}')
        self.assertEqual(canonical_json_bytes({"x": 0.000015}), b'{"x":0.000015}')
        self.assertEqual(canonical_json_bytes({"y": 1e-7}), b'{"y":1e-07}')
        self.assertEqual(canonical_json_bytes({"z": 1.5e21}), b'{"z":1.5e+21}')
        with self.assertRaises(ValueError):
            canonical_json_bytes({"bad": float("nan")})

    def test_persisted_provenance_triggers_insufficient_evidence_checks_on_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            ndjson = tmp_p / "partial.jsonl"
            ndjson.write_text(json.dumps({"position": 0.2, "velocity": 0.1}) + "\n", encoding="utf-8")
            bundle = tmp_p / "partial_bundle.tar.gz"
            ingest_ndjson_to_oif(ndjson_path=ndjson, output_path=bundle, strict=False)

            rep = diff_policies_on_bundle(
                bundle_path=bundle,
                baseline_policy=lambda p, v, t: 0.1,
                candidate_policy=lambda p, v, t: 9.0,
            )
            self.assertIn("slew_rate_verification", rep.insufficient_evidence_checks)
            self.assertIn("freshness_age_verification", rep.insufficient_evidence_checks)
            self.assertIn("sensor_validity_gate", rep.insufficient_evidence_checks)
            self.assertIsNotNone(rep.first_divergence)
            assert rep.first_divergence is not None
            # Verify 3-part PolicyDivergence separation
            self.assertIn("position", rep.first_divergence.observed_inputs)
            self.assertIn("candidate_reason", rep.first_divergence.recomputed_decision)
            self.assertIn("predicted_pos_delta", rep.first_divergence.modeled_one_step_consequence)

    def test_custom_envelope_files_in_cli_envelope_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            old_p = tmp_p / "old_env.json"
            new_p = tmp_p / "new_env.json"
            old_env = OperatingEnvelopeContract(workcell_id="ext-cell", action_low=-2.0)
            new_env = OperatingEnvelopeContract(workcell_id="ext-cell", action_low=-1.0)
            from dataclasses import asdict

            old_p.write_text(json.dumps(asdict(old_env), indent=2), encoding="utf-8")
            new_p.write_text(json.dumps(asdict(new_env), indent=2), encoding="utf-8")

            env_vars = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gpai.cli",
                    "envelope-diff",
                    "--old-envelope",
                    str(old_p),
                    "--new-envelope",
                    str(new_p),
                    "--fail-on-block",
                ],
                env=env_vars,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["promotion_blocked"])
            self.assertEqual(payload["changed_fields"], ["action_low"])

    def test_native_c99_and_rust_mandatory_abi_handshake(self) -> None:
        c_bridge = NativeRTBridge()
        if c_bridge.native_loaded:
            self.assertTrue(c_bridge.abi_verified)
        r_bridge = RustRTBridge()
        if r_bridge.native_loaded:
            self.assertTrue(r_bridge.abi_verified)


if __name__ == "__main__":
    unittest.main()
