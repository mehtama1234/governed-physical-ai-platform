"""End-to-end verification tests for v13.0.0 — The 3 North Stars:
1. Open Incident Format v1 (OIF-v1): Dual-implementation conformance (Python + Independent Go CLI)
2. Machine-Checkable Operating Envelopes: Automatic Claim Invalidation Engine
3. Cross-Vendor Near-Miss Regression Exchange: Sanitizer + Multi-Industry CI Corpus
"""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from gpai.release.envelope_claims import evaluate_envelope_change
from gpai.release.near_miss_exchange import (
    run_near_miss_regression_suite,
    sanitize_incident_bundle,
)
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    _add_tar_bytes,
    _read_bundle_members,
    export_incident_bundle,
    verify_incident_bundle,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER = REPO_ROOT / "native" / "gpai_oif_verifier" / "gpai-oif-verify"
CONFORMANCE_DIR = REPO_ROOT / "corpus" / "oif_v1_conformance"
NEAR_MISS_DIR = REPO_ROOT / "corpus" / "near_misses"


class TestNorthStar1OpenIncidentFormatConformance(unittest.TestCase):
    def test_spec_schema_and_independent_go_binary_exist(self) -> None:
        self.assertTrue((REPO_ROOT / "docs" / "OPEN_INCIDENT_FORMAT_V1.md").is_file())
        schema_path = REPO_ROOT / "schemas" / "open_incident_format_v1.schema.json"
        self.assertTrue(schema_path.is_file())
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(schema["properties"]["schema"]["const"], "gpai.incident_bundle.manifest.v1")
        self.assertTrue(GO_VERIFIER.is_file(), f"Run `make native` to build {GO_VERIFIER}")

    def test_dual_implementation_conformance_corpus_100pct_agreement(self) -> None:
        matrix = json.loads((CONFORMANCE_DIR / "expected_verdicts.json").read_text(encoding="utf-8"))
        pub_path = CONFORMANCE_DIR / "trusted_root.pub.pem"
        pub_pem = pub_path.read_text(encoding="utf-8")

        self.assertEqual(len(matrix["cases"]), 12)
        for case in matrix["cases"]:
            bundle = CONFORMANCE_DIR / case["bundle"]
            check_sig = bool(case["check_sig"])
            expected = bool(case["expected_verified"])
            expected_rule = case.get("expected_rule")

            # 1. Python reference verifier
            py_res = verify_incident_bundle(
                bundle,
                trusted_public_key_pem=pub_pem if check_sig else None,
            )

            # 2. Independent Go CLI verifier (zero shared code/crypto)
            cmd = [str(GO_VERIFIER)]
            if check_sig:
                cmd.extend(["--pubkey", str(pub_path)])
            cmd.append(str(bundle))
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            go_res = json.loads(proc.stdout)

            self.assertEqual(py_res.verified, expected, f"Python verdict mismatch on {case['bundle']}: {py_res}")
            self.assertEqual(go_res["verified"], expected, f"Go verdict mismatch on {case['bundle']}: {go_res}")
            self.assertEqual(go_res["manifest_valid"], py_res.manifest_valid, f"manifest_valid mismatch on {case['bundle']}")
            self.assertEqual(go_res["trace_chain_valid"], py_res.trace_chain_valid, f"trace_chain_valid mismatch on {case['bundle']}")
            self.assertEqual(go_res["signature_valid"], py_res.signature_valid, f"signature_valid mismatch on {case['bundle']}")
            self.assertEqual(go_res["archive_integrity"], py_res.archive_integrity, f"archive_integrity mismatch on {case['bundle']}")
            self.assertEqual(go_res["format_validity"], py_res.format_validity, f"format_validity mismatch on {case['bundle']}")
            self.assertEqual(go_res["signature_validity"], py_res.signature_validity, f"signature_validity mismatch on {case['bundle']}")
            self.assertEqual(go_res["signer_trust"], py_res.signer_trust, f"signer_trust mismatch on {case['bundle']}")
            if expected_rule is not None:
                self.assertIn(expected_rule, py_res.reasons, f"Python missing rule {expected_rule} on {case['bundle']}: {py_res.reasons}")
                self.assertIn(expected_rule, go_res["reasons"], f"Go missing rule {expected_rule} on {case['bundle']}: {go_res['reasons']}")
            self.assertEqual(proc.returncode, 0 if expected else 1)


class TestNorthStar2OperatingEnvelopeClaimInvalidation(unittest.TestCase):
    def test_identical_envelope_preserves_all_claims(self) -> None:
        env = OperatingEnvelopeContract(workcell_id="cell-1", model_digest_sha256="a" * 64)
        rep = evaluate_envelope_change(env, env)
        self.assertTrue(rep.identical)
        self.assertFalse(rep.promotion_blocked)
        self.assertEqual(rep.invalidated_claims, ())
        self.assertGreater(len(rep.preserved_claims), 5)

    def test_urdf_change_invalidates_only_geometry_and_downstream_claims(self) -> None:
        old = OperatingEnvelopeContract(workcell_id="cell-1", model_digest_sha256="a" * 64)
        new = replace(old, model_digest_sha256="b" * 64)
        rep = evaluate_envelope_change(old, new)
        self.assertTrue(rep.promotion_blocked)
        self.assertEqual(rep.changed_fields, ("model_digest_sha256",))
        self.assertIn("manipulator_cbf_geometry", rep.invalidated_claims)
        self.assertIn("action_chunk_horizon_shield", rep.invalidated_claims)
        self.assertIn("formal_reachability_certificate", rep.preserved_claims)
        self.assertIn("timing_freshness_contract", rep.preserved_claims)
        self.assertIn("gpai sim3d", rep.required_reverification_commands)

    def test_braking_derate_and_latency_increase_invalidate_exact_dependents(self) -> None:
        old = OperatingEnvelopeContract(workcell_id="cell-1", action_low=-2.0, freshness_limit_ms=100.0)
        rep_brake = evaluate_envelope_change(old, replace(old, action_low=-1.0))
        self.assertIn("formal_reachability_certificate", rep_brake.invalidated_claims)
        self.assertIn("n_version_braking_viability", rep_brake.invalidated_claims)
        self.assertIn("manipulator_cbf_geometry", rep_brake.preserved_claims)

        rep_lat = evaluate_envelope_change(old, replace(old, freshness_limit_ms=160.0))
        self.assertIn("timing_freshness_contract", rep_lat.invalidated_claims)
        self.assertIn("profisafe_watchdog_budget", rep_lat.invalidated_claims)
        self.assertIn("formal_reachability_certificate", rep_lat.preserved_claims)


class TestNorthStar3NearMissRegressionExchange(unittest.TestCase):
    def test_bundle_sanitizer_redacts_workcell_and_drops_extra_files(self) -> None:
        import tarfile

        with tempfile.TemporaryDirectory() as tmp:
            raw_p = Path(tmp) / "raw.tar.gz"
            san_p = Path(tmp) / "sanitized.tar.gz"
            env = OperatingEnvelopeContract(workcell_id="acme-secret-factory-line-9")
            ticks = [
                TraceTick(0, 1000.0, 1010.0, 0.0, 0.1, 0.5, 0.0),
                TraceTick(1, 1050.0, 1060.0, 0.05, 0.1, 0.5, 0.05),
            ]
            export_incident_bundle(ticks=ticks, envelope=env, output_path=raw_p)

            # Inject an extra unallowed debug file into raw archive
            members = _read_bundle_members(raw_p)
            members["internal_debug.txt"] = b"operator=alice@example.com"
            with tarfile.open(raw_p, mode="w:gz") as tf:
                for k in sorted(members):
                    _add_tar_bytes(tf, k, members[k])

            res = sanitize_incident_bundle(input_bundle_path=raw_p, output_bundle_path=san_p)
            self.assertTrue(res.original_workcell_redacted)
            self.assertTrue(res.redacted_workcell_id.startswith("redacted-workcell-"))
            self.assertEqual(res.pii_findings_remaining, 0)
            self.assertEqual(res.dropped_extra_members, ("internal_debug.txt",))
            self.assertTrue(verify_incident_bundle(san_p).verified)

    def test_near_miss_corpus_verified_by_go_and_catches_regression(self) -> None:
        bundles = sorted(NEAR_MISS_DIR.glob("*.tar.gz"))
        self.assertGreaterEqual(len(bundles), 5)

        # Every near-miss bundle must also pass the independent Go OIF-v1 verifier
        for bp in bundles:
            proc = subprocess.run([str(GO_VERIFIER), str(bp)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"Go verifier failed on {bp.name}: {proc.stdout}")

        def safe_pd(p: float, v: float, t: float) -> float:
            return max(-1.2, min(1.2, 0.8 * (t - p) - 0.5 * v))

        def rogue_cand(p: float, v: float, t: float) -> float:
            return 9.5 if p > 0.2 else safe_pd(p, v, t)

        rep_ok = run_near_miss_regression_suite(
            corpus_dir=NEAR_MISS_DIR,
            baseline_policy=safe_pd,
            candidate_policy=safe_pd,
        )
        self.assertTrue(rep_ok.passed)
        self.assertEqual(rep_ok.bundles_evaluated, len(bundles))
        self.assertEqual(rep_ok.bundles_with_regression, 0)
        self.assertEqual(rep_ok.pii_leaks_detected, 0)

        rep_bad = run_near_miss_regression_suite(
            corpus_dir=NEAR_MISS_DIR,
            baseline_policy=safe_pd,
            candidate_policy=rogue_cand,
        )
        self.assertFalse(rep_bad.passed)
        self.assertGreaterEqual(rep_bad.bundles_with_regression, 1)

    def test_cli_envelope_diff_and_regression_suite(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
        r_env = subprocess.run(
            [sys.executable, "-m", "gpai.cli", "envelope-diff", "--scenario", "urdf_change"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        data_env = json.loads(r_env.stdout)
        self.assertTrue(data_env["promotion_blocked"])
        self.assertIn("manipulator_cbf_geometry", data_env["invalidated_claims"])

        r_ok = subprocess.run(
            [sys.executable, "-m", "gpai.cli", "regression-suite", "--candidate-mode", "identical"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_ok.returncode, 0)

        r_bad = subprocess.run(
            [sys.executable, "-m", "gpai.cli", "regression-suite", "--candidate-mode", "aggressive"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r_bad.returncode, 1)
