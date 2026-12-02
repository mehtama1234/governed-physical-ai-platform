"""Comprehensive regression tests for Sprints A, B & C (v11.0–v12.0 Codex Audit Hardening & Product Wedge)."""

from __future__ import annotations

from fractions import Fraction
from pathlib import Path
import tempfile
import unittest

from gpai.attestation.measured_boot import (
    create_attestation_quote,
    generate_ed25519_keypair,
    verify_attestation_quote,
)
from gpai.attestation.tpm2_quote import generate_tpm2_quote, verify_tpm2_quote
from gpai.backends.safety_fieldbus import PROFIsafeDevice, PROFIsafeFrame
from gpai.control.action_chunk_shield import ActionChunk, ActionChunkHorizonShield
from gpai.control.manipulator_cbf import _point_to_segment_dist3
from gpai.formal.interval import Interval
from gpai.formal.prover import prove_invariant_set_reachability
from gpai.mesh.multi_site import InterSiteEnvelope, MultiSiteFederationHub
from gpai.release.airworthiness import AirworthinessMonitor, issue_airworthiness_certificate
from gpai.release.gsn_safety_case import build_gsn_safety_case
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    diff_policies_on_bundle,
    export_incident_bundle,
    verify_incident_bundle,
)
from gpai.sdk.marketplace import CertifiedSkillMarketplace, sign_skill_pack
from gpai.sim.physics3d import MuJoCoPhysicsAdapter
from gpai.systems.hard_rt import HardRTConfig, run_hard_rt_edge_certification
from gpai.systems.n_version import NVersionSafetyVoter, RustRTBridge
from gpai.systems.native_rt import (
    GPAI_RT_RECOVERY_UNACHIEVABLE,
    NativeRTBridge,
    RTConfig,
    RTStepInput,
)


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestSprintATruthfulnessAndFailClosed(unittest.TestCase):
    def test_hard_rt_fails_closed_when_native_kernels_unloaded(self) -> None:
        fallback_voter = NVersionSafetyVoter(
            c99_bridge=NativeRTBridge(force_python=True),
            rust_bridge=RustRTBridge(force_python=True),
        )
        rep = run_hard_rt_edge_certification(
            repo_root=REPO_ROOT,
            config=HardRTConfig(iterations=500),
            voter=fallback_voter,
        )
        self.assertFalse(rep.passed)
        self.assertEqual(rep.status, "native_unavailable")
        self.assertFalse(rep.c99_native_loaded)
        self.assertFalse(rep.rust_native_loaded)
        self.assertEqual(rep.c99_backend, "python-fallback")
        self.assertEqual(rep.rust_backend, "python-fallback")
        self.assertTrue(rep.claim_boundary_host_measurement_only)

    def test_asymmetric_braking_and_recovery_unachievable_3way_parity(self) -> None:
        voter = NVersionSafetyVoter()
        # No negative braking authority at all while moving fast toward pos_max
        asym_cfg = RTConfig(action_low=0.0, action_high=2.0, pos_max=1.5, max_step_delta=0.5)
        inp = RTStepInput(
            position=1.2,
            velocity=1.5,
            proposed_action=0.1,
            prev_action=0.1,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=False,
        )
        dec = voter.vote(asym_cfg, inp)
        self.assertTrue(dec.unanimous)
        self.assertEqual(dec.output.status_code, GPAI_RT_RECOVERY_UNACHIEVABLE)
        self.assertTrue(dec.output.intervened)

    def test_interval_directed_outward_rounding_at_1e16(self) -> None:
        # Codex audit counterexample: 1e16 + 1 rounds to 1e16 in binary64, so fixed 1e-12 padding fails!
        a = Interval.point(1e16)
        b = Interval.point(1.0)
        res = a + b
        exact_sum = Fraction(10**16) + Fraction(1)
        self.assertLessEqual(Fraction(res.lo), exact_sum)
        self.assertGreaterEqual(Fraction(res.hi), exact_sum)

    def test_formal_prover_publishes_explicit_scope_and_uncovered_cells(self) -> None:
        cert = prove_invariant_set_reachability()
        self.assertTrue(cert.certified)
        self.assertEqual(cert.uncovered_boundary_cells, cert.total_grid_cells - cert.safe_invariant_cells)
        self.assertGreater(cert.uncovered_boundary_cells, 0)
        self.assertEqual(len(cert.per_cell_witness_digest), 64)
        self.assertIn("wholly_admitted_cells", cert.proposition_scope)

    def test_mujoco_adapter_never_claims_mujoco_native_on_fallback(self) -> None:
        adapter = MuJoCoPhysicsAdapter()
        self.assertNotEqual(adapter.backend_name, "mujoco-native")
        self.assertFalse(adapter.native_mujoco_active)
        st = adapter.reset()
        self.assertEqual(st.backend_name, "mujoco-fallback-deterministic-3d")

    def test_gsn_marks_missing_artifacts_insufficient_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Empty workspace with NO measured artifacts must NOT be complete_and_valid
            case = build_gsn_safety_case(repo_root=Path(tmp))
            self.assertFalse(case.complete_and_valid)
            self.assertGreater(case.unverified_solutions, 0)
            sols = [n for n in case.nodes if n.kind == "Solution"]
            self.assertTrue(all(n.evidence_status == "insufficient_evidence" for n in sols))

    def test_profisafe_rejects_future_timestamp_and_trips_on_silence(self) -> None:
        dev = PROFIsafeDevice(expected_f_address=0x0101, watchdog_timeout_ms=100.0)
        f1 = PROFIsafeFrame.build(f_address=0x0101, monitoring_number=1, estop_active=False, torque_cmd_milli=500, timestamp_ms=1000.0)
        v1 = dev.receive(f1, now_ms=1010.0)
        self.assertTrue(v1.accepted)

        # Silence > 100ms trips watchdog even without any incoming frame
        v_sil = dev.poll_watchdog(now_ms=1200.0)
        self.assertTrue(v_sil.fv_activated)
        self.assertEqual(v_sil.reason, "watchdog_silence_timeout_exceeded")

        # Future timestamp is rejected (never clamped to 0)
        dev2 = PROFIsafeDevice(expected_f_address=0x0101, watchdog_timeout_ms=100.0)
        f_future = PROFIsafeFrame.build(f_address=0x0101, monitoring_number=1, estop_active=False, torque_cmd_milli=500, timestamp_ms=2000.0)
        v_fut = dev2.receive(f_future, now_ms=1000.0)
        self.assertFalse(v_fut.accepted)
        self.assertEqual(v_fut.reason, "future_or_non_finite_timestamp")


class TestSprintBExternalRootOfTrust(unittest.TestCase):
    def test_measured_boot_enforces_expected_nonce(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv, pub = generate_ed25519_keypair(Path(tmp))
            quote = create_attestation_quote(repo_root=REPO_ROOT, asset_id="cell-01", private_key_path=priv, nonce="nonce-A")
            ok = verify_attestation_quote(quote, public_key_path=pub, repo_root=REPO_ROOT, expected_nonce="nonce-A")
            bad = verify_attestation_quote(quote, public_key_path=pub, repo_root=REPO_ROOT, expected_nonce="nonce-B")
            self.assertTrue(ok.verified)
            self.assertFalse(bad.verified)
            self.assertIn("nonce_mismatch", bad.reasons)

    def test_tpm2_quote_rejects_untrusted_signer_when_external_root_enrolled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv_a, pub_a = generate_ed25519_keypair(Path(tmp) / "trusted")
            priv_b, pub_b = generate_ed25519_keypair(Path(tmp) / "rogue")
            trusted_pem = pub_a.read_text(encoding="utf-8")

            good_q = generate_tpm2_quote(repo_root=REPO_ROOT, nonce_hex="abcd", private_key_path=priv_a, public_key_path=pub_a)
            rogue_q = generate_tpm2_quote(repo_root=REPO_ROOT, nonce_hex="abcd", private_key_path=priv_b, public_key_path=pub_b)

            v_good = verify_tpm2_quote(quote=good_q, expected_nonce_hex="abcd", repo_root=REPO_ROOT, trusted_public_key_pem=trusted_pem)
            v_rogue = verify_tpm2_quote(quote=rogue_q, expected_nonce_hex="abcd", repo_root=REPO_ROOT, trusted_public_key_pem=trusted_pem)
            self.assertTrue(v_good.verified and v_good.trusted_root_verified)
            self.assertFalse(v_rogue.verified)
            self.assertIn("invalid_ed25519_quote_signature", v_rogue.reasons)

    def test_airworthiness_external_root_nan_and_stale_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv_a, pub_a = generate_ed25519_keypair(Path(tmp) / "ca")
            priv_b, pub_b = generate_ed25519_keypair(Path(tmp) / "rogue")
            ca_pub = pub_a.read_text(encoding="utf-8")

            cert = issue_airworthiness_certificate(
                cert_id="cert-1",
                site_id="site-a",
                pcr_composite_sha256="a" * 64,
                gsn_case_sha256="b" * 64,
                private_key_path=priv_a,
                public_key_path=pub_a,
            )
            mon = AirworthinessMonitor(cert, trusted_public_key_pem=ca_pub)
            self.assertEqual(mon.status, "ACTIVE")

            # NaN telemetry must auto-revoke immediately
            rec = mon.evaluate_telemetry(
                live_pcr_composite_sha256="a" * 64,
                wcet_p999_us=float("nan"),
                world_model_ewma=0.05,
            )
            self.assertEqual(rec.status, "REVOKED")
            self.assertIn("non_finite_or_negative_wcet", rec.reasons)

            # Rogue-signed cert cannot recertify even with 2 officers
            rogue_cert = issue_airworthiness_certificate(
                cert_id="cert-2",
                site_id="site-a",
                pcr_composite_sha256="a" * 64,
                gsn_case_sha256="b" * 64,
                private_key_path=priv_b,
                public_key_path=pub_b,
            )
            self.assertFalse(mon.recertify(safety_officer_id="Alice", qa_auditor_id="Bob", new_cert=rogue_cert))
            # Case-insensitive duplicate officer rejected
            self.assertFalse(mon.recertify(safety_officer_id="Alice", qa_auditor_id=" alice ", new_cert=cert))
            # Valid CA cert + 2 distinct officers succeeds
            self.assertTrue(mon.recertify(safety_officer_id="Alice", qa_auditor_id="Bob", new_cert=cert))

    def test_marketplace_enforces_enrolled_authority_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv_auth, pub_auth = generate_ed25519_keypair(Path(tmp) / "auth")
            priv_rogue, pub_rogue = generate_ed25519_keypair(Path(tmp) / "rogue")
            mkt = CertifiedSkillMarketplace(trusted_public_keys_pem=(pub_auth.read_text(encoding="utf-8"),))

            p_ok = sign_skill_pack(
                skill_id="sk-1", version="1.0.0", embodiments=("arm_6dof",),
                formal_escape_cells=0, safety_violations=0, wcet_p999_us=120.0, benchmark_score=0.95,
                payload_bytes=b"ok", private_key_path=priv_auth, public_key_path=pub_auth,
            )
            p_rogue = sign_skill_pack(
                skill_id="sk-2", version="1.0.0", embodiments=("arm_6dof",),
                formal_escape_cells=0, safety_violations=0, wcet_p999_us=120.0, benchmark_score=0.99,
                payload_bytes=b"rogue", private_key_path=priv_rogue, public_key_path=pub_rogue,
            )
            self.assertTrue(mkt.submit_skill(p_ok).admitted)
            self.assertFalse(mkt.submit_skill(p_rogue).admitted)

    def test_multi_site_per_site_keys_and_persistent_replay_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hub = MultiSiteFederationHub(
                shared_secret=b"root-secret",
                site_ids=("site-tokyo", "site-munich"),
                state_dir=Path(tmp),
            )
            self.assertNotEqual(hub.site_secret_for("site-tokyo"), hub.site_secret_for("site-munich"))
            delivered = hub.broadcast_policy_revocation(policy_id="pol-bad", now_ms=100.0)
            self.assertTrue(all(delivered.values()))

            # Restart hub from same state_dir -> replaying nonce=1 must be rejected!
            hub2 = MultiSiteFederationHub(
                shared_secret=b"root-secret",
                site_ids=("site-tokyo", "site-munich"),
                state_dir=Path(tmp),
            )
            replayed = InterSiteEnvelope.sign(
                shared_secret=hub2.site_secret_for("site-tokyo"),
                source_site="global-hub",
                target_site="site-tokyo",
                command="REVOKE_POLICY",
                policy_id="pol-bad",
                nonce=1,
                timestamp_ms=200.0,
            )
            self.assertFalse(hub2.sites["site-tokyo"].receive_envelope(replayed, now_ms=200.0))


class TestSprintCProductWedgeAndGeometry(unittest.TestCase):
    def test_point_to_segment_detects_midlink_proximity(self) -> None:
        # Point at midpoint (0.5, 0.05, 0.0) is 0.05m from segment [(0,0,0), (1,0,0)]
        # even though both endpoints are > 0.5m away!
        d = _point_to_segment_dist3((0.5, 0.05, 0.0), (0.0, 0.0, 0.0), (1.0, 0.0, 0.0))
        self.assertAlmostEqual(d, 0.05, places=6)

    def test_action_chunk_shield_enforces_obs_age_and_exposes_model_digest(self) -> None:
        shield = ActionChunkHorizonShield()
        chunk = ActionChunk(chunk_id="c1", model_id="m1", steps_qdot=((0.1, 0.0, 0.0, 0.0, 0.0, 0.0),), dt_s=0.05)
        v_stale = shield.verify_chunk(
            chunk=chunk,
            current_q=(0.0,) * 6,
            human_pos=(1.5, 0.5, 0.5),
            obs_age_ms=250.0,
        )
        self.assertEqual(v_stale.status, "rejected_fail_closed")
        self.assertEqual(v_stale.reason, "stale_or_invalid_observation_age")
        self.assertEqual(len(v_stale.model_digest_sha256), 64)

    def test_incident_bundle_signed_and_policy_diff_pinpoints_first_divergence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv, pub = generate_ed25519_keypair(Path(tmp) / "keys")
            bundle_path = Path(tmp) / "incident_bundle.tar.gz"
            env = OperatingEnvelopeContract(workcell_id="cell-wedge-01")
            ticks = [
                TraceTick(
                    step_index=k,
                    obs_time_ms=1000.0 + k * 50.0,
                    now_ms=1010.0 + k * 50.0,
                    position=-0.4 + 0.1 * k,
                    velocity=0.1,
                    target_position=0.5,
                    prev_action=0.1,
                )
                for k in range(12)
            ]
            meta = export_incident_bundle(ticks=ticks, envelope=env, output_path=bundle_path, private_key_path=priv)
            self.assertTrue(meta["signed"])

            # Verify offline with enrolled external public key
            pub_pem = pub.read_text(encoding="utf-8")
            ver = verify_incident_bundle(bundle_path, trusted_public_key_pem=pub_pem)
            self.assertTrue(ver.verified and ver.signature_valid and ver.trace_chain_valid)

            # Diff identical baseline vs aggressive candidate that hallucinates at step 7 (position = 0.3 > 0.25)
            def baseline(p: float, v: float, t: float) -> float:
                return max(-1.8, min(1.8, 0.6 * (t - p) - 0.3 * v))

            def candidate(p: float, v: float, t: float) -> float:
                return 9.5 if p > 0.25 else baseline(p, v, t)

            diff = diff_policies_on_bundle(
                bundle_path=bundle_path,
                baseline_policy=baseline,
                candidate_policy=candidate,
                baseline_name="prod-v1",
                candidate_name="cand-v2",
                trusted_public_key_pem=pub_pem,
            )
            self.assertTrue(diff.regression_detected)
            self.assertIsNotNone(diff.first_divergence)
            assert diff.first_divergence is not None
            self.assertEqual(diff.first_divergence.step_index, 7)
            self.assertEqual(diff.first_divergence.candidate_reason, "action_out_of_bounds")
            self.assertEqual(diff.first_divergence.baseline_reason, "accepted")
            self.assertFalse(diff.physical_execution_authorized)
