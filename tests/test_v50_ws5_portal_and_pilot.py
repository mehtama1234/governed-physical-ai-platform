"""v50.0.0 Workstream 5 Tests: 7-Embodiment Benchmark Portal, Enterprise Assurance Scorecards & External Pilot."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tempfile
import unittest

from gpai.qualification.benchmark_portal import (
    get_benchmark_portal_data,
    get_v40_benchmark_portal_data,
    get_v50_benchmark_portal_data,
    render_benchmark_portal_html,
    write_benchmark_portal_html,
)


class TestV50WS5PortalAndPilot(unittest.TestCase):
    def test_v50_structured_portal_data_contract(self) -> None:
        v50 = get_v50_benchmark_portal_data()
        self.assertEqual(v50["schema"], "gpai.benchmark_portal.v50")
        self.assertEqual(v50["version"], "50.0.0")
        self.assertEqual(v50["embodiment_count"], 7)
        self.assertEqual(len(v50["embodiments"]), 7)
        self.assertIs(v50["physical_execution_authorized"], False)
        self.assertIs(v50["claim_boundary"]["physical_execution_authorized"], False)

        # 6th & 7th embodiments
        swarm = v50["swarm_cbf"]
        self.assertEqual(swarm["disagreements"], 0)
        self.assertEqual(swarm["parity_cases"], 5000)
        self.assertEqual(swarm["interval_cells_verified"], 752)
        self.assertEqual(swarm["interval_cells_total"], 752)
        self.assertTrue(swarm["dead_neighbor_inflation"])
        self.assertIs(swarm["physical_execution_authorized"], False)

        auv = v50["subsea_auv_3d"]
        self.assertEqual(auv["disagreements"], 0)
        self.assertEqual(auv["parity_cases"], 5000)
        self.assertTrue(auv["current_rejection"])
        self.assertIs(auv["physical_execution_authorized"], False)

        # Enterprise Assurance v45/v50 scorecards
        cert = v50["cert_dossier"]
        self.assertEqual(cert["requirements_count"], 14)
        self.assertEqual(cert["evidence_records_count"], 16)
        self.assertEqual(cert["hash_algorithm"], "SHA-256")
        self.assertTrue(cert["fail_closed_tamper_rejection"])
        self.assertIs(cert["physical_execution_authorized"], False)

        kms = v50["zero_trust_kms"]
        self.assertEqual(kms["cert_chain_tiers"], 3)
        self.assertEqual(kms["signature_algorithm"], "Ed25519")
        self.assertTrue(kms["crl_revocation"])
        self.assertTrue(kms["zero_downtime_key_rotation"])
        self.assertEqual(kms["fail_open_count"], 0)
        self.assertIs(kms["physical_execution_authorized"], False)

        vla = v50["vla_firewall"]
        self.assertEqual(vla["defense_layers"], 4)
        self.assertEqual(vla["unblocked_escapes"], 0)
        self.assertTrue(vla["fail_closed"])
        self.assertIs(vla["physical_execution_authorized"], False)

        sim2real = v50["sim_to_real_stress"]
        self.assertEqual(sim2real["unshielded_escapes"], 0)
        self.assertTrue(sim2real["transfer_margin_certified"])
        self.assertIs(sim2real["physical_execution_authorized"], False)

        # Backwards compatibility with v35 & v40 data helpers
        v40 = get_v40_benchmark_portal_data()
        self.assertEqual(v40["version"], "40.0.0")
        self.assertEqual(v40["embodiment_count"], 5)
        self.assertIs(v40["physical_execution_authorized"], False)

        v35 = get_benchmark_portal_data()
        self.assertEqual(v35["version"], "35.0.0")
        self.assertIs(v35["claim_boundary"]["physical_execution_authorized"], False)

    def test_v50_html_contains_all_six_new_sections_nav_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v50.0.0", txt)
            self.assertIn("7 Embodiments", txt)

            # Unified relative nav links
            self.assertIn('id="unifiedNavBar"', txt)
            self.assertIn('href="./index.html"', txt)
            self.assertIn('href="./inspector.html"', txt)
            self.assertIn('href="./benchmarks.html"', txt)

            # ZERO external CDN links
            self.assertNotIn("https://cdn", low)
            self.assertNotIn("http://cdn", low)
            self.assertNotIn("unpkg.com", low)
            self.assertNotIn("jsdelivr", low)
            self.assertNotIn("<script src=", low)
            self.assertIsNone(
                re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
                msg="External HTTP/HTTPS script or stylesheet link detected in v50 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # 6th Embodiment: Multi-Robot Swarm Deconfliction CBF
            self.assertIn('id="section-swarm-cbf"', txt)
            self.assertIn("Multi-Robot Swarm Deconfliction CBF", txt)
            self.assertIn("0/5,000", txt)
            self.assertIn("752/752", txt)
            self.assertIn("dead-neighbor inflation", low)
            self.assertIn('data-filter="swarm"', txt)

            # 7th Embodiment: Subsea / Maritime AUV 3D Shield
            self.assertIn('id="section-subsea-auv-3d"', txt)
            self.assertIn("Subsea / Maritime AUV 3D Shield", txt)
            self.assertIn("depth", low)
            self.assertIn("seabed", low)
            self.assertIn("tether", low)
            self.assertIn("current rejection", low)
            self.assertIn('data-filter="auv"', txt)

            # Enterprise Assurance v45/v50 Scorecards panel + track sections
            self.assertIn('id="enterpriseAssurancePanel"', txt)

            # Standards Certification Dossier
            self.assertIn('id="section-cert-dossier"', txt)
            self.assertIn('id="scorecardCertDossier"', txt)
            self.assertIn("ISO 26262", txt)
            self.assertIn("ISO 10218", txt)
            self.assertIn("DO-178C", txt)
            self.assertIn("EU AI Act", txt)
            self.assertIn("14", txt)
            self.assertIn("16", txt)
            self.assertIn("SHA-256", txt)
            self.assertIn("tamper rejection", low)
            self.assertIn('data-filter="cert"', txt)

            # Zero-Trust Fleet KMS
            self.assertIn('id="section-zero-trust-kms"', txt)
            self.assertIn('id="scorecardZeroTrustKms"', txt)
            self.assertIn("Zero-Trust Fleet KMS", txt)
            self.assertIn("Ed25519", txt)
            self.assertIn("CRL", txt)
            self.assertIn("key rotation", low)
            self.assertIn("0 fail-open", low)
            self.assertIn('data-filter="kms"', txt)

            # VLA Foundation-Model Action-Chunk Firewall
            self.assertIn('id="section-vla-firewall"', txt)
            self.assertIn('id="scorecardVlaFirewall"', txt)
            self.assertIn("VLA Foundation-Model Action-Chunk Firewall", txt)
            self.assertIn("prompt injection", low)
            self.assertIn("pose", low)
            self.assertIn("jerk", low)
            self.assertIn("confidence collapse", low)
            self.assertIn('data-filter="vla"', txt)

            # Adversarial Sim-to-Real Stress Margin
            self.assertIn('id="section-sim-to-real-stress"', txt)
            self.assertIn('id="scorecardSimToRealStress"', txt)
            self.assertIn("Adversarial Sim-to-Real Stress Margin", txt)
            self.assertIn("domain-randomization", low)
            self.assertIn("0 unshielded escapes", low)
            self.assertIn('data-filter="sim2real"', txt)

            # Inline v50 metadata JSON block
            match_v50 = re.search(
                r'<script type="application/json" id="gpaiPortalMetadataV50">(.*?)</script>',
                txt,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(match_v50, "Missing inline #gpaiPortalMetadataV50 JSON block")
            assert match_v50 is not None
            meta_v50 = json.loads(match_v50.group(1))
            self.assertEqual(meta_v50["schema"], "gpai.benchmark_portal.v50")
            self.assertEqual(meta_v50["version"], "50.0.0")
            self.assertEqual(meta_v50["embodiment_count"], 7)
            self.assertIs(meta_v50["physical_execution_authorized"], False)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v50.0.0", txt)
        self.assertIn("Multi-Robot Swarm Deconfliction CBF", txt)
        self.assertIn("Subsea / Maritime AUV 3D Shield", txt)
        self.assertIn("Standards Certification Dossier", txt)
        self.assertIn("Zero-Trust Fleet KMS", txt)
        self.assertIn("VLA Foundation-Model Action-Chunk Firewall", txt)
        self.assertIn("Adversarial Sim-to-Real Stress Margin", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
