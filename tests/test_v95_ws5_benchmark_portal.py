"""v95.0.0 Workstream 5 Tests: Sovereign Edge Mesh — TPM Enclave Attestation, Multi-Modal Sensor Firewall, Closed-Loop Calibrator & Go NDJSON Stream Verifier Portal."""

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
    get_v55_benchmark_portal_data,
    get_v60_benchmark_portal_data,
    get_v65_benchmark_portal_data,
    get_v70_benchmark_portal_data,
    get_v75_benchmark_portal_data,
    get_v80_benchmark_portal_data,
    get_v85_benchmark_portal_data,
    get_v90_benchmark_portal_data,
    get_v95_benchmark_portal_data,
    write_benchmark_portal_html,
)


class TestV95WS5BenchmarkPortal(unittest.TestCase):
    def test_v95_structured_portal_data_contract(self) -> None:
        v95 = get_v95_benchmark_portal_data()
        self.assertEqual(v95["schema"], "gpai.benchmark_portal.v95")
        self.assertEqual(v95["version"], "95.0.0")
        self.assertEqual(v95["embodiment_count"], 9)
        self.assertEqual(len(v95["embodiments"]), 9)
        self.assertEqual(v95["open_hardware_profiles"], 5)
        self.assertIs(v95["physical_execution_authorized"], False)
        self.assertIs(v95["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v95["tracks"]), 49)

        track_ids = {t["track_id"] for t in v95["tracks"]}
        for expected_tid in (
            "v95_edge_enclave",
            "v95_sensor_firewall",
            "v95_closed_loop_calibrator",
            "v95_go_stream",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Air-Gapped Edge Enclave & TPM 2.0 Remote Attestation
        enclave = v95["v95_edge_enclave"]
        self.assertEqual(enclave["cli_command"], "gpai enclave-attest")
        self.assertEqual(enclave["pcr_indices"], [0, 4, 7, 15])
        self.assertTrue(enclave["anti_downgrade_enforced"])
        self.assertTrue(enclave["nonce_replay_defense"])
        self.assertTrue(enclave["signed_oif_v2"])
        self.assertEqual(enclave["fail_open_count"], 0)
        self.assertTrue(enclave["certified"])
        self.assertIs(enclave["physical_execution_authorized"], False)

        # 2. Multi-Modal Sensor-Fusion Spoof & Byzantine Fault Firewall
        sensor = v95["v95_sensor_firewall"]
        self.assertEqual(sensor["cli_command"], "gpai sensor-firewall")
        self.assertEqual(sensor["modalities"], ["LiDAR", "Depth", "IMU", "Odom"])
        self.assertTrue(sensor["median_consensus"])
        self.assertTrue(sensor["freeze_detection"])
        self.assertTrue(sensor["signed_oif_v2"])
        self.assertEqual(sensor["fail_open_count"], 0)
        self.assertTrue(sensor["certified"])
        self.assertIs(sensor["physical_execution_authorized"], False)

        # 3. Closed-Loop Sim-to-Real Auto-Calibrator & Monotonic Tightener
        calibrator = v95["v95_closed_loop_calibrator"]
        self.assertEqual(calibrator["cli_command"], "gpai auto-calibrate")
        self.assertEqual(calibrator["sysid_method"], "coordinate-descent")
        self.assertEqual(calibrator["conformal_method"], "Split-Conformal")
        self.assertTrue(calibrator["dual_operator_loosening_lock"])
        self.assertTrue(calibrator["monotonic_tightening"])
        self.assertTrue(calibrator["signed_oif_v2"])
        self.assertEqual(calibrator["fail_open_count"], 0)
        self.assertTrue(calibrator["certified"])
        self.assertIs(calibrator["physical_execution_authorized"], False)

        # 4. Native Go O(1)-Memory Streaming NDJSON Wire Verifier
        stream = v95["v95_go_stream"]
        self.assertEqual(stream["cli_command"], "gpai go-stream")
        self.assertEqual(stream["streaming_memory_complexity"], "O(1)")
        self.assertEqual(stream["records_verified"], 1000)
        self.assertTrue(stream["hash_chain_verified"])
        self.assertTrue(stream["race_clean"])
        self.assertTrue(stream["wasm_compatible"])
        self.assertTrue(stream["zero_dep_go"])
        self.assertEqual(stream["fail_open_count"], 0)
        self.assertTrue(stream["certified"])
        self.assertIs(stream["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v90 helpers
        v90 = get_v90_benchmark_portal_data()
        self.assertEqual(v90["schema"], "gpai.benchmark_portal.v90")
        self.assertEqual(v90["version"], "90.0.0")
        self.assertEqual(len(v90["tracks"]), 45)
        self.assertIs(v90["physical_execution_authorized"], False)

        v85 = get_v85_benchmark_portal_data()
        self.assertEqual(v85["schema"], "gpai.benchmark_portal.v85")
        self.assertEqual(v85["version"], "85.0.0")
        self.assertEqual(len(v85["tracks"]), 41)
        self.assertIs(v85["physical_execution_authorized"], False)

        v80 = get_v80_benchmark_portal_data()
        self.assertEqual(v80["version"], "80.0.0")
        self.assertEqual(len(v80["tracks"]), 37)
        self.assertIs(v80["physical_execution_authorized"], False)

        v75 = get_v75_benchmark_portal_data()
        self.assertEqual(v75["version"], "75.0.0")
        self.assertEqual(len(v75["tracks"]), 33)
        self.assertIs(v75["physical_execution_authorized"], False)

        v70 = get_v70_benchmark_portal_data()
        self.assertEqual(v70["version"], "70.0.0")
        self.assertEqual(len(v70["tracks"]), 29)
        self.assertIs(v70["physical_execution_authorized"], False)

        v65 = get_v65_benchmark_portal_data()
        self.assertEqual(v65["version"], "65.0.0")
        self.assertEqual(len(v65["tracks"]), 25)
        self.assertIs(v65["physical_execution_authorized"], False)

        v60 = get_v60_benchmark_portal_data()
        self.assertEqual(v60["version"], "60.0.0")
        self.assertIs(v60["physical_execution_authorized"], False)

        v55 = get_v55_benchmark_portal_data()
        self.assertEqual(v55["version"], "55.0.0")
        self.assertIs(v55["physical_execution_authorized"], False)

        v50 = get_v50_benchmark_portal_data()
        self.assertEqual(v50["version"], "50.0.0")
        self.assertIs(v50["physical_execution_authorized"], False)

        v40 = get_v40_benchmark_portal_data()
        self.assertEqual(v40["version"], "40.0.0")
        self.assertIs(v40["physical_execution_authorized"], False)

        v35 = get_benchmark_portal_data()
        self.assertEqual(v35["version"], "35.0.0")
        self.assertIs(v35["claim_boundary"]["physical_execution_authorized"], False)

    def test_v95_html_contains_sovereign_edge_mesh_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v95.0.0", txt)
            self.assertIn(
                "Sovereign Edge Mesh: TPM Enclave Attestation, Multi-Modal Sensor Firewall, Closed-Loop Calibrator",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (49)", txt)
            self.assertIn("All Benchmarks (45)", txt)

            # Unified relative nav links
            self.assertIn('id="unifiedNavBar"', txt)
            self.assertIn('href="./index.html"', txt)
            self.assertIn('href="./inspector.html"', txt)
            self.assertIn('href="./benchmarks.html"', txt)

            # ZERO external CDN links & no local path leaks
            self.assertNotIn("https://cdn", low)
            self.assertNotIn("http://cdn", low)
            self.assertNotIn("unpkg.com", low)
            self.assertNotIn("jsdelivr", low)
            self.assertNotIn("<script src=", low)
            self.assertIsNone(
                re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
                msg="External HTTP/HTTPS script or stylesheet link detected in v95 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v95 Sovereign Edge Mesh panel & all 4 scorecards
            self.assertIn('id="v95SovereignEdgeMeshPanel"', txt)

            # 1. Edge Enclave & TPM 2.0 Remote Attestation
            self.assertIn('id="section-v95_edge_enclave"', txt)
            self.assertIn('id="scorecardV95EdgeEnclave"', txt)
            self.assertIn("gpai enclave-attest", txt)
            self.assertIn("PCR[0,4,7,15]", txt)
            self.assertIn('data-filter="v95_edge_enclave"', txt)

            # 2. Multi-Modal Sensor Firewall
            self.assertIn('id="section-v95_sensor_firewall"', txt)
            self.assertIn('id="scorecardV95SensorFirewall"', txt)
            self.assertIn("gpai sensor-firewall", txt)
            self.assertIn("LiDAR / Depth / IMU / Odom", txt)
            self.assertIn('data-filter="v95_sensor_firewall"', txt)

            # 3. Closed-Loop Sim-to-Real Auto-Calibrator
            self.assertIn('id="section-v95_closed_loop_calibrator"', txt)
            self.assertIn('id="scorecardV95ClosedLoopCalibrator"', txt)
            self.assertIn("gpai auto-calibrate", txt)
            self.assertIn("Split-Conformal", txt)
            self.assertIn('data-filter="v95_closed_loop_calibrator"', txt)

            # 4. Native Go O(1) Streaming NDJSON Verifier
            self.assertIn('id="section-v95_go_stream"', txt)
            self.assertIn('id="scorecardV95GoStream"', txt)
            self.assertIn("gpai go-stream", txt)
            self.assertIn("1,000-Record Hash-Chain", txt)
            self.assertIn("-race", txt)
            self.assertIn('data-filter="v95_go_stream"', txt)

            # Inline v95 metadata JSON block (plus ALL preserved v40..v90 blocks)
            for block_id, expected_ver, expected_count in (
                ("gpaiPortalMetadata", "40.0.0", 5),
                ("gpaiPortalMetadataV50", "50.0.0", 7),
                ("gpaiPortalMetadataV55", "55.0.0", 8),
                ("gpaiPortalMetadataV60", "60.0.0", 9),
                ("gpaiPortalMetadataV65", "65.0.0", 9),
                ("gpaiPortalMetadataV70", "70.0.0", 9),
                ("gpaiPortalMetadataV75", "75.0.0", 9),
                ("gpaiPortalMetadataV80", "80.0.0", 9),
                ("gpaiPortalMetadataV85", "85.0.0", 9),
                ("gpaiPortalMetadataV90", "90.0.0", 9),
                ("gpaiPortalMetadataV95", "95.0.0", 9),
            ):
                match = re.search(
                    rf'<script type="application/json" id="{block_id}">(.*?)</script>',
                    txt,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(match, f"Missing inline #{block_id} JSON block")
                assert match is not None
                meta = json.loads(match.group(1))
                self.assertEqual(meta["version"], expected_ver)
                self.assertEqual(meta["embodiment_count"], expected_count)
                self.assertIs(meta["physical_execution_authorized"], False)
                if block_id == "gpaiPortalMetadataV90":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v90")
                    self.assertEqual(meta["track_count"], 45)
                if block_id == "gpaiPortalMetadataV95":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v95")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 49)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v95.0.0", txt)
        self.assertIn('id="v95SovereignEdgeMeshPanel"', txt)
        self.assertIn("gpaiPortalMetadataV95", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV95EdgeEnclave",
            "scorecardV95SensorFirewall",
            "scorecardV95ClosedLoopCalibrator",
            "scorecardV95GoStream",
            "gpai enclave-attest",
            "gpai sensor-firewall",
            "gpai auto-calibrate",
            "gpai go-stream",
            "PCR[0,4,7,15]",
            "1,000-Record Hash-Chain",
        ):
            self.assertIn(token, txt, f"Missing v95 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
