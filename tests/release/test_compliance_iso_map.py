"""Unit tests for Stream 54: ISO 10218 / IEC 61508 / NIST AI RMF Compliance Map."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from gpai.release.streams.compliance_iso_map import (
    STANDARD_IEC_61508,
    STANDARD_ISO_10218,
    STANDARD_NIST_AI_RMF,
    ComplianceControl,
    build_iso_nist_map,
    serialize_compliance_report,
    validate_compliance_map,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestComplianceIsoMap(unittest.TestCase):
    def test_validate_compliance_map_achieves_100_percent_valid_links_across_standards(
        self,
    ) -> None:
        report = validate_compliance_map(REPO_ROOT)

        self.assertTrue(report.compliant)
        self.assertEqual(report.broken_links, ())
        self.assertEqual(report.valid_links, report.total_links)
        self.assertGreater(report.total_links, 0)
        self.assertEqual(report.coverage_ratio, 1.0)

        # All three standards must be represented with non-zero controls.
        for standard in (
            STANDARD_ISO_10218,
            STANDARD_IEC_61508,
            STANDARD_NIST_AI_RMF,
        ):
            self.assertIn(standard, report.standards_covered)
            self.assertGreaterEqual(report.controls_by_standard.get(standard, 0), 1)

        # Verify NIST AI RMF covers all four functions: Govern, Map, Measure, Manage.
        nist_domains = {
            c.domain for c in report.controls if c.standard == STANDARD_NIST_AI_RMF
        }
        self.assertEqual(nist_domains, {"govern", "map", "measure", "manage"})

        # Verify IEC 61508 explicitly states the software-harness vs. certified safety PLC boundary.
        iec_controls = [
            c for c in report.controls if c.standard == STANDARD_IEC_61508
        ]
        self.assertTrue(
            any(
                "safety plc" in c.claim_boundary.lower()
                and "not" in c.claim_boundary.lower()
                for c in iec_controls
            )
        )

        # Every control must have unique IDs and non-empty code/test paths.
        control_ids = [c.control_id for c in report.controls]
        self.assertEqual(len(control_ids), len(set(control_ids)))
        for control in report.controls:
            self.assertTrue(control.code_paths)
            self.assertTrue(control.test_paths)

    def test_missing_or_broken_paths_fail_validation_cleanly(self) -> None:
        broken_control = ComplianceControl(
            control_id="ISO-10218-BROKEN-1",
            standard=STANDARD_ISO_10218,
            clause="ISO 10218-1 §5.4",
            domain="safety_boundaries",
            title="Synthetic Broken Link Control",
            requirement="Test missing and invalid link handling.",
            claim_boundary="Test-only synthetic control.",
            code_paths=(
                "src/gpai/control/safety_filter.py",
                "src/gpai/does_not_exist.py",
                "../outside_repo.py",
            ),
            test_paths=(
                "tests/test_missing_file.py",
                "/etc/passwd",
            ),
        )

        report = validate_compliance_map(REPO_ROOT, controls=[broken_control])

        self.assertFalse(report.compliant)
        self.assertEqual(report.total_controls, 1)
        self.assertEqual(report.total_links, 5)
        self.assertEqual(report.valid_links, 1)
        self.assertAlmostEqual(report.coverage_ratio, 0.2)
        self.assertEqual(len(report.broken_links), 4)

        reasons_by_path = {b.path: b.reason for b in report.broken_links}
        self.assertEqual(reasons_by_path["src/gpai/does_not_exist.py"], "missing_file")
        self.assertEqual(
            reasons_by_path["../outside_repo.py"], "path_escapes_repo_root"
        )
        self.assertEqual(reasons_by_path["tests/test_missing_file.py"], "missing_file")
        self.assertEqual(
            reasons_by_path["/etc/passwd"], "absolute_path_not_allowed"
        )

    def test_empty_path_lists_fail_validation_cleanly(self) -> None:
        empty_control = ComplianceControl(
            control_id="IEC-61508-EMPTY-1",
            standard=STANDARD_IEC_61508,
            clause="IEC 61508-3 §7.4",
            domain="claim_boundary",
            title="Empty Path List Control",
            requirement="Controls without code or test links must fail.",
            claim_boundary="Test-only synthetic control.",
            code_paths=(),
            test_paths=(),
        )

        report = validate_compliance_map(REPO_ROOT, controls=[empty_control])
        self.assertFalse(report.compliant)
        self.assertEqual(report.total_links, 0)
        self.assertEqual(report.coverage_ratio, 0.0)
        self.assertEqual(
            {(b.link_type, b.reason) for b in report.broken_links},
            {("code", "empty_path_list"), ("test", "empty_path_list")},
        )

    def test_json_serialization_is_deterministic_and_writes_output_file(self) -> None:
        controls = build_iso_nist_map()
        report_a = validate_compliance_map(REPO_ROOT, controls=controls)
        report_b = validate_compliance_map(REPO_ROOT, controls=controls)

        json_a = report_a.to_json()
        json_b = serialize_compliance_report(report_b)

        self.assertEqual(json_a, json_b)
        parsed = json.loads(json_a)
        self.assertTrue(parsed["compliant"])
        self.assertEqual(parsed["coverage_ratio"], 1.0)
        self.assertEqual(parsed["total_controls"], len(controls))
        self.assertEqual(parsed["broken_links"], [])

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "compliance_audit.json"
            validate_compliance_map(REPO_ROOT, output_path=out_file)
            written = out_file.read_text(encoding="utf-8")
            self.assertEqual(written, json_a)


if __name__ == "__main__":
    unittest.main()
