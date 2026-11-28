"""Unit tests for Stream 49: Deterministic CycloneDX 1.5 SBOM & Supply-Chain Gate."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from gpai.release.streams.supply_chain_sbom import (
    CYCLONEDX_BOM_FORMAT,
    CYCLONEDX_SPEC_VERSION,
    audit_supply_chain,
    generate_cyclonedx_sbom,
    parse_dependency_spec,
    serialize_sbom,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

MIT_LICENSE_TEXT = (
    "MIT License\n\n"
    "Copyright (c) 2026 Example\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.\n'
)


def _create_temp_repo(
    root: Path,
    *,
    pyproject_toml: str | None = None,
    license_text: str | None = MIT_LICENSE_TEXT,
    modules: dict[str, str] | None = None,
) -> Path:
    if pyproject_toml is not None:
        (root / "pyproject.toml").write_text(pyproject_toml, encoding="utf-8")
    if license_text is not None:
        (root / "LICENSE").write_text(license_text, encoding="utf-8")
    if modules is None:
        modules = {
            "src/demo/__init__.py": '"""Demo package."""\n',
            "src/demo/core.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
        }
    for rel_path, content in modules.items():
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


class TestSupplyChainSBOM(unittest.TestCase):
    def test_repo_root_produces_valid_deterministic_cyclonedx_1_5_and_is_compliant(
        self,
    ) -> None:
        sbom_a = generate_cyclonedx_sbom(REPO_ROOT)
        sbom_b = generate_cyclonedx_sbom(REPO_ROOT)

        self.assertEqual(sbom_a["bomFormat"], CYCLONEDX_BOM_FORMAT)
        self.assertEqual(sbom_a["specVersion"], CYCLONEDX_SPEC_VERSION)
        self.assertEqual(sbom_a["version"], 1)
        self.assertTrue(sbom_a["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(serialize_sbom(sbom_a), serialize_sbom(sbom_b))

        root_comp = sbom_a["metadata"]["component"]
        self.assertEqual(root_comp["name"], "governed-physical-ai-platform")
        from gpai import __version__

        self.assertEqual(root_comp["version"], __version__)
        self.assertEqual(root_comp["licenses"], [{"license": {"id": "MIT"}}])

        file_components = [c for c in sbom_a["components"] if c["type"] == "file"]
        self.assertGreater(len(file_components), 0)

        # Verify sorted order and exact SHA-256 hash of every tracked src/ module.
        names = [c["name"] for c in file_components]
        self.assertEqual(names, sorted(names))
        self.assertIn("src/gpai/__init__.py", names)
        self.assertIn(
            "src/gpai/release/streams/supply_chain_sbom/sbom.py",
            names,
        )

        for comp in file_components:
            file_path = REPO_ROOT / comp["name"]
            expected_sha = hashlib.sha256(file_path.read_bytes()).hexdigest()
            self.assertEqual(
                comp["hashes"],
                [{"alg": "SHA-256", "content": expected_sha}],
            )

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "sbom.cdx.json"
            report = audit_supply_chain(REPO_ROOT, sbom_output_path=out_file)
            self.assertTrue(report.compliant)
            self.assertEqual(report.project_name, "governed-physical-ai-platform")
            self.assertEqual(report.license_id, "MIT")
            self.assertEqual(report.unpinned_dependencies, ())
            self.assertEqual(report.findings, ())
            self.assertEqual(report.module_count, len(file_components))

            written = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written, sbom_a)

    def test_missing_license_fails_compliance_cleanly(self) -> None:
        pyproject = (
            "[project]\n"
            'name = "demo-pkg"\n'
            'version = "0.1.0"\n'
            'license = { file = "LICENSE" }\n'
            "dependencies = []\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_temp_repo(
                Path(tmp),
                pyproject_toml=pyproject,
                license_text=None,
            )
            report = audit_supply_chain(repo)
            self.assertFalse(report.compliant)
            codes = {f.code for f in report.findings}
            self.assertIn("MISSING_LICENSE", codes)
            self.assertIn("LICENSE_FILE_NOT_FOUND", codes)

    def test_unpinned_runtime_dependency_fails_compliance_with_explicit_findings(
        self,
    ) -> None:
        pyproject = (
            "[project]\n"
            'name = "demo-pkg"\n'
            'version = "0.2.0"\n'
            'license = { file = "LICENSE" }\n'
            "dependencies = [\n"
            '  "pydantic>=2.0,<3.0",\n'
            '  "requests",\n'
            '  "urllib3; python_version >= \'3.11\'",\n'
            "]\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_temp_repo(Path(tmp), pyproject_toml=pyproject)
            report = audit_supply_chain(repo)

            self.assertFalse(report.compliant)
            self.assertEqual(report.dependency_count, 3)
            self.assertEqual(
                set(report.unpinned_dependencies),
                {"requests", "urllib3; python_version >= '3.11'"},
            )
            unpinned_findings = [
                f for f in report.findings if f.code == "UNPINNED_DEPENDENCY"
            ]
            self.assertEqual(len(unpinned_findings), 2)
            self.assertEqual(
                {f.target for f in unpinned_findings},
                {"requests", "urllib3"},
            )

    def test_pinned_runtime_dependencies_and_matching_text_license_pass(self) -> None:
        pyproject = (
            "[project]\n"
            'name = "demo-pinned"\n'
            'version = "1.2.3"\n'
            'license = { text = "MIT" }\n'
            "dependencies = [\n"
            '  "packaging==24.1",\n'
            '  "numpy>=1.26,<2.0",\n'
            "]\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_temp_repo(Path(tmp), pyproject_toml=pyproject)
            report = audit_supply_chain(repo)

            self.assertTrue(report.compliant)
            self.assertEqual(report.license_id, "MIT")
            self.assertEqual(report.unpinned_dependencies, ())
            self.assertEqual(report.findings, ())

            libs = [c for c in report.sbom["components"] if c["type"] == "library"]
            self.assertEqual([c["name"] for c in libs], ["numpy", "packaging"])
            self.assertEqual(libs[1]["purl"], "pkg:pypi/packaging@24.1")

    def test_license_mismatch_fails_compliance(self) -> None:
        pyproject = (
            "[project]\n"
            'name = "demo-mismatch"\n'
            'version = "0.1.0"\n'
            'license = { text = "Apache-2.0" }\n'
            "dependencies = []\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_temp_repo(Path(tmp), pyproject_toml=pyproject)
            report = audit_supply_chain(repo)

            self.assertFalse(report.compliant)
            self.assertIn("LICENSE_MISMATCH", {f.code for f in report.findings})

    def test_missing_pyproject_handled_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_temp_repo(Path(tmp), pyproject_toml=None)
            report = audit_supply_chain(repo)
            self.assertFalse(report.compliant)
            self.assertEqual([f.code for f in report.findings], ["MISSING_PYPROJECT"])
            with self.assertRaises(FileNotFoundError):
                generate_cyclonedx_sbom(repo)

    def test_parse_dependency_spec_handles_extras_markers_and_urls(self) -> None:
        self.assertTrue(parse_dependency_spec("httpx[http2]>=0.27.0").is_pinned)
        self.assertFalse(parse_dependency_spec("httpx[http2]").is_pinned)
        self.assertFalse(
            parse_dependency_spec("requests; python_version >= '3.11'").is_pinned
        )
        self.assertFalse(
            parse_dependency_spec("pkg @ https://example.com/pkg.whl").is_pinned
        )


if __name__ == "__main__":
    unittest.main()
