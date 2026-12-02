"""Architectural boundary, facade integrity, and monorepo governance tests."""

from __future__ import annotations

import ast
import importlib
from pathlib import Path
import unittest

from gpai.release import audit_supply_chain, scan_directory, validate_compliance_map


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_GPAI = REPO_ROOT / "src" / "gpai"

HIGHER_DOMAINS = frozenset(
    {
        "policy",
        "control",
        "harness",
        "backends",
        "robotics",
        "sim",
        "fleet",
        "sdk",
        "formal",
        "mesh",
        "attestation",
        "redteam",
        "systems",
        "release",
        "runtime",
        "qualification",
        "benchmarks",
        "server",
        "sandbox",
        "cli",
    }
)


def _imported_gpai_subpackages(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("gpai."):
                    found.add(alias.name.split(".")[1])
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("gpai."):
            found.add(node.module.split(".")[1])
    return found


class TestArchitectureBoundaries(unittest.TestCase):
    def test_layer0_common_and_contracts_never_import_higher_domains(self) -> None:
        layer0_files = [SRC_GPAI / "contracts.py", *sorted((SRC_GPAI / "common").rglob("*.py"))]
        for path in layer0_files:
            deps = _imported_gpai_subpackages(path)
            illegal = deps & HIGHER_DOMAINS
            self.assertEqual(
                illegal,
                set(),
                f"Layer 0 module {path.relative_to(REPO_ROOT)} illegally imports higher domains: {illegal}",
            )

    def test_all_domain_facades_import_cleanly_and_resolve_all_exports(self) -> None:
        facades = (
            "gpai.common",
            "gpai.policy",
            "gpai.control",
            "gpai.harness",
            "gpai.backends",
            "gpai.robotics",
            "gpai.sim",
            "gpai.fleet",
            "gpai.sdk",
            "gpai.formal",
            "gpai.mesh",
            "gpai.attestation",
            "gpai.redteam",
            "gpai.systems",
            "gpai.release",
            "gpai.runtime",
        )
        for mod_name in facades:
            mod = importlib.import_module(mod_name)
            exports = getattr(mod, "__all__", None)
            self.assertIsNotNone(exports, f"{mod_name} missing __all__")
            self.assertGreater(len(exports), 0, f"{mod_name} has empty __all__")
            for sym in exports:
                self.assertTrue(hasattr(mod, sym), f"{mod_name}.__all__ symbol {sym!r} not found")

    def test_production_directories_have_zero_pii_or_secret_leaks(self) -> None:
        for sub in ("src", "docs", "site", "artifacts", "factory"):
            report = scan_directory(REPO_ROOT / sub)
            self.assertTrue(report.passed, f"PII/secret leak in {sub}: {report.findings}")

    def test_supply_chain_sbom_and_compliance_map_pass(self) -> None:
        sbom = audit_supply_chain(REPO_ROOT)
        self.assertTrue(sbom.compliant, f"SBOM compliance failed: {sbom.findings}")
        iso = validate_compliance_map(REPO_ROOT)
        self.assertEqual(len(iso.broken_links), 0, f"Broken ISO/IEC/NIST links: {iso.broken_links}")
