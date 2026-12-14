"""Tests for GPAI v100.0.0 WS4: Native Go Century Unified Conformance Suite."""

from __future__ import annotations

import ast
import copy
from pathlib import Path
import sys

from gpai.release.century_go_harness import (
    CENTURY_GO_SCHEMA_VERSION,
    REQUIRED_CENTURY_GO_FILES,
    audit_century_go_module,
    run_v100_century_go_suite,
    verify_v100_century_go_summary,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_v100_century_go_module_audit_zero_deps_and_12_files() -> None:
    audit = audit_century_go_module(REPO_ROOT)
    assert audit["passed"] is True
    assert audit["go_mod_present"] is True
    assert audit["zero_external_dependencies"] is True
    assert audit["go_mod_require_directives"] == []
    assert len(audit["go_mod_sha256"]) == 64
    assert audit["required_files_count"] == 12
    assert set(audit["present_files"]) == set(REQUIRED_CENTURY_GO_FILES)
    assert audit["missing_files"] == []
    assert audit["external_imports_by_file"] == {}
    assert audit["test_file_present"] is True
    assert len(audit["test_file_sha256"]) == 64
    assert audit["physical_execution_authorized"] is False
    for filename in REQUIRED_CENTURY_GO_FILES:
        assert len(audit["file_sha256"][filename]) == 64


def test_v100_century_go_audit_rejects_external_require_in_go_mod(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "go.mod").write_text(
        "module gpai_oif_verifier\n\n"
        "go 1.22\n\n"
        "require github.com/example/forbidden v1.2.3\n",
        encoding="utf-8",
    )
    for filename in REQUIRED_CENTURY_GO_FILES:
        (go_dir / filename).write_text("package main\n", encoding="utf-8")
    (go_dir / "century_conformance_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = audit_century_go_module(tmp_path)
    assert audit["passed"] is False
    assert audit["zero_external_dependencies"] is False
    assert len(audit["go_mod_require_directives"]) == 1
    assert audit["physical_execution_authorized"] is False


def test_v100_century_go_audit_rejects_missing_embodiment_file(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "go.mod").write_text(
        "module gpai_oif_verifier\n\ngo 1.22\n",
        encoding="utf-8",
    )
    for filename in REQUIRED_CENTURY_GO_FILES:
        if filename == "rpo.go":
            continue
        (go_dir / filename).write_text("package main\n", encoding="utf-8")
    (go_dir / "century_conformance_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = audit_century_go_module(tmp_path)
    assert audit["passed"] is False
    assert audit["missing_files"] == ["rpo.go"]
    assert audit["physical_execution_authorized"] is False


def test_v100_century_go_full_suite_execution_and_signature() -> None:
    summary = run_v100_century_go_suite(REPO_ROOT)
    assert summary["schema_version"] == CENTURY_GO_SCHEMA_VERSION
    assert summary["all_passed"] is True
    assert summary["physical_execution_authorized"] is False
    assert summary["module_audit"]["passed"] is True
    assert len(summary["hmac_signature"]) == 64

    if summary["go_available"]:
        assert summary["go_test_race"]["executed"] is True
        assert summary["go_test_race"]["passed"] is True
        assert summary["go_test_race"]["returncode"] == 0
        assert summary["wasm_build"]["executed"] is True
        assert summary["wasm_build"]["passed"] is True
        assert summary["wasm_build"]["magic_header_valid"] is True
        assert summary["wasm_build"]["wasm_bytes"] >= 1024
        assert len(summary["wasm_build"]["wasm_sha256"]) == 64

    verdict = verify_v100_century_go_summary(summary)
    assert verdict["verified"] is True
    assert verdict["reasons"] == []
    assert verdict["physical_execution_authorized"] is False


def test_v100_century_go_summary_tamper_and_boundary_detection() -> None:
    summary = run_v100_century_go_suite(REPO_ROOT, skip_go_exec=True)
    assert verify_v100_century_go_summary(summary)["verified"] is True

    tampered_pass = copy.deepcopy(summary)
    tampered_pass["all_passed"] = False
    verdict_pass = verify_v100_century_go_summary(tampered_pass)
    assert verdict_pass["verified"] is False
    assert "hmac_signature_mismatch" in verdict_pass["reasons"]
    assert verdict_pass["physical_execution_authorized"] is False

    tampered_auth = copy.deepcopy(summary)
    tampered_auth["physical_execution_authorized"] = True
    verdict_auth = verify_v100_century_go_summary(tampered_auth)
    assert verdict_auth["verified"] is False
    assert "invalid_physical_execution_boundary" in verdict_auth["reasons"]
    assert verdict_auth["physical_execution_authorized"] is False

    tampered_schema = copy.deepcopy(summary)
    tampered_schema["schema_version"] = "gpai.v99.century_go.v1"
    verdict_schema = verify_v100_century_go_summary(tampered_schema)
    assert verdict_schema["verified"] is False
    assert "invalid_schema_version" in verdict_schema["reasons"]
    assert verdict_schema["physical_execution_authorized"] is False

    verdict_wrong_key = verify_v100_century_go_summary(summary, b"wrong-key")
    assert verdict_wrong_key["verified"] is False
    assert "hmac_signature_mismatch" in verdict_wrong_key["reasons"]
    assert verdict_wrong_key["physical_execution_authorized"] is False


def test_v100_century_go_skip_go_exec_mode() -> None:
    summary = run_v100_century_go_suite(REPO_ROOT, skip_go_exec=True)
    assert summary["schema_version"] == CENTURY_GO_SCHEMA_VERSION
    assert summary["all_passed"] is True
    assert summary["go_available"] is False
    assert summary["go_test_race"]["executed"] is False
    assert summary["wasm_build"]["executed"] is False
    assert summary["physical_execution_authorized"] is False
    assert verify_v100_century_go_summary(summary)["verified"] is True


def test_v100_century_go_harness_uses_stdlib_only() -> None:
    harness_path = REPO_ROOT / "src" / "gpai" / "release" / "century_go_harness.py"
    tree = ast.parse(harness_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    non_stdlib = sorted(m for m in imported if m not in sys.stdlib_module_names)
    assert non_stdlib == [], f"Expected stdlib-only imports, found: {non_stdlib}"
