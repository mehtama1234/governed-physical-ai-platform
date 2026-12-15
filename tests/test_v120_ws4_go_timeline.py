"""Tests for GPAI v120.0.0 WS4: Native Go Zero-Dep OIF-v2 Timeline & Hash-Chain Gap Reconstructor."""

from __future__ import annotations

import ast
import copy
from pathlib import Path
import sys

from gpai.release.go_timeline_harness import (
    GO_TIMELINE_SCHEMA_VERSION,
    REQUIRED_GO_TIMELINE_SYMBOLS,
    inspect_go_timeline_source,
    run_v120_go_timeline_suite,
    verify_v120_go_timeline_summary,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_v120_go_timeline_source_audit_passes() -> None:
    audit = inspect_go_timeline_source(REPO_ROOT)
    assert audit["passed"] is True
    assert audit["zero_external_imports"] is True
    assert audit["external_imports"] == []
    assert set(audit["imports"]) == {
        "crypto/sha256",
        "encoding/hex",
        "fmt",
        "sort",
        "strings",
    }
    assert audit["missing_symbols"] == []
    assert set(audit["symbols_found"]) == set(REQUIRED_GO_TIMELINE_SYMBOLS)
    assert audit["physical_execution_enforced"] is True
    assert len(audit["source_sha256"]) == 64
    assert len(audit["test_sha256"]) == 64
    assert audit["physical_execution_authorized"] is False


def test_v120_go_timeline_source_audit_rejects_external_import(tmp_path: Path) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "timeline_reconstructor.go").write_text(
        'package main\n'
        'import (\n'
        '\t"crypto/sha256"\n'
        '\t"github.com/example/forbidden"\n'
        ')\n'
        '// "physical_execution_authorized"\n'
        '// PhysicalExecutionAuthorized: false frame.PhysicalExecutionAuthorized\n'
        '// TimelineFrame ComputeTimelineFrameHash TimelineAuditResult ReconstructAndAuditTimeline\n',
        encoding="utf-8",
    )
    (go_dir / "timeline_reconstructor_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = inspect_go_timeline_source(tmp_path)
    assert audit["passed"] is False
    assert audit["zero_external_imports"] is False
    assert audit["external_imports"] == ["github.com/example/forbidden"]
    assert audit["physical_execution_authorized"] is False


def test_v120_go_timeline_source_audit_rejects_missing_symbols(tmp_path: Path) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "timeline_reconstructor.go").write_text(
        'package main\n'
        'import "crypto/sha256"\n'
        '// "physical_execution_authorized"\n'
        '// PhysicalExecutionAuthorized: false frame.PhysicalExecutionAuthorized\n'
        '// TimelineFrame\n',
        encoding="utf-8",
    )
    (go_dir / "timeline_reconstructor_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = inspect_go_timeline_source(tmp_path)
    assert audit["passed"] is False
    assert "ReconstructAndAuditTimeline" in audit["missing_symbols"]
    assert "ComputeTimelineFrameHash" in audit["missing_symbols"]
    assert audit["physical_execution_authorized"] is False


def test_v120_go_timeline_source_audit_rejects_unauthorized_physical_execution(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "timeline_reconstructor.go").write_text(
        'package main\n'
        'import "crypto/sha256"\n'
        '// "physical_execution_authorized"\n'
        '// PhysicalExecutionAuthorized: true PhysicalExecutionAuthorized: false frame.PhysicalExecutionAuthorized\n'
        '// TimelineFrame ComputeTimelineFrameHash TimelineAuditResult ReconstructAndAuditTimeline\n',
        encoding="utf-8",
    )
    (go_dir / "timeline_reconstructor_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = inspect_go_timeline_source(tmp_path)
    assert audit["passed"] is False
    assert audit["physical_execution_enforced"] is False
    assert audit["physical_execution_authorized"] is False


def test_v120_go_timeline_full_suite_execution_and_signature() -> None:
    summary = run_v120_go_timeline_suite(REPO_ROOT)
    assert summary["schema_version"] == GO_TIMELINE_SCHEMA_VERSION
    assert summary["all_passed"] is True
    assert summary["physical_execution_authorized"] is False
    assert summary["source_audit"]["passed"] is True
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

    verdict = verify_v120_go_timeline_summary(summary)
    assert verdict["verified"] is True
    assert verdict["reasons"] == []
    assert verdict["physical_execution_authorized"] is False


def test_v120_go_timeline_summary_tamper_and_boundary_detection() -> None:
    summary = run_v120_go_timeline_suite(REPO_ROOT, skip_go_exec=True)
    assert verify_v120_go_timeline_summary(summary)["verified"] is True

    tampered_pass = copy.deepcopy(summary)
    tampered_pass["all_passed"] = False
    verdict_pass = verify_v120_go_timeline_summary(tampered_pass)
    assert verdict_pass["verified"] is False
    assert "hmac_signature_mismatch" in verdict_pass["reasons"]
    assert verdict_pass["physical_execution_authorized"] is False

    tampered_auth = copy.deepcopy(summary)
    tampered_auth["physical_execution_authorized"] = True
    verdict_auth = verify_v120_go_timeline_summary(tampered_auth)
    assert verdict_auth["verified"] is False
    assert "invalid_physical_execution_boundary" in verdict_auth["reasons"]
    assert verdict_auth["physical_execution_authorized"] is False

    tampered_schema = copy.deepcopy(summary)
    tampered_schema["schema_version"] = "gpai.v119.go_timeline.v1"
    verdict_schema = verify_v120_go_timeline_summary(tampered_schema)
    assert verdict_schema["verified"] is False
    assert "invalid_schema_version" in verdict_schema["reasons"]
    assert verdict_schema["physical_execution_authorized"] is False

    verdict_wrong_key = verify_v120_go_timeline_summary(
        summary, signing_key=b"wrong-key"
    )
    assert verdict_wrong_key["verified"] is False
    assert "hmac_signature_mismatch" in verdict_wrong_key["reasons"]
    assert verdict_wrong_key["physical_execution_authorized"] is False


def test_v120_go_timeline_skip_go_exec_and_stdlib_only_harness() -> None:
    summary = run_v120_go_timeline_suite(REPO_ROOT, skip_go_exec=True)
    assert summary["schema_version"] == GO_TIMELINE_SCHEMA_VERSION
    assert summary["all_passed"] is True
    assert summary["go_available"] is False
    assert summary["go_test_race"]["executed"] is False
    assert summary["wasm_build"]["executed"] is False
    assert summary["physical_execution_authorized"] is False
    assert verify_v120_go_timeline_summary(summary)["verified"] is True

    harness_path = REPO_ROOT / "src" / "gpai" / "release" / "go_timeline_harness.py"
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
