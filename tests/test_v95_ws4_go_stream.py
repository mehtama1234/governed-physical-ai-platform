"""Tests for GPAI v95.0.0 WS4: Native Go Streaming NDJSON Wire-Protocol Verifier."""

from __future__ import annotations

import ast
import copy
from pathlib import Path
import sys

from gpai.release.go_stream_harness import (
    GO_STREAM_SCHEMA_VERSION,
    REQUIRED_GO_SYMBOLS,
    inspect_go_ndjson_stream_source,
    run_v95_go_stream_suite,
    verify_v95_go_stream_summary,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_v95_go_stream_source_audit_zero_external_imports_and_symbols() -> None:
    audit = inspect_go_ndjson_stream_source(REPO_ROOT)
    assert audit["passed"] is True
    assert audit["zero_external_imports"] is True
    assert audit["external_imports"] == []
    assert audit["missing_symbols"] == []
    assert set(audit["symbols_found"]) == set(REQUIRED_GO_SYMBOLS)
    assert audit["physical_execution_enforced"] is True
    assert audit["physical_execution_authorized"] is False
    assert len(audit["source_sha256"]) == 64
    assert len(audit["test_sha256"]) == 64


def test_v95_go_stream_source_audit_rejects_external_import(tmp_path: Path) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "ndjson_stream.go").write_text(
        'package main\n'
        'import (\n'
        '\t"bufio"\n'
        '\t"github.com/example/forbidden"\n'
        ')\n'
        '// NDJSONTelemetryRecord ComputeNDJSONRecordHash StreamAuditSummary VerifyNDJSONStream\n'
        '// "physical_execution_authorized" PhysicalExecutionAuthorized: false\n',
        encoding="utf-8",
    )
    (go_dir / "ndjson_stream_test.go").write_text("package main\n", encoding="utf-8")

    audit = inspect_go_ndjson_stream_source(tmp_path)
    assert audit["passed"] is False
    assert audit["zero_external_imports"] is False
    assert "github.com/example/forbidden" in audit["external_imports"]
    assert audit["physical_execution_authorized"] is False


def test_v95_go_stream_source_audit_rejects_physical_execution_true(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "ndjson_stream.go").write_text(
        'package main\n'
        'import "bufio"\n'
        '// NDJSONTelemetryRecord ComputeNDJSONRecordHash StreamAuditSummary VerifyNDJSONStream\n'
        '// "physical_execution_authorized" PhysicalExecutionAuthorized: false\n'
        '// PhysicalExecutionAuthorized: true\n',
        encoding="utf-8",
    )
    (go_dir / "ndjson_stream_test.go").write_text("package main\n", encoding="utf-8")

    audit = inspect_go_ndjson_stream_source(tmp_path)
    assert audit["passed"] is False
    assert audit["physical_execution_enforced"] is False
    assert audit["physical_execution_authorized"] is False


def test_v95_go_stream_full_suite_execution_and_signature() -> None:
    summary = run_v95_go_stream_suite(REPO_ROOT)
    assert summary["schema_version"] == GO_STREAM_SCHEMA_VERSION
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

    verdict = verify_v95_go_stream_summary(summary)
    assert verdict["verified"] is True
    assert verdict["reasons"] == []
    assert verdict["physical_execution_authorized"] is False


def test_v95_go_stream_summary_signature_tamper_detection() -> None:
    summary = run_v95_go_stream_suite(REPO_ROOT, skip_go_exec=True)
    assert verify_v95_go_stream_summary(summary)["verified"] is True

    tampered = copy.deepcopy(summary)
    tampered["all_passed"] = False
    verdict = verify_v95_go_stream_summary(tampered)
    assert verdict["verified"] is False
    assert "hmac_signature_mismatch" in verdict["reasons"]
    assert verdict["physical_execution_authorized"] is False

    tampered_auth = copy.deepcopy(summary)
    tampered_auth["physical_execution_authorized"] = True
    verdict_auth = verify_v95_go_stream_summary(tampered_auth)
    assert verdict_auth["verified"] is False
    assert "invalid_physical_execution_boundary" in verdict_auth["reasons"]
    assert verdict_auth["physical_execution_authorized"] is False


def test_v95_go_stream_skip_go_exec_mode() -> None:
    summary = run_v95_go_stream_suite(REPO_ROOT, skip_go_exec=True)
    assert summary["schema_version"] == GO_STREAM_SCHEMA_VERSION
    assert summary["all_passed"] is True
    assert summary["go_available"] is False
    assert summary["go_test_race"]["executed"] is False
    assert summary["wasm_build"]["executed"] is False
    assert summary["physical_execution_authorized"] is False
    assert verify_v95_go_stream_summary(summary)["verified"] is True


def test_v95_go_stream_harness_uses_stdlib_only() -> None:
    harness_path = REPO_ROOT / "src" / "gpai" / "release" / "go_stream_harness.py"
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
