"""Tests for GPAI v90.0.0 WS4: Native Go Zero-Dep OIF-v2 HTTP Verification Daemon."""

from __future__ import annotations

import ast
import copy
from pathlib import Path
import sys

from gpai.release.go_daemon_harness import (
    GO_DAEMON_SCHEMA_VERSION,
    REQUIRED_ENDPOINTS,
    inspect_go_http_verifier_source,
    run_v90_go_daemon_suite,
    verify_v90_go_daemon_summary,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_v90_go_daemon_source_audit_zero_external_imports_and_endpoints() -> None:
    audit = inspect_go_http_verifier_source(REPO_ROOT)
    assert audit["passed"] is True
    assert audit["zero_external_imports"] is True
    assert audit["external_imports"] == []
    assert audit["missing_endpoints"] == []
    assert set(audit["endpoints_found"]) == set(REQUIRED_ENDPOINTS)
    assert audit["physical_execution_enforced"] is True
    assert audit["physical_execution_authorized"] is False
    assert len(audit["source_sha256"]) == 64
    assert len(audit["test_sha256"]) == 64


def test_v90_go_daemon_source_audit_rejects_external_import(tmp_path: Path) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "http_verifier.go").write_text(
        'package main\n'
        'import (\n'
        '\t"net/http"\n'
        '\t"github.com/example/forbidden"\n'
        ')\n'
        '// "/healthz" "/metrics" "/v1/canonical-sha256" "/v1/verify-oif-v2" "/v1/eval-rpo"\n'
        '// "physical_execution_authorized": false\n',
        encoding="utf-8",
    )
    (go_dir / "http_verifier_test.go").write_text("package main\n", encoding="utf-8")

    audit = inspect_go_http_verifier_source(tmp_path)
    assert audit["passed"] is False
    assert audit["zero_external_imports"] is False
    assert "github.com/example/forbidden" in audit["external_imports"]
    assert audit["physical_execution_authorized"] is False


def test_v90_go_daemon_source_audit_rejects_physical_execution_true(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    (go_dir / "http_verifier.go").write_text(
        'package main\n'
        'import "net/http"\n'
        '// "/healthz" "/metrics" "/v1/canonical-sha256" "/v1/verify-oif-v2" "/v1/eval-rpo"\n'
        '// "physical_execution_authorized": false\n'
        '// "physical_execution_authorized": true\n',
        encoding="utf-8",
    )
    (go_dir / "http_verifier_test.go").write_text("package main\n", encoding="utf-8")

    audit = inspect_go_http_verifier_source(tmp_path)
    assert audit["passed"] is False
    assert audit["physical_execution_enforced"] is False
    assert audit["physical_execution_authorized"] is False


def test_v90_go_daemon_full_suite_execution_and_signature() -> None:
    summary = run_v90_go_daemon_suite(REPO_ROOT)
    assert summary["schema_version"] == GO_DAEMON_SCHEMA_VERSION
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

    verdict = verify_v90_go_daemon_summary(summary)
    assert verdict["verified"] is True
    assert verdict["reasons"] == []
    assert verdict["physical_execution_authorized"] is False


def test_v90_go_daemon_summary_signature_tamper_detection() -> None:
    summary = run_v90_go_daemon_suite(REPO_ROOT, skip_go_exec=True)
    assert verify_v90_go_daemon_summary(summary)["verified"] is True

    tampered = copy.deepcopy(summary)
    tampered["all_passed"] = False
    verdict = verify_v90_go_daemon_summary(tampered)
    assert verdict["verified"] is False
    assert "hmac_signature_mismatch" in verdict["reasons"]
    assert verdict["physical_execution_authorized"] is False

    tampered_auth = copy.deepcopy(summary)
    tampered_auth["physical_execution_authorized"] = True
    verdict_auth = verify_v90_go_daemon_summary(tampered_auth)
    assert verdict_auth["verified"] is False
    assert "invalid_physical_execution_boundary" in verdict_auth["reasons"]
    assert verdict_auth["physical_execution_authorized"] is False


def test_v90_go_daemon_skip_go_exec_mode() -> None:
    summary = run_v90_go_daemon_suite(REPO_ROOT, skip_go_exec=True)
    assert summary["schema_version"] == GO_DAEMON_SCHEMA_VERSION
    assert summary["all_passed"] is True
    assert summary["go_available"] is False
    assert summary["go_test_race"]["executed"] is False
    assert summary["wasm_build"]["executed"] is False
    assert summary["physical_execution_authorized"] is False
    assert verify_v90_go_daemon_summary(summary)["verified"] is True


def test_v90_go_daemon_harness_uses_stdlib_only() -> None:
    harness_path = REPO_ROOT / "src" / "gpai" / "release" / "go_daemon_harness.py"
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
