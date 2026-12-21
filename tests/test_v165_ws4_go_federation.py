"""Tests for GPAI v165.0.0 WS4: Native Go Fleet Federation & Parametric Oracle Verifier."""

from __future__ import annotations

import ast
import copy
from pathlib import Path
import sys

from gpai.release.go_federation_harness import (
    GO_FEDERATION_SCHEMA_VERSION,
    REQUIRED_FEDERATION_VIOLATION_CODES,
    REQUIRED_GO_FEDERATION_SYMBOLS,
    inspect_go_federation_source,
    run_v165_go_federation_suite,
    verify_v165_go_federation_summary,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_v165_go_federation_source_audit_passes() -> None:
    audit = inspect_go_federation_source(REPO_ROOT)
    assert audit["passed"] is True
    assert audit["zero_external_imports"] is True
    assert audit["external_imports"] == []
    assert set(audit["imports"]) == {
        "crypto/sha256",
        "encoding/hex",
        "encoding/json",
        "math",
        "sort",
        "strconv",
        "strings",
    }
    assert audit["missing_symbols"] == []
    assert set(audit["symbols_found"]) == set(REQUIRED_GO_FEDERATION_SYMBOLS)
    assert audit["missing_violation_codes"] == []
    assert set(audit["violation_codes_found"]) == set(
        REQUIRED_FEDERATION_VIOLATION_CODES
    )
    assert audit["physical_execution_enforced"] is True
    assert len(audit["source_sha256"]) == 64
    assert len(audit["test_sha256"]) == 64
    assert audit["physical_execution_authorized"] is False


def test_v165_go_federation_source_audit_rejects_external_import(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    all_codes = " ".join(f'"{c}"' for c in REQUIRED_FEDERATION_VIOLATION_CODES)
    all_syms = " ".join(REQUIRED_GO_FEDERATION_SYMBOLS)
    (go_dir / "federation_oracle_verifier.go").write_text(
        'package main\n'
        'import (\n'
        '\t"math"\n'
        '\t"github.com/example/forbidden"\n'
        ')\n'
        '// "physical_execution_authorized"\n'
        '// PhysicalExecutionAuthorized: false\n'
        f"// {all_syms}\n"
        f"// {all_codes}\n",
        encoding="utf-8",
    )
    (go_dir / "federation_oracle_verifier_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = inspect_go_federation_source(tmp_path)
    assert audit["passed"] is False
    assert audit["zero_external_imports"] is False
    assert audit["external_imports"] == ["github.com/example/forbidden"]
    assert audit["physical_execution_authorized"] is False


def test_v165_go_federation_source_audit_rejects_missing_symbols(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    all_codes = " ".join(f'"{c}"' for c in REQUIRED_FEDERATION_VIOLATION_CODES)
    (go_dir / "federation_oracle_verifier.go").write_text(
        'package main\n'
        'import "math"\n'
        '// "physical_execution_authorized"\n'
        '// PhysicalExecutionAuthorized: false\n'
        '// FederatedBulletinInput ParametricClaimInput FederationOracleResult VerifyFederatedBulletin\n'
        f"// {all_codes}\n",
        encoding="utf-8",
    )
    (go_dir / "federation_oracle_verifier_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = inspect_go_federation_source(tmp_path)
    assert audit["passed"] is False
    assert "VerifyParametricClaim" in audit["missing_symbols"]
    assert audit["physical_execution_authorized"] is False


def test_v165_go_federation_source_audit_rejects_missing_violation_codes(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    partial_codes = " ".join(
        f'"{c}"'
        for c in REQUIRED_FEDERATION_VIOLATION_CODES
        if c != "EXCEEDS_POLICY_CAP"
    )
    all_syms = " ".join(REQUIRED_GO_FEDERATION_SYMBOLS)
    (go_dir / "federation_oracle_verifier.go").write_text(
        'package main\n'
        'import "math"\n'
        '// "physical_execution_authorized"\n'
        '// PhysicalExecutionAuthorized: false\n'
        f"// {all_syms}\n"
        f"// {partial_codes}\n",
        encoding="utf-8",
    )
    (go_dir / "federation_oracle_verifier_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = inspect_go_federation_source(tmp_path)
    assert audit["passed"] is False
    assert audit["missing_violation_codes"] == ["EXCEEDS_POLICY_CAP"]
    assert audit["physical_execution_authorized"] is False


def test_v165_go_federation_source_audit_rejects_unauthorized_physical_execution(
    tmp_path: Path,
) -> None:
    go_dir = tmp_path / "native" / "gpai_oif_verifier"
    go_dir.mkdir(parents=True)
    all_codes = " ".join(f'"{c}"' for c in REQUIRED_FEDERATION_VIOLATION_CODES)
    all_syms = " ".join(REQUIRED_GO_FEDERATION_SYMBOLS)
    (go_dir / "federation_oracle_verifier.go").write_text(
        'package main\n'
        'import "math"\n'
        '// "physical_execution_authorized"\n'
        '// PhysicalExecutionAuthorized: true PhysicalExecutionAuthorized: false\n'
        f"// {all_syms}\n"
        f"// {all_codes}\n",
        encoding="utf-8",
    )
    (go_dir / "federation_oracle_verifier_test.go").write_text(
        "package main\n", encoding="utf-8"
    )

    audit = inspect_go_federation_source(tmp_path)
    assert audit["passed"] is False
    assert audit["physical_execution_enforced"] is False
    assert audit["physical_execution_authorized"] is False


def test_v165_go_federation_full_suite_execution_and_signature() -> None:
    summary = run_v165_go_federation_suite(REPO_ROOT)
    assert summary["schema_version"] == GO_FEDERATION_SCHEMA_VERSION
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

    verdict = verify_v165_go_federation_summary(summary)
    assert verdict["verified"] is True
    assert verdict["reasons"] == []
    assert verdict["physical_execution_authorized"] is False


def test_v165_go_federation_summary_tamper_and_boundary_detection() -> None:
    summary = run_v165_go_federation_suite(REPO_ROOT, skip_go_exec=True)
    assert verify_v165_go_federation_summary(summary)["verified"] is True

    tampered_pass = copy.deepcopy(summary)
    tampered_pass["all_passed"] = False
    verdict_pass = verify_v165_go_federation_summary(tampered_pass)
    assert verdict_pass["verified"] is False
    assert "hmac_signature_mismatch" in verdict_pass["reasons"]
    assert verdict_pass["physical_execution_authorized"] is False

    tampered_auth = copy.deepcopy(summary)
    tampered_auth["physical_execution_authorized"] = True
    verdict_auth = verify_v165_go_federation_summary(tampered_auth)
    assert verdict_auth["verified"] is False
    assert "invalid_physical_execution_boundary" in verdict_auth["reasons"]
    assert verdict_auth["physical_execution_authorized"] is False

    tampered_schema = copy.deepcopy(summary)
    tampered_schema["schema_version"] = "gpai.v160.go_world_os.v1"
    verdict_schema = verify_v165_go_federation_summary(tampered_schema)
    assert verdict_schema["verified"] is False
    assert "invalid_schema_version" in verdict_schema["reasons"]
    assert verdict_schema["physical_execution_authorized"] is False

    verdict_wrong_key = verify_v165_go_federation_summary(
        summary, signing_key=b"wrong-key"
    )
    assert verdict_wrong_key["verified"] is False
    assert "hmac_signature_mismatch" in verdict_wrong_key["reasons"]
    assert verdict_wrong_key["physical_execution_authorized"] is False


def test_v165_go_federation_skip_go_exec_and_stdlib_only_harness() -> None:
    summary = run_v165_go_federation_suite(REPO_ROOT, skip_go_exec=True)
    assert summary["schema_version"] == GO_FEDERATION_SCHEMA_VERSION
    assert summary["all_passed"] is True
    assert summary["go_available"] is False
    assert summary["go_test_race"]["executed"] is False
    assert summary["wasm_build"]["executed"] is False
    assert summary["physical_execution_authorized"] is False
    assert verify_v165_go_federation_summary(summary)["verified"] is True

    harness_path = (
        REPO_ROOT / "src" / "gpai" / "release" / "go_federation_harness.py"
    )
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
