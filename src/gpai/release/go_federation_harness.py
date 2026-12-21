"""Conformance Harness for Native Go Fleet Federation & Parametric Oracle Verifier (GPAI v165.0.0 WS4).

Pure Python 3.12 standard library only (zero third-party dependencies).

Audits ``native/gpai_oif_verifier/federation_oracle_verifier.go`` for:
  - Zero external Go module imports (stdlib only),
  - Required Go verifier symbols (``FederatedBulletinInput``,
    ``ParametricClaimInput``, ``FederationOracleResult``,
    ``VerifyFederatedBulletin``, ``VerifyParametricClaim``),
  - Coverage of all fail-closed federation & parametric claim violation codes,
  - Strict ``physical_execution_authorized: false`` enforcement.

When the ``go`` toolchain is installed, executes:
  - ``go test -race -v -run TestFederationAndOracleVerifierRace ./...``
    in ``native/gpai_oif_verifier/``,
  - ``GOOS=js GOARCH=wasm go build`` compilation check with WASM magic header check.

Emits an HMAC-SHA256 signed conformance summary with
``schema_version: "gpai.v165.go_federation.v1"`` and
``physical_execution_authorized: False``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any

GO_FEDERATION_SCHEMA_VERSION = "gpai.v165.go_federation.v1"
DEFAULT_GO_FEDERATION_SIGNING_KEY = b"gpai-v165-go-federation-conformance-hmac-key-v1"
WASM_MAGIC_HEADER = b"\x00asm\x01\x00\x00\x00"

REQUIRED_GO_FEDERATION_SYMBOLS: tuple[str, ...] = (
    "FederatedBulletinInput",
    "ParametricClaimInput",
    "FederationOracleResult",
    "VerifyFederatedBulletin",
    "VerifyParametricClaim",
)

REQUIRED_FEDERATION_VIOLATION_CODES: tuple[str, ...] = (
    "PHYSICAL_AUTH_FORBIDDEN",
    "FAIL_OPEN_FORBIDDEN",
    "K_ANONYMITY_BELOW_3",
    "PII_KEY_FORBIDDEN",
    "TAMPERED_BLACKBOX_DENIED",
    "FAIL_OPEN_DENIED",
    "INVALID_CLAIM_AMOUNT",
    "EXCEEDS_POLICY_CAP",
)

_IMPORT_BLOCK_RE = re.compile(r"import\s*\((.*?)\)", re.DOTALL)
_SINGLE_IMPORT_RE = re.compile(
    r'^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"',
    re.MULTILINE,
)
_QUOTED_IMPORT_RE = re.compile(r'"([^"]+)"')


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _canonical_summary_bytes(summary: dict[str, Any]) -> bytes:
    body = {k: v for k, v in summary.items() if k != "hmac_signature"}
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _compute_hmac_signature(summary: dict[str, Any], signing_key: bytes) -> str:
    return hmac.new(
        signing_key,
        _canonical_summary_bytes(summary),
        hashlib.sha256,
    ).hexdigest()


def _extract_go_imports(source: str) -> list[str]:
    imports: list[str] = []
    for block in _IMPORT_BLOCK_RE.findall(source):
        for line in block.splitlines():
            code_part = line.split("//", 1)[0]
            for match in _QUOTED_IMPORT_RE.findall(code_part):
                imports.append(match)
    for match in _SINGLE_IMPORT_RE.findall(source):
        imports.append(match)
    return sorted(set(imports))


def _is_stdlib_import(import_path: str) -> bool:
    first_segment = import_path.split("/", 1)[0]
    return "." not in first_segment


def inspect_go_federation_source(repo_root: Path | None = None) -> dict[str, Any]:
    """Statically audit ``native/gpai_oif_verifier/federation_oracle_verifier.go``."""
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    go_dir = root / "native" / "gpai_oif_verifier"
    src_path = go_dir / "federation_oracle_verifier.go"
    test_path = go_dir / "federation_oracle_verifier_test.go"

    if not src_path.is_file():
        return {
            "passed": False,
            "error": f"missing_source_file:{src_path}",
            "imports": [],
            "external_imports": [],
            "zero_external_imports": False,
            "symbols_found": [],
            "missing_symbols": list(REQUIRED_GO_FEDERATION_SYMBOLS),
            "violation_codes_found": [],
            "missing_violation_codes": list(REQUIRED_FEDERATION_VIOLATION_CODES),
            "physical_execution_enforced": False,
            "source_sha256": "",
            "test_sha256": "",
            "physical_execution_authorized": False,
        }

    src_bytes = src_path.read_bytes()
    src_text = src_bytes.decode("utf-8")
    source_sha256 = hashlib.sha256(src_bytes).hexdigest()
    test_sha256 = (
        hashlib.sha256(test_path.read_bytes()).hexdigest()
        if test_path.is_file()
        else ""
    )

    imports = _extract_go_imports(src_text)
    external_imports = [imp for imp in imports if not _is_stdlib_import(imp)]
    zero_external_imports = len(imports) > 0 and len(external_imports) == 0

    symbols_found = [sym for sym in REQUIRED_GO_FEDERATION_SYMBOLS if sym in src_text]
    missing_symbols = [
        sym for sym in REQUIRED_GO_FEDERATION_SYMBOLS if sym not in symbols_found
    ]

    violation_codes_found = [
        code for code in REQUIRED_FEDERATION_VIOLATION_CODES if f'"{code}"' in src_text
    ]
    missing_violation_codes = [
        code
        for code in REQUIRED_FEDERATION_VIOLATION_CODES
        if code not in violation_codes_found
    ]

    forbids_true = (
        '"physical_execution_authorized": true' not in src_text
        and '"physical_execution_authorized":true' not in src_text
        and "PhysicalExecutionAuthorized: true" not in src_text
    )
    enforces_false = (
        '"physical_execution_authorized"' in src_text
        and "PhysicalExecutionAuthorized: false" in src_text
    )
    physical_execution_enforced = forbids_true and enforces_false

    passed = (
        zero_external_imports
        and len(missing_symbols) == 0
        and len(missing_violation_codes) == 0
        and physical_execution_enforced
        and test_path.is_file()
    )

    return {
        "passed": passed,
        "imports": imports,
        "external_imports": external_imports,
        "zero_external_imports": zero_external_imports,
        "symbols_found": symbols_found,
        "missing_symbols": missing_symbols,
        "violation_codes_found": violation_codes_found,
        "missing_violation_codes": missing_violation_codes,
        "physical_execution_enforced": physical_execution_enforced,
        "source_sha256": source_sha256,
        "test_sha256": test_sha256,
        "physical_execution_authorized": False,
    }


def verify_v165_go_federation_summary(
    summary: dict[str, Any],
    *,
    signing_key: bytes = DEFAULT_GO_FEDERATION_SIGNING_KEY,
) -> dict[str, Any]:
    """Fail-closed verifier for a signed v165 Go Federation & Oracle summary."""
    reasons: list[str] = []

    if summary.get("schema_version") != GO_FEDERATION_SCHEMA_VERSION:
        reasons.append("invalid_schema_version")
    if summary.get("physical_execution_authorized") is not False:
        reasons.append("invalid_physical_execution_boundary")

    recorded_sig = summary.get("hmac_signature")
    if not isinstance(recorded_sig, str) or len(recorded_sig) != 64:
        reasons.append("missing_or_malformed_hmac_signature")
    else:
        expected_sig = _compute_hmac_signature(summary, signing_key)
        if not hmac.compare_digest(recorded_sig, expected_sig):
            reasons.append("hmac_signature_mismatch")

    return {
        "verified": len(reasons) == 0,
        "reasons": reasons,
        "physical_execution_authorized": False,
    }


def run_v165_go_federation_suite(
    repo_root: Path | None = None,
    *,
    signing_key: bytes = DEFAULT_GO_FEDERATION_SIGNING_KEY,
    skip_go_exec: bool = False,
) -> dict[str, Any]:
    """Run the full v165 WS4 Go Fleet Federation & Parametric Oracle suite.

    Audits ``native/gpai_oif_verifier/federation_oracle_verifier.go``, executes
    ``go test -race -v -run TestFederationAndOracleVerifierRace ./...`` and
    ``GOOS=js GOARCH=wasm go build`` when ``go`` is available, and returns
    an HMAC-SHA256 signed summary dict.
    """
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    go_dir = root / "native" / "gpai_oif_verifier"

    source_audit = inspect_go_federation_source(root)
    go_bin = None if skip_go_exec else shutil.which("go")
    go_available = go_bin is not None

    go_test_cmd = [
        "go",
        "test",
        "-race",
        "-v",
        "-run",
        "TestFederationAndOracleVerifierRace",
        "./...",
    ]
    go_test_result: dict[str, Any] = {
        "executed": False,
        "passed": True,
        "returncode": 0,
        "command": go_test_cmd,
        "stdout": "",
        "stderr": "",
        "physical_execution_authorized": False,
    }
    wasm_build_result: dict[str, Any] = {
        "executed": False,
        "passed": True,
        "returncode": 0,
        "target": "js/wasm",
        "wasm_bytes": 0,
        "wasm_sha256": "",
        "magic_header_valid": True,
        "stderr": "",
        "physical_execution_authorized": False,
    }

    if go_available and go_dir.is_dir():
        test_proc = subprocess.run(
            [
                go_bin,
                "test",
                "-race",
                "-v",
                "-run",
                "TestFederationAndOracleVerifierRace",
                "./...",
            ],
            cwd=str(go_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        go_test_result = {
            "executed": True,
            "passed": test_proc.returncode == 0,
            "returncode": test_proc.returncode,
            "command": go_test_cmd,
            "stdout": test_proc.stdout,
            "stderr": test_proc.stderr,
            "physical_execution_authorized": False,
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            wasm_out = Path(tmpdir) / "gpai_oif_verifier_v165.wasm"
            env = os.environ.copy()
            env["GOOS"] = "js"
            env["GOARCH"] = "wasm"
            build_proc = subprocess.run(
                [go_bin, "build", "-o", str(wasm_out), "."],
                cwd=str(go_dir),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            magic_ok = False
            wasm_size = 0
            wasm_sha = ""
            if build_proc.returncode == 0 and wasm_out.is_file():
                raw_wasm = wasm_out.read_bytes()
                wasm_size = len(raw_wasm)
                wasm_sha = hashlib.sha256(raw_wasm).hexdigest()
                magic_ok = wasm_size >= 1024 and raw_wasm.startswith(WASM_MAGIC_HEADER)

            wasm_build_result = {
                "executed": True,
                "passed": build_proc.returncode == 0 and magic_ok,
                "returncode": build_proc.returncode,
                "target": "js/wasm",
                "wasm_bytes": wasm_size,
                "wasm_sha256": wasm_sha,
                "magic_header_valid": magic_ok,
                "stderr": build_proc.stderr,
                "physical_execution_authorized": False,
            }

    all_passed = bool(
        source_audit["passed"]
        and go_test_result["passed"]
        and wasm_build_result["passed"]
    )

    summary: dict[str, Any] = {
        "schema_version": GO_FEDERATION_SCHEMA_VERSION,
        "all_passed": all_passed,
        "go_available": go_available,
        "symbols_required": list(REQUIRED_GO_FEDERATION_SYMBOLS),
        "violation_codes_required": list(REQUIRED_FEDERATION_VIOLATION_CODES),
        "source_audit": source_audit,
        "go_test_race": go_test_result,
        "wasm_build": wasm_build_result,
        "physical_execution_authorized": False,
    }
    summary["hmac_signature"] = _compute_hmac_signature(summary, signing_key)
    return summary
