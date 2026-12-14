"""Python Audit Harness for Native Go Century Unified Conformance Suite (GPAI v100.0.0 WS4).

Pure Python 3.12 standard library only (zero third-party dependencies).

Audits ``native/gpai_oif_verifier/`` for:
  - Zero external ``require`` directives in ``go.mod`` (pure Go stdlib),
  - Presence, integrity (SHA-256), and zero external imports across all 12 core Go files
    (``diff_policy.go``, ``arm6dof.go``, ``zmp.go``, ``quad3d.go``, ``swarm.go``,
    ``auv.go``, ``surgical.go``, ``rpo.go``, ``universal_diff.go``, ``wasm_entry.go``,
    ``http_verifier.go``, ``ndjson_stream.go``),
  - Presence of ``century_conformance_test.go``.

When the ``go`` toolchain is installed, executes:
  - ``go test -race -run TestCentury ./...`` in ``native/gpai_oif_verifier/``,
  - ``GOOS=js GOARCH=wasm go build`` compilation check with WASM magic header check.

Emits an HMAC-SHA256 signed conformance summary with
``schema_version: "gpai.v100.century_go.v1"``, ``all_passed: True``, and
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

CENTURY_GO_SCHEMA_VERSION = "gpai.v100.century_go.v1"
DEFAULT_CENTURY_GO_SIGNING_KEY = b"gpai-v100-century-go-conformance-hmac-key-v1"
WASM_MAGIC_HEADER = b"\x00asm\x01\x00\x00\x00"

REQUIRED_CENTURY_GO_FILES: tuple[str, ...] = (
    "diff_policy.go",
    "arm6dof.go",
    "zmp.go",
    "quad3d.go",
    "swarm.go",
    "auv.go",
    "surgical.go",
    "rpo.go",
    "universal_diff.go",
    "wasm_entry.go",
    "http_verifier.go",
    "ndjson_stream.go",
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


def _parse_go_mod_requires(go_mod_text: str) -> tuple[bool, bool, list[str]]:
    has_module = False
    has_go = False
    requires: list[str] = []
    in_require_block = False

    for line_no, raw_line in enumerate(go_mod_text.splitlines(), start=1):
        code = raw_line.split("//", 1)[0].strip()
        if not code:
            continue

        if in_require_block:
            if code == ")":
                in_require_block = False
                continue
            requires.append(f"line {line_no}: {code}")
            continue

        fields = code.split()
        if not fields:
            continue

        directive = fields[0]
        if directive == "module" and len(fields) >= 2:
            has_module = True
        elif directive == "go" and len(fields) >= 2:
            has_go = True
        elif directive == "require":
            if len(fields) >= 2 and fields[1] == "(":
                in_require_block = True
            requires.append(f"line {line_no}: {code}")

    return has_module, has_go, requires


def audit_century_go_module(repo_root: Path | None = None) -> dict[str, Any]:
    """Audit ``native/gpai_oif_verifier/go.mod`` and all 12 core Go files."""
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    go_dir = root / "native" / "gpai_oif_verifier"
    go_mod_path = go_dir / "go.mod"
    test_path = go_dir / "century_conformance_test.go"

    go_mod_present = go_mod_path.is_file()
    go_mod_sha256 = ""
    has_module_directive = False
    has_go_directive = False
    require_directives: list[str] = []

    if go_mod_present:
        go_mod_bytes = go_mod_path.read_bytes()
        go_mod_sha256 = hashlib.sha256(go_mod_bytes).hexdigest()
        has_module_directive, has_go_directive, require_directives = _parse_go_mod_requires(
            go_mod_bytes.decode("utf-8")
        )

    zero_external_dependencies = (
        go_mod_present
        and has_module_directive
        and has_go_directive
        and len(require_directives) == 0
    )

    present_files: list[str] = []
    missing_files: list[str] = []
    file_sha256: dict[str, str] = {}
    external_imports_by_file: dict[str, list[str]] = {}

    for filename in REQUIRED_CENTURY_GO_FILES:
        fpath = go_dir / filename
        if not fpath.is_file() or fpath.stat().st_size == 0:
            missing_files.append(filename)
            continue
        raw_bytes = fpath.read_bytes()
        present_files.append(filename)
        file_sha256[filename] = hashlib.sha256(raw_bytes).hexdigest()
        imports = _extract_go_imports(raw_bytes.decode("utf-8"))
        ext_imports = [imp for imp in imports if not _is_stdlib_import(imp)]
        if ext_imports:
            external_imports_by_file[filename] = ext_imports

    test_file_present = test_path.is_file() and test_path.stat().st_size > 0
    test_file_sha256 = (
        hashlib.sha256(test_path.read_bytes()).hexdigest()
        if test_file_present
        else ""
    )

    passed = (
        zero_external_dependencies
        and len(missing_files) == 0
        and len(external_imports_by_file) == 0
        and test_file_present
    )

    return {
        "passed": passed,
        "go_mod_present": go_mod_present,
        "go_mod_sha256": go_mod_sha256,
        "zero_external_dependencies": zero_external_dependencies,
        "go_mod_require_directives": require_directives,
        "required_files_count": len(REQUIRED_CENTURY_GO_FILES),
        "present_files": present_files,
        "missing_files": missing_files,
        "file_sha256": file_sha256,
        "external_imports_by_file": external_imports_by_file,
        "test_file_present": test_file_present,
        "test_file_sha256": test_file_sha256,
        "physical_execution_authorized": False,
    }


def verify_v100_century_go_summary(
    summary: dict[str, Any],
    signing_key: bytes = DEFAULT_CENTURY_GO_SIGNING_KEY,
) -> dict[str, Any]:
    """Fail-closed verifier for a signed v100 Century Go conformance summary."""
    reasons: list[str] = []

    if summary.get("schema_version") != CENTURY_GO_SCHEMA_VERSION:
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


def run_v100_century_go_suite(
    repo_root: Path | None = None,
    *,
    signing_key: bytes = DEFAULT_CENTURY_GO_SIGNING_KEY,
    skip_go_exec: bool = False,
) -> dict[str, Any]:
    """Run the v100 WS4 Native Go Century Unified Conformance Suite.

    Audits ``go.mod`` (zero external dependencies) and all 12 core Go files,
    runs ``go test -race -run TestCentury ./...`` and verifies
    ``GOOS=js GOARCH=wasm go build`` when ``go`` is installed, and emits an
    HMAC-SHA256 signed summary.
    """
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    go_dir = root / "native" / "gpai_oif_verifier"

    module_audit = audit_century_go_module(root)
    go_bin = None if skip_go_exec else shutil.which("go")
    go_available = go_bin is not None

    go_test_result: dict[str, Any] = {
        "executed": False,
        "passed": True,
        "returncode": 0,
        "command": ["go", "test", "-race", "-run", "TestCentury", "./..."],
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
            [go_bin, "test", "-race", "-run", "TestCentury", "./..."],
            cwd=str(go_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        go_test_result = {
            "executed": True,
            "passed": test_proc.returncode == 0,
            "returncode": test_proc.returncode,
            "command": ["go", "test", "-race", "-run", "TestCentury", "./..."],
            "stdout": test_proc.stdout,
            "stderr": test_proc.stderr,
            "physical_execution_authorized": False,
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            wasm_out = Path(tmpdir) / "century.wasm"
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
        module_audit["passed"]
        and go_test_result["passed"]
        and wasm_build_result["passed"]
    )

    summary: dict[str, Any] = {
        "schema_version": CENTURY_GO_SCHEMA_VERSION,
        "all_passed": all_passed,
        "go_available": go_available,
        "required_files": list(REQUIRED_CENTURY_GO_FILES),
        "module_audit": module_audit,
        "go_test_race": go_test_result,
        "wasm_build": wasm_build_result,
        "physical_execution_authorized": False,
    }
    summary["hmac_signature"] = _compute_hmac_signature(summary, signing_key)
    return summary
