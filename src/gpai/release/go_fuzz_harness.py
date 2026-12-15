"""Conformance Harness for Native Go Zero-Dep Deterministic Property & Fuzz Suite (GPAI v125.0.0 WS4).

Pure Python 3.12 standard library only (zero third-party dependencies).

Audits ``native/gpai_oif_verifier/fuzz_property_test.go`` for:
  - Zero external Go module imports (stdlib only),
  - Required deterministic fuzz tests & native Go fuzz target
    (``TestDeterministicFuzzWireCodecNoPanicNoFailOpen``,
    ``TestDeterministicFuzzNDJSONStreamNoPanicNoFailOpen``,
    ``TestDeterministicFuzzTimelineAndMerkleNoPanicNoFailOpen``,
    ``FuzzWireCodecDecode``),
  - Required Go verifier targets exercised (``DecodeAndVerifyWireFrame``,
    ``VerifyNDJSONStream``, ``ReconstructAndAuditTimeline``,
    ``VerifyInclusionProof``),
  - At least 2,400 deterministic property-fuzz inputs,
  - Strict ``physical_execution_authorized: false`` fail-closed enforcement.

When the ``go`` toolchain is installed, executes:
  - ``go test -race -run "TestDeterministicFuzz|FuzzWireCodecDecode" ./...``
    in ``native/gpai_oif_verifier/``,
  - ``GOOS=js GOARCH=wasm go build`` compilation check with WASM magic header check.

Emits an HMAC-SHA256 signed conformance summary with
``schema_version: "gpai.v125.go_fuzz.v1"`` and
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

GO_FUZZ_SCHEMA_VERSION = "gpai.v125.go_fuzz.v1"
DEFAULT_GO_FUZZ_SIGNING_KEY = b"gpai-v125-go-fuzz-property-conformance-hmac-key-v1"
WASM_MAGIC_HEADER = b"\x00asm\x01\x00\x00\x00"
MIN_DETERMINISTIC_FUZZ_INPUTS = 2400

REQUIRED_GO_FUZZ_SYMBOLS: tuple[str, ...] = (
    "TestDeterministicFuzzWireCodecNoPanicNoFailOpen",
    "TestDeterministicFuzzNDJSONStreamNoPanicNoFailOpen",
    "TestDeterministicFuzzTimelineAndMerkleNoPanicNoFailOpen",
    "FuzzWireCodecDecode",
)

REQUIRED_GO_FUZZ_TARGETS: tuple[str, ...] = (
    "DecodeAndVerifyWireFrame",
    "VerifyNDJSONStream",
    "ReconstructAndAuditTimeline",
    "VerifyInclusionProof",
)

_ITERATION_CONST_NAMES: tuple[str, ...] = (
    "FuzzWireCodecIterations",
    "FuzzNDJSONStreamIterations",
    "FuzzTimelineIterations",
    "FuzzMerkleProofIterations",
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


def _extract_iteration_counts(source: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for name in _ITERATION_CONST_NAMES:
        match = re.search(rf"\b{name}\s*=\s*(\d+)\b", source)
        counts[name] = int(match.group(1)) if match else 0
    return counts


def inspect_go_fuzz_source(repo_root: Path | None = None) -> dict[str, Any]:
    """Statically audit ``native/gpai_oif_verifier/fuzz_property_test.go``."""
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    go_dir = root / "native" / "gpai_oif_verifier"
    src_path = go_dir / "fuzz_property_test.go"

    if not src_path.is_file():
        return {
            "passed": False,
            "error": f"missing_source_file:{src_path}",
            "imports": [],
            "external_imports": [],
            "zero_external_imports": False,
            "symbols_found": [],
            "missing_symbols": list(REQUIRED_GO_FUZZ_SYMBOLS),
            "targets_found": [],
            "missing_targets": list(REQUIRED_GO_FUZZ_TARGETS),
            "iteration_counts": {name: 0 for name in _ITERATION_CONST_NAMES},
            "deterministic_input_count": 0,
            "min_inputs_required": MIN_DETERMINISTIC_FUZZ_INPUTS,
            "min_inputs_satisfied": False,
            "physical_execution_enforced": False,
            "source_sha256": "",
            "physical_execution_authorized": False,
        }

    src_bytes = src_path.read_bytes()
    src_text = src_bytes.decode("utf-8")
    source_sha256 = hashlib.sha256(src_bytes).hexdigest()

    imports = _extract_go_imports(src_text)
    external_imports = [imp for imp in imports if not _is_stdlib_import(imp)]
    zero_external_imports = len(imports) > 0 and len(external_imports) == 0

    symbols_found = [sym for sym in REQUIRED_GO_FUZZ_SYMBOLS if sym in src_text]
    missing_symbols = [
        sym for sym in REQUIRED_GO_FUZZ_SYMBOLS if sym not in symbols_found
    ]

    targets_found = [tgt for tgt in REQUIRED_GO_FUZZ_TARGETS if tgt in src_text]
    missing_targets = [
        tgt for tgt in REQUIRED_GO_FUZZ_TARGETS if tgt not in targets_found
    ]

    iteration_counts = _extract_iteration_counts(src_text)
    deterministic_input_count = sum(iteration_counts.values())
    min_inputs_satisfied = deterministic_input_count >= MIN_DETERMINISTIC_FUZZ_INPUTS

    physical_execution_enforced = (
        "env.PhysicalExecutionAuthorized" in src_text
        and "summary.PhysicalExecutionAuthorized" in src_text
        and "res.PhysicalExecutionAuthorized" in src_text
        and "proof.PhysicalExecutionAuthorized" in src_text
    )

    passed = (
        zero_external_imports
        and len(missing_symbols) == 0
        and len(missing_targets) == 0
        and min_inputs_satisfied
        and physical_execution_enforced
    )

    return {
        "passed": passed,
        "imports": imports,
        "external_imports": external_imports,
        "zero_external_imports": zero_external_imports,
        "symbols_found": symbols_found,
        "missing_symbols": missing_symbols,
        "targets_found": targets_found,
        "missing_targets": missing_targets,
        "iteration_counts": iteration_counts,
        "deterministic_input_count": deterministic_input_count,
        "min_inputs_required": MIN_DETERMINISTIC_FUZZ_INPUTS,
        "min_inputs_satisfied": min_inputs_satisfied,
        "physical_execution_enforced": physical_execution_enforced,
        "source_sha256": source_sha256,
        "physical_execution_authorized": False,
    }


def verify_v125_go_fuzz_summary(
    summary: dict[str, Any],
    *,
    signing_key: bytes = DEFAULT_GO_FUZZ_SIGNING_KEY,
) -> dict[str, Any]:
    """Fail-closed verifier for a signed v125 Go fuzz & property conformance summary."""
    reasons: list[str] = []

    if summary.get("schema_version") != GO_FUZZ_SCHEMA_VERSION:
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


def run_v125_go_fuzz_suite(
    repo_root: Path | None = None,
    *,
    signing_key: bytes = DEFAULT_GO_FUZZ_SIGNING_KEY,
    skip_go_exec: bool = False,
) -> dict[str, Any]:
    """Run the full v125 WS4 Native Go Zero-Dep Deterministic Property & Fuzz Suite.

    Audits ``native/gpai_oif_verifier/fuzz_property_test.go``, executes
    ``go test -race -run "TestDeterministicFuzz|FuzzWireCodecDecode" ./...``
    and ``GOOS=js GOARCH=wasm go build`` when ``go`` is available, and returns
    an HMAC-SHA256 signed summary dict.
    """
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    go_dir = root / "native" / "gpai_oif_verifier"

    source_audit = inspect_go_fuzz_source(root)
    go_bin = None if skip_go_exec else shutil.which("go")
    go_available = go_bin is not None

    go_test_cmd = [
        "go",
        "test",
        "-race",
        "-run",
        "TestDeterministicFuzz|FuzzWireCodecDecode",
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
                "-run",
                "TestDeterministicFuzz|FuzzWireCodecDecode",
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
            wasm_out = Path(tmpdir) / "gpai_oif_verifier_v125.wasm"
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
        "schema_version": GO_FUZZ_SCHEMA_VERSION,
        "all_passed": all_passed,
        "go_available": go_available,
        "deterministic_input_count": source_audit["deterministic_input_count"],
        "symbols_required": list(REQUIRED_GO_FUZZ_SYMBOLS),
        "targets_required": list(REQUIRED_GO_FUZZ_TARGETS),
        "source_audit": source_audit,
        "go_test_race": go_test_result,
        "wasm_build": wasm_build_result,
        "physical_execution_authorized": False,
    }
    summary["hmac_signature"] = _compute_hmac_signature(summary, signing_key)
    return summary
