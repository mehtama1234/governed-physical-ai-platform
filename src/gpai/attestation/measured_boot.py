"""Public-Key Ed25519 Measured-Boot Attestation & Binary Tamper Gate (ADR-012).

Computes a TPM-style Platform Configuration Register (PCR) SHA-256 chain over
the compiled native safety kernels (C99 + Rust) and core governance modules,
and signs canonical quotes with asymmetric Ed25519 via system `openssl` so
external auditors can verify integrity with ONLY a public key.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes


MEASURED_PATHS = (
    "src/gpai/contracts.py",
    "src/gpai/harness/action_gateway.py",
    "src/gpai/control/filter.py",
    "native/gpai_rt_core/gpai_rt.c",
    "native/gpai_rt_rust/src/lib.rs",
    "native/gpai_rt_core/libgpai_rt.so",
    "native/gpai_rt_rust/libgpai_rt_rust.so",
)


@dataclass(frozen=True)
class PCRMeasurement:
    pcr_root_sha256: str
    measured_files: dict[str, str]
    native_c99_present: bool
    native_rust_present: bool


@dataclass(frozen=True)
class AttestationQuote:
    schema: str
    asset_id: str
    algorithm: str
    pcr_root_sha256: str
    measured_files: dict[str, str]
    nonce: str
    claim_boundary_physical_authorized: bool
    signature_b64: str


@dataclass(frozen=True)
class AttestationVerification:
    verified: bool
    signature_valid: bool
    pcr_live_match: bool
    reasons: tuple[str, ...]


def generate_ed25519_keypair(out_dir: Path) -> tuple[Path, Path]:
    """Generate an Ed25519 private/public keypair in `out_dir` using system OpenSSL."""
    out_dir.mkdir(parents=True, exist_ok=True)
    priv_path = out_dir / "node_signing.pem"
    pub_path = out_dir / "node_verify.pub.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv_path)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)],
        check=True,
        capture_output=True,
    )
    return priv_path, pub_path


def measure_platform_pcr(repo_root: Path, *, extra_paths: tuple[str, ...] = ()) -> PCRMeasurement:
    """Compute TPM-style SHA-256 PCR chain over core safety code and native binaries."""
    measurements: dict[str, str] = {}
    for rel in (*MEASURED_PATHS, *extra_paths):
        p = repo_root / rel
        if p.is_file():
            measurements[rel] = sha256_bytes(p.read_bytes())
        else:
            measurements[rel] = "MISSING"

    pcr_root = sha256_bytes(canonical_json_bytes(measurements))
    return PCRMeasurement(
        pcr_root_sha256=pcr_root,
        measured_files=measurements,
        native_c99_present=measurements.get("native/gpai_rt_core/libgpai_rt.so") != "MISSING",
        native_rust_present=measurements.get("native/gpai_rt_rust/libgpai_rt_rust.so") != "MISSING",
    )


def _quote_payload_bytes(
    *,
    asset_id: str,
    pcr_root_sha256: str,
    measured_files: dict[str, str],
    nonce: str,
) -> bytes:
    body = {
        "schema": "gpai.measured_boot_quote.v1",
        "asset_id": asset_id,
        "algorithm": "Ed25519",
        "pcr_root_sha256": pcr_root_sha256,
        "measured_files": measured_files,
        "nonce": nonce,
        "claim_boundary_physical_authorized": False,
    }
    return canonical_json_bytes(body)


def create_attestation_quote(
    *,
    repo_root: Path,
    asset_id: str,
    private_key_path: Path,
    nonce: str = "boot-nonce-001",
    output_path: Path | None = None,
) -> AttestationQuote:
    """Measure live PCRs and sign canonical AttestationQuote with Ed25519 private key."""
    pcr = measure_platform_pcr(repo_root)
    payload = _quote_payload_bytes(
        asset_id=asset_id,
        pcr_root_sha256=pcr.pcr_root_sha256,
        measured_files=pcr.measured_files,
        nonce=nonce,
    )
    with tempfile.TemporaryDirectory() as tmp:
        msg_path = Path(tmp) / "quote.bin"
        sig_path = Path(tmp) / "quote.sig"
        msg_path.write_bytes(payload)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(private_key_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ],
            check=True,
            capture_output=True,
        )
        sig_b64 = base64.b64encode(sig_path.read_bytes()).decode("ascii")

    quote = AttestationQuote(
        schema="gpai.measured_boot_quote.v1",
        asset_id=asset_id,
        algorithm="Ed25519",
        pcr_root_sha256=pcr.pcr_root_sha256,
        measured_files=pcr.measured_files,
        nonce=nonce,
        claim_boundary_physical_authorized=False,
        signature_b64=sig_b64,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(asdict(quote), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return quote


def verify_attestation_quote(
    quote: AttestationQuote,
    *,
    public_key_path: Path,
    repo_root: Path | None = None,
    expected_nonce: str | None = None,
) -> AttestationVerification:
    """Verify Ed25519 signature using ONLY enrolled public key, expected nonce, and optional live PCRs."""
    reasons: list[str] = []
    payload = _quote_payload_bytes(
        asset_id=quote.asset_id,
        pcr_root_sha256=quote.pcr_root_sha256,
        measured_files=quote.measured_files,
        nonce=quote.nonce,
    )
    sig_valid = False
    try:
        sig_bytes = base64.b64decode(quote.signature_b64, validate=True)
        with tempfile.TemporaryDirectory() as tmp:
            msg_path = Path(tmp) / "quote.bin"
            sig_path = Path(tmp) / "quote.sig"
            msg_path.write_bytes(payload)
            sig_path.write_bytes(sig_bytes)
            proc = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(public_key_path),
                    "-rawin",
                    "-in",
                    str(msg_path),
                    "-sigfile",
                    str(sig_path),
                ],
                check=False,
                capture_output=True,
            )
            sig_valid = proc.returncode == 0
    except Exception as exc:
        reasons.append(f"signature_decode_error:{exc}")

    if not sig_valid:
        reasons.append("ed25519_signature_invalid")

    nonce_ok = True
    if expected_nonce is not None and quote.nonce != expected_nonce:
        nonce_ok = False
        reasons.append("nonce_mismatch")

    pcr_match = True
    if repo_root is not None:
        live = measure_platform_pcr(repo_root)
        if live.pcr_root_sha256 != quote.pcr_root_sha256:
            pcr_match = False
            reasons.append("live_pcr_mismatch_binary_or_code_tampered")

    return AttestationVerification(
        verified=sig_valid and nonce_ok and pcr_match and (not quote.claim_boundary_physical_authorized),
        signature_valid=sig_valid,
        pcr_live_match=pcr_match,
        reasons=tuple(reasons),
    )


def run_self_attestation_check(repo_root: Path) -> dict[str, Any]:
    """Run an ephemeral Ed25519 measured-boot self-attestation check with zero stored secrets."""
    with tempfile.TemporaryDirectory() as tmp:
        priv, pub = generate_ed25519_keypair(Path(tmp))
        quote = create_attestation_quote(
            repo_root=repo_root,
            asset_id="gpai-workcell-01",
            private_key_path=priv,
            nonce="self-attest-001",
        )
        ver = verify_attestation_quote(quote, public_key_path=pub, repo_root=repo_root)
        return {
            "schema": "gpai.attestation_check.v1",
            "algorithm": quote.algorithm,
            "pcr_root_sha256": quote.pcr_root_sha256,
            "measured_file_count": len(quote.measured_files),
            "verified": ver.verified,
            "signature_valid": ver.signature_valid,
            "pcr_live_match": ver.pcr_live_match,
            "physical_execution_authorized": False,
        }
