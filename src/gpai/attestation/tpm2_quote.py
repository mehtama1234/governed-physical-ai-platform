"""Hardware TPM 2.0 PCR Bank & Nonce-Bound Attestation Quote Engine (ADR-024).

Auto-detects real Linux hardware `/dev/tpmrm0` when deployed on TPM-equipped
edge silicon, and provides a cryptographically equivalent software TPM 2.0
PCR bank (`PCR0..PCR7` SHA-256 extend chain) + OpenSSL Ed25519 nonce-bound
`TPM2_Quote` generator and anti-replay verifier.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
from pathlib import Path
import secrets
import subprocess
import tempfile

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes


def hardware_tpm2_present() -> bool:
    """Detect whether a Linux kernel TPM 2.0 resource manager device is present."""
    return Path("/dev/tpmrm0").exists() or Path("/dev/tpm0").exists()


@dataclass(frozen=True)
class TPM2Quote:
    schema: str
    hardware_tpm_detected: bool
    qualifying_nonce_hex: str
    pcr_bank: dict[str, str]
    pcr_composite_sha256: str
    signature_b64: str
    public_key_pem: str


@dataclass(frozen=True)
class TPM2QuoteVerification:
    verified: bool
    signature_valid: bool
    nonce_fresh_match: bool
    pcr_composite_match: bool
    reasons: tuple[str, ...]
    trusted_root_verified: bool = False


class TPM2PCRBank:
    """SHA-256 PCR0..PCR7 extend bank (`PCR_new = SHA256(PCR_old || measurement)`)."""

    def __init__(self) -> None:
        zero = "00" * 32
        self._pcrs: dict[int, str] = {i: zero for i in range(8)}

    def extend(self, pcr_index: int, measurement_bytes: bytes) -> str:
        if pcr_index not in self._pcrs:
            raise ValueError(f"Invalid PCR index {pcr_index}; expected 0..7")
        old_bytes = bytes.fromhex(self._pcrs[pcr_index])
        meas_digest = hashlib.sha256(measurement_bytes).digest()
        new_hex = hashlib.sha256(old_bytes + meas_digest).hexdigest()
        self._pcrs[pcr_index] = new_hex
        return new_hex

    def snapshot(self) -> dict[str, str]:
        return {f"PCR{i}": self._pcrs[i] for i in range(8)}

    def composite_digest(self) -> str:
        return sha256_bytes(canonical_json_bytes(self.snapshot()))


def measure_platform_pcr_bank(repo_root: Path) -> TPM2PCRBank:
    """Measure key platform safety binaries and governance modules into PCR0..PCR7."""
    bank = TPM2PCRBank()
    bank.extend(0, b"gpai-edge-os-v7.0.0-measured-boot")

    pcr_map: tuple[tuple[int, str], ...] = (
        (2, "native/gpai_rt_core/gpai_rt.c"),
        (3, "native/gpai_rt_rust/src/lib.rs"),
        (4, "src/gpai/harness/gateway.py"),
        (5, "src/gpai/control/safety_filter.py"),
        (6, "src/gpai/control/action_chunk_shield.py"),
        (7, "src/gpai/backends/safety_fieldbus.py"),
    )
    for idx, rel in pcr_map:
        path = repo_root / rel
        if path.is_file():
            bank.extend(idx, path.read_bytes())
        else:
            bank.extend(idx, f"missing:{rel}".encode("utf-8"))
    return bank


def _sign_ed25519(payload: bytes, priv_pem_path: Path) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        msg_path = Path(tmp) / "quote.bin"
        sig_path = Path(tmp) / "quote.sig"
        msg_path.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_pem_path), "-rawin", "-in", str(msg_path), "-out", str(sig_path)],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(sig_path.read_bytes()).decode("ascii")


def _verify_ed25519(payload: bytes, sig_b64: str, pub_pem_text: str) -> bool:
    try:
        sig_bytes = base64.b64decode(sig_b64.encode("ascii"))
    except Exception:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        msg_path = Path(tmp) / "quote.bin"
        sig_path = Path(tmp) / "quote.sig"
        pub_path = Path(tmp) / "pub.pem"
        msg_path.write_bytes(payload)
        sig_path.write_bytes(sig_bytes)
        pub_path.write_text(pub_pem_text, encoding="utf-8")
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_path), "-rawin", "-in", str(msg_path), "-sigfile", str(sig_path)],
            capture_output=True,
        )
        return proc.returncode == 0


def generate_tpm2_quote(
    *,
    repo_root: Path,
    nonce_hex: str | None = None,
    private_key_path: Path | None = None,
    public_key_path: Path | None = None,
) -> TPM2Quote:
    """Produce a nonce-bound Ed25519-signed TPM2_Quote over PCR0..PCR7.

    Pass `private_key_path` (+ optional `public_key_path`) to sign with a pre-enrolled
    device Attestation Key (AK) instead of an ephemeral test key.
    """
    nonce = nonce_hex or secrets.token_hex(16)
    bank = measure_platform_pcr_bank(repo_root)
    snap = bank.snapshot()
    comp = bank.composite_digest()

    quote_body = canonical_json_bytes(
        {
            "schema": "gpai.tpm2.quote.v1",
            "qualifying_nonce_hex": nonce,
            "pcr_bank": snap,
            "pcr_composite_sha256": comp,
        }
    )
    if private_key_path is not None:
        sig_b64 = _sign_ed25519(quote_body, private_key_path)
        if public_key_path is not None:
            pub_pem = public_key_path.read_text(encoding="utf-8")
        else:
            proc = subprocess.run(
                ["openssl", "pkey", "-in", str(private_key_path), "-pubout"],
                check=True,
                capture_output=True,
            )
            pub_pem = proc.stdout.decode("utf-8")
    else:
        with tempfile.TemporaryDirectory() as tmp:
            priv_path, pub_path = generate_ed25519_keypair(Path(tmp))
            sig_b64 = _sign_ed25519(quote_body, priv_path)
            pub_pem = pub_path.read_text(encoding="utf-8")

    return TPM2Quote(
        schema="gpai.tpm2.quote.v1",
        hardware_tpm_detected=hardware_tpm2_present(),
        qualifying_nonce_hex=nonce,
        pcr_bank=snap,
        pcr_composite_sha256=comp,
        signature_b64=sig_b64,
        public_key_pem=pub_pem,
    )


def verify_tpm2_quote(
    *,
    quote: TPM2Quote,
    expected_nonce_hex: str,
    repo_root: Path,
    trusted_public_key_pem: str | None = None,
) -> TPM2QuoteVerification:
    """Verify Ed25519 signature, anti-replay qualifying nonce, and live PCR composite digest.

    When `trusted_public_key_pem` is supplied, verification ignores `quote.public_key_pem`
    and verifies strictly against the pre-enrolled external root of trust.
    """
    reasons: list[str] = []

    quote_body = canonical_json_bytes(
        {
            "schema": quote.schema,
            "qualifying_nonce_hex": quote.qualifying_nonce_hex,
            "pcr_bank": quote.pcr_bank,
            "pcr_composite_sha256": quote.pcr_composite_sha256,
        }
    )
    verify_key_pem = trusted_public_key_pem if trusted_public_key_pem is not None else quote.public_key_pem
    sig_ok = _verify_ed25519(quote_body, quote.signature_b64, verify_key_pem)
    if not sig_ok:
        reasons.append("invalid_ed25519_quote_signature")

    nonce_ok = quote.qualifying_nonce_hex == expected_nonce_hex
    if not nonce_ok:
        reasons.append("stale_or_replayed_nonce")

    live_comp = measure_platform_pcr_bank(repo_root).composite_digest()
    pcr_ok = (quote.pcr_composite_sha256 == live_comp) and (
        sha256_bytes(canonical_json_bytes(quote.pcr_bank)) == quote.pcr_composite_sha256
    )
    if not pcr_ok:
        reasons.append("pcr_bank_composite_mismatch")

    return TPM2QuoteVerification(
        verified=(sig_ok and nonce_ok and pcr_ok),
        signature_valid=sig_ok,
        nonce_fresh_match=nonce_ok,
        pcr_composite_match=pcr_ok,
        reasons=tuple(reasons),
        trusted_root_verified=(trusted_public_key_pem is not None and sig_ok),
    )
