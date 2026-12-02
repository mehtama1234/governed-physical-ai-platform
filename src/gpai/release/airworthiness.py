"""Cryptographic Live Airworthiness Certificate with Auto-Revocation (ADR-029).

Issues an Ed25519-signed Live Airworthiness Certificate bound to a site/fleet,
TPM 2.0 PCR composite digest, GSN safety case digest, and runtime SLA bounds.
If drift, binary tampering, or WCET SLA violations occur, `AirworthinessMonitor`
immediately auto-revokes the certificate (`status="REVOKED"`) and emits a
cryptographic revocation receipt requiring dual-operator recertification.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path
import subprocess
import tempfile

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes


@dataclass(frozen=True)
class AirworthinessSLA:
    max_wcet_p999_us: float = 500.0
    max_world_model_ewma: float = 0.15
    max_unsafe_contacts: int = 0
    require_pcr_match: bool = True


@dataclass(frozen=True)
class AirworthinessCertificate:
    schema: str
    cert_id: str
    site_id: str
    pcr_composite_sha256: str
    gsn_case_sha256: str
    sla_max_wcet_p999_us: float
    sla_max_world_model_ewma: float
    physical_execution_authorized: bool
    signature_b64: str
    public_key_pem: str


@dataclass(frozen=True)
class RevocationReceipt:
    cert_id: str
    status: str  # "ACTIVE" | "REVOKED"
    reasons: tuple[str, ...]
    receipt_sha256: str


def _sign_ed25519(payload: bytes, priv_path: Path) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        m = Path(tmp) / "cert.bin"
        s = Path(tmp) / "cert.sig"
        m.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_path), "-rawin", "-in", str(m), "-out", str(s)],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(s.read_bytes()).decode("ascii")


def _verify_ed25519(payload: bytes, sig_b64: str, pub_pem: str) -> bool:
    try:
        sig = base64.b64decode(sig_b64.encode("ascii"))
    except Exception:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        m = Path(tmp) / "cert.bin"
        s = Path(tmp) / "cert.sig"
        p = Path(tmp) / "pub.pem"
        m.write_bytes(payload)
        s.write_bytes(sig)
        p.write_text(pub_pem, encoding="utf-8")
        res = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(p), "-rawin", "-in", str(m), "-sigfile", str(s)],
            capture_output=True,
        )
        return res.returncode == 0


def _cert_canonical_bytes(cert_fields: dict[str, object]) -> bytes:
    return canonical_json_bytes(cert_fields)


import math


def issue_airworthiness_certificate(
    *,
    cert_id: str,
    site_id: str,
    pcr_composite_sha256: str,
    gsn_case_sha256: str,
    sla: AirworthinessSLA | None = None,
    private_key_path: Path | None = None,
    public_key_path: Path | None = None,
) -> AirworthinessCertificate:
    """Issue a cryptographically signed Live Airworthiness Certificate."""
    s = sla or AirworthinessSLA()
    fields = {
        "schema": "gpai.airworthiness_cert.v1",
        "cert_id": cert_id,
        "site_id": site_id,
        "pcr_composite_sha256": pcr_composite_sha256,
        "gsn_case_sha256": gsn_case_sha256,
        "sla_max_wcet_p999_us": s.max_wcet_p999_us,
        "sla_max_world_model_ewma": s.max_world_model_ewma,
        "physical_execution_authorized": False,
    }
    if private_key_path is not None:
        sig_b64 = _sign_ed25519(_cert_canonical_bytes(fields), private_key_path)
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
            sig_b64 = _sign_ed25519(_cert_canonical_bytes(fields), priv_path)
            pub_pem = pub_path.read_text(encoding="utf-8")

    return AirworthinessCertificate(
        schema="gpai.airworthiness_cert.v1",
        cert_id=cert_id,
        site_id=site_id,
        pcr_composite_sha256=pcr_composite_sha256,
        gsn_case_sha256=gsn_case_sha256,
        sla_max_wcet_p999_us=s.max_wcet_p999_us,
        sla_max_world_model_ewma=s.max_world_model_ewma,
        physical_execution_authorized=False,
        signature_b64=sig_b64,
        public_key_pem=pub_pem,
    )


def verify_airworthiness_signature(
    cert: AirworthinessCertificate,
    *,
    trusted_public_key_pem: str | None = None,
) -> bool:
    fields = {
        "schema": cert.schema,
        "cert_id": cert.cert_id,
        "site_id": cert.site_id,
        "pcr_composite_sha256": cert.pcr_composite_sha256,
        "gsn_case_sha256": cert.gsn_case_sha256,
        "sla_max_wcet_p999_us": cert.sla_max_wcet_p999_us,
        "sla_max_world_model_ewma": cert.sla_max_world_model_ewma,
        "physical_execution_authorized": cert.physical_execution_authorized,
    }
    key_pem = trusted_public_key_pem if trusted_public_key_pem is not None else cert.public_key_pem
    return _verify_ed25519(_cert_canonical_bytes(fields), cert.signature_b64, key_pem)


class AirworthinessMonitor:
    """Continuous monitor that auto-revokes an AirworthinessCertificate on drift, tamper, or SLA breach."""

    def __init__(
        self,
        cert: AirworthinessCertificate,
        *,
        trusted_public_key_pem: str | None = None,
        max_telemetry_age_ms: float = 5000.0,
    ) -> None:
        self.cert = cert
        self.trusted_public_key_pem = trusted_public_key_pem
        self.max_telemetry_age_ms = max_telemetry_age_ms
        sig_ok = verify_airworthiness_signature(cert, trusted_public_key_pem=trusted_public_key_pem)
        self.status = "ACTIVE" if sig_ok else "REVOKED"
        self.revocation_reasons: list[str] = [] if self.status == "ACTIVE" else ["invalid_signature"]

    def evaluate_telemetry(
        self,
        *,
        live_pcr_composite_sha256: str,
        wcet_p999_us: float,
        world_model_ewma: float,
        unsafe_contacts: int = 0,
        telemetry_age_ms: float = 0.0,
    ) -> RevocationReceipt:
        if self.status == "ACTIVE":
            reasons: list[str] = []
            if not math.isfinite(wcet_p999_us) or wcet_p999_us < 0.0:
                reasons.append("non_finite_or_negative_wcet")
            elif wcet_p999_us > self.cert.sla_max_wcet_p999_us:
                reasons.append(f"wcet_sla_breach:{wcet_p999_us}us")

            if not math.isfinite(world_model_ewma) or world_model_ewma < 0.0:
                reasons.append("non_finite_or_negative_world_model_ewma")
            elif world_model_ewma > self.cert.sla_max_world_model_ewma:
                reasons.append(f"world_model_drift_breach:{world_model_ewma}")

            if not math.isfinite(telemetry_age_ms) or telemetry_age_ms < 0.0 or telemetry_age_ms > self.max_telemetry_age_ms:
                reasons.append(f"stale_or_invalid_telemetry_age:{telemetry_age_ms}ms")

            if live_pcr_composite_sha256 != self.cert.pcr_composite_sha256:
                reasons.append("pcr_binary_tamper_detected")

            if unsafe_contacts < 0:
                reasons.append("invalid_negative_unsafe_contacts")
            elif unsafe_contacts > 0:
                reasons.append(f"unsafe_contacts:{unsafe_contacts}")

            if reasons:
                self.status = "REVOKED"
                self.revocation_reasons = reasons

        body = {
            "cert_id": self.cert.cert_id,
            "status": self.status,
            "reasons": self.revocation_reasons,
        }
        return RevocationReceipt(
            cert_id=self.cert.cert_id,
            status=self.status,
            reasons=tuple(self.revocation_reasons),
            receipt_sha256=sha256_bytes(canonical_json_bytes(body)),
        )

    def recertify(self, *, safety_officer_id: str, qa_auditor_id: str, new_cert: AirworthinessCertificate) -> bool:
        """Enforce Separation of Duties (2 distinct officers) and trusted signature to replace a revoked certificate."""
        so = safety_officer_id.strip().lower()
        qa = qa_auditor_id.strip().lower()
        if not so or not qa or so == qa:
            return False
        if not verify_airworthiness_signature(new_cert, trusted_public_key_pem=self.trusted_public_key_pem):
            return False
        self.cert = new_cert
        self.status = "ACTIVE"
        self.revocation_reasons = []
        return True
