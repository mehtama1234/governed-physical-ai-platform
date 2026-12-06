"""Zero-Trust Fleet KMS, Ed25519 Certificate Chains, Deterministic CRL Revocation & Zero-Downtime Key Rotation (GPAI v45.0.0 WS4).

Implements a pure-stdlib + OpenSSL Ed25519 3-tier Public Key Infrastructure (PKI)
and fail-closed certificate chain verifier for multi-site physical AI fleets:

1. **3-Tier Ed25519 Certificate Hierarchy**:
   - ``RootCA`` (offline Fleet Root Authority) signs ``SiteIntermediateCert``
     (``role="site_intermediate"``, ``site_id``, ``not_before_epoch_s``,
     ``not_after_epoch_s``, ``key_version``).
   - ``SiteIntermediateCA`` signs ``RobotLeafCert``
     (``role="robot_leaf"``, ``robot_id``, ``site_id``, ``embodiment``,
     ``not_before_epoch_s``, ``not_after_epoch_s``, ``key_version``).
2. **Signed Certificate Revocation List (``SignedCRL``)**:
   - Signed by ``RootCA`` or ``SiteIntermediateCA``, monotonically versioned
     (``crl_version``), listing revoked ``cert_id``s with ``reason`` and
     ``revoked_at_epoch_s``.
3. **Strict Fail-Closed Chain Verifier (``verify_robot_cert_chain``)**:
   - Verifies Root self-trust & intermediate signature under Root, leaf signature
     under intermediate, site-ID binding, temporal validity for both certs, and
     CRL signature / monotonicity / non-revocation for both intermediate and leaf.
   - Any fault returns ``verified=False``, ``quarantined=True``,
     ``physical_execution_authorized=False``.
4. **Zero-Downtime Key Rotation (``FleetKMSManager``)**:
   - Overlapping grace-window rotation (``key_version = 1 -> 2``) followed by
     clean revocation of superseded keys via a new ``SignedCRL``.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import math
from pathlib import Path
import tempfile
from typing import Any, Sequence

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common.crypto import canonical_json_bytes, sha256_bytes
from gpai.mesh.fleet_immunity import sign_payload_ed25519, verify_payload_ed25519


_PUBLIC_KEY_HEADER = "-----BEGIN PUBLIC KEY-----"
_PUBLIC_KEY_FOOTER = "-----END PUBLIC KEY-----"


def compute_pem_key_id(public_key_pem: str) -> str:
    """Compute a deterministic key identifier from an Ed25519 public key PEM string."""
    normalized = public_key_pem.strip()
    if not normalized:
        raise ValueError("public_key_pem must be a non-empty PEM string")
    digest = sha256_bytes(normalized.encode("utf-8"))
    return f"ed25519:{digest[:16]}"


def _is_valid_public_key_pem_format(public_key_pem: str) -> bool:
    """Perform basic structural validation on a PEM-encoded public key."""
    if not isinstance(public_key_pem, str):
        return False
    stripped = public_key_pem.strip()
    return (
        bool(stripped)
        and _PUBLIC_KEY_HEADER in stripped
        and _PUBLIC_KEY_FOOTER in stripped
    )


def generate_ed25519_pem_keypair() -> tuple[str, str]:
    """Generate an ephemeral Ed25519 (private_pem, public_pem) pair via OpenSSL."""
    with tempfile.TemporaryDirectory() as tmp:
        priv_path, pub_path = generate_ed25519_keypair(Path(tmp) / "keys")
        return priv_path.read_text(encoding="utf-8"), pub_path.read_text(encoding="utf-8")


def sign_payload_ed25519_pem(payload: bytes, private_key_pem: str) -> str:
    """Sign raw canonical payload bytes with an Ed25519 private key PEM string."""
    if not private_key_pem or not private_key_pem.strip():
        raise ValueError("private_key_pem must be non-empty")
    with tempfile.TemporaryDirectory() as tmp:
        priv_path = Path(tmp) / "signing.pem"
        priv_path.write_text(private_key_pem, encoding="utf-8")
        return sign_payload_ed25519(payload, priv_path)


def verify_payload_ed25519_pem(
    payload: bytes,
    signature_b64: str,
    public_key_pem: str,
) -> bool:
    """Verify an Ed25519 signature over canonical payload bytes using ONLY a public key PEM."""
    if not _is_valid_public_key_pem_format(public_key_pem):
        return False
    if not isinstance(signature_b64, str) or not signature_b64.strip():
        return False
    try:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "verify.pub.pem"
            pub_path.write_text(public_key_pem, encoding="utf-8")
            return verify_payload_ed25519(payload, signature_b64, pub_path)
    except Exception:
        return False


def _validate_temporal_window(not_before_epoch_s: float, not_after_epoch_s: float) -> None:
    if not math.isfinite(not_before_epoch_s) or not math.isfinite(not_after_epoch_s):
        raise ValueError("Certificate validity timestamps must be finite numbers")
    if not_after_epoch_s <= not_before_epoch_s:
        raise ValueError(
            f"not_after_epoch_s ({not_after_epoch_s}) must be strictly greater than "
            f"not_before_epoch_s ({not_before_epoch_s})"
        )


@dataclass(frozen=True)
class SiteIntermediateCert:
    """Ed25519-signed Tier-2 site intermediate CA certificate issued by the Root CA."""

    schema: str
    cert_id: str
    role: str
    site_id: str
    subject_pub_pem: str
    subject_key_id: str
    issuer_id: str
    issuer_key_id: str
    not_before_epoch_s: float
    not_after_epoch_s: float
    key_version: int
    algorithm: str
    payload_sha256: str
    signature_b64: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "SiteIntermediateCert must always preserve physical_execution_authorized=False"
            )
        if not self.cert_id or not self.cert_id.strip():
            raise ValueError("cert_id must be a non-empty string")
        if not self.site_id or not self.site_id.strip():
            raise ValueError("site_id must be a non-empty string")
        if self.key_version < 1:
            raise ValueError(f"key_version must be >= 1, got {self.key_version!r}")
        if self.algorithm != "Ed25519":
            raise ValueError(f"algorithm must be 'Ed25519', got {self.algorithm!r}")
        _validate_temporal_window(self.not_before_epoch_s, self.not_after_epoch_s)

    @staticmethod
    def _build_payload_bytes(
        *,
        cert_id: str,
        role: str,
        site_id: str,
        subject_pub_pem: str,
        subject_key_id: str,
        issuer_id: str,
        issuer_key_id: str,
        not_before_epoch_s: float,
        not_after_epoch_s: float,
        key_version: int,
    ) -> bytes:
        body = {
            "schema": "gpai.kms.site_intermediate_cert.v1",
            "cert_id": cert_id,
            "role": role,
            "site_id": site_id,
            "subject_pub_pem": subject_pub_pem.strip(),
            "subject_key_id": subject_key_id,
            "issuer_id": issuer_id,
            "issuer_key_id": issuer_key_id,
            "not_before_epoch_s": not_before_epoch_s,
            "not_after_epoch_s": not_after_epoch_s,
            "key_version": key_version,
            "algorithm": "Ed25519",
            "physical_execution_authorized": False,
        }
        return canonical_json_bytes(body)

    def canonical_payload_bytes(self) -> bytes:
        """Return canonical JSON bytes covered by the Root CA Ed25519 signature."""
        return self._build_payload_bytes(
            cert_id=self.cert_id,
            role=self.role,
            site_id=self.site_id,
            subject_pub_pem=self.subject_pub_pem,
            subject_key_id=self.subject_key_id,
            issuer_id=self.issuer_id,
            issuer_key_id=self.issuer_key_id,
            not_before_epoch_s=self.not_before_epoch_s,
            not_after_epoch_s=self.not_after_epoch_s,
            key_version=self.key_version,
        )

    def verify_signature(self, root_pub_pem: str) -> bool:
        """Verify payload digest and Ed25519 signature under ``root_pub_pem``."""
        payload = self.canonical_payload_bytes()
        if sha256_bytes(payload) != self.payload_sha256:
            return False
        return verify_payload_ed25519_pem(payload, self.signature_b64, root_pub_pem)


@dataclass(frozen=True)
class RobotLeafCert:
    """Ed25519-signed Tier-3 robot leaf certificate issued by a Site Intermediate CA."""

    schema: str
    cert_id: str
    role: str
    robot_id: str
    site_id: str
    embodiment: str
    subject_pub_pem: str
    subject_key_id: str
    issuer_id: str
    issuer_key_id: str
    not_before_epoch_s: float
    not_after_epoch_s: float
    key_version: int
    algorithm: str
    payload_sha256: str
    signature_b64: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "RobotLeafCert must always preserve physical_execution_authorized=False"
            )
        if not self.cert_id or not self.cert_id.strip():
            raise ValueError("cert_id must be a non-empty string")
        if not self.robot_id or not self.robot_id.strip():
            raise ValueError("robot_id must be a non-empty string")
        if not self.site_id or not self.site_id.strip():
            raise ValueError("site_id must be a non-empty string")
        if not self.embodiment or not self.embodiment.strip():
            raise ValueError("embodiment must be a non-empty string")
        if self.key_version < 1:
            raise ValueError(f"key_version must be >= 1, got {self.key_version!r}")
        if self.algorithm != "Ed25519":
            raise ValueError(f"algorithm must be 'Ed25519', got {self.algorithm!r}")
        _validate_temporal_window(self.not_before_epoch_s, self.not_after_epoch_s)

    @staticmethod
    def _build_payload_bytes(
        *,
        cert_id: str,
        role: str,
        robot_id: str,
        site_id: str,
        embodiment: str,
        subject_pub_pem: str,
        subject_key_id: str,
        issuer_id: str,
        issuer_key_id: str,
        not_before_epoch_s: float,
        not_after_epoch_s: float,
        key_version: int,
    ) -> bytes:
        body = {
            "schema": "gpai.kms.robot_leaf_cert.v1",
            "cert_id": cert_id,
            "role": role,
            "robot_id": robot_id,
            "site_id": site_id,
            "embodiment": embodiment,
            "subject_pub_pem": subject_pub_pem.strip(),
            "subject_key_id": subject_key_id,
            "issuer_id": issuer_id,
            "issuer_key_id": issuer_key_id,
            "not_before_epoch_s": not_before_epoch_s,
            "not_after_epoch_s": not_after_epoch_s,
            "key_version": key_version,
            "algorithm": "Ed25519",
            "physical_execution_authorized": False,
        }
        return canonical_json_bytes(body)

    def canonical_payload_bytes(self) -> bytes:
        """Return canonical JSON bytes covered by the Site Intermediate CA signature."""
        return self._build_payload_bytes(
            cert_id=self.cert_id,
            role=self.role,
            robot_id=self.robot_id,
            site_id=self.site_id,
            embodiment=self.embodiment,
            subject_pub_pem=self.subject_pub_pem,
            subject_key_id=self.subject_key_id,
            issuer_id=self.issuer_id,
            issuer_key_id=self.issuer_key_id,
            not_before_epoch_s=self.not_before_epoch_s,
            not_after_epoch_s=self.not_after_epoch_s,
            key_version=self.key_version,
        )

    def verify_signature(self, intermediate_pub_pem: str) -> bool:
        """Verify payload digest and Ed25519 signature under ``intermediate_pub_pem``."""
        payload = self.canonical_payload_bytes()
        if sha256_bytes(payload) != self.payload_sha256:
            return False
        return verify_payload_ed25519_pem(payload, self.signature_b64, intermediate_pub_pem)


@dataclass(frozen=True)
class RevokedCertEntry:
    """Single deterministic revocation record inside a ``SignedCRL``."""

    cert_id: str
    reason: str
    revoked_at_epoch_s: float

    def __post_init__(self) -> None:
        if not self.cert_id or not self.cert_id.strip():
            raise ValueError("cert_id must be a non-empty string")
        if not self.reason or not self.reason.strip():
            raise ValueError("reason must be a non-empty string")
        if not math.isfinite(self.revoked_at_epoch_s):
            raise ValueError("revoked_at_epoch_s must be finite")


@dataclass(frozen=True)
class SignedCRL:
    """Ed25519-signed, monotonically versioned Certificate Revocation List."""

    schema: str
    crl_id: str
    crl_version: int
    issuer_role: str
    issuer_id: str
    issuer_key_id: str
    site_id: str | None
    issued_at_epoch_s: float
    entries: tuple[RevokedCertEntry, ...]
    algorithm: str
    payload_sha256: str
    signature_b64: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "SignedCRL must always preserve physical_execution_authorized=False"
            )
        if not self.crl_id or not self.crl_id.strip():
            raise ValueError("crl_id must be a non-empty string")
        if self.crl_version < 1:
            raise ValueError(f"crl_version must be >= 1, got {self.crl_version!r}")
        if self.algorithm != "Ed25519":
            raise ValueError(f"algorithm must be 'Ed25519', got {self.algorithm!r}")
        if not math.isfinite(self.issued_at_epoch_s):
            raise ValueError("issued_at_epoch_s must be finite")

    @staticmethod
    def _build_payload_bytes(
        *,
        crl_id: str,
        crl_version: int,
        issuer_role: str,
        issuer_id: str,
        issuer_key_id: str,
        site_id: str | None,
        issued_at_epoch_s: float,
        entries: Sequence[RevokedCertEntry],
    ) -> bytes:
        body = {
            "schema": "gpai.kms.signed_crl.v1",
            "crl_id": crl_id,
            "crl_version": crl_version,
            "issuer_role": issuer_role,
            "issuer_id": issuer_id,
            "issuer_key_id": issuer_key_id,
            "site_id": site_id,
            "issued_at_epoch_s": issued_at_epoch_s,
            "entries": [asdict(e) for e in entries],
            "algorithm": "Ed25519",
            "physical_execution_authorized": False,
        }
        return canonical_json_bytes(body)

    def canonical_payload_bytes(self) -> bytes:
        """Return canonical JSON bytes covered by the CRL issuer's Ed25519 signature."""
        return self._build_payload_bytes(
            crl_id=self.crl_id,
            crl_version=self.crl_version,
            issuer_role=self.issuer_role,
            issuer_id=self.issuer_id,
            issuer_key_id=self.issuer_key_id,
            site_id=self.site_id,
            issued_at_epoch_s=self.issued_at_epoch_s,
            entries=self.entries,
        )

    def verify_signature(self, issuer_pub_pem: str) -> bool:
        """Verify payload digest and Ed25519 signature under ``issuer_pub_pem``."""
        payload = self.canonical_payload_bytes()
        if sha256_bytes(payload) != self.payload_sha256:
            return False
        return verify_payload_ed25519_pem(payload, self.signature_b64, issuer_pub_pem)

    def find_revocation(self, cert_id: str) -> RevokedCertEntry | None:
        """Return the ``RevokedCertEntry`` for ``cert_id``, or ``None`` if not revoked."""
        for entry in self.entries:
            if entry.cert_id == cert_id:
                return entry
        return None

    def revoked_cert_ids(self) -> frozenset[str]:
        """Return the set of all revoked certificate IDs listed in this CRL."""
        return frozenset(entry.cert_id for entry in self.entries)


@dataclass(frozen=True)
class ChainVerificationResult:
    """Strict fail-closed outcome of verifying a 3-tier robot certificate chain."""

    verified: bool
    quarantined: bool
    reasons: tuple[str, ...]
    robot_id: str
    site_id: str
    leaf_cert_id: str
    intermediate_cert_id: str
    leaf_key_version: int
    intermediate_key_version: int
    crl_version: int
    evaluated_at_epoch_s: float
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "ChainVerificationResult must always preserve physical_execution_authorized=False"
            )
        if self.verified == self.quarantined:
            raise ValueError(
                "ChainVerificationResult invariant violated: verified and quarantined must be exact opposites"
            )
        if not self.verified and not self.reasons:
            raise ValueError(
                "ChainVerificationResult invariant violated: unverified result must include at least one reason"
            )


class SiteIntermediateCA:
    """Tier-2 Site Intermediate Certificate Authority scoped to a single ``site_id``."""

    def __init__(
        self,
        *,
        cert: SiteIntermediateCert,
        private_key_pem: str,
    ) -> None:
        if cert.role != "site_intermediate":
            raise ValueError(f"Expected role='site_intermediate', got {cert.role!r}")
        if not private_key_pem or not private_key_pem.strip():
            raise ValueError("private_key_pem must be non-empty")
        self.cert = cert
        self.site_id = cert.site_id
        self.cert_id = cert.cert_id
        self.key_id = cert.subject_key_id
        self.public_key_pem = cert.subject_pub_pem
        self._private_key_pem = private_key_pem

    def issue_robot_leaf_cert(
        self,
        *,
        robot_id: str,
        embodiment: str,
        subject_pub_pem: str,
        not_before_epoch_s: float,
        not_after_epoch_s: float,
        key_version: int = 1,
        cert_id: str | None = None,
        site_id_override: str | None = None,
    ) -> RobotLeafCert:
        """Sign and issue a ``RobotLeafCert`` bound to this site's intermediate CA."""
        resolved_site_id = site_id_override if site_id_override is not None else self.site_id
        subject_key_id = compute_pem_key_id(subject_pub_pem)
        resolved_cert_id = (
            cert_id
            or f"leaf-{resolved_site_id}-{robot_id}-v{key_version}-{subject_key_id.split(':')[1][:8]}"
        )
        payload = RobotLeafCert._build_payload_bytes(
            cert_id=resolved_cert_id,
            role="robot_leaf",
            robot_id=robot_id,
            site_id=resolved_site_id,
            embodiment=embodiment,
            subject_pub_pem=subject_pub_pem,
            subject_key_id=subject_key_id,
            issuer_id=self.cert.cert_id,
            issuer_key_id=self.key_id,
            not_before_epoch_s=not_before_epoch_s,
            not_after_epoch_s=not_after_epoch_s,
            key_version=key_version,
        )
        payload_sha256 = sha256_bytes(payload)
        signature_b64 = sign_payload_ed25519_pem(payload, self._private_key_pem)
        return RobotLeafCert(
            schema="gpai.kms.robot_leaf_cert.v1",
            cert_id=resolved_cert_id,
            role="robot_leaf",
            robot_id=robot_id,
            site_id=resolved_site_id,
            embodiment=embodiment,
            subject_pub_pem=subject_pub_pem.strip(),
            subject_key_id=subject_key_id,
            issuer_id=self.cert.cert_id,
            issuer_key_id=self.key_id,
            not_before_epoch_s=not_before_epoch_s,
            not_after_epoch_s=not_after_epoch_s,
            key_version=key_version,
            algorithm="Ed25519",
            payload_sha256=payload_sha256,
            signature_b64=signature_b64,
            physical_execution_authorized=False,
        )

    def provision_robot_leaf(
        self,
        *,
        robot_id: str,
        embodiment: str,
        not_before_epoch_s: float,
        not_after_epoch_s: float,
        key_version: int = 1,
        cert_id: str | None = None,
    ) -> tuple[RobotLeafCert, str]:
        """Generate a fresh Ed25519 keypair for a robot and issue its ``RobotLeafCert``."""
        leaf_priv_pem, leaf_pub_pem = generate_ed25519_pem_keypair()
        leaf_cert = self.issue_robot_leaf_cert(
            robot_id=robot_id,
            embodiment=embodiment,
            subject_pub_pem=leaf_pub_pem,
            not_before_epoch_s=not_before_epoch_s,
            not_after_epoch_s=not_after_epoch_s,
            key_version=key_version,
            cert_id=cert_id,
        )
        return leaf_cert, leaf_priv_pem

    def issue_crl(
        self,
        *,
        revoked_entries: Sequence[RevokedCertEntry],
        crl_version: int,
        issued_at_epoch_s: float,
        crl_id: str | None = None,
    ) -> SignedCRL:
        """Sign and issue a site-scoped ``SignedCRL``."""
        sorted_entries = tuple(
            sorted(revoked_entries, key=lambda e: (e.cert_id, e.revoked_at_epoch_s, e.reason))
        )
        resolved_crl_id = crl_id or f"crl-{self.site_id}-v{crl_version:04d}"
        payload = SignedCRL._build_payload_bytes(
            crl_id=resolved_crl_id,
            crl_version=crl_version,
            issuer_role="site_intermediate",
            issuer_id=self.cert.cert_id,
            issuer_key_id=self.key_id,
            site_id=self.site_id,
            issued_at_epoch_s=issued_at_epoch_s,
            entries=sorted_entries,
        )
        payload_sha256 = sha256_bytes(payload)
        signature_b64 = sign_payload_ed25519_pem(payload, self._private_key_pem)
        return SignedCRL(
            schema="gpai.kms.signed_crl.v1",
            crl_id=resolved_crl_id,
            crl_version=crl_version,
            issuer_role="site_intermediate",
            issuer_id=self.cert.cert_id,
            issuer_key_id=self.key_id,
            site_id=self.site_id,
            issued_at_epoch_s=issued_at_epoch_s,
            entries=sorted_entries,
            algorithm="Ed25519",
            payload_sha256=payload_sha256,
            signature_b64=signature_b64,
            physical_execution_authorized=False,
        )


class RootCA:
    """Tier-1 Offline Fleet Root Certificate Authority (Ed25519)."""

    def __init__(
        self,
        *,
        ca_id: str,
        private_key_pem: str,
        public_key_pem: str,
        key_version: int = 1,
    ) -> None:
        if not ca_id or not ca_id.strip():
            raise ValueError("ca_id must be a non-empty string")
        if key_version < 1:
            raise ValueError(f"key_version must be >= 1, got {key_version!r}")
        self.ca_id = ca_id
        self.key_version = key_version
        self._private_key_pem = private_key_pem
        self.public_key_pem = public_key_pem.strip()
        self.key_id = compute_pem_key_id(self.public_key_pem)
        # Self-trust binding proof: Root CA signs its own identity anchor
        self._self_trust_payload = canonical_json_bytes(
            {
                "schema": "gpai.kms.root_ca_anchor.v1",
                "ca_id": self.ca_id,
                "key_id": self.key_id,
                "key_version": self.key_version,
                "public_key_pem": self.public_key_pem,
                "physical_execution_authorized": False,
            }
        )
        self.self_trust_signature_b64 = sign_payload_ed25519_pem(
            self._self_trust_payload, self._private_key_pem
        )

    @classmethod
    def create(
        cls,
        *,
        ca_id: str = "gpai-fleet-root-ca",
        key_version: int = 1,
    ) -> RootCA:
        """Create a fresh offline Fleet Root CA with an ephemeral Ed25519 keypair."""
        priv_pem, pub_pem = generate_ed25519_pem_keypair()
        return cls(
            ca_id=ca_id,
            private_key_pem=priv_pem,
            public_key_pem=pub_pem,
            key_version=key_version,
        )

    def verify_self_trust(self) -> bool:
        """Verify that this Root CA's self-signed identity anchor validates under its public key."""
        return verify_payload_ed25519_pem(
            self._self_trust_payload,
            self.self_trust_signature_b64,
            self.public_key_pem,
        )

    def issue_site_intermediate_cert(
        self,
        *,
        site_id: str,
        subject_pub_pem: str,
        not_before_epoch_s: float,
        not_after_epoch_s: float,
        key_version: int = 1,
        cert_id: str | None = None,
    ) -> SiteIntermediateCert:
        """Sign and issue a Tier-2 ``SiteIntermediateCert`` for ``site_id``."""
        subject_key_id = compute_pem_key_id(subject_pub_pem)
        resolved_cert_id = (
            cert_id
            or f"int-{site_id}-v{key_version}-{subject_key_id.split(':')[1][:8]}"
        )
        payload = SiteIntermediateCert._build_payload_bytes(
            cert_id=resolved_cert_id,
            role="site_intermediate",
            site_id=site_id,
            subject_pub_pem=subject_pub_pem,
            subject_key_id=subject_key_id,
            issuer_id=self.ca_id,
            issuer_key_id=self.key_id,
            not_before_epoch_s=not_before_epoch_s,
            not_after_epoch_s=not_after_epoch_s,
            key_version=key_version,
        )
        payload_sha256 = sha256_bytes(payload)
        signature_b64 = sign_payload_ed25519_pem(payload, self._private_key_pem)
        return SiteIntermediateCert(
            schema="gpai.kms.site_intermediate_cert.v1",
            cert_id=resolved_cert_id,
            role="site_intermediate",
            site_id=site_id,
            subject_pub_pem=subject_pub_pem.strip(),
            subject_key_id=subject_key_id,
            issuer_id=self.ca_id,
            issuer_key_id=self.key_id,
            not_before_epoch_s=not_before_epoch_s,
            not_after_epoch_s=not_after_epoch_s,
            key_version=key_version,
            algorithm="Ed25519",
            payload_sha256=payload_sha256,
            signature_b64=signature_b64,
            physical_execution_authorized=False,
        )

    def provision_site_intermediate(
        self,
        *,
        site_id: str,
        not_before_epoch_s: float,
        not_after_epoch_s: float,
        key_version: int = 1,
        cert_id: str | None = None,
    ) -> SiteIntermediateCA:
        """Generate a fresh Ed25519 keypair and return a signed ``SiteIntermediateCA``."""
        int_priv_pem, int_pub_pem = generate_ed25519_pem_keypair()
        int_cert = self.issue_site_intermediate_cert(
            site_id=site_id,
            subject_pub_pem=int_pub_pem,
            not_before_epoch_s=not_before_epoch_s,
            not_after_epoch_s=not_after_epoch_s,
            key_version=key_version,
            cert_id=cert_id,
        )
        return SiteIntermediateCA(cert=int_cert, private_key_pem=int_priv_pem)

    def issue_crl(
        self,
        *,
        revoked_entries: Sequence[RevokedCertEntry],
        crl_version: int,
        issued_at_epoch_s: float,
        crl_id: str | None = None,
    ) -> SignedCRL:
        """Sign and issue a fleet-wide Root ``SignedCRL``."""
        sorted_entries = tuple(
            sorted(revoked_entries, key=lambda e: (e.cert_id, e.revoked_at_epoch_s, e.reason))
        )
        resolved_crl_id = crl_id or f"crl-root-v{crl_version:04d}"
        payload = SignedCRL._build_payload_bytes(
            crl_id=resolved_crl_id,
            crl_version=crl_version,
            issuer_role="root_ca",
            issuer_id=self.ca_id,
            issuer_key_id=self.key_id,
            site_id=None,
            issued_at_epoch_s=issued_at_epoch_s,
            entries=sorted_entries,
        )
        payload_sha256 = sha256_bytes(payload)
        signature_b64 = sign_payload_ed25519_pem(payload, self._private_key_pem)
        return SignedCRL(
            schema="gpai.kms.signed_crl.v1",
            crl_id=resolved_crl_id,
            crl_version=crl_version,
            issuer_role="root_ca",
            issuer_id=self.ca_id,
            issuer_key_id=self.key_id,
            site_id=None,
            issued_at_epoch_s=issued_at_epoch_s,
            entries=sorted_entries,
            algorithm="Ed25519",
            payload_sha256=payload_sha256,
            signature_b64=signature_b64,
            physical_execution_authorized=False,
        )


def verify_robot_cert_chain(
    leaf_cert: RobotLeafCert,
    intermediate_cert: SiteIntermediateCert,
    root_pub_pem: str,
    crl: SignedCRL | None,
    now_epoch_s: float,
    *,
    min_crl_version: int = 1,
) -> ChainVerificationResult:
    """Strictly verify a 3-tier Ed25519 robot certificate chain (fail-closed on ANY fault).

    Verifies:
      1. Root public key validity & intermediate certificate signature under Root.
      2. Leaf certificate signature and issuer binding under Intermediate.
      3. Site-ID binding (``leaf_cert.site_id == intermediate_cert.site_id``).
      4. Temporal validity (``not_before <= now <= not_after``) for both intermediate and leaf.
      5. CRL presence, monotonic version (``crl.crl_version >= min_crl_version``),
         Ed25519 signature validity under Root or valid Intermediate, and
         non-revocation of both intermediate (cascading quarantine) and leaf.
    """
    reasons: list[str] = []

    if not math.isfinite(now_epoch_s):
        reasons.append("invalid_evaluation_timestamp")

    # 1. Root self-trust anchor & intermediate signature under Root
    root_key_id: str | None = None
    if not _is_valid_public_key_pem_format(root_pub_pem):
        reasons.append("invalid_root_public_key_pem")
    else:
        root_key_id = compute_pem_key_id(root_pub_pem)

    if intermediate_cert.role != "site_intermediate":
        reasons.append(f"invalid_intermediate_role:{intermediate_cert.role}")

    if not _is_valid_public_key_pem_format(intermediate_cert.subject_pub_pem):
        reasons.append("invalid_intermediate_subject_pub_pem")
    else:
        expected_int_key_id = compute_pem_key_id(intermediate_cert.subject_pub_pem)
        if intermediate_cert.subject_key_id != expected_int_key_id:
            reasons.append("intermediate_subject_key_id_mismatch")

    intermediate_sig_valid = False
    if root_key_id is not None:
        if intermediate_cert.issuer_key_id != root_key_id:
            reasons.append("intermediate_issuer_key_id_mismatch")
        if intermediate_cert.verify_signature(root_pub_pem):
            intermediate_sig_valid = True
        else:
            reasons.append("intermediate_signature_invalid")

    # 2. Leaf signature & issuer binding under Intermediate
    if leaf_cert.role != "robot_leaf":
        reasons.append(f"invalid_leaf_role:{leaf_cert.role}")

    if not _is_valid_public_key_pem_format(leaf_cert.subject_pub_pem):
        reasons.append("invalid_leaf_subject_pub_pem")
    else:
        expected_leaf_key_id = compute_pem_key_id(leaf_cert.subject_pub_pem)
        if leaf_cert.subject_key_id != expected_leaf_key_id:
            reasons.append("leaf_subject_key_id_mismatch")

    if leaf_cert.issuer_id != intermediate_cert.cert_id:
        reasons.append(
            f"leaf_issuer_id_mismatch:{leaf_cert.issuer_id}!={intermediate_cert.cert_id}"
        )
    if leaf_cert.issuer_key_id != intermediate_cert.subject_key_id:
        reasons.append("leaf_issuer_key_id_mismatch")

    if not leaf_cert.verify_signature(intermediate_cert.subject_pub_pem):
        reasons.append("leaf_signature_invalid")

    # 3. Site-ID binding
    if leaf_cert.site_id != intermediate_cert.site_id:
        reasons.append(
            f"cross_site_spoofing:{leaf_cert.site_id}!={intermediate_cert.site_id}"
        )

    # 4. Temporal validity for both intermediate and leaf
    if math.isfinite(now_epoch_s):
        if now_epoch_s < intermediate_cert.not_before_epoch_s:
            reasons.append("intermediate_cert_not_yet_valid")
        elif now_epoch_s > intermediate_cert.not_after_epoch_s:
            reasons.append("intermediate_cert_expired")

        if now_epoch_s < leaf_cert.not_before_epoch_s:
            reasons.append("leaf_cert_not_yet_valid")
        elif now_epoch_s > leaf_cert.not_after_epoch_s:
            reasons.append("leaf_cert_expired")

    # 5. CRL signature validity, monotonic version, and non-revocation of intermediate & leaf
    crl_version = 0
    if crl is None:
        reasons.append("missing_signed_crl")
    else:
        crl_version = crl.crl_version
        if crl.crl_version < min_crl_version:
            reasons.append(
                f"stale_or_downgraded_crl_version:{crl.crl_version}<{min_crl_version}"
            )

        if crl.issuer_role == "root_ca":
            if root_key_id is None or crl.issuer_key_id != root_key_id:
                reasons.append("crl_root_issuer_key_id_mismatch")
            elif not crl.verify_signature(root_pub_pem):
                reasons.append("crl_signature_invalid")
        elif crl.issuer_role == "site_intermediate":
            if crl.site_id != intermediate_cert.site_id:
                reasons.append(
                    f"crl_site_id_mismatch:{crl.site_id}!={intermediate_cert.site_id}"
                )
            if crl.issuer_key_id != intermediate_cert.subject_key_id:
                reasons.append("crl_intermediate_issuer_key_id_mismatch")
            elif not intermediate_sig_valid or not crl.verify_signature(
                intermediate_cert.subject_pub_pem
            ):
                reasons.append("crl_signature_invalid")
        else:
            reasons.append(f"untrusted_crl_issuer_role:{crl.issuer_role}")

        int_rev = crl.find_revocation(intermediate_cert.cert_id)
        if int_rev is not None:
            reasons.append(
                f"intermediate_cert_revoked:{intermediate_cert.cert_id}:{int_rev.reason}"
            )

        leaf_rev = crl.find_revocation(leaf_cert.cert_id)
        if leaf_rev is not None:
            reasons.append(f"leaf_cert_revoked:{leaf_cert.cert_id}:{leaf_rev.reason}")

    verified = len(reasons) == 0
    return ChainVerificationResult(
        verified=verified,
        quarantined=not verified,
        reasons=tuple(reasons),
        robot_id=leaf_cert.robot_id,
        site_id=leaf_cert.site_id,
        leaf_cert_id=leaf_cert.cert_id,
        intermediate_cert_id=intermediate_cert.cert_id,
        leaf_key_version=leaf_cert.key_version,
        intermediate_key_version=intermediate_cert.key_version,
        crl_version=crl_version,
        evaluated_at_epoch_s=now_epoch_s,
        physical_execution_authorized=False,
    )


class FleetKMSManager:
    """Zero-downtime fleet KMS manager supporting overlapping key rotation and CRL revocation."""

    def __init__(
        self,
        *,
        root_ca: RootCA | None = None,
        initial_epoch_s: float = 1_750_000_000.0,
    ) -> None:
        self.root_ca = root_ca if root_ca is not None else RootCA.create()
        self._active_site_cas: dict[str, SiteIntermediateCA] = {}
        self._intermediates_by_cert_id: dict[str, SiteIntermediateCA] = {}
        self._robot_certs_by_id: dict[str, list[RobotLeafCert]] = {}
        self._revoked_entries: dict[str, RevokedCertEntry] = {}
        self._crl_version: int = 1
        self.current_crl: SignedCRL = self.root_ca.issue_crl(
            revoked_entries=(),
            crl_version=self._crl_version,
            issued_at_epoch_s=initial_epoch_s,
        )
        self.highest_seen_crl_version: int = self.current_crl.crl_version

    @property
    def root_pub_pem(self) -> str:
        return self.root_ca.public_key_pem

    def get_active_site_ca(self, site_id: str) -> SiteIntermediateCA:
        if site_id not in self._active_site_cas:
            raise KeyError(f"No active SiteIntermediateCA provisioned for site_id={site_id!r}")
        return self._active_site_cas[site_id]

    def get_robot_certs(self, robot_id: str) -> tuple[RobotLeafCert, ...]:
        return tuple(self._robot_certs_by_id.get(robot_id, ()))

    def provision_site(
        self,
        *,
        site_id: str,
        not_before_epoch_s: float,
        not_after_epoch_s: float,
        key_version: int = 1,
        cert_id: str | None = None,
    ) -> SiteIntermediateCA:
        """Provision a new Tier-2 ``SiteIntermediateCA`` signed by the Root CA."""
        site_ca = self.root_ca.provision_site_intermediate(
            site_id=site_id,
            not_before_epoch_s=not_before_epoch_s,
            not_after_epoch_s=not_after_epoch_s,
            key_version=key_version,
            cert_id=cert_id,
        )
        self._active_site_cas[site_id] = site_ca
        self._intermediates_by_cert_id[site_ca.cert.cert_id] = site_ca
        return site_ca

    def provision_robot(
        self,
        *,
        robot_id: str,
        site_id: str,
        embodiment: str,
        not_before_epoch_s: float,
        not_after_epoch_s: float,
        key_version: int = 1,
        cert_id: str | None = None,
    ) -> RobotLeafCert:
        """Provision a new Tier-3 ``RobotLeafCert`` signed by ``site_id``'s active intermediate CA."""
        site_ca = self.get_active_site_ca(site_id)
        leaf_cert, _ = site_ca.provision_robot_leaf(
            robot_id=robot_id,
            embodiment=embodiment,
            not_before_epoch_s=not_before_epoch_s,
            not_after_epoch_s=not_after_epoch_s,
            key_version=key_version,
            cert_id=cert_id,
        )
        self._robot_certs_by_id.setdefault(robot_id, []).append(leaf_cert)
        return leaf_cert

    def rotate_robot_key(
        self,
        robot_id: str,
        *,
        now_epoch_s: float,
        validity_s: float = 86_400.0,
    ) -> tuple[RobotLeafCert, RobotLeafCert]:
        """Issue an overlapping next-version ``RobotLeafCert`` (``key_version = v -> v + 1``).

        The superseded certificate remains valid during the overlapping grace window
        for zero-downtime rollover until ``complete_robot_key_rotation`` (or
        ``revoke_certificate``) revokes it via a new ``SignedCRL``.
        """
        existing = self._robot_certs_by_id.get(robot_id)
        if not existing:
            raise KeyError(f"No existing certificates found for robot_id={robot_id!r}")
        old_cert = existing[-1]
        site_ca = self.get_active_site_ca(old_cert.site_id)
        new_cert, _ = site_ca.provision_robot_leaf(
            robot_id=old_cert.robot_id,
            embodiment=old_cert.embodiment,
            not_before_epoch_s=now_epoch_s,
            not_after_epoch_s=now_epoch_s + validity_s,
            key_version=old_cert.key_version + 1,
        )
        existing.append(new_cert)
        return old_cert, new_cert

    def rotate_site_intermediate(
        self,
        site_id: str,
        *,
        now_epoch_s: float,
        validity_s: float = 31_536_000.0,
    ) -> tuple[SiteIntermediateCA, SiteIntermediateCA]:
        """Issue an overlapping next-version ``SiteIntermediateCA`` without dropping active robots."""
        old_ca = self.get_active_site_ca(site_id)
        new_ca = self.provision_site(
            site_id=site_id,
            not_before_epoch_s=now_epoch_s,
            not_after_epoch_s=now_epoch_s + validity_s,
            key_version=old_ca.cert.key_version + 1,
        )
        return old_ca, new_ca

    def revoke_certificate(
        self,
        cert_id: str,
        *,
        reason: str,
        now_epoch_s: float,
    ) -> SignedCRL:
        """Revoke ``cert_id`` and publish a new monotonically incremented Root ``SignedCRL``."""
        self._revoked_entries[cert_id] = RevokedCertEntry(
            cert_id=cert_id,
            reason=reason,
            revoked_at_epoch_s=now_epoch_s,
        )
        self._crl_version += 1
        self.current_crl = self.root_ca.issue_crl(
            revoked_entries=tuple(self._revoked_entries.values()),
            crl_version=self._crl_version,
            issued_at_epoch_s=now_epoch_s,
        )
        self.highest_seen_crl_version = max(
            self.highest_seen_crl_version, self.current_crl.crl_version
        )
        return self.current_crl

    def complete_robot_key_rotation(
        self,
        old_cert_id: str,
        *,
        now_epoch_s: float,
        reason: str = "key_rotation_superseded",
    ) -> SignedCRL:
        """Finalize zero-downtime rotation by revoking the superseded key via a new ``SignedCRL``."""
        return self.revoke_certificate(
            old_cert_id,
            reason=reason,
            now_epoch_s=now_epoch_s,
        )

    def verify_robot(
        self,
        leaf_cert: RobotLeafCert,
        *,
        now_epoch_s: float,
        intermediate_cert: SiteIntermediateCert | None = None,
        crl: SignedCRL | None = None,
    ) -> ChainVerificationResult:
        """Verify ``leaf_cert`` against the fleet Root CA and monotonic CRL watermark."""
        resolved_intermediate = intermediate_cert
        if resolved_intermediate is None:
            issuer_ca = self._intermediates_by_cert_id.get(leaf_cert.issuer_id)
            if issuer_ca is not None:
                resolved_intermediate = issuer_ca.cert
            elif leaf_cert.site_id in self._active_site_cas:
                resolved_intermediate = self._active_site_cas[leaf_cert.site_id].cert
            else:
                # Fail-closed when no matching intermediate exists
                return ChainVerificationResult(
                    verified=False,
                    quarantined=True,
                    reasons=(f"unknown_intermediate_issuer:{leaf_cert.issuer_id}",),
                    robot_id=leaf_cert.robot_id,
                    site_id=leaf_cert.site_id,
                    leaf_cert_id=leaf_cert.cert_id,
                    intermediate_cert_id=leaf_cert.issuer_id,
                    leaf_key_version=leaf_cert.key_version,
                    intermediate_key_version=0,
                    crl_version=crl.crl_version if crl is not None else self.current_crl.crl_version,
                    evaluated_at_epoch_s=now_epoch_s,
                    physical_execution_authorized=False,
                )

        resolved_crl = crl if crl is not None else self.current_crl
        result = verify_robot_cert_chain(
            leaf_cert=leaf_cert,
            intermediate_cert=resolved_intermediate,
            root_pub_pem=self.root_pub_pem,
            crl=resolved_crl,
            now_epoch_s=now_epoch_s,
            min_crl_version=self.highest_seen_crl_version,
        )
        if result.verified and resolved_crl is not None:
            self.highest_seen_crl_version = max(
                self.highest_seen_crl_version, resolved_crl.crl_version
            )
        return result


def run_zero_trust_kms_demo() -> dict[str, Any]:
    """Run an end-to-end deterministic Zero-Trust Fleet KMS & Key Rotation demonstration.

    Provisions:
      - 1 Root CA (``gpai-fleet-root-ca``)
      - 2 Site Intermediates (``site-austin``, ``site-munich``)
      - 4 Robot Leaf certs (2 per site)

    Exercises:
      1. Valid 3-tier Ed25519 chain verification for all 4 robots.
      2. Zero-downtime key rotation (``key_version = 1 -> 2``) on ``robot-austin-01``
         with overlapping grace-window verification, followed by ``v1`` revocation.
      3. Compromised robot key revocation (``robot-munich-02``) via ``SignedCRL``.
      4. Adversarial fail-closed tests: expired cert, forged signature, cross-site
         spoofing, revoked key replay, and stale/downgraded CRL replay.
    """
    base_epoch_s = 1_750_000_000.0
    now_s = base_epoch_s + 600.0

    kms = FleetKMSManager(initial_epoch_s=base_epoch_s)
    root_self_trust_ok = kms.root_ca.verify_self_trust()

    austin_ca = kms.provision_site(
        site_id="site-austin",
        not_before_epoch_s=base_epoch_s,
        not_after_epoch_s=base_epoch_s + 31_536_000.0,
        key_version=1,
    )
    munich_ca = kms.provision_site(
        site_id="site-munich",
        not_before_epoch_s=base_epoch_s,
        not_after_epoch_s=base_epoch_s + 31_536_000.0,
        key_version=1,
    )

    robot_specs = (
        ("robot-austin-01", "site-austin", "humanoid_biped"),
        ("robot-austin-02", "site-austin", "manipulator_6dof"),
        ("robot-munich-01", "site-munich", "amr_diff_drive"),
        ("robot-munich-02", "site-munich", "quadrotor_3d"),
    )
    leaf_certs: dict[str, RobotLeafCert] = {}
    for robot_id, site_id, embodiment in robot_specs:
        leaf_certs[robot_id] = kms.provision_robot(
            robot_id=robot_id,
            site_id=site_id,
            embodiment=embodiment,
            not_before_epoch_s=base_epoch_s,
            not_after_epoch_s=base_epoch_s + 86_400.0,
            key_version=1,
        )

    # 1. Verify all 4 valid chains
    initial_verifications = {
        rid: kms.verify_robot(cert, now_epoch_s=now_s)
        for rid, cert in leaf_certs.items()
    }
    all_initial_valid = all(
        res.verified and not res.quarantined and not res.physical_execution_authorized
        for res in initial_verifications.values()
    )

    # 2. Zero-downtime key rotation on robot-austin-01 (v1 -> v2)
    rotation_epoch_s = now_s + 120.0
    v1_cert, v2_cert = kms.rotate_robot_key(
        "robot-austin-01",
        now_epoch_s=rotation_epoch_s,
        validity_s=86_400.0,
    )
    grace_v1_res = kms.verify_robot(v1_cert, now_epoch_s=rotation_epoch_s + 10.0)
    grace_v2_res = kms.verify_robot(v2_cert, now_epoch_s=rotation_epoch_s + 10.0)
    crl_before_revocation = kms.current_crl

    # Finalize rotation by revoking superseded v1
    post_rot_epoch_s = rotation_epoch_s + 60.0
    kms.complete_robot_key_rotation(v1_cert.cert_id, now_epoch_s=post_rot_epoch_s)
    post_rot_v1_replay = kms.verify_robot(v1_cert, now_epoch_s=post_rot_epoch_s + 5.0)
    post_rot_v2_active = kms.verify_robot(v2_cert, now_epoch_s=post_rot_epoch_s + 5.0)

    # 3. Revoke compromised robot-munich-02 via SignedCRL
    compromise_epoch_s = post_rot_epoch_s + 30.0
    compromised_cert = leaf_certs["robot-munich-02"]
    kms.revoke_certificate(
        compromised_cert.cert_id,
        reason="key_compromise_detected",
        now_epoch_s=compromise_epoch_s,
    )
    compromised_replay = kms.verify_robot(
        compromised_cert, now_epoch_s=compromise_epoch_s + 5.0
    )

    # 4. Adversarial fail-closed tests
    # 4a. Expired cert
    expired_res = kms.verify_robot(
        leaf_certs["robot-austin-02"],
        now_epoch_s=base_epoch_s + 90_000.0,
    )

    # 4b. Forged signature on leaf cert
    forged_leaf = RobotLeafCert(
        schema=leaf_certs["robot-munich-01"].schema,
        cert_id=leaf_certs["robot-munich-01"].cert_id,
        role=leaf_certs["robot-munich-01"].role,
        robot_id=leaf_certs["robot-munich-01"].robot_id,
        site_id=leaf_certs["robot-munich-01"].site_id,
        embodiment=leaf_certs["robot-munich-01"].embodiment,
        subject_pub_pem=leaf_certs["robot-munich-01"].subject_pub_pem,
        subject_key_id=leaf_certs["robot-munich-01"].subject_key_id,
        issuer_id=leaf_certs["robot-munich-01"].issuer_id,
        issuer_key_id=leaf_certs["robot-munich-01"].issuer_key_id,
        not_before_epoch_s=leaf_certs["robot-munich-01"].not_before_epoch_s,
        not_after_epoch_s=leaf_certs["robot-munich-01"].not_after_epoch_s,
        key_version=leaf_certs["robot-munich-01"].key_version,
        algorithm="Ed25519",
        payload_sha256=leaf_certs["robot-munich-01"].payload_sha256,
        signature_b64=base64.b64encode(b"forged-leaf-ed25519-signature").decode("ascii"),
        physical_execution_authorized=False,
    )
    forged_res = verify_robot_cert_chain(
        leaf_cert=forged_leaf,
        intermediate_cert=munich_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=compromise_epoch_s + 5.0,
        min_crl_version=kms.highest_seen_crl_version,
    )

    # 4c. Cross-site spoofing (site-austin leaf presented under site-munich intermediate)
    cross_site_res = verify_robot_cert_chain(
        leaf_cert=v2_cert,
        intermediate_cert=munich_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=compromise_epoch_s + 5.0,
        min_crl_version=kms.highest_seen_crl_version,
    )

    # 4d. Stale/downgraded CRL replay attempting to resurrect revoked v1 cert
    stale_crl_res = kms.verify_robot(
        v1_cert,
        now_epoch_s=compromise_epoch_s + 5.0,
        crl=crl_before_revocation,
    )

    adversarial_results = {
        "expired_cert": expired_res,
        "forged_signature": forged_res,
        "cross_site_spoofing": cross_site_res,
        "revoked_v1_replay": post_rot_v1_replay,
        "revoked_compromised_replay": compromised_replay,
        "stale_crl_downgrade": stale_crl_res,
    }
    fail_open_count = sum(
        1
        for res in adversarial_results.values()
        if res.verified or not res.quarantined or res.physical_execution_authorized
    )

    all_checks_passed = (
        root_self_trust_ok
        and all_initial_valid
        and grace_v1_res.verified
        and grace_v2_res.verified
        and v1_cert.key_version == 1
        and v2_cert.key_version == 2
        and post_rot_v2_active.verified
        and not post_rot_v1_replay.verified
        and post_rot_v1_replay.quarantined
        and not compromised_replay.verified
        and compromised_replay.quarantined
        and not expired_res.verified
        and expired_res.quarantined
        and not forged_res.verified
        and forged_res.quarantined
        and not cross_site_res.verified
        and cross_site_res.quarantined
        and not stale_crl_res.verified
        and stale_crl_res.quarantined
        and fail_open_count == 0
    )

    demo_body: dict[str, Any] = {
        "schema": "gpai.zero_trust_kms_demo.v1",
        "root_ca_id": kms.root_ca.ca_id,
        "root_self_trust_verified": root_self_trust_ok,
        "provisioned_sites": sorted([austin_ca.site_id, munich_ca.site_id]),
        "provisioned_robots": [spec[0] for spec in robot_specs],
        "initial_chain_verifications": {
            rid: {
                "verified": res.verified,
                "quarantined": res.quarantined,
                "site_id": res.site_id,
                "leaf_key_version": res.leaf_key_version,
                "physical_execution_authorized": res.physical_execution_authorized,
            }
            for rid, res in sorted(initial_verifications.items())
        },
        "zero_downtime_rotation": {
            "robot_id": "robot-austin-01",
            "old_key_version": v1_cert.key_version,
            "new_key_version": v2_cert.key_version,
            "grace_window_v1_verified": grace_v1_res.verified,
            "grace_window_v2_verified": grace_v2_res.verified,
            "post_revocation_v2_verified": post_rot_v2_active.verified,
            "post_revocation_v1_quarantined": post_rot_v1_replay.quarantined,
            "final_crl_version": kms.current_crl.crl_version,
        },
        "adversarial_checks": {
            name: {
                "verified": res.verified,
                "quarantined": res.quarantined,
                "reasons": list(res.reasons),
                "physical_execution_authorized": res.physical_execution_authorized,
            }
            for name, res in sorted(adversarial_results.items())
        },
        "fail_open_count": fail_open_count,
        "all_checks_passed": all_checks_passed,
        "physical_execution_authorized": False,
    }
    demo_body["report_sha256"] = sha256_bytes(canonical_json_bytes(demo_body))
    return demo_body
