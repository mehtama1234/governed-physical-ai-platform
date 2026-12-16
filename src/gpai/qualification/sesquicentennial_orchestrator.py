"""GPAI v150.0.0 — Sesquicentennial 10-Domain Qualification Orchestrator.

Executes 10 live internal GPAI safety, attestation, compliance, mesh, and formal
verification suites spanning v105..v145 in a single deterministic orchestration:

  1. ``thermal_shield``     (v105) — ``gpai.robotics.thermal_power_shield``
  2. ``geofence_utm``       (v110) — ``gpai.robotics.geofence_utm``
  3. ``r2r_broadcast``      (v115) — ``gpai.mesh.r2r_safety_broadcast``
  4. ``blackbox_recorder``  (v120) — ``gpai.attestation.blackbox_flight_recorder``
  5. ``pqc_verify``         (v125) — ``gpai.attestation.pqc_hash_signatures``
  6. ``coop_load``          (v130) — ``gpai.robotics.cooperative_load_shield``
  7. ``tactile_grasp``      (v135) — ``gpai.robotics.tactile_grasp_shield``
  8. ``residency_redactor`` (v140) — ``gpai.compliance.data_residency_redactor``
  9. ``atex_shield``        (v145) — ``gpai.robotics.atex_hazmat_shield``
 10. ``fmeda_dc``           (v145) — ``gpai.formal.fmeda_dc_verifier``

For each domain, computes a canonical SHA-256 digest, enforces ``all_passed == True``,
``fail_open_count == 0``, and ``physical_execution_authorized is False``, builds a
deterministic binary SHA-256 Merkle root over all 10 domain digests, and seals a
``SesquicentennialCertificate`` with HMAC-SHA256.

Zero third-party dependencies (Python 3.12 stdlib + internal ``gpai`` modules only).
Unconditional ``physical_execution_authorized: False`` on every record, certificate,
and suite output.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from gpai.attestation.blackbox_flight_recorder import run_v120_blackbox_recorder_suite
from gpai.attestation.pqc_hash_signatures import run_v125_pqc_suite
from gpai.compliance.data_residency_redactor import run_v140_residency_redactor_suite
from gpai.formal.fmeda_dc_verifier import run_v145_fmeda_dc_suite
from gpai.mesh.r2r_safety_broadcast import run_v115_r2r_broadcast_suite
from gpai.robotics.atex_hazmat_shield import run_v145_atex_hazmat_suite
from gpai.robotics.cooperative_load_shield import run_v130_coop_load_suite
from gpai.robotics.geofence_utm import run_v110_geofence_utm_suite
from gpai.robotics.tactile_grasp_shield import run_v135_tactile_grasp_suite
from gpai.robotics.thermal_power_shield import run_v105_thermal_power_suite

SESQUICENTENNIAL_SCHEMA_VERSION: str = "gpai.v150.sesquicentennial.v1"
EXPECTED_DOMAIN_COUNT: int = 10
DEFAULT_SESQUICENTENNIAL_SIGNING_KEY: bytes = hashlib.sha256(
    b"gpai.v150.sesquicentennial.attestation.v1"
).digest()

_HEX_CHARS = frozenset("0123456789abcdef")

DomainRunner = Callable[[], dict[str, Any]]
DomainSpec = tuple[str, str, DomainRunner]

DEFAULT_DOMAIN_SPECS: tuple[DomainSpec, ...] = (
    ("thermal_shield", "v105", run_v105_thermal_power_suite),
    ("geofence_utm", "v110", run_v110_geofence_utm_suite),
    ("r2r_broadcast", "v115", run_v115_r2r_broadcast_suite),
    ("blackbox_recorder", "v120", run_v120_blackbox_recorder_suite),
    ("pqc_verify", "v125", run_v125_pqc_suite),
    ("coop_load", "v130", run_v130_coop_load_suite),
    ("tactile_grasp", "v135", run_v135_tactile_grasp_suite),
    ("residency_redactor", "v140", run_v140_residency_redactor_suite),
    ("atex_shield", "v145", run_v145_atex_hazmat_suite),
    ("fmeda_dc", "v145", run_v145_fmeda_dc_suite),
)


def _normalize_signing_key(signing_key: bytes | str | None) -> bytes:
    """Return raw signing key bytes, falling back to the deterministic default."""
    if signing_key is None:
        return DEFAULT_SESQUICENTENNIAL_SIGNING_KEY
    if isinstance(signing_key, bytes):
        if not signing_key:
            raise ValueError("signing_key must be non-empty")
        return signing_key
    if isinstance(signing_key, str):
        encoded = signing_key.encode("utf-8")
        if not encoded:
            raise ValueError("signing_key must be non-empty")
        return encoded
    raise TypeError("signing_key must be bytes, str, or None")


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serialize *payload* into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _canonical_sha256(payload: Any) -> str:
    """Return the lowercase hex SHA-256 digest of *payload*'s canonical JSON."""
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


def _compute_hmac_sha256(payload: Any, signing_key: bytes) -> str:
    """Return the lowercase hex HMAC-SHA256 digest over *payload*'s canonical JSON."""
    return hmac.new(
        signing_key,
        _canonical_json_bytes(payload),
        hashlib.sha256,
    ).hexdigest()


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff *value* is a 64-character lowercase hexadecimal digest."""
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX_CHARS for ch in value)
    )


def compute_merkle_root(leaf_digests: Sequence[str]) -> str:
    """Compute a deterministic domain-separated binary SHA-256 Merkle root.

    Odd-width levels duplicate their rightmost node so every level is strictly
    binary and reproducible across platforms.
    """
    if not leaf_digests:
        raise ValueError("leaf_digests must be non-empty")

    current: list[str] = [
        hashlib.sha256(f"gpai.v150.leaf:{digest}".encode("utf-8")).hexdigest()
        for digest in leaf_digests
    ]
    while len(current) > 1:
        next_level: list[str] = []
        for idx in range(0, len(current), 2):
            left = current[idx]
            right = current[idx + 1] if idx + 1 < len(current) else current[idx]
            parent = hashlib.sha256(
                f"gpai.v150.node:{left}:{right}".encode("utf-8")
            ).hexdigest()
            next_level.append(parent)
        current = next_level
    return current[0]


@dataclass(frozen=True)
class DomainExecutionRecord:
    """Immutable execution record for a single GPAI domain suite."""

    domain_id: str
    version_origin: str
    passed: bool
    fail_open_count: int
    digest_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "domain_id": self.domain_id,
            "version_origin": self.version_origin,
            "passed": self.passed,
            "fail_open_count": self.fail_open_count,
            "digest_sha256": self.digest_sha256,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass(frozen=True)
class SesquicentennialCertificate:
    """Immutable HMAC-sealed 10-domain Sesquicentennial qualification certificate."""

    schema_version: str
    domain_count: int
    domains_passed: int
    all_passed: bool
    total_fail_open_count: int
    merkle_root_sha256: str
    domains: tuple[DomainExecutionRecord, ...]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of the certificate."""
        return {
            "schema_version": self.schema_version,
            "domain_count": self.domain_count,
            "domains_passed": self.domains_passed,
            "all_passed": self.all_passed,
            "total_fail_open_count": self.total_fail_open_count,
            "merkle_root_sha256": self.merkle_root_sha256,
            "domains": [domain.to_dict() for domain in self.domains],
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


def _unsigned_certificate_payload(cert_dict: dict[str, Any]) -> dict[str, Any]:
    """Extract the canonical unsigned payload covered by ``attestation_hmac``."""
    return {
        "schema_version": cert_dict["schema_version"],
        "domain_count": cert_dict["domain_count"],
        "domains_passed": cert_dict["domains_passed"],
        "all_passed": cert_dict["all_passed"],
        "total_fail_open_count": cert_dict["total_fail_open_count"],
        "merkle_root_sha256": cert_dict["merkle_root_sha256"],
        "domains": cert_dict["domains"],
        "physical_execution_authorized": cert_dict["physical_execution_authorized"],
    }


def _extract_domain_record(
    domain_id: str,
    version_origin: str,
    suite_output: dict[str, Any],
) -> DomainExecutionRecord:
    """Convert a raw domain suite output dict into a strict ``DomainExecutionRecord``."""
    digest = _canonical_sha256(suite_output)
    raw_all_passed = suite_output.get("all_passed") is True
    raw_phys = suite_output.get("physical_execution_authorized")
    phys_safe = raw_phys is False

    raw_fail_open = suite_output.get("fail_open_count", 0)
    if isinstance(raw_fail_open, bool) or not isinstance(raw_fail_open, int):
        fail_open_count = 1
    else:
        fail_open_count = raw_fail_open if raw_fail_open >= 0 else 1

    passed = raw_all_passed and fail_open_count == 0 and phys_safe
    return DomainExecutionRecord(
        domain_id=domain_id,
        version_origin=version_origin,
        passed=passed,
        fail_open_count=fail_open_count,
        digest_sha256=digest,
        physical_execution_authorized=False,
    )


class SesquicentennialOrchestrator:
    """Runs 10 internal GPAI v105..v145 suites and seals a Merkle + HMAC certificate."""

    def __init__(
        self,
        *,
        signing_key: bytes | str | None = None,
        domain_specs: Sequence[DomainSpec] | None = None,
    ) -> None:
        self.signing_key: bytes = _normalize_signing_key(signing_key)
        self.domain_specs: tuple[DomainSpec, ...] = (
            tuple(domain_specs) if domain_specs is not None else DEFAULT_DOMAIN_SPECS
        )

    def run_domains(self) -> tuple[DomainExecutionRecord, ...]:
        """Execute each configured domain suite and return immutable execution records."""
        records: list[DomainExecutionRecord] = []
        for domain_id, version_origin, runner in self.domain_specs:
            try:
                output = runner()
                if not isinstance(output, dict):
                    raise TypeError("suite runner did not return a dict")
                record = _extract_domain_record(domain_id, version_origin, output)
            except Exception as exc:
                error_digest = _canonical_sha256(
                    {
                        "domain_id": domain_id,
                        "version_origin": version_origin,
                        "error_type": type(exc).__name__,
                    }
                )
                record = DomainExecutionRecord(
                    domain_id=domain_id,
                    version_origin=version_origin,
                    passed=False,
                    fail_open_count=1,
                    digest_sha256=error_digest,
                    physical_execution_authorized=False,
                )
            records.append(record)
        return tuple(records)

    def seal_certificate(
        self, domains: Sequence[DomainExecutionRecord]
    ) -> SesquicentennialCertificate:
        """Build the Merkle root over *domains* and seal an HMAC-SHA256 certificate."""
        domain_tuple = tuple(domains)
        if not domain_tuple:
            raise ValueError("domains must be non-empty")

        domain_count = len(domain_tuple)
        domains_passed = sum(
            1
            for d in domain_tuple
            if d.passed is True
            and d.fail_open_count == 0
            and d.physical_execution_authorized is False
        )
        total_fail_open_count = sum(d.fail_open_count for d in domain_tuple)
        all_passed = (
            domain_count == EXPECTED_DOMAIN_COUNT
            and domains_passed == domain_count
            and total_fail_open_count == 0
            and all(d.physical_execution_authorized is False for d in domain_tuple)
        )
        merkle_root = compute_merkle_root([d.digest_sha256 for d in domain_tuple])

        unsigned_payload: dict[str, Any] = {
            "schema_version": SESQUICENTENNIAL_SCHEMA_VERSION,
            "domain_count": domain_count,
            "domains_passed": domains_passed,
            "all_passed": all_passed,
            "total_fail_open_count": total_fail_open_count,
            "merkle_root_sha256": merkle_root,
            "domains": [d.to_dict() for d in domain_tuple],
            "physical_execution_authorized": False,
        }
        attestation_hmac = _compute_hmac_sha256(unsigned_payload, self.signing_key)
        return SesquicentennialCertificate(
            schema_version=SESQUICENTENNIAL_SCHEMA_VERSION,
            domain_count=domain_count,
            domains_passed=domains_passed,
            all_passed=all_passed,
            total_fail_open_count=total_fail_open_count,
            merkle_root_sha256=merkle_root,
            domains=domain_tuple,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )

    def run(self) -> SesquicentennialCertificate:
        """Execute all 10 domain suites and return the sealed certificate."""
        records = self.run_domains()
        return self.seal_certificate(records)


def verify_sesquicentennial_certificate(
    cert: SesquicentennialCertificate | dict[str, Any],
    *,
    signing_key: bytes | str | None = None,
) -> bool:
    """Strictly verify a ``SesquicentennialCertificate`` (or its dict representation).

    Fail-closed: returns ``False`` on any tampered domain digest, tampered Merkle
    root, tampered HMAC, missing/extra domains, ``fail_open_count != 0``, failed
    domain, or ``physical_execution_authorized != False``.
    """
    try:
        key_bytes = _normalize_signing_key(signing_key)
    except (TypeError, ValueError):
        return False

    if isinstance(cert, SesquicentennialCertificate):
        cert_dict = cert.to_dict()
    elif isinstance(cert, dict):
        cert_dict = cert
    else:
        return False

    required_keys = (
        "schema_version",
        "domain_count",
        "domains_passed",
        "all_passed",
        "total_fail_open_count",
        "merkle_root_sha256",
        "domains",
        "attestation_hmac",
        "physical_execution_authorized",
    )
    if any(k not in cert_dict for k in required_keys):
        return False

    if cert_dict["schema_version"] != SESQUICENTENNIAL_SCHEMA_VERSION:
        return False

    if cert_dict["physical_execution_authorized"] is not False:
        return False

    domains = cert_dict["domains"]
    if not isinstance(domains, list) or len(domains) != EXPECTED_DOMAIN_COUNT:
        return False

    domain_count = cert_dict["domain_count"]
    if isinstance(domain_count, bool) or domain_count != len(domains):
        return False

    total_fail_open = cert_dict["total_fail_open_count"]
    if isinstance(total_fail_open, bool) or not isinstance(total_fail_open, int):
        return False
    if total_fail_open != 0:
        return False

    domains_passed = cert_dict["domains_passed"]
    if isinstance(domains_passed, bool) or domains_passed != len(domains):
        return False

    if cert_dict["all_passed"] is not True:
        return False

    leaf_digests: list[str] = []
    seen_ids: set[str] = set()
    sum_fail_open = 0
    for item in domains:
        if not isinstance(item, dict):
            return False
        domain_id = item.get("domain_id")
        version_origin = item.get("version_origin")
        if not isinstance(domain_id, str) or not domain_id or domain_id in seen_ids:
            return False
        if not isinstance(version_origin, str) or not version_origin:
            return False
        seen_ids.add(domain_id)

        if item.get("physical_execution_authorized") is not False:
            return False
        if item.get("passed") is not True:
            return False

        d_fail_open = item.get("fail_open_count")
        if isinstance(d_fail_open, bool) or not isinstance(d_fail_open, int):
            return False
        if d_fail_open != 0:
            return False
        sum_fail_open += d_fail_open

        digest = item.get("digest_sha256")
        if not _is_valid_sha256_hex(digest):
            return False
        leaf_digests.append(digest)

    if sum_fail_open != total_fail_open:
        return False

    merkle_root = cert_dict["merkle_root_sha256"]
    if not _is_valid_sha256_hex(merkle_root):
        return False
    expected_merkle_root = compute_merkle_root(leaf_digests)
    if not hmac.compare_digest(merkle_root, expected_merkle_root):
        return False

    provided_hmac = cert_dict["attestation_hmac"]
    if not _is_valid_sha256_hex(provided_hmac):
        return False
    unsigned_payload = _unsigned_certificate_payload(cert_dict)
    expected_hmac = _compute_hmac_sha256(unsigned_payload, key_bytes)
    if not hmac.compare_digest(provided_hmac, expected_hmac):
        return False

    return True


def run_v150_sesquicentennial_suite(
    *,
    signing_key: bytes | str | None = None,
) -> dict[str, Any]:
    """Run the GPAI v150.0.0 10-domain Sesquicentennial suite with tamper checks."""
    key_bytes = _normalize_signing_key(signing_key)
    orchestrator = SesquicentennialOrchestrator(signing_key=key_bytes)
    cert = orchestrator.run()
    cert_verified = verify_sesquicentennial_certificate(cert, signing_key=key_bytes)

    # Negative tamper check 1: tampered domain digest
    tampered_digest_domains = (
        replace(cert.domains[0], digest_sha256="0" * 64),
        *cert.domains[1:],
    )
    tampered_digest_cert = replace(cert, domains=tampered_digest_domains)
    digest_tamper_rejected = not verify_sesquicentennial_certificate(
        tampered_digest_cert, signing_key=key_bytes
    )

    # Negative tamper check 2: tampered Merkle root
    tampered_merkle_cert = replace(cert, merkle_root_sha256="f" * 64)
    merkle_tamper_rejected = not verify_sesquicentennial_certificate(
        tampered_merkle_cert, signing_key=key_bytes
    )

    # Negative tamper check 3: tampered HMAC
    tampered_hmac_cert = replace(cert, attestation_hmac="a" * 64)
    hmac_tamper_rejected = not verify_sesquicentennial_certificate(
        tampered_hmac_cert, signing_key=key_bytes
    )

    # Negative tamper check 4: fail_open_count > 0 (even if re-signed with valid key)
    tampered_fail_open_dict = copy.deepcopy(cert.to_dict())
    tampered_fail_open_dict["domains"][0]["fail_open_count"] = 1
    tampered_fail_open_dict["total_fail_open_count"] = 1
    tampered_fail_open_dict["attestation_hmac"] = _compute_hmac_sha256(
        _unsigned_certificate_payload(tampered_fail_open_dict), key_bytes
    )
    fail_open_tamper_rejected = not verify_sesquicentennial_certificate(
        tampered_fail_open_dict, signing_key=key_bytes
    )

    # Negative tamper check 5: physical_execution_authorized=True (even if re-signed)
    tampered_phys_dict = copy.deepcopy(cert.to_dict())
    tampered_phys_dict["physical_execution_authorized"] = True
    tampered_phys_dict["attestation_hmac"] = _compute_hmac_sha256(
        _unsigned_certificate_payload(tampered_phys_dict), key_bytes
    )
    phys_escalation_rejected = not verify_sesquicentennial_certificate(
        tampered_phys_dict, signing_key=key_bytes
    )

    tamper_checks = {
        "domain_digest_tamper_rejected": digest_tamper_rejected,
        "merkle_root_tamper_rejected": merkle_tamper_rejected,
        "hmac_tamper_rejected": hmac_tamper_rejected,
        "fail_open_tamper_rejected": fail_open_tamper_rejected,
        "physical_execution_escalation_rejected": phys_escalation_rejected,
    }

    all_passed = (
        cert.all_passed is True
        and cert_verified is True
        and cert.total_fail_open_count == 0
        and cert.domain_count == EXPECTED_DOMAIN_COUNT
        and cert.physical_execution_authorized is False
        and all(tamper_checks.values())
    )

    return {
        "schema_version": SESQUICENTENNIAL_SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": cert.total_fail_open_count,
        "domain_count": cert.domain_count,
        "domains_passed": cert.domains_passed,
        "merkle_root_sha256": cert.merkle_root_sha256,
        "certificate_verified": cert_verified,
        "tamper_checks": tamper_checks,
        "certificate": cert.to_dict(),
        "physical_execution_authorized": False,
    }
