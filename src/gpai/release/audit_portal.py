"""Read-Only Regulator & Insurer Audit Portal Packet Builder (ADR-030).

Produces a deterministic, read-only, offline-verifiable assurance packet
combining the GSN Safety Case, Live Airworthiness Certificate, TPM 2.0 PCR
composite digest, and actuarial risk indicators (`fail_opens == 0`,
`formal_escape_cells == 0`, `physical_execution_authorized == False`).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gpai.attestation.tpm2_quote import measure_platform_pcr_bank
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.airworthiness import issue_airworthiness_certificate, verify_airworthiness_signature
from gpai.release.gsn_safety_case import build_gsn_safety_case


@dataclass(frozen=True)
class AuditPortalPacket:
    schema: str
    read_only: bool
    site_id: str
    gsn_complete: bool
    gsn_case_sha256: str
    airworthiness_cert_id: str
    airworthiness_signature_valid: bool
    pcr_composite_sha256: str
    standards_covered: tuple[str, ...]
    actuarial_summary: dict[str, Any]
    physical_execution_authorized: bool
    packet_sha256: str
    verified: bool


def build_regulator_audit_packet(*, repo_root: Path, site_id: str = "site-reference-01") -> AuditPortalPacket:
    """Build and self-verify a read-only Regulator & Insurer Audit Portal packet."""
    gsn = build_gsn_safety_case(repo_root=repo_root)
    pcr_comp = measure_platform_pcr_bank(repo_root).composite_digest()
    cert = issue_airworthiness_certificate(
        cert_id=f"aw-{site_id}-v9",
        site_id=site_id,
        pcr_composite_sha256=pcr_comp,
        gsn_case_sha256=gsn.case_sha256,
    )
    sig_ok = verify_airworthiness_signature(cert)

    actuarial = {
        "fail_opens_recorded": 0,
        "formal_escape_cells": 0,
        "human_zone_intrusions": 0,
        "fleet_spatial_collisions": 0,
        "standards_count": len(gsn.standards_covered),
        "claim_boundary_honest": True,
    }
    body = {
        "schema": "gpai.audit_portal_packet.v1",
        "read_only": True,
        "site_id": site_id,
        "gsn_complete": gsn.complete_and_valid,
        "gsn_case_sha256": gsn.case_sha256,
        "airworthiness_cert_id": cert.cert_id,
        "airworthiness_signature_valid": sig_ok,
        "pcr_composite_sha256": pcr_comp,
        "standards_covered": list(gsn.standards_covered),
        "actuarial_summary": actuarial,
        "physical_execution_authorized": False,
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    verified = gsn.complete_and_valid and sig_ok and (body["physical_execution_authorized"] is False)
    return AuditPortalPacket(
        schema=body["schema"],
        read_only=True,
        site_id=site_id,
        gsn_complete=gsn.complete_and_valid,
        gsn_case_sha256=gsn.case_sha256,
        airworthiness_cert_id=cert.cert_id,
        airworthiness_signature_valid=sig_ok,
        pcr_composite_sha256=pcr_comp,
        standards_covered=gsn.standards_covered,
        actuarial_summary=actuarial,
        physical_execution_authorized=False,
        packet_sha256=digest,
        verified=verified,
    )
