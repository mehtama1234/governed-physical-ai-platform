"""Automated Regulatory Conformity Dossier & Flight Recorder Verifier (ADR-007).

Aggregates live qualification evidence, 7-mission industrial benchmarks, Merkle-anchored
audit ledger proofs, CycloneDX 1.5 SBOM, PII/secret scan results, and structured
conformity checklists for:
  - ISO 10218-2 (Industrial Robot Safety)
  - IEC 61508 (Functional Safety Advisory Boundary)
  - NIST AI RMF 1.0 (Govern / Map / Measure / Manage)
  - EU AI Act (High-Risk AI Systems Articles 9-15)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hmac
import json
from pathlib import Path
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.harness import AuditLedger, MerkleLedgerAnchor
from gpai.release.streams.compliance_iso_map import validate_compliance_map
from gpai.release.streams.pii_secret_gate import scan_directory
from gpai.release.streams.supply_chain_sbom import audit_supply_chain


DEFAULT_DOSSIER_CONTEXT = b"gpai.conformity.dossier.v1"


@dataclass(frozen=True)
class DossierVerificationResult:
    verified: bool
    signature_valid: bool
    merkle_proof_valid: bool
    all_frameworks_passed: bool
    claim_boundary_preserved: bool
    reasons: tuple[str, ...]


def _sign_body(body: dict[str, Any], key: bytes) -> tuple[str, str]:
    raw = canonical_json_bytes(body)
    digest = sha256_bytes(raw)
    sig = hmac.new(key, raw, "sha256").hexdigest()
    return digest, sig


def generate_conformity_dossier(
    *,
    repo_root: Path,
    output_path: Path | None = None,
    signing_context: bytes = DEFAULT_DOSSIER_CONTEXT,
) -> dict[str, Any]:
    """Generate a canonically signed regulatory conformity dossier from live repo evidence."""
    artifacts_dir = repo_root / "artifacts"
    readiness_path = artifacts_dir / "release_readiness.json"
    benchmarks_path = artifacts_dir / "benchmarks.json"
    ledger_path = artifacts_dir / "audit_ledger.jsonl"

    readiness = json.loads(readiness_path.read_text(encoding="utf-8")) if readiness_path.is_file() else {}
    benchmarks = json.loads(benchmarks_path.read_text(encoding="utf-8")) if benchmarks_path.is_file() else {}

    sbom_audit = audit_supply_chain(repo_root)
    iso_audit = validate_compliance_map(repo_root)
    pii_clean = all(
        scan_directory(repo_root / sub).passed
        for sub in ("src", "docs", "site", "artifacts", "factory")
        if (repo_root / sub).exists()
    )

    merkle_section: dict[str, Any] = {
        "ledger_present": ledger_path.is_file(),
        "entry_count": 0,
        "merkle_root": "",
        "sample_proof_verified": False,
    }
    if ledger_path.is_file():
        ledger = AuditLedger(ledger_path)
        count = ledger.verify()
        if count > 0:
            anchor = MerkleLedgerAnchor(ledger)
            checkpoint = anchor.create_checkpoint()
            proof = anchor.generate_proof(0)
            merkle_section = {
                "ledger_present": True,
                "entry_count": checkpoint.entry_count,
                "merkle_root": checkpoint.merkle_root,
                "sample_leaf_index": proof.leaf_index,
                "sample_leaf_hash": proof.leaf_hash,
                "sample_proof_depth": len(proof.steps),
                "sample_proof_verified": anchor.verify_entry_inclusion(proof, checkpoint),
            }

    readiness_ok = bool(readiness.get("overall_passed", False))
    benchmarks_ok = bool(benchmarks.get("all_passed", False))
    iso_ok = len(iso_audit.broken_links) == 0 and iso_audit.total_controls >= 12
    sbom_ok = bool(sbom_audit.compliant)
    merkle_ok = bool(merkle_section["sample_proof_verified"])
    physical_auth = bool(readiness.get("claim_boundary", {}).get("physical_execution_authorized", False))

    frameworks = {
        "ISO_10218_2": {
            "scope": "Industrial robot safety & dual-channel E-Stop / workspace invariants",
            "passed": readiness_ok and benchmarks_ok and iso_ok,
            "evidence_refs": ["artifacts/release_readiness.json", "artifacts/benchmarks.json"],
        },
        "IEC_61508_ADVISORY": {
            "scope": "Functional safety software boundary (complements hardware Safety PLC)",
            "passed": readiness_ok and iso_ok and (not physical_auth),
            "evidence_refs": ["docs/FMEA.md", "docs/architecture/ADR-001-non-compensatory-harness.md"],
        },
        "NIST_AI_RMF_1_0": {
            "scope": "Govern, Map, Measure, Manage (OOD, Goodhart, CVaR DR, SBOM, PII)",
            "passed": benchmarks_ok and sbom_ok and pii_clean and iso_ok,
            "evidence_refs": ["artifacts/benchmarks.json", "src/gpai/release/streams/compliance_iso_map.py"],
        },
        "EU_AI_ACT_HIGH_RISK": {
            "scope": "Articles 9-15 Risk Management, Record-Keeping, Transparency, Robustness & Oversight",
            "passed": readiness_ok and benchmarks_ok and merkle_ok and pii_clean and (not physical_auth),
            "evidence_refs": ["artifacts/audit_ledger.jsonl", "docs/specs/SPEC_V2.md"],
        },
    }

    body: dict[str, Any] = {
        "schema": "gpai.conformity_dossier.v1",
        "claim_boundary": {
            "physical_execution_authorized": False,
            "verified_rung": "L1-loopback-hil-and-native-rt",
            "statement": (
                "Software, twin, localhost HIL, native C99 hot-path, and offline replay evidence verified; "
                "physical actuator authority requires certified hardware Safety PLC commissioning."
            ),
        },
        "evidence_digests": {
            "release_readiness_sha256": sha256_bytes(readiness_path.read_bytes()) if readiness_path.is_file() else "",
            "benchmarks_sha256": sha256_bytes(benchmarks_path.read_bytes()) if benchmarks_path.is_file() else "",
            "audit_ledger_sha256": sha256_bytes(ledger_path.read_bytes()) if ledger_path.is_file() else "",
        },
        "gates": {
            "qualification_passed": readiness_ok,
            "industrial_benchmarks_passed": benchmarks_ok,
            "benchmark_mission_count": len(benchmarks.get("missions", [])),
            "sbom_compliant": sbom_ok,
            "sbom_components": len(sbom_audit.sbom["components"]),
            "iso_controls_verified": iso_audit.total_controls,
            "iso_broken_links": len(iso_audit.broken_links),
            "pii_clean": pii_clean,
        },
        "flight_recorder": merkle_section,
        "regulatory_frameworks": frameworks,
    }

    digest, signature = _sign_body(body, signing_context)
    dossier = {
        **body,
        "attestation": {
            "payload_sha256": digest,
            "hmac_sha256": signature,
            "algorithm": "HMAC-SHA256-canonical-json",
        },
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(dossier, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return dossier


def verify_conformity_dossier(
    dossier: dict[str, Any],
    *,
    signing_context: bytes = DEFAULT_DOSSIER_CONTEXT,
) -> DossierVerificationResult:
    """Independently verify signature, Merkle proof flag, claim boundary, and framework gates."""
    reasons: list[str] = []
    att = dossier.get("attestation", {})
    body = {k: v for k, v in dossier.items() if k != "attestation"}
    expected_digest, expected_sig = _sign_body(body, signing_context)

    sig_valid = (
        isinstance(att, dict)
        and hmac.compare_digest(str(att.get("payload_sha256", "")), expected_digest)
        and hmac.compare_digest(str(att.get("hmac_sha256", "")), expected_sig)
    )
    if not sig_valid:
        reasons.append("attestation_signature_mismatch")

    fr = dossier.get("flight_recorder", {})
    merkle_ok = bool(fr.get("sample_proof_verified", False)) and len(str(fr.get("merkle_root", ""))) == 64
    if not merkle_ok:
        reasons.append("flight_recorder_merkle_invalid")

    cb = dossier.get("claim_boundary", {})
    claim_ok = cb.get("physical_execution_authorized") is False
    if not claim_ok:
        reasons.append("claim_boundary_violation")

    frameworks = dossier.get("regulatory_frameworks", {})
    fw_ok = bool(frameworks) and all(bool(v.get("passed", False)) for v in frameworks.values())
    if not fw_ok:
        reasons.append("regulatory_framework_gate_failed")

    verified = sig_valid and merkle_ok and claim_ok and fw_ok
    return DossierVerificationResult(
        verified=verified,
        signature_valid=sig_valid,
        merkle_proof_valid=merkle_ok,
        all_frameworks_passed=fw_ok,
        claim_boundary_preserved=claim_ok,
        reasons=tuple(reasons),
    )


def verify_conformity_dossier_file(
    path: Path,
    *,
    signing_context: bytes = DEFAULT_DOSSIER_CONTEXT,
) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return asdict(verify_conformity_dossier(data, signing_context=signing_context))
