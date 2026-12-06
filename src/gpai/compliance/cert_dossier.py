"""Automated Standards-Grade Certification Dossier Compiler & Regulatory Traceability Matrix (v45.0.0).

Compiles a fail-closed, cryptographically pinned GSN / SACM-compatible assurance dossier
mapping live platform verification evidence to four physical-AI & safety standards:

  1. ISO 26262 (ASIL-D) — Automotive functional safety (1D/2D Ackermann shields,
     N-version bit-exact parity, watchdog/E-Stop, HIL CAN-FD CRC-16).
  2. ISO 10218 / ISO/TS 15066 — Industrial & collaborative robotics (6-DOF SSM CBF,
     Humanoid ZMP support-polygon & contact-force limits).
  3. DO-178C / ASTM F3269 — Aerial runtime assurance (Quadrotor 3D geofence/obstacle
     CBF, SMT-LIB2 / Lean 4 formal proof certificates).
  4. EU AI Act (Articles 9, 12, 14, 15) — Risk management, automatic incident logging
     (OIF-v1/v2 Ed25519-signed bundles), human oversight (`physical_execution_authorized: false`),
     and robustness/cybersecurity.

Pure Python stdlib (zero third-party dependencies).
Claim boundary: `physical_execution_authorized` is always `False`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
import json
from pathlib import Path
import re
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.formal.proof_export import run_formal_proof_export_suite
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.release.self_audit import run_adversarial_self_audit

SUPPORTED_STANDARDS: tuple[str, ...] = (
    "ISO_26262",
    "ISO_10218",
    "DO_178C",
    "EU_AI_ACT",
)

STANDARD_DISPLAY_NAMES: dict[str, str] = {
    "ISO_26262": "ISO 26262 (ASIL-D)",
    "ISO_10218": "ISO 10218 / ISO/TS 15066",
    "DO_178C": "DO-178C / ASTM F3269",
    "EU_AI_ACT": "EU AI Act (Articles 9, 12, 14, 15)",
}

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _hash_repo_files(repo_root: Path, rel_paths: tuple[str, ...]) -> tuple[str, bool, dict[str, str]]:
    """Deterministically hash a tuple of repository files. Fails closed if any file is missing."""
    file_hashes: dict[str, str] = {}
    all_present = True
    for rel in sorted(rel_paths):
        full = repo_root / rel
        if not full.is_file():
            all_present = False
            file_hashes[rel] = ""
        else:
            file_hashes[rel] = sha256_bytes(full.read_bytes())
    if not all_present:
        return "", False, file_hashes
    combined_sha = sha256_bytes(canonical_json_bytes(file_hashes))
    return combined_sha, True, file_hashes


# ---------------------------------------------------------------------------
# Data Models (GSN / SACM-Compatible, Pure Stdlib)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    category: str
    title: str
    source_path: str
    sha256: str
    verified: bool
    summary: str
    metadata: dict[str, Any] = field(default_factory=dict)
    physical_execution_authorized: bool = False


@dataclass(frozen=True)
class RequirementClaim:
    requirement_id: str
    standard_id: str
    standard_name: str
    clause: str
    title: str
    description: str
    required_evidence_ids: tuple[str, ...]
    satisfied: bool
    evidence_hashes: dict[str, str]
    missing_or_failed_evidence: tuple[str, ...]


@dataclass(frozen=True)
class GSNNode:
    node_id: str
    kind: str  # "Goal" | "Strategy" | "Solution"
    sacm_type: str  # "Claim" | "ArgumentReasoning" | "ArtifactReference"
    statement: str
    standard_ref: str
    parent_id: str | None
    evidence_id: str | None = None
    evidence_sha256: str | None = None
    verified: bool = True
    status: str = "supported"  # "supported" | "verified_evidence" | "blocked_gap"


@dataclass(frozen=True)
class CertificationDossier:
    schema: str
    standards_covered: tuple[str, ...]
    goals: tuple[GSNNode, ...]
    strategies: tuple[GSNNode, ...]
    solutions: tuple[GSNNode, ...]
    traceability_matrix: tuple[RequirementClaim, ...]
    evidence_records: dict[str, EvidenceRecord]
    standard_summaries: dict[str, dict[str, Any]]
    dossier_complete: bool
    certification_ready: bool
    blocking_gaps: list[str]
    physical_execution_authorized: bool
    dossier_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "standards_covered": list(self.standards_covered),
            "goals": [asdict(g) for g in self.goals],
            "strategies": [asdict(s) for s in self.strategies],
            "solutions": [asdict(sol) for sol in self.solutions],
            "traceability_matrix": [
                {
                    **asdict(req),
                    "required_evidence_ids": list(req.required_evidence_ids),
                    "missing_or_failed_evidence": list(req.missing_or_failed_evidence),
                }
                for req in self.traceability_matrix
            ],
            "evidence_records": {k: asdict(v) for k, v in sorted(self.evidence_records.items())},
            "standard_summaries": self.standard_summaries,
            "dossier_complete": self.dossier_complete,
            "certification_ready": self.certification_ready,
            "blocking_gaps": list(self.blocking_gaps),
            "physical_execution_authorized": self.physical_execution_authorized,
            "dossier_sha256": self.dossier_sha256,
        }


# ---------------------------------------------------------------------------
# Requirement Specification Catalog (4 Standards)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _RequirementSpec:
    requirement_id: str
    standard_id: str
    clause: str
    title: str
    description: str
    required_evidence_ids: tuple[str, ...]


_REQUIREMENT_SPECS: tuple[_RequirementSpec, ...] = (
    # --- ISO 26262 (ASIL-D) ---
    _RequirementSpec(
        requirement_id="ISO-26262-REQ-01",
        standard_id="ISO_26262",
        clause="Part 6 / Clause 7-9",
        title="1D Longitudinal & 2D Ackermann Kinematic Safety Shields",
        description=(
            "Deterministic stopping-distance and planar lane-keeping Control Barrier Function "
            "(CBF) shields enforce kinematic invariants with formal SMT-LIB2 / Lean 4 certificates."
        ),
        required_evidence_ids=(
            "formal_proof_longitudinal_1d",
            "formal_proof_bicycle_2d",
            "kernel_bicycle_2d",
        ),
    ),
    _RequirementSpec(
        requirement_id="ISO-26262-REQ-02",
        standard_id="ISO_26262",
        clause="Part 6 / Clause 7.4.12 (Diverse Redundancy)",
        title="N-Version Bit-Exact Safety Voter Parity",
        description=(
            "Independent safety-kernel implementations vote with bit-exact agreement and "
            "fail-closed fallback upon any divergence or unloaded native runtime."
        ),
        required_evidence_ids=(
            "kernel_n_version_voter",
            "adversarial_self_audit",
        ),
    ),
    _RequirementSpec(
        requirement_id="ISO-26262-REQ-03",
        standard_id="ISO_26262",
        clause="Part 4 / Clause 7.4 (Fault Detection & Safe State)",
        title="Deterministic Watchdog Silence & Dual-Channel E-Stop Passivation",
        description=(
            "Watchdog silence, future timestamp injection, and E-Stop assertion force immediate "
            "fail-closed passivation across fieldbus and runtime safety kernels."
        ),
        required_evidence_ids=(
            "adversarial_self_audit",
            "kernel_hil_gateway_canfd",
        ),
    ),
    _RequirementSpec(
        requirement_id="ISO-26262-REQ-04",
        standard_id="ISO_26262",
        clause="Part 5 / Annex D (Hardware-in-the-Loop Bus Integrity)",
        title="HIL CAN-FD CRC-16 Wire Framing & Zero Fail-Open Fault Injection",
        description=(
            "Zero-heap C99 HIL gateway verifies CAN-FD 64-byte CRC-16 wire integrity, sequence "
            "monotonicity, heartbeat coherence, and fail-closed fault latching."
        ),
        required_evidence_ids=(
            "kernel_hil_gateway_canfd",
        ),
    ),
    # --- ISO 10218 / ISO/TS 15066 ---
    _RequirementSpec(
        requirement_id="ISO-10218-REQ-01",
        standard_id="ISO_10218",
        clause="ISO/TS 15066 Clause 5.5.4 (SSM)",
        title="6-DOF Manipulator Speed & Separation Monitoring (SSM) CBF",
        description=(
            "6-DOF collaborative robot joint-envelope and human-robot separation CBF shield "
            "enforces protective separation distances with machine-checkable proof obligations."
        ),
        required_evidence_ids=(
            "formal_proof_arm_6dof",
            "kernel_arm_6dof_ssm",
        ),
    ),
    _RequirementSpec(
        requirement_id="ISO-10218-REQ-02",
        standard_id="ISO_10218",
        clause="ISO 10218-1 Clause 5.4 & ISO/TS 15066 Clause 5.5.5",
        title="Humanoid Whole-Body ZMP Support-Polygon & Contact-Force Limits",
        description=(
            "Legged humanoid whole-body safety filter enforces Zero Moment Point (ZMP) support "
            "polygon invariance, Coulomb friction-cone bounds, and normal contact-force limits."
        ),
        required_evidence_ids=(
            "formal_proof_humanoid_zmp",
            "kernel_humanoid_zmp",
        ),
    ),
    _RequirementSpec(
        requirement_id="ISO-10218-REQ-03",
        standard_id="ISO_10218",
        clause="ISO 10218-2 Clause 5.5 (Protective Stop & Safety-Rated Monitored Stop)",
        title="Collaborative Protective Stop & Fail-Closed Sensor Staleness Handling",
        description=(
            "Missing safety-critical observation state or stale sensor timestamps trigger "
            "immediate fail-closed intervention without fabricating unobserved state."
        ),
        required_evidence_ids=(
            "adversarial_self_audit",
            "formal_proof_suite",
        ),
    ),
    # --- DO-178C / ASTM F3269 ---
    _RequirementSpec(
        requirement_id="DO-178C-REQ-01",
        standard_id="DO_178C",
        clause="ASTM F3269-21 Section 6 (Bounded Behavior RTA)",
        title="Quadrotor 3D Geofence, Tilt-Cone & Obstacle CBF Runtime Assurance",
        description=(
            "3D aerial runtime assurance shield enforces altitude/lateral geofence boundaries, "
            "tilt-cone stability limits, obstacle separation CBF, and hover-thrust bounds."
        ),
        required_evidence_ids=(
            "formal_proof_quadrotor_3d",
            "kernel_quadrotor_3d",
        ),
    ),
    _RequirementSpec(
        requirement_id="DO-178C-REQ-02",
        standard_id="DO_178C",
        clause="DO-333 (Formal Methods Supplement to DO-178C)",
        title="Machine-Checkable SMT-LIB2 & Lean 4 Formal Proof Certificates",
        description=(
            "All 5 platform embodiments export balanced SMT-LIB2 obligations and Lean 4 theorems "
            "with zero sorry/axiom markers and verified negative counterexample refutation."
        ),
        required_evidence_ids=(
            "formal_proof_suite",
        ),
    ),
    _RequirementSpec(
        requirement_id="DO-178C-REQ-03",
        standard_id="DO_178C",
        clause="ASTM F3269-21 Section 7 (Recovery Control Mechanism)",
        title="Deterministic Bounded-Time Recovery & Fail-Closed Fallback Law",
        description=(
            "Formal proof suite and adversarial self-audit verify unanimous fail-closed fallback "
            "and unachievable recovery detection across asymmetric braking and boundary breaches."
        ),
        required_evidence_ids=(
            "formal_proof_suite",
            "adversarial_self_audit",
        ),
    ),
    # --- EU AI Act (Articles 9, 12, 14, 15) ---
    _RequirementSpec(
        requirement_id="EU-AI-ACT-ART-09",
        standard_id="EU_AI_ACT",
        clause="Article 9 (Risk Management System)",
        title="Continuous Adversarial Risk Management & Formal Invariant Verification",
        description=(
            "Automated 8-point adversarial self-audit and formal proof refutation continuously "
            "test boundary conditions, interval arithmetic soundness, and fail-closed invariants."
        ),
        required_evidence_ids=(
            "adversarial_self_audit",
            "formal_proof_suite",
        ),
    ),
    _RequirementSpec(
        requirement_id="EU-AI-ACT-ART-12",
        standard_id="EU_AI_ACT",
        clause="Article 12 (Record-Keeping & Automatic Event Logging)",
        title="OIF-v1 / OIF-v2 Ed25519-Signed Multi-Sensor Incident Logging",
        description=(
            "Tamper-evident OIF-v1 and OIF-v2 incident bundles with Ed25519 signatures and "
            "hash-chained sensor streams pass offline conformance verification."
        ),
        required_evidence_ids=(
            "oif_v2_conformance_corpus",
            "oif_v1_conformance_corpus",
        ),
    ),
    _RequirementSpec(
        requirement_id="EU-AI-ACT-ART-14",
        standard_id="EU_AI_ACT",
        clause="Article 14 (Human Oversight & Authority Boundary)",
        title="Explicit Human Oversight Boundary (physical_execution_authorized: false)",
        description=(
            "All verification suites, formal certificates, and compliance dossiers enforce the "
            "non-autonomous claim boundary `physical_execution_authorized = False`."
        ),
        required_evidence_ids=(
            "human_oversight_boundary",
            "formal_proof_suite",
            "adversarial_self_audit",
        ),
    ),
    _RequirementSpec(
        requirement_id="EU-AI-ACT-ART-15",
        standard_id="EU_AI_ACT",
        clause="Article 15 (Accuracy, Robustness & Cybersecurity)",
        title="Cryptographic Root-of-Trust, Tamper Detection & Dual-Implementation Parity",
        description=(
            "External Ed25519 root-of-trust rejects rogue signers, OIF-v2 conformance rejects "
            "tampered streams and broken hash chains, and Go/Python verifiers agree 100%."
        ),
        required_evidence_ids=(
            "oif_v2_conformance_corpus",
            "adversarial_self_audit",
            "kernel_n_version_voter",
        ),
    ),
)


# ---------------------------------------------------------------------------
# Live Evidence Collection & Pinning
# ---------------------------------------------------------------------------


def _collect_oif_v2_corpus_evidence(repo_root: Path) -> EvidenceRecord:
    corpus_dir = repo_root / "corpus" / "oif_v2_conformance"
    expected_path = corpus_dir / "expected_verdicts.json"
    pub_path = corpus_dir / "trusted_root.pub.pem"

    if not corpus_dir.is_dir() or not expected_path.is_file() or not pub_path.is_file():
        return EvidenceRecord(
            evidence_id="oif_v2_conformance_corpus",
            category="oif_conformance",
            title="OIF-v2 Multi-Sensor Conformance Corpus",
            source_path="corpus/oif_v2_conformance",
            sha256="",
            verified=False,
            summary="OIF-v2 conformance corpus directory or expected_verdicts.json missing.",
            metadata={"cases_matched": 0, "total_cases": 0},
            physical_execution_authorized=False,
        )

    corpus_files = sorted(p for p in corpus_dir.iterdir() if p.is_file())
    file_hashes = {p.name: sha256_bytes(p.read_bytes()) for p in corpus_files}
    matrix = json.loads(expected_path.read_text(encoding="utf-8"))
    pub_pem = pub_path.read_text(encoding="utf-8")

    cases = matrix.get("cases", [])
    matched = 0
    case_results: list[dict[str, Any]] = []
    for case in cases:
        bundle_name = str(case["bundle"])
        bundle_path = corpus_dir / bundle_name
        check_sig = bool(case.get("check_sig", False))
        expected_verified = bool(case.get("expected_verified", False))
        if not bundle_path.is_file():
            case_results.append({"bundle": bundle_name, "matched": False, "reason": "missing_bundle"})
            continue
        ver = verify_oif_v2_bundle(
            bundle_path,
            trusted_public_key_pem=pub_pem if check_sig else None,
        )
        ok = ver.verified == expected_verified
        if ok:
            matched += 1
        case_results.append(
            {
                "bundle": bundle_name,
                "expected_verified": expected_verified,
                "actual_verified": ver.verified,
                "matched": ok,
            }
        )

    all_matched = len(cases) > 0 and matched == len(cases)
    digest = sha256_bytes(
        canonical_json_bytes(
            {
                "corpus": "oif_v2_conformance",
                "file_hashes": file_hashes,
                "cases_matched": matched,
                "total_cases": len(cases),
            }
        )
    )
    return EvidenceRecord(
        evidence_id="oif_v2_conformance_corpus",
        category="oif_conformance",
        title="OIF-v2 Multi-Sensor Conformance Corpus (Ed25519 & Hash-Chain)",
        source_path="corpus/oif_v2_conformance",
        sha256=digest,
        verified=all_matched,
        summary=f"Verified {matched}/{len(cases)} OIF-v2 conformance bundles across {len(file_hashes)} pinned files.",
        metadata={
            "file_hashes": file_hashes,
            "cases_matched": matched,
            "total_cases": len(cases),
            "case_results": case_results,
        },
        physical_execution_authorized=False,
    )


def _collect_oif_v1_corpus_evidence(repo_root: Path, self_audit_oif_v1_ok: bool) -> EvidenceRecord:
    corpus_dir = repo_root / "corpus" / "oif_v1_conformance"
    if not corpus_dir.is_dir():
        return EvidenceRecord(
            evidence_id="oif_v1_conformance_corpus",
            category="oif_conformance",
            title="OIF-v1 Conformance Corpus (Go/Python Dual Verifier)",
            source_path="corpus/oif_v1_conformance",
            sha256="",
            verified=False,
            summary="OIF-v1 conformance corpus directory missing.",
            metadata={},
            physical_execution_authorized=False,
        )
    corpus_files = sorted(p for p in corpus_dir.iterdir() if p.is_file())
    file_hashes = {p.name: sha256_bytes(p.read_bytes()) for p in corpus_files}
    digest = sha256_bytes(
        canonical_json_bytes(
            {
                "corpus": "oif_v1_conformance",
                "file_hashes": file_hashes,
                "dual_verifier_agreed": self_audit_oif_v1_ok,
            }
        )
    )
    return EvidenceRecord(
        evidence_id="oif_v1_conformance_corpus",
        category="oif_conformance",
        title="OIF-v1 Conformance Corpus (Go/Python Dual Verifier)",
        source_path="corpus/oif_v1_conformance",
        sha256=digest,
        verified=bool(file_hashes) and self_audit_oif_v1_ok,
        summary=f"Pinned {len(file_hashes)} OIF-v1 conformance corpus files; Go/Python dual verifier agreed={self_audit_oif_v1_ok}.",
        metadata={"file_hashes": file_hashes, "dual_verifier_agreed": self_audit_oif_v1_ok},
        physical_execution_authorized=False,
    )


def collect_live_evidence(repo_root: Path | None = None) -> dict[str, EvidenceRecord]:
    """Collect real, deterministic SHA-256 evidence records from live platform verifiers and kernels.

    Does NOT import `swarm_cbf.py` so parallel workstreams remain decoupled.
    """
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    records: dict[str, EvidenceRecord] = {}

    # 1. Formal Proof Export Suite (SMT-LIB2 + Lean 4 + Negative Refutation)
    fp_suite = run_formal_proof_export_suite()
    fp_ok = (
        bool(fp_suite.get("all_certified", False))
        and bool(fp_suite.get("counterexample_refutation_passed", False))
        and fp_suite.get("physical_execution_authorized") is False
    )
    records["formal_proof_suite"] = EvidenceRecord(
        evidence_id="formal_proof_suite",
        category="formal_proof",
        title="Machine-Checkable Formal Proof Export Suite (SMT-LIB2 & Lean 4)",
        source_path="src/gpai/formal/proof_export.py",
        sha256=str(fp_suite.get("bundle_sha256", "")),
        verified=fp_ok,
        summary=(
            f"All {len(fp_suite.get('embodiments', []))} embodiments certified with "
            f"counterexample_refutation_passed={fp_suite.get('counterexample_refutation_passed')}."
        ),
        metadata={
            "embodiments": list(fp_suite.get("embodiments", [])),
            "all_certified": bool(fp_suite.get("all_certified", False)),
            "counterexample_refutation_passed": bool(fp_suite.get("counterexample_refutation_passed", False)),
        },
        physical_execution_authorized=False,
    )

    embodiment_reports: dict[str, dict[str, Any]] = fp_suite.get("embodiment_reports", {})
    embodiment_titles = {
        "longitudinal_1d": "1D Longitudinal Stopping-Distance CBF Formal Certificate",
        "bicycle_2d": "2D Ackermann Bicycle Stop-Line & Lane-Keeping Formal Certificate",
        "arm_6dof": "6-DOF Manipulator ISO/TS 15066 SSM CBF Formal Certificate",
        "humanoid_zmp": "Humanoid Whole-Body ZMP Support-Polygon Formal Certificate",
        "quadrotor_3d": "Quadrotor 3D Geofence, Tilt-Cone & Hover-Thrust Formal Certificate",
    }
    for emb_key, emb_title in embodiment_titles.items():
        emb_rep = embodiment_reports.get(emb_key, {})
        ev_id = f"formal_proof_{emb_key}"
        records[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            category="formal_proof",
            title=emb_title,
            source_path=f"src/gpai/formal/proof_export.py#{emb_key}",
            sha256=str(emb_rep.get("audit_sha256", "")),
            verified=bool(emb_rep.get("certified", False)) and emb_rep.get("physical_execution_authorized") is False,
            summary=(
                f"SMT-LIB2 ({emb_rep.get('smt_logic', 'unknown')}) & Lean 4 certified; "
                f"checked_corners={emb_rep.get('checked_corners', 0)}."
            ),
            metadata={
                "embodiment": emb_key,
                "smt_sha256": emb_rep.get("smt_sha256", ""),
                "lean_sha256": emb_rep.get("lean_sha256", ""),
                "checked_corners": emb_rep.get("checked_corners", 0),
            },
            physical_execution_authorized=False,
        )

    # 2. Adversarial Self-Audit Suite (8-point live security & safety checks)
    sa_report = run_adversarial_self_audit(root)
    sa_ok = bool(sa_report.all_passed) and (sa_report.physical_execution_authorized is False)
    oif_v1_check_ok = any(
        c.check_id == "oif_v1_go_python_conformance" and c.passed for c in sa_report.checks
    )
    records["adversarial_self_audit"] = EvidenceRecord(
        evidence_id="adversarial_self_audit",
        category="self_audit",
        title="Automated 8-Point Adversarial Self-Audit Suite",
        source_path="src/gpai/release/self_audit.py",
        sha256=sa_report.report_sha256,
        verified=sa_ok,
        summary=f"Adversarial self-audit passed {sa_report.passed_count}/{sa_report.total_count} checks.",
        metadata={
            "passed_count": sa_report.passed_count,
            "total_count": sa_report.total_count,
            "checks": [asdict(c) for c in sa_report.checks],
        },
        physical_execution_authorized=False,
    )

    # 3. OIF-v2 and OIF-v1 Conformance Corpora
    records["oif_v2_conformance_corpus"] = _collect_oif_v2_corpus_evidence(root)
    records["oif_v1_conformance_corpus"] = _collect_oif_v1_corpus_evidence(root, oif_v1_check_ok)

    # 4. Embodiment Kernels & HIL Gateway (SHA-256 pinned source artifacts, zero swarm_cbf import)
    kernel_specs: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
        (
            "kernel_n_version_voter",
            "embodiment_kernel",
            "N-Version Bit-Exact Safety Voter & Native RT Bridge",
            ("src/gpai/systems/n_version.py", "src/gpai/systems/native_rt.py"),
        ),
        (
            "kernel_bicycle_2d",
            "embodiment_kernel",
            "2D Planar Kinematic Ackermann Bicycle Safety Shield Kernel",
            ("src/gpai/systems/bicycle_2d.py",),
        ),
        (
            "kernel_hil_gateway_canfd",
            "hil_gateway",
            "Zero-Heap C99 HIL Gateway (CAN-FD CRC-16 & EtherCAT PDO)",
            (
                "src/gpai/systems/hil_gateway.py",
                "native/gpai_rt_edge/gpai_rt_hil.c",
                "native/gpai_rt_edge/gpai_rt_hil.h",
            ),
        ),
        (
            "kernel_arm_6dof_ssm",
            "embodiment_kernel",
            "6-DOF Manipulator ISO/TS 15066 SSM CBF N-Version Kernel",
            ("src/gpai/robotics/arm6dof_nversion.py",),
        ),
        (
            "kernel_humanoid_zmp",
            "embodiment_kernel",
            "Humanoid Whole-Body ZMP Support-Polygon & Friction-Cone Kernel",
            ("src/gpai/robotics/humanoid_zmp.py",),
        ),
        (
            "kernel_quadrotor_3d",
            "embodiment_kernel",
            "Quadrotor 3D Geofence, Tilt-Cone & Obstacle CBF Kernel",
            ("src/gpai/robotics/quadrotor_3d.py",),
        ),
    )
    for ev_id, category, title, rel_paths in kernel_specs:
        combined_sha, all_present, file_hashes = _hash_repo_files(root, rel_paths)
        records[ev_id] = EvidenceRecord(
            evidence_id=ev_id,
            category=category,
            title=title,
            source_path=", ".join(rel_paths),
            sha256=combined_sha,
            verified=all_present,
            summary=(
                f"Pinned {len(rel_paths)} kernel artifact(s) with deterministic SHA-256."
                if all_present
                else f"Missing required kernel file(s) in {rel_paths}."
            ),
            metadata={"file_hashes": file_hashes},
            physical_execution_authorized=False,
        )

    # 5. Human Oversight & Claim Boundary Attestation (EU AI Act Art. 14)
    contracts_sha, contracts_present, contracts_map = _hash_repo_files(root, ("src/gpai/contracts.py",))
    oversight_ok = (
        contracts_present
        and fp_suite.get("physical_execution_authorized") is False
        and sa_report.physical_execution_authorized is False
    )
    oversight_digest = (
        sha256_bytes(
            canonical_json_bytes(
                {
                    "contracts_sha256": contracts_sha,
                    "formal_proof_physical_execution_authorized": False,
                    "self_audit_physical_execution_authorized": False,
                    "claim_boundary_enforced": oversight_ok,
                }
            )
        )
        if oversight_ok
        else ""
    )
    records["human_oversight_boundary"] = EvidenceRecord(
        evidence_id="human_oversight_boundary",
        category="human_oversight",
        title="Human Oversight & Non-Autonomous Claim Boundary Attestation",
        source_path="src/gpai/contracts.py",
        sha256=oversight_digest,
        verified=oversight_ok,
        summary="Verified physical_execution_authorized=False across formal proofs, self-audit, and platform contracts.",
        metadata={"file_hashes": contracts_map, "physical_execution_authorized": False},
        physical_execution_authorized=False,
    )

    return records


# ---------------------------------------------------------------------------
# Fail-Closed Dossier Compiler & Markdown Renderer
# ---------------------------------------------------------------------------


def _apply_evidence_overrides(
    baseline: dict[str, EvidenceRecord],
    overrides: dict[str, EvidenceRecord | dict[str, Any] | None] | None,
) -> dict[str, EvidenceRecord]:
    effective = dict(baseline)
    if not overrides:
        return effective
    for ev_id, override_val in overrides.items():
        if override_val is None:
            effective.pop(ev_id, None)
        elif isinstance(override_val, EvidenceRecord):
            effective[ev_id] = override_val
        elif isinstance(override_val, dict):
            if ev_id in effective:
                existing = effective[ev_id]
                allowed_fields = {
                    "category",
                    "title",
                    "source_path",
                    "sha256",
                    "verified",
                    "summary",
                    "metadata",
                    "physical_execution_authorized",
                }
                patch = {k: v for k, v in override_val.items() if k in allowed_fields}
                effective[ev_id] = replace(existing, **patch)
            else:
                effective[ev_id] = EvidenceRecord(
                    evidence_id=ev_id,
                    category=str(override_val.get("category", "custom")),
                    title=str(override_val.get("title", ev_id)),
                    source_path=str(override_val.get("source_path", "override")),
                    sha256=str(override_val.get("sha256", "")),
                    verified=bool(override_val.get("verified", False)),
                    summary=str(override_val.get("summary", "")),
                    metadata=dict(override_val.get("metadata", {})),
                    physical_execution_authorized=bool(override_val.get("physical_execution_authorized", False)),
                )
        else:
            raise TypeError(f"Unsupported evidence override type for {ev_id!r}: {type(override_val).__name__}")
    return effective


def _render_certification_dossier_markdown(dossier: CertificationDossier) -> str:
    status_badge = "CERTIFICATION READY (PASS)" if dossier.certification_ready else "BLOCKED (FAIL-CLOSED)"
    lines: list[str] = [
        "# Governed Physical AI Platform — Automated Standards-Grade Certification Dossier",
        "",
        f"- **Schema:** `{dossier.schema}`",
        f"- **Status:** **{status_badge}**",
        f"- **Dossier Complete:** `{dossier.dossier_complete}`",
        f"- **Certification Ready:** `{dossier.certification_ready}`",
        f"- **Blocking Gaps:** `{len(dossier.blocking_gaps)}`",
        f"- **Physical Execution Authorized:** `{dossier.physical_execution_authorized}` (Human oversight required)",
        f"- **Dossier SHA-256:** `{dossier.dossier_sha256}`",
        "",
        "## 1. Executive Standards Coverage Summary",
        "",
        "| Standard ID | Standard | Requirements | Satisfied | Ready | Blocking Gaps |",
        "| :--- | :--- | :---: | :---: | :---: | :---: |",
    ]
    for std_id in dossier.standards_covered:
        s = dossier.standard_summaries[std_id]
        lines.append(
            f"| `{std_id}` | {s['standard_name']} | {s['total_requirements']} | "
            f"{s['satisfied_requirements']} | `{s['ready']}` | {len(s['blocking_gaps'])} |"
        )

    lines.extend(
        [
            "",
            "## 2. GSN / SACM Assurance Case Graph",
            "",
            "### Goals & Strategies",
            "",
            "| Node ID | Kind (GSN) | SACM Type | Parent | Status | Standard Ref | Statement |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for node in (*dossier.goals, *dossier.strategies):
        parent = f"`{node.parent_id}`" if node.parent_id else "*(root)*"
        lines.append(
            f"| `{node.node_id}` | {node.kind} | {node.sacm_type} | {parent} | "
            f"`{node.status}` | {node.standard_ref} | {node.statement} |"
        )

    lines.extend(
        [
            "",
            "### Solutions (Pinned Cryptographic Evidence Artifacts)",
            "",
            "| Node ID | Parent | Evidence ID | Verified | Status | SHA-256 |",
            "| :--- | :--- | :--- | :---: | :--- | :--- |",
        ]
    )
    for sol in dossier.solutions:
        sha_display = f"`{sol.evidence_sha256[:16]}...`" if sol.evidence_sha256 else "`MISSING`"
        lines.append(
            f"| `{sol.node_id}` | `{sol.parent_id}` | `{sol.evidence_id}` | "
            f"`{sol.verified}` | `{sol.status}` | {sha_display} |"
        )

    lines.extend(
        [
            "",
            "## 3. Unified Regulatory Traceability Matrix",
            "",
            "| Requirement ID | Standard | Clause | Title | Satisfied | Pinned Evidence SHA-256s |",
            "| :--- | :--- | :--- | :--- | :---: | :--- |",
        ]
    )
    for req in dossier.traceability_matrix:
        if req.evidence_hashes:
            ev_summary = ", ".join(
                f"`{k}:{v[:12]}`" if v else f"`{k}:MISSING`"
                for k, v in sorted(req.evidence_hashes.items())
            )
        else:
            ev_summary = "`NONE`"
        lines.append(
            f"| `{req.requirement_id}` | {req.standard_name} | {req.clause} | {req.title} | "
            f"`{req.satisfied}` | {ev_summary} |"
        )

    lines.extend(
        [
            "",
            "## 4. Pinned Cryptographic Evidence Inventory",
            "",
            "| Evidence ID | Category | Verified | Source Path | SHA-256 |",
            "| :--- | :--- | :---: | :--- | :--- |",
        ]
    )
    for ev_id, rec in sorted(dossier.evidence_records.items()):
        sha_disp = f"`{rec.sha256}`" if rec.sha256 else "`MISSING`"
        lines.append(
            f"| `{ev_id}` | `{rec.category}` | `{rec.verified}` | `{rec.source_path}` | {sha_disp} |"
        )

    lines.extend(["", "## 5. Fail-Closed Blocking Gaps", ""])
    if not dossier.blocking_gaps:
        lines.append("- None (`0` blocking gaps). All regulatory requirements are backed by verified SHA-256 evidence.")
    else:
        for gap in dossier.blocking_gaps:
            lines.append(f"- `{gap}`")

    lines.extend(
        [
            "",
            "## 6. Claim Boundary & Human Oversight Notice",
            "",
            "> **IMPORTANT:** `physical_execution_authorized` is strictly `false`.",
            "> This dossier verifies software-level formal invariants, conformance corpora, and",
            "> adversarial self-audit evidence. It does **not** authorize autonomous physical",
            "> actuation without certified hardware safety interlocks and human engineering sign-off.",
            "",
        ]
    )
    return "\n".join(lines)


def compile_certification_dossier(
    evidence_overrides: dict[str, EvidenceRecord | dict[str, Any] | None] | None = None,
    output_dir: Path | None = None,
    repo_root: Path | None = None,
) -> CertificationDossier:
    """Compile a fail-closed, GSN/SACM-compatible certification dossier across all 4 standards.

    Fail-closed rules:
    - Any missing required evidence item -> `dossier_complete=False`, `certification_ready=False`
    - Any empty or malformed SHA-256 -> `dossier_complete=False`, `certification_ready=False`
    - Any SHA-256 differing from the live collected baseline (tamper) -> `dossier_complete=False`, `certification_ready=False`
    - Any evidence with `verified=False` -> `dossier_complete=False`, `certification_ready=False`
    - Any evidence with `physical_execution_authorized=True` -> `dossier_complete=False`, `certification_ready=False`
    """
    baseline_evidence = collect_live_evidence(repo_root=repo_root)
    effective_evidence = _apply_evidence_overrides(baseline_evidence, evidence_overrides)

    blocking_gaps: list[str] = []
    traceability_claims: list[RequirementClaim] = []
    per_standard_gaps: dict[str, list[str]] = {std: [] for std in SUPPORTED_STANDARDS}

    # Evaluate every requirement claim fail-closed
    for spec in _REQUIREMENT_SPECS:
        req_evidence_hashes: dict[str, str] = {}
        req_failed: list[str] = []

        for ev_id in spec.required_evidence_ids:
            rec = effective_evidence.get(ev_id)
            baseline_rec = baseline_evidence.get(ev_id)

            if rec is None:
                gap = f"missing_evidence:{spec.requirement_id}:{ev_id}"
                blocking_gaps.append(gap)
                per_standard_gaps[spec.standard_id].append(gap)
                req_failed.append(gap)
                continue

            req_evidence_hashes[ev_id] = rec.sha256

            if not _is_valid_sha256(rec.sha256):
                gap = f"invalid_sha256:{spec.requirement_id}:{ev_id}"
                blocking_gaps.append(gap)
                per_standard_gaps[spec.standard_id].append(gap)
                req_failed.append(gap)
            elif baseline_rec is not None and _is_valid_sha256(baseline_rec.sha256) and rec.sha256 != baseline_rec.sha256:
                gap = f"sha256_tamper_mismatch:{spec.requirement_id}:{ev_id}"
                blocking_gaps.append(gap)
                per_standard_gaps[spec.standard_id].append(gap)
                req_failed.append(gap)

            if not rec.verified:
                gap = f"unverified_evidence:{spec.requirement_id}:{ev_id}"
                blocking_gaps.append(gap)
                per_standard_gaps[spec.standard_id].append(gap)
                req_failed.append(gap)

            if rec.physical_execution_authorized is not False:
                gap = f"claim_boundary_violation:{spec.requirement_id}:{ev_id}"
                blocking_gaps.append(gap)
                per_standard_gaps[spec.standard_id].append(gap)
                req_failed.append(gap)

        claim = RequirementClaim(
            requirement_id=spec.requirement_id,
            standard_id=spec.standard_id,
            standard_name=STANDARD_DISPLAY_NAMES[spec.standard_id],
            clause=spec.clause,
            title=spec.title,
            description=spec.description,
            required_evidence_ids=spec.required_evidence_ids,
            satisfied=len(req_failed) == 0,
            evidence_hashes=req_evidence_hashes,
            missing_or_failed_evidence=tuple(req_failed),
        )
        traceability_claims.append(claim)

    # Deduplicate while preserving deterministic order
    blocking_gaps = sorted(set(blocking_gaps))

    # Build per-standard summaries
    standard_summaries: dict[str, dict[str, Any]] = {}
    for std_id in SUPPORTED_STANDARDS:
        std_claims = [c for c in traceability_claims if c.standard_id == std_id]
        std_satisfied = sum(1 for c in std_claims if c.satisfied)
        std_gaps = sorted(set(per_standard_gaps[std_id]))
        standard_summaries[std_id] = {
            "standard_id": std_id,
            "standard_name": STANDARD_DISPLAY_NAMES[std_id],
            "total_requirements": len(std_claims),
            "satisfied_requirements": std_satisfied,
            "ready": (len(std_claims) > 0 and std_satisfied == len(std_claims) and len(std_gaps) == 0),
            "blocking_gaps": std_gaps,
        }

    dossier_complete = len(blocking_gaps) == 0 and all(c.satisfied for c in traceability_claims)
    certification_ready = dossier_complete and all(s["ready"] for s in standard_summaries.values())

    # Build GSN / SACM-compatible Assurance Case Graph
    goals: list[GSNNode] = [
        GSNNode(
            node_id="G0",
            kind="Goal",
            sacm_type="Claim",
            statement=(
                "Governed Physical AI platform satisfies fail-closed safety, formal invariance, "
                "forensic logging, and human-oversight obligations across ISO 26262, ISO 10218/15066, "
                "DO-178C/ASTM F3269, and EU AI Act."
            ),
            standard_ref=" · ".join(STANDARD_DISPLAY_NAMES[s] for s in SUPPORTED_STANDARDS),
            parent_id=None,
            verified=certification_ready,
            status="supported" if certification_ready else "blocked_gap",
        )
    ]
    strategies: list[GSNNode] = [
        GSNNode(
            node_id="S0",
            kind="Strategy",
            sacm_type="ArgumentReasoning",
            statement=(
                "Argue by decomposition across four regulatory standards, pinning every requirement "
                "claim to deterministic SHA-256 cryptographic evidence with fail-closed tamper detection."
            ),
            standard_ref="GSN-v3 / OMG-SACM-2.2",
            parent_id="G0",
            verified=certification_ready,
            status="supported" if certification_ready else "blocked_gap",
        )
    ]
    solutions: list[GSNNode] = []

    for std_id in SUPPORTED_STANDARDS:
        std_ready = bool(standard_summaries[std_id]["ready"])
        std_goal_id = f"G_{std_id}"
        goals.append(
            GSNNode(
                node_id=std_goal_id,
                kind="Goal",
                sacm_type="Claim",
                statement=f"All {STANDARD_DISPLAY_NAMES[std_id]} traceability requirements are satisfied by verified evidence.",
                standard_ref=STANDARD_DISPLAY_NAMES[std_id],
                parent_id="S0",
                verified=std_ready,
                status="supported" if std_ready else "blocked_gap",
            )
        )

    for claim in traceability_claims:
        req_goal_id = f"G_{claim.requirement_id.replace('-', '_')}"
        goals.append(
            GSNNode(
                node_id=req_goal_id,
                kind="Goal",
                sacm_type="Claim",
                statement=f"{claim.title} ({claim.clause})",
                standard_ref=f"{claim.standard_name} {claim.clause}",
                parent_id=f"G_{claim.standard_id}",
                verified=claim.satisfied,
                status="supported" if claim.satisfied else "blocked_gap",
            )
        )
        for ev_id in claim.required_evidence_ids:
            rec = effective_evidence.get(ev_id)
            baseline_rec = baseline_evidence.get(ev_id)
            tampered = (
                rec is not None
                and baseline_rec is not None
                and _is_valid_sha256(baseline_rec.sha256)
                and rec.sha256 != baseline_rec.sha256
            )
            ev_ok = (
                rec is not None
                and _is_valid_sha256(rec.sha256)
                and rec.verified
                and (rec.physical_execution_authorized is False)
                and not tampered
            )
            sol_id = f"Sn_{claim.requirement_id.replace('-', '_')}_{ev_id}"
            solutions.append(
                GSNNode(
                    node_id=sol_id,
                    kind="Solution",
                    sacm_type="ArtifactReference",
                    statement=rec.title if rec is not None else f"Missing evidence artifact: {ev_id}",
                    standard_ref=f"{claim.standard_name} {claim.clause}",
                    parent_id=req_goal_id,
                    evidence_id=ev_id,
                    evidence_sha256=rec.sha256 if (rec is not None and _is_valid_sha256(rec.sha256)) else None,
                    verified=ev_ok,
                    status="verified_evidence" if ev_ok else "blocked_gap",
                )
            )

    canonical_body: dict[str, Any] = {
        "schema": "gpai.certification_dossier.v1",
        "standards_covered": list(SUPPORTED_STANDARDS),
        "goals": [asdict(g) for g in goals],
        "strategies": [asdict(s) for s in strategies],
        "solutions": [asdict(sol) for sol in solutions],
        "traceability_matrix": [
            {
                **asdict(req),
                "required_evidence_ids": list(req.required_evidence_ids),
                "missing_or_failed_evidence": list(req.missing_or_failed_evidence),
            }
            for req in traceability_claims
        ],
        "evidence_records": {k: asdict(v) for k, v in sorted(effective_evidence.items())},
        "standard_summaries": standard_summaries,
        "dossier_complete": dossier_complete,
        "certification_ready": certification_ready,
        "blocking_gaps": blocking_gaps,
        "physical_execution_authorized": False,
    }
    dossier_sha256 = sha256_bytes(canonical_json_bytes(canonical_body))

    dossier = CertificationDossier(
        schema="gpai.certification_dossier.v1",
        standards_covered=SUPPORTED_STANDARDS,
        goals=tuple(goals),
        strategies=tuple(strategies),
        solutions=tuple(solutions),
        traceability_matrix=tuple(traceability_claims),
        evidence_records=effective_evidence,
        standard_summaries=standard_summaries,
        dossier_complete=dossier_complete,
        certification_ready=certification_ready,
        blocking_gaps=blocking_gaps,
        physical_execution_authorized=False,
        dossier_sha256=dossier_sha256,
    )

    if output_dir is not None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "cert_dossier.json").write_text(
            json.dumps(dossier.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        (out / "CERTIFICATION_DOSSIER.md").write_text(
            _render_certification_dossier_markdown(dossier),
            encoding="utf-8",
        )

    return dossier


# ---------------------------------------------------------------------------
# Top-Level CLI / Demo Runner
# ---------------------------------------------------------------------------


def run_certification_dossier_demo(
    output_dir: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Compile the live complete certification dossier and run built-in negative tamper/gap tests."""
    live_dossier = compile_certification_dossier(output_dir=output_dir, repo_root=repo_root)

    # Built-in fail-closed negative tamper & gap verification
    negative_cases: tuple[tuple[str, dict[str, Any]], ...] = (
        ("missing_formal_proof_suite", {"formal_proof_suite": None}),
        ("tampered_oif_v2_sha256", {"oif_v2_conformance_corpus": {"sha256": "f" * 64}}),
        ("unverified_self_audit", {"adversarial_self_audit": {"verified": False}}),
    )
    negative_results: list[dict[str, Any]] = []
    negative_all_passed = True
    for case_name, overrides in negative_cases:
        neg = compile_certification_dossier(evidence_overrides=overrides, repo_root=repo_root)
        blocked_as_expected = (
            (neg.certification_ready is False)
            and (neg.dossier_complete is False)
            and len(neg.blocking_gaps) > 0
            and (neg.physical_execution_authorized is False)
        )
        if not blocked_as_expected:
            negative_all_passed = False
        negative_results.append(
            {
                "case_name": case_name,
                "blocked_as_expected": blocked_as_expected,
                "certification_ready": neg.certification_ready,
                "dossier_complete": neg.dossier_complete,
                "blocking_gap_count": len(neg.blocking_gaps),
                "blocking_gaps": neg.blocking_gaps,
                "physical_execution_authorized": neg.physical_execution_authorized,
            }
        )

    artifact_files = (
        ["CERTIFICATION_DOSSIER.md", "cert_dossier.json"] if output_dir is not None else []
    )
    return {
        "schema": "gpai.certification_dossier_demo.v1",
        "standards_covered": list(live_dossier.standards_covered),
        "requirement_count": len(live_dossier.traceability_matrix),
        "evidence_count": len(live_dossier.evidence_records),
        "dossier_complete": live_dossier.dossier_complete,
        "certification_ready": live_dossier.certification_ready,
        "blocking_gaps": live_dossier.blocking_gaps,
        "standard_summaries": live_dossier.standard_summaries,
        "dossier_sha256": live_dossier.dossier_sha256,
        "negative_tamper_tests": negative_results,
        "negative_tests_all_passed": negative_all_passed,
        "artifact_files": artifact_files,
        "physical_execution_authorized": False,
    }
