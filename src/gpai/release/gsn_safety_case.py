"""Automated Goal Structuring Notation (GSN) Safety Case Generator (ADR-028).

Builds a machine-verifiable GSN Assurance Case Graph (`Goal -> Strategy ->
Sub-Goal -> Solution/Evidence`) linking regulatory standards (`ISO 10218-1/2`,
`ISO/TS 15066`, `IEC 61508 SIL-3`, `IEC 62443`, `EU AI Act High-Risk`) directly
to live SHA-256 cryptographic evidence across the platform.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes


@dataclass(frozen=True)
class GSNNode:
    node_id: str
    kind: str  # "Goal" | "Strategy" | "Solution"
    statement: str
    standard_ref: str
    parent_id: str | None
    evidence_sha256: str | None = None
    verified: bool = True
    evidence_status: str = "structural"  # "structural" | "verified_artifact" | "insufficient_evidence"


@dataclass(frozen=True)
class GSNSafetyCase:
    schema: str
    top_goal_id: str
    standards_covered: tuple[str, ...]
    nodes: tuple[GSNNode, ...]
    orphan_count: int
    unverified_solutions: int
    complete_and_valid: bool
    physical_execution_authorized: bool
    case_sha256: str


def _verified_json_artifact(path: Path, *, required_true_key: str | None = None) -> tuple[str | None, bool]:
    if not path.is_file():
        return None, False
    raw = path.read_bytes()
    digest = sha256_bytes(raw)
    if required_true_key is not None:
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            return digest, False
        if not bool(data.get(required_true_key)):
            return digest, False
    return digest, True


def _file_digest_or_missing(path: Path) -> tuple[str | None, bool]:
    if path.is_file():
        return sha256_bytes(path.read_bytes()), True
    return None, False


def build_gsn_safety_case(*, repo_root: Path, output_path: Path | None = None) -> GSNSafetyCase:
    """Construct and validate a GSN Safety Case Graph bound ONLY to measured evidence artifacts.

    Source-file presence alone is never accepted as verified safety evidence; missing or
    failing artifacts mark the corresponding Solution node as `insufficient_evidence`.
    """
    art = repo_root / "artifacts"
    ev_formal, ok_formal = _verified_json_artifact(art / "formal_certificate.json", required_true_key="certified")
    ev_bench, ok_bench = _verified_json_artifact(art / "benchmarks.json", required_true_key="all_passed")
    ev_ready, ok_ready = _verified_json_artifact(art / "release_readiness.json", required_true_key="overall_passed")
    ev_dossier, ok_dossier = _file_digest_or_missing(art / "conformity_dossier.json")
    ev_bb, ok_bb = _file_digest_or_missing(art / "flight_recorder_blackbox.tar.gz")

    sn1_ok = ok_formal and ok_ready
    sn2_ok = ok_bench
    sn3_ok = ok_bench and ok_ready
    sn4_ok = ok_dossier and ok_bb

    nodes = (
        GSNNode(
            node_id="G0",
            kind="Goal",
            statement="Governed Physical AI platform operates fail-closed within certified safety envelopes",
            standard_ref="ISO 10218-1/2 · ISO/TS 15066 · IEC 61508 SIL-3 · IEC 62443 · EU AI Act",
            parent_id=None,
        ),
        GSNNode(
            node_id="S1",
            kind="Strategy",
            statement="Argue over formal invariance, N-Version redundancy, HRC CBF, zero-trust attestation & immutable audit",
            standard_ref="GSN-v3",
            parent_id="G0",
        ),
        GSNNode(
            node_id="G1",
            kind="Goal",
            statement="Continuous safety invariant set has 0 escape cells and qualification readiness passes",
            standard_ref="IEC 61508 SIL-3",
            parent_id="S1",
        ),
        GSNNode(
            node_id="Sn1",
            kind="Solution",
            statement="Measured Formal Interval Reachability Certificate & Qualification Readiness Artifact",
            standard_ref="IEC 61508-3",
            parent_id="G1",
            evidence_sha256=sha256_bytes(f"{ev_formal}:{ev_ready}".encode("utf-8")) if sn1_ok else None,
            verified=sn1_ok,
            evidence_status="verified_artifact" if sn1_ok else "insufficient_evidence",
        ),
        GSNNode(
            node_id="G2",
            kind="Goal",
            statement="Human-cobot 6-DOF separation and PROFIsafe fieldbus passivation pass measured benchmark suite",
            standard_ref="ISO 10218-2 · ISO/TS 15066",
            parent_id="S1",
        ),
        GSNNode(
            node_id="Sn2",
            kind="Solution",
            statement="Measured Industrial Benchmark Suite Artifact (HRC CBF & PROFIsafe Missions)",
            standard_ref="ISO/TS 15066",
            parent_id="G2",
            evidence_sha256=ev_bench if sn2_ok else None,
            verified=sn2_ok,
            evidence_status="verified_artifact" if sn2_ok else "insufficient_evidence",
        ),
        GSNNode(
            node_id="G3",
            kind="Goal",
            statement="Edge boot code, OT mesh envelopes, and TPM 2.0 PCR quotes pass measured verification",
            standard_ref="IEC 62443-4-2",
            parent_id="S1",
        ),
        GSNNode(
            node_id="Sn3",
            kind="Solution",
            statement="Measured Benchmarks & Release Readiness Attestation Artifacts",
            standard_ref="IEC 62443",
            parent_id="G3",
            evidence_sha256=sha256_bytes(f"{ev_bench}:{ev_ready}".encode("utf-8")) if sn3_ok else None,
            verified=sn3_ok,
            evidence_status="verified_artifact" if sn3_ok else "insufficient_evidence",
        ),
        GSNNode(
            node_id="G4",
            kind="Goal",
            statement="Tamper-evident flight recorder & conformity dossier preserve honest claim boundaries",
            standard_ref="EU AI Act High-Risk · NIST AI RMF",
            parent_id="S1",
        ),
        GSNNode(
            node_id="Sn4",
            kind="Solution",
            statement="Signed Conformity Dossier & Offline-Verifiable Black-Box Archive",
            standard_ref="EU AI Act Art. 12/14",
            parent_id="G4",
            evidence_sha256=sha256_bytes(f"{ev_dossier}:{ev_bb}".encode("utf-8")) if sn4_ok else None,
            verified=sn4_ok,
            evidence_status="verified_artifact" if sn4_ok else "insufficient_evidence",
        ),
    )

    ids = {n.node_id for n in nodes}
    orphans = sum(1 for n in nodes if n.parent_id is not None and n.parent_id not in ids)
    unverified_sols = sum(1 for n in nodes if n.kind == "Solution" and (not n.verified or not n.evidence_sha256))
    complete = (orphans == 0) and (unverified_sols == 0)

    standards = ("ISO 10218-1/2", "ISO/TS 15066", "IEC 61508 SIL-3", "IEC 62443", "EU AI Act", "NIST AI RMF")
    body: dict[str, Any] = {
        "schema": "gpai.gsn.safety_case.v2",
        "top_goal_id": "G0",
        "standards_covered": list(standards),
        "nodes": [asdict(n) for n in nodes],
        "orphan_count": orphans,
        "unverified_solutions": unverified_sols,
        "complete_and_valid": complete,
        "physical_execution_authorized": False,
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    case = GSNSafetyCase(
        schema=body["schema"],
        top_goal_id="G0",
        standards_covered=standards,
        nodes=nodes,
        orphan_count=orphans,
        unverified_solutions=unverified_sols,
        complete_and_valid=complete,
        physical_execution_authorized=False,
        case_sha256=digest,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps({**body, "case_sha256": digest}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return case
