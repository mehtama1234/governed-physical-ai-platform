"""Tests for GPAI v45.0.0 WS3: Automated Standards-Grade Certification Dossier Compiler."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys

import pytest

from gpai.compliance import (
    SUPPORTED_STANDARDS,
    CertificationDossier,
    EvidenceRecord,
    collect_live_evidence,
    compile_certification_dossier,
    run_certification_dossier_demo,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def test_live_evidence_collection_and_no_swarm_cbf_import() -> None:
    import ast
    import gpai.compliance.cert_dossier as _cd_mod

    tree = ast.parse(Path(_cd_mod.__file__).read_text(encoding="utf-8"))
    imported = {
        *(a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names),
        *(n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)),
    }
    assert all("swarm_cbf" not in m for m in imported)
    evidence = collect_live_evidence()
    expected_ids = {
        "formal_proof_suite",
        "formal_proof_longitudinal_1d",
        "formal_proof_bicycle_2d",
        "formal_proof_arm_6dof",
        "formal_proof_humanoid_zmp",
        "formal_proof_quadrotor_3d",
        "adversarial_self_audit",
        "oif_v2_conformance_corpus",
        "oif_v1_conformance_corpus",
        "kernel_n_version_voter",
        "kernel_bicycle_2d",
        "kernel_hil_gateway_canfd",
        "kernel_arm_6dof_ssm",
        "kernel_humanoid_zmp",
        "kernel_quadrotor_3d",
        "human_oversight_boundary",
    }
    assert expected_ids.issubset(set(evidence.keys()))
    for ev_id, rec in evidence.items():
        assert isinstance(rec, EvidenceRecord)
        assert rec.evidence_id == ev_id
        assert rec.verified is True, f"Evidence {ev_id} unexpectedly unverified: {rec.summary}"
        assert _SHA256_RE.match(rec.sha256), f"Invalid SHA-256 for {ev_id}: {rec.sha256!r}"
        assert rec.physical_execution_authorized is False


def test_live_dossier_compilation_all_four_standards_and_deterministic_sha256() -> None:
    dossier_a = compile_certification_dossier()
    dossier_b = compile_certification_dossier()

    assert isinstance(dossier_a, CertificationDossier)
    assert dossier_a.schema == "gpai.certification_dossier.v1"
    assert dossier_a.standards_covered == SUPPORTED_STANDARDS
    assert set(dossier_a.standards_covered) == {"ISO_26262", "ISO_10218", "DO_178C", "EU_AI_ACT"}

    assert dossier_a.dossier_complete is True
    assert dossier_a.certification_ready is True
    assert dossier_a.blocking_gaps == []
    assert dossier_a.physical_execution_authorized is False

    # Determinism check
    assert _SHA256_RE.match(dossier_a.dossier_sha256)
    assert dossier_a.dossier_sha256 == dossier_b.dossier_sha256

    # All 4 standards ready with requirements present
    for std_id in SUPPORTED_STANDARDS:
        summary = dossier_a.standard_summaries[std_id]
        assert summary["total_requirements"] >= 3
        assert summary["satisfied_requirements"] == summary["total_requirements"]
        assert summary["ready"] is True
        assert summary["blocking_gaps"] == []

    # GSN / SACM graph integrity (no orphans, all solutions verified with pinned SHA-256)
    all_node_ids = {n.node_id for n in (*dossier_a.goals, *dossier_a.strategies, *dossier_a.solutions)}
    assert len(dossier_a.goals) >= 1 + len(SUPPORTED_STANDARDS) + len(dossier_a.traceability_matrix)
    assert len(dossier_a.strategies) >= 1
    assert len(dossier_a.solutions) >= len(dossier_a.traceability_matrix)

    for node in (*dossier_a.goals, *dossier_a.strategies, *dossier_a.solutions):
        if node.parent_id is not None:
            assert node.parent_id in all_node_ids, f"Orphan GSN node: {node.node_id} -> {node.parent_id}"
        assert node.verified is True

    for sol in dossier_a.solutions:
        assert sol.kind == "Solution"
        assert sol.sacm_type == "ArtifactReference"
        assert sol.evidence_id is not None
        assert sol.evidence_sha256 is not None and _SHA256_RE.match(sol.evidence_sha256)
        assert sol.status == "verified_evidence"


def test_artifact_generation_json_and_markdown(tmp_path: Path) -> None:
    dossier = compile_certification_dossier(output_dir=tmp_path)

    json_path = tmp_path / "cert_dossier.json"
    md_path = tmp_path / "CERTIFICATION_DOSSIER.md"
    assert json_path.is_file()
    assert md_path.is_file()

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["schema"] == "gpai.certification_dossier.v1"
    assert payload["dossier_complete"] is True
    assert payload["certification_ready"] is True
    assert payload["blocking_gaps"] == []
    assert payload["dossier_sha256"] == dossier.dossier_sha256
    assert payload["physical_execution_authorized"] is False
    assert set(payload["standards_covered"]) == {"ISO_26262", "ISO_10218", "DO_178C", "EU_AI_ACT"}
    assert len(payload["goals"]) == len(dossier.goals)
    assert len(payload["strategies"]) == len(dossier.strategies)
    assert len(payload["solutions"]) == len(dossier.solutions)
    assert len(payload["traceability_matrix"]) == len(dossier.traceability_matrix)

    md_text = md_path.read_text(encoding="utf-8")
    assert "ISO 26262 (ASIL-D)" in md_text
    assert "ISO 10218 / ISO/TS 15066" in md_text
    assert "DO-178C / ASTM F3269" in md_text
    assert "EU AI Act (Articles 9, 12, 14, 15)" in md_text
    assert dossier.dossier_sha256 in md_text
    assert "`False`" in md_text or "false" in md_text.lower()
    assert "CERTIFICATION READY (PASS)" in md_text


@pytest.mark.parametrize(
    ("override_map", "expected_gap_prefix"),
    [
        ({"formal_proof_suite": None}, "missing_evidence:"),
        ({"adversarial_self_audit": {"verified": False}}, "unverified_evidence:"),
        ({"oif_v2_conformance_corpus": {"sha256": ""}}, "invalid_sha256:"),
        ({"kernel_hil_gateway_canfd": {"sha256": "not-a-valid-hex-hash"}}, "invalid_sha256:"),
        ({"formal_proof_quadrotor_3d": {"sha256": "a" * 64}}, "sha256_tamper_mismatch:"),
        ({"human_oversight_boundary": {"physical_execution_authorized": True}}, "claim_boundary_violation:"),
    ],
)
def test_fail_closed_on_missing_unverified_or_tampered_evidence(
    override_map: dict[str, object],
    expected_gap_prefix: str,
) -> None:
    dossier = compile_certification_dossier(evidence_overrides=override_map)  # type: ignore[arg-type]
    assert dossier.dossier_complete is False
    assert dossier.certification_ready is False
    assert dossier.physical_execution_authorized is False
    assert len(dossier.blocking_gaps) > 0
    assert any(gap.startswith(expected_gap_prefix) for gap in dossier.blocking_gaps), (
        f"Expected a gap starting with {expected_gap_prefix!r}, got: {dossier.blocking_gaps}"
    )
    assert any(not claim.satisfied for claim in dossier.traceability_matrix)
    assert any(sol.status == "blocked_gap" for sol in dossier.solutions)


def test_run_certification_dossier_demo_with_negative_tamper_tests(tmp_path: Path) -> None:
    report = run_certification_dossier_demo(output_dir=tmp_path)

    assert report["schema"] == "gpai.certification_dossier_demo.v1"
    assert report["dossier_complete"] is True
    assert report["certification_ready"] is True
    assert report["blocking_gaps"] == []
    assert report["physical_execution_authorized"] is False
    assert _SHA256_RE.match(report["dossier_sha256"])
    assert set(report["standards_covered"]) == {"ISO_26262", "ISO_10218", "DO_178C", "EU_AI_ACT"}

    # Negative tamper/gap tests all prove fail-closed blocking
    assert report["negative_tests_all_passed"] is True
    assert len(report["negative_tamper_tests"]) >= 3
    for neg in report["negative_tamper_tests"]:
        assert neg["blocked_as_expected"] is True
        assert neg["certification_ready"] is False
        assert neg["dossier_complete"] is False
        assert neg["blocking_gap_count"] > 0
        assert neg["physical_execution_authorized"] is False

    # Artifacts written
    assert (tmp_path / "cert_dossier.json").is_file()
    assert (tmp_path / "CERTIFICATION_DOSSIER.md").is_file()
    assert sorted(report["artifact_files"]) == ["CERTIFICATION_DOSSIER.md", "cert_dossier.json"]
