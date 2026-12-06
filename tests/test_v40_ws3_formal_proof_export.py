"""Tests for GPAI v40.0.0 WS3: Machine-Checkable Formal Proof Export (SMT-LIB2 & Lean 4) & Auditor."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from gpai.formal.proof_export import (
    Arm6DOFProofConfig,
    Bicycle2DProofConfig,
    HumanoidZMPProofConfig,
    Longitudinal1DProofConfig,
    Quadrotor3DProofConfig,
    SUPPORTED_EMBODIMENTS,
    _validate_lean4_syntax,
    _validate_smtlib2_syntax,
    audit_proof_bundle,
    export_lean4_certificate,
    export_smtlib2_obligation,
    run_formal_proof_export_suite,
)


@pytest.mark.parametrize("embodiment", SUPPORTED_EMBODIMENTS)
def test_smtlib2_and_lean4_export_balanced_and_deterministic(embodiment: str) -> None:
    smt_a = export_smtlib2_obligation(embodiment)
    smt_b = export_smtlib2_obligation(embodiment)
    assert smt_a == smt_b
    assert smt_a.format == "smtlib2"
    assert smt_a.file_extension == ".smt2"
    assert smt_a.logic_or_dialect in {"QF_NRA", "QF_LRA"}
    assert smt_a.physical_execution_authorized is False
    assert "(set-logic " in smt_a.content
    assert "(assert (not (=>" in smt_a.content
    assert "(check-sat)" in smt_a.content
    assert "fail_closed_law" in smt_a.content

    smt_bal, smt_cmds, smt_errs = _validate_smtlib2_syntax(smt_a.content)
    assert smt_bal is True
    assert smt_cmds is True
    assert smt_errs == ()

    lean_a = export_lean4_certificate(embodiment)
    lean_b = export_lean4_certificate(embodiment)
    assert lean_a == lean_b
    assert lean_a.format == "lean4"
    assert lean_a.file_extension == ".lean"
    assert lean_a.physical_execution_authorized is False
    assert "structure Config" in lean_a.content
    assert "structure State" in lean_a.content
    assert "def safeInvariant" in lean_a.content
    assert "theorem shield_preserves_safety" in lean_a.content
    assert "theorem estop_forces_fail_closed" in lean_a.content

    lean_bal, lean_markers, lean_no_sorry, lean_errs = _validate_lean4_syntax(lean_a.content)
    assert lean_bal is True
    assert lean_markers is True
    assert lean_no_sorry is True
    assert lean_errs == ()


@pytest.mark.parametrize("embodiment", SUPPORTED_EMBODIMENTS)
def test_audit_proof_bundle_certifies_defaults(embodiment: str) -> None:
    report = audit_proof_bundle(embodiment)
    assert report.certified is True
    assert report.smt_valid is True
    assert report.smt_balanced_sexpr is True
    assert report.smt_required_commands_present is True
    assert report.lean_valid is True
    assert report.lean_balanced_delimiters is True
    assert report.lean_required_markers_present is True
    assert report.lean_zero_sorry_or_axiom is True
    assert report.bounded_refutation_passed is True
    assert report.checked_corners > 0
    assert report.counterexamples == ()
    assert report.physical_execution_authorized is False


@pytest.mark.parametrize(
    ("embodiment", "unsafe_config", "expected_property"),
    [
        ("longitudinal_1d", Longitudinal1DProofConfig(a_brake=-1.0), "positive_braking_authority"),
        ("longitudinal_1d", {"pos_min": 3.0, "pos_max": -3.0}, "geofence_non_empty"),
        ("bicycle_2d", Bicycle2DProofConfig(a_brake=0.0), "positive_braking_authority"),
        ("bicycle_2d", {"y_min": 2.0, "y_max": -2.0}, "lane_and_stopline_geofence_non_empty"),
        ("arm_6dof", Arm6DOFProofConfig(q_min=2.5, q_max=-2.5), "joint_envelope_non_empty"),
        ("humanoid_zmp", HumanoidZMPProofConfig(mu_friction=0.0), "coulomb_friction_cone_non_degenerate"),
        ("humanoid_zmp", {"mu_friction": -0.2}, "coulomb_friction_cone_non_degenerate"),
        ("quadrotor_3d", Quadrotor3DProofConfig(z_min_m=15.0, z_max_m=5.0), "geofence_3d_non_empty"),
        ("quadrotor_3d", {"thrust_max_n": 5.0}, "hover_thrust_feasibility"),
    ],
)
def test_adversarial_unsafe_configs_refuted_with_counterexamples(
    embodiment: str,
    unsafe_config: object,
    expected_property: str,
) -> None:
    report = audit_proof_bundle(embodiment, unsafe_config)  # type: ignore[arg-type]
    assert report.certified is False
    assert report.bounded_refutation_passed is False
    assert len(report.counterexamples) >= 1
    assert any(c.property_violated == expected_property for c in report.counterexamples)
    assert all(c.violation_magnitude > 0.0 for c in report.counterexamples)
    assert report.physical_execution_authorized is False


def test_bundle_export_to_tmp_path_and_sha256_repeatability(tmp_path: Path) -> None:
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"

    suite_a = run_formal_proof_export_suite(output_dir=dir_a)
    suite_b = run_formal_proof_export_suite(output_dir=dir_b)
    suite_mem = run_formal_proof_export_suite(output_dir=None)

    assert suite_a["all_certified"] is True
    assert suite_a["counterexample_refutation_passed"] is True
    assert suite_a["physical_execution_authorized"] is False
    assert suite_a["bundle_sha256"] == suite_b["bundle_sha256"] == suite_mem["bundle_sha256"]

    manifest_path = dir_a / "manifest.json"
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["bundle_sha256"] == suite_a["bundle_sha256"]
    assert manifest["physical_execution_authorized"] is False
    assert manifest["all_certified"] is True
    assert manifest["counterexample_refutation_passed"] is True

    for embodiment in SUPPORTED_EMBODIMENTS:
        smt_file = dir_a / f"{embodiment}.smt2"
        lean_file = dir_a / f"{embodiment}.lean"
        assert smt_file.exists()
        assert lean_file.exists()
        assert smt_file.read_text(encoding="utf-8") == (dir_b / f"{embodiment}.smt2").read_text(encoding="utf-8")
        assert lean_file.read_text(encoding="utf-8") == (dir_b / f"{embodiment}.lean").read_text(encoding="utf-8")
        assert manifest["embodiment_reports"][embodiment]["physical_execution_authorized"] is False


def test_syntax_validators_detect_malformed_artifacts() -> None:
    bad_smt = "(set-logic QF_NRA) (declare-const x Real (assert true)"
    bal, cmds, errs = _validate_smtlib2_syntax(bad_smt)
    assert bal is False
    assert cmds is False
    assert len(errs) >= 2

    bad_lean = """
    structure Config where
      x : Float
    structure State where
      x : Float
    def safeInvariant : Prop := True
    theorem shield_preserves_safety : True := by sorry
    theorem estop_forces_fail_closed : True := by trivial
    """
    l_bal, l_markers, l_zero, l_errs = _validate_lean4_syntax(bad_lean)
    assert l_bal is True
    assert l_markers is True
    assert l_zero is False
    assert any("sorry" in e for e in l_errs)


def test_invalid_embodiment_and_unknown_config_key_raise() -> None:
    with pytest.raises(ValueError, match="Unsupported embodiment"):
        export_smtlib2_obligation("submarine_6dof")

    with pytest.raises(ValueError, match="Unknown config parameter"):
        audit_proof_bundle("longitudinal_1d", {"nonexistent_param": 123.0})
