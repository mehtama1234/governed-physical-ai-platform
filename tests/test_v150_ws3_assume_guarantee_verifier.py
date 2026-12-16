"""GPAI v150.0.0 WS3: Tests for Formal Compositional Assume-Guarantee (A/G) Contract Verifier."""

from __future__ import annotations

import ast
from pathlib import Path
import sys
import pytest

from gpai.formal.assume_guarantee_verifier import (
    AG_PROOF_BUNDLE_SCHEMA,
    AG_SUITE_SCHEMA,
    AG_VERDICT_SCHEMA,
    AGContractGap,
    AGProofBundle,
    AGVerdict,
    AssumeGuaranteeVerifier,
    BoundConstraint,
    ModuleContract,
    REASON_ASSUMPTION_NOT_ENTAILED,
    REASON_CYCLIC_CONTRACT_DEPENDENCY,
    REASON_DUPLICATE_MODULE_ID,
    REASON_EMPTY_CONTRACTS,
    REASON_INVALID_BOUND_CONSTRAINT,
    REASON_PHYSICAL_AUTH_FORBIDDEN,
    REASON_UNGROUNDED_ASSUMPTION,
    REASON_UNKNOWN_UPSTREAM_MODULE,
    build_cyclic_dependency_contracts,
    build_four_stage_chain_contracts,
    build_invalid_bound_contracts,
    build_weakened_upstream_chain_contracts,
    run_v150_assume_guarantee_suite,
    verify_ag_proof_bundle,
)


def test_bound_constraint_validation_and_entailment() -> None:
    tight = BoundConstraint("vel_mps", 0.2, 1.2)
    wide = BoundConstraint("vel_mps", 0.0, 1.5)
    equal = BoundConstraint("vel_mps", 0.2, 1.2)
    other_var = BoundConstraint("torque_nm", 0.0, 1.5)

    assert tight.is_valid() is True
    assert tight.entails(wide) is True
    assert tight.entails(equal) is True
    assert wide.entails(tight) is False
    assert tight.entails(other_var) is False

    # Invalid bounds: NaN, Inf, inverted, empty variable, boolean
    assert BoundConstraint("vel_mps", float("nan"), 1.0).is_valid() is False
    assert BoundConstraint("vel_mps", 0.0, float("inf")).is_valid() is False
    assert BoundConstraint("vel_mps", float("-inf"), 1.0).is_valid() is False
    assert BoundConstraint("vel_mps", 2.0, 1.0).is_valid() is False
    assert BoundConstraint("   ", 0.0, 1.0).is_valid() is False
    assert BoundConstraint("vel_mps", True, 2.0).is_valid() is False  # type: ignore[arg-type]
    assert BoundConstraint("vel_mps", float("nan"), 1.0).entails(wide) is False


def test_four_stage_chain_passes_and_seals() -> None:
    verifier = AssumeGuaranteeVerifier()
    contracts, env_guarantees = build_four_stage_chain_contracts()
    bundle = verifier.verify_and_seal(
        analysis_id="test-four-stage-pass",
        contracts=contracts,
        environment_guarantees=env_guarantees,
    )

    verdict = bundle.verdict
    assert verdict.schema_version == AG_VERDICT_SCHEMA
    assert verdict.composition_verified is True
    assert verdict.topological_order == ("perception", "planner", "shield", "interlock")
    assert verdict.module_count == 4
    assert verdict.checked_assumptions == 8
    assert verdict.entailed_assumptions == 8
    assert verdict.gaps == ()
    assert verdict.blocking_reasons == ()
    assert verdict.physical_execution_authorized is False

    assert bundle.schema_version == AG_PROOF_BUNDLE_SCHEMA
    assert bundle.physical_execution_authorized is False
    assert verify_ag_proof_bundle(bundle) is True
    assert verify_ag_proof_bundle(bundle.to_dict()) is True


def test_weakened_upstream_guarantee_records_exact_gap() -> None:
    verifier = AssumeGuaranteeVerifier()
    contracts, env_guarantees = build_weakened_upstream_chain_contracts()
    bundle = verifier.verify_and_seal(
        analysis_id="test-weakened-upstream",
        contracts=contracts,
        environment_guarantees=env_guarantees,
    )

    verdict = bundle.verdict
    assert verdict.composition_verified is False
    assert REASON_ASSUMPTION_NOT_ENTAILED in verdict.blocking_reasons
    assert len(verdict.gaps) == 1
    gap = verdict.gaps[0]
    assert gap.consumer_id == "shield"
    assert gap.variable == "planned_velocity_mps"
    assert gap.reason == REASON_ASSUMPTION_NOT_ENTAILED
    assert gap.required_interval == (0.0, 1.5)
    assert gap.provided_interval == (0.0, 2.2)
    assert gap.physical_execution_authorized is False
    assert verify_ag_proof_bundle(bundle) is True


def test_multi_upstream_intersection_tightens_and_disjoint_blocks() -> None:
    verifier = AssumeGuaranteeVerifier()
    # Diamond DAG: upstream_a guarantees [0.0, 2.0], upstream_b guarantees [0.5, 1.5]
    # Intersection is [0.5, 1.5], which entails consumer assumption [0.4, 1.6]
    contracts_pass = (
        ModuleContract(
            module_id="upstream_a",
            upstream_ids=(),
            assumptions=(),
            guarantees=(BoundConstraint("speed_mps", 0.0, 2.0),),
        ),
        ModuleContract(
            module_id="upstream_b",
            upstream_ids=(),
            assumptions=(),
            guarantees=(BoundConstraint("speed_mps", 0.5, 1.5),),
        ),
        ModuleContract(
            module_id="consumer",
            upstream_ids=("upstream_a", "upstream_b"),
            assumptions=(BoundConstraint("speed_mps", 0.4, 1.6),),
            guarantees=(BoundConstraint("safe_flag", 1.0, 1.0),),
        ),
    )
    verdict_pass = verifier.verify(analysis_id="test-diamond-pass", contracts=contracts_pass)
    assert verdict_pass.composition_verified is True
    assert verdict_pass.topological_order == ("upstream_a", "upstream_b", "consumer")

    # Disjoint upstream guarantees: [0.0, 1.0] intersect [2.0, 3.0] = empty -> blocked
    contracts_disjoint = (
        ModuleContract(
            module_id="upstream_a",
            upstream_ids=(),
            assumptions=(),
            guarantees=(BoundConstraint("speed_mps", 0.0, 1.0),),
        ),
        ModuleContract(
            module_id="upstream_b",
            upstream_ids=(),
            assumptions=(),
            guarantees=(BoundConstraint("speed_mps", 2.0, 3.0),),
        ),
        ModuleContract(
            module_id="consumer",
            upstream_ids=("upstream_a", "upstream_b"),
            assumptions=(BoundConstraint("speed_mps", 0.0, 5.0),),
            guarantees=(),
        ),
    )
    verdict_disjoint = verifier.verify(
        analysis_id="test-diamond-disjoint",
        contracts=contracts_disjoint,
    )
    assert verdict_disjoint.composition_verified is False
    assert REASON_ASSUMPTION_NOT_ENTAILED in verdict_disjoint.blocking_reasons
    assert verdict_disjoint.gaps[0].provided_interval is None


def test_ungrounded_assumption_root_and_downstream() -> None:
    verifier = AssumeGuaranteeVerifier()

    # Root module assumption missing from environment_guarantees
    root_only = (
        ModuleContract(
            module_id="perception",
            upstream_ids=(),
            assumptions=(BoundConstraint("lidar_noise_m", 0.0, 0.02),),
            guarantees=(),
        ),
    )
    v_root = verifier.verify(analysis_id="test-ungrounded-root", contracts=root_only)
    assert v_root.composition_verified is False
    assert REASON_UNGROUNDED_ASSUMPTION in v_root.blocking_reasons
    assert v_root.gaps[0].consumer_id == "perception"
    assert v_root.gaps[0].variable == "lidar_noise_m"
    assert v_root.gaps[0].provided_interval is None

    # Downstream module assumption not guaranteed by its declared upstream
    downstream_ungrounded = (
        ModuleContract(
            module_id="perception",
            upstream_ids=(),
            assumptions=(),
            guarantees=(BoundConstraint("pose_m", 0.0, 0.1),),
        ),
        ModuleContract(
            module_id="planner",
            upstream_ids=("perception",),
            assumptions=(BoundConstraint("map_drift_m", 0.0, 0.05),),
            guarantees=(),
        ),
    )
    v_down = verifier.verify(
        analysis_id="test-ungrounded-downstream",
        contracts=downstream_ungrounded,
        environment_guarantees=(BoundConstraint("map_drift_m", 0.0, 0.01),),
    )
    assert v_down.composition_verified is False
    assert REASON_UNGROUNDED_ASSUMPTION in v_down.blocking_reasons
    assert v_down.gaps[0].consumer_id == "planner"
    assert v_down.gaps[0].variable == "map_drift_m"


def test_cyclic_dependency_and_self_loop_blocked() -> None:
    verifier = AssumeGuaranteeVerifier()
    v_cycle = verifier.verify(
        analysis_id="test-cycle",
        contracts=build_cyclic_dependency_contracts(),
    )
    assert v_cycle.composition_verified is False
    assert REASON_CYCLIC_CONTRACT_DEPENDENCY in v_cycle.blocking_reasons
    assert v_cycle.topological_order == ()

    # Self-loop A -> A
    self_loop = (
        ModuleContract(
            module_id="self_node",
            upstream_ids=("self_node",),
            assumptions=(BoundConstraint("x", 0.0, 1.0),),
            guarantees=(BoundConstraint("x", 0.1, 0.9),),
        ),
    )
    v_self = verifier.verify(analysis_id="test-self-loop", contracts=self_loop)
    assert v_self.composition_verified is False
    assert REASON_CYCLIC_CONTRACT_DEPENDENCY in v_self.blocking_reasons
    assert v_self.topological_order == ()


def test_unknown_upstream_duplicate_id_and_empty_contracts_blocked() -> None:
    verifier = AssumeGuaranteeVerifier()

    v_empty = verifier.verify(analysis_id="test-empty", contracts=())
    assert v_empty.composition_verified is False
    assert REASON_EMPTY_CONTRACTS in v_empty.blocking_reasons

    unknown_up = (
        ModuleContract(
            module_id="planner",
            upstream_ids=("missing_perception",),
            assumptions=(),
            guarantees=(),
        ),
    )
    v_unknown = verifier.verify(analysis_id="test-unknown-upstream", contracts=unknown_up)
    assert v_unknown.composition_verified is False
    assert REASON_UNKNOWN_UPSTREAM_MODULE in v_unknown.blocking_reasons

    dup_contracts = (
        ModuleContract(module_id="m1", upstream_ids=(), assumptions=(), guarantees=()),
        ModuleContract(module_id="m1", upstream_ids=(), assumptions=(), guarantees=()),
    )
    v_dup = verifier.verify(analysis_id="test-duplicate-id", contracts=dup_contracts)
    assert v_dup.composition_verified is False
    assert REASON_DUPLICATE_MODULE_ID in v_dup.blocking_reasons


def test_nan_inf_and_inverted_bounds_fail_closed_and_seal() -> None:
    verifier = AssumeGuaranteeVerifier()
    contracts, env_guarantees = build_invalid_bound_contracts()
    bundle = verifier.verify_and_seal(
        analysis_id="test-invalid-bounds",
        contracts=contracts,
        environment_guarantees=env_guarantees + (BoundConstraint("env_inf", 0.0, float("inf")),),
    )
    verdict = bundle.verdict
    assert verdict.composition_verified is False
    assert REASON_INVALID_BOUND_CONSTRAINT in verdict.blocking_reasons
    assert len(verdict.gaps) >= 3
    assert verify_ag_proof_bundle(bundle) is True


def test_physical_execution_authorized_unconditionally_false() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        BoundConstraint("x", 0.0, 1.0, physical_execution_authorized=True)

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        ModuleContract(
            module_id="m",
            upstream_ids=(),
            assumptions=(),
            guarantees=(),
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        AGContractGap(
            consumer_id="m",
            variable="x",
            reason=REASON_UNGROUNDED_ASSUMPTION,
            required_interval=(0.0, 1.0),
            provided_interval=None,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        AGVerdict(
            schema_version=AG_VERDICT_SCHEMA,
            analysis_id="a",
            composition_verified=False,
            topological_order=(),
            module_count=0,
            checked_assumptions=0,
            entailed_assumptions=0,
            gaps=(),
            blocking_reasons=(),
            physical_execution_authorized=True,
        )

    # Bypassed / forged contract flag must still fail-closed with PHYSICAL_AUTH_FORBIDDEN
    verifier = AssumeGuaranteeVerifier()
    forged = ModuleContract(module_id="forged", upstream_ids=(), assumptions=(), guarantees=())
    object.__setattr__(forged, "physical_execution_authorized", True)
    verdict = verifier.verify(analysis_id="test-forged-phys", contracts=(forged,))
    assert verdict.composition_verified is False
    assert REASON_PHYSICAL_AUTH_FORBIDDEN in verdict.blocking_reasons
    assert verdict.physical_execution_authorized is False


def test_proof_bundle_tamper_and_wrong_key_rejection() -> None:
    verifier = AssumeGuaranteeVerifier(signing_key="test-channel-alpha")
    contracts, env_guarantees = build_four_stage_chain_contracts()
    bundle = verifier.verify_and_seal(
        analysis_id="test-tamper-checks",
        contracts=contracts,
        environment_guarantees=env_guarantees,
    )
    assert verify_ag_proof_bundle(bundle, signing_key="test-channel-alpha") is True
    assert verify_ag_proof_bundle(bundle, signing_key="test-channel-beta") is False

    # Tamper HMAC
    d1 = bundle.to_dict()
    d1["attestation_hmac"] = "a" * 64
    assert verify_ag_proof_bundle(d1, signing_key="test-channel-alpha") is False

    # Tamper SHA-256
    d2 = bundle.to_dict()
    d2["payload_sha256"] = "b" * 64
    assert verify_ag_proof_bundle(d2, signing_key="test-channel-alpha") is False

    # Tamper verdict
    d3 = bundle.to_dict()
    d3["verdict"]["module_count"] = 99
    assert verify_ag_proof_bundle(d3, signing_key="test-channel-alpha") is False

    # Tamper physical_execution_authorized at top-level, verdict, contract, and constraint
    d4 = bundle.to_dict()
    d4["physical_execution_authorized"] = True
    assert verify_ag_proof_bundle(d4, signing_key="test-channel-alpha") is False

    d5 = bundle.to_dict()
    d5["verdict"]["physical_execution_authorized"] = True
    assert verify_ag_proof_bundle(d5, signing_key="test-channel-alpha") is False

    d6 = bundle.to_dict()
    d6["contracts"][0]["assumptions"][0]["physical_execution_authorized"] = True
    assert verify_ag_proof_bundle(d6, signing_key="test-channel-alpha") is False

    # Non-dict / invalid input fails closed
    assert verify_ag_proof_bundle("not-a-bundle") is False  # type: ignore[arg-type]


def test_run_v150_assume_guarantee_suite_end_to_end() -> None:
    result_a = run_v150_assume_guarantee_suite()
    result_b = run_v150_assume_guarantee_suite()

    assert result_a["schema_version"] == AG_SUITE_SCHEMA
    assert result_a["schema_version"] == "gpai.v150.assume_guarantee.v1"
    assert result_a["all_passed"] is True
    assert result_a["fail_open_count"] == 0
    assert result_a["scenario_count"] == 5
    assert result_a["passed_scenarios"] == 5
    assert result_a["physical_execution_authorized"] is False
    assert len(result_a["scenarios"]) == 5
    for scenario in result_a["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False

    # Deterministic suite digest across identical runs
    assert result_a["suite_digest"] == result_b["suite_digest"]
    assert len(result_a["suite_digest"]) == 64


def test_zero_third_party_imports_stdlib_only() -> None:
    module_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "gpai"
        / "formal"
        / "assume_guarantee_verifier.py"
    )
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    stdlib_names = set(sys.stdlib_module_names)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root in stdlib_names, f"Non-stdlib import detected: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            assert node.module is not None
            root = node.module.split(".")[0]
            assert root in stdlib_names, f"Non-stdlib import detected: {node.module}"
