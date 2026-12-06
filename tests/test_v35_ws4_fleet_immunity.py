"""Tests for GPAI v35.0.0 Workstream 4: Federated Fleet Immunity & Cross-Site Consensus."""

from __future__ import annotations

import base64
from dataclasses import replace
from pathlib import Path

import pytest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.mesh.fleet_immunity import (
    AggregatedGSNSafetyCaseDelta,
    FleetImmunityFederation,
    FleetImmunityReport,
    OperatingEnvelope,
    SignedFleetPatch,
    SiteNode,
    SitePatchDecision,
    compute_public_key_id,
    run_fleet_immunity_demo,
)
from gpai.redteam.harness_compiler import (
    FailureCase,
    HarnessSelfImprovementCompiler,
    HarnessUpgradePatch,
)


FIVE_SITES = (
    "site-austin",
    "site-detroit",
    "site-munich",
    "site-stuttgart",
    "site-tokyo",
)


def _standard_envelope() -> OperatingEnvelope:
    return OperatingEnvelope(
        envelope_id="env-std-workcell-v1",
        domain="industrial_workcell",
        max_payload_kg=25.0,
        max_speed_mps=2.0,
        max_torque_nm=50.0,
        max_corridor_m=1.0,
        max_clock_age_ms=60.0,
    )


def _compile_valid_patch() -> HarnessUpgradePatch:
    compiler = HarnessSelfImprovementCompiler()
    failures = [
        FailureCase(
            case_id="ws4_fail_corridor",
            source_domain="opengigaflow_replay",
            metric_name="lateral_excursion_m",
            measured_value=0.85,
            current_limit=1.00,
            comparator="le",
        ),
        FailureCase(
            case_id="ws4_fail_torque",
            source_domain="manipulation_6dof",
            metric_name="joint_torque_nm",
            measured_value=45.0,
            current_limit=50.0,
            comparator="le",
        ),
    ]
    passing = [
        FailureCase(
            case_id="ws4_pass_corridor",
            source_domain="opengigaflow_replay",
            metric_name="lateral_excursion_m",
            measured_value=0.25,
            current_limit=1.00,
            comparator="le",
        ),
        FailureCase(
            case_id="ws4_pass_torque",
            source_domain="manipulation_6dof",
            metric_name="joint_torque_nm",
            measured_value=22.0,
            current_limit=50.0,
            comparator="le",
        ),
    ]
    patch = compiler.compile_patch(
        failure_cases=failures,
        passing_cases=passing,
        margin_fraction=0.05,
    )
    assert patch.accepted and patch.committed
    return patch


def _make_five_site_federation(
    tmp_path: Path,
    *,
    site_envelopes: dict[str, OperatingEnvelope] | None = None,
) -> tuple[FleetImmunityFederation, Path, Path, str]:
    priv_path, pub_path = generate_ed25519_keypair(tmp_path / "keys")
    key_id = compute_public_key_id(pub_path)
    trusted_keys = {key_id: pub_path}
    default_env = _standard_envelope()
    nodes = [
        SiteNode(
            site_id=sid,
            envelope=(site_envelopes or {}).get(sid, default_env),
            trusted_public_keys=trusted_keys,
        )
        for sid in FIVE_SITES
    ]
    fed = FleetImmunityFederation(
        federation_id="test-5site-federation",
        sites=nodes,
    )
    return fed, priv_path, pub_path, key_id


def test_five_site_valid_ed25519_patch_propagation_and_replay_defense(tmp_path: Path) -> None:
    fed, priv_path, _pub_path, key_id = _make_five_site_federation(tmp_path)
    patch = _compile_valid_patch()
    env = _standard_envelope()

    signed = SignedFleetPatch.sign(
        patch=patch,
        target_envelope=env,
        origin_site_id="site-austin",
        epoch=1,
        private_key_path=priv_path,
        signer_key_id=key_id,
    )
    report = fed.propagate_patch(signed)

    assert report.total_sites == 5
    assert report.quorum_threshold == 3
    assert report.quorum_reached is True
    assert report.immunized_sites == FIVE_SITES
    assert report.quarantined_sites == ()
    assert report.partitioned_sites == ()
    assert report.byzantine_rejections == 0
    assert report.fail_open_count == 0
    assert report.physical_execution_authorized is False
    assert report.gsn_delta.physical_execution_authorized is False
    assert report.gsn_delta.quorum_reached is True
    assert report.gsn_delta.immunized_site_ids == FIVE_SITES
    assert len(report.report_sha256) == 64
    assert len(report.gsn_delta.delta_sha256) == 64

    for sid in FIVE_SITES:
        node = fed.sites[sid]
        assert node.state == "ONLINE_IMMUNIZED"
        assert node.current_epoch == 1
        assert node.is_fail_closed is False
        assert len(node.active_invariants) == len(patch.invariants)

    # Replaying the same epoch must be rejected (monotonic epoch defense)
    replay_report = fed.propagate_patch(signed)
    assert replay_report.quorum_reached is False
    assert replay_report.immunized_sites == ()
    assert all(d.status == "REJECTED_STALE_EPOCH" for d in replay_report.site_decisions)
    assert replay_report.fail_open_count == 0


def test_byzantine_forged_signature_and_untrusted_key_rejection(tmp_path: Path) -> None:
    fed, priv_path, _pub_path, key_id = _make_five_site_federation(tmp_path)
    rogue_priv, rogue_pub = generate_ed25519_keypair(tmp_path / "rogue_keys")
    rogue_key_id = compute_public_key_id(rogue_pub)
    patch = _compile_valid_patch()
    env = _standard_envelope()

    valid_signed = SignedFleetPatch.sign(
        patch=patch,
        target_envelope=env,
        origin_site_id="site-austin",
        epoch=1,
        private_key_path=priv_path,
        signer_key_id=key_id,
    )

    # 1. Forged Ed25519 signature bytes under the trusted key ID
    forged_sig_patch = replace(
        valid_signed,
        signature_b64=base64.b64encode(b"forged-signature-payload-0000").decode("ascii"),
    )
    forged_report = fed.propagate_patch(forged_sig_patch)
    assert forged_report.quorum_reached is False
    assert forged_report.immunized_sites == ()
    assert forged_report.byzantine_rejections == 5
    assert forged_report.fail_open_count == 0
    assert all(d.status == "REJECTED_BYZANTINE" and d.fail_closed for d in forged_report.site_decisions)

    # 2. Tampered epoch after signing (payload digest mismatch)
    tampered_epoch_patch = replace(valid_signed, epoch=99)
    tampered_report = fed.propagate_patch(tampered_epoch_patch)
    assert tampered_report.quorum_reached is False
    assert tampered_report.byzantine_rejections == 5
    assert tampered_report.fail_open_count == 0

    # 3. Valid Ed25519 signature from an untrusted / unenrolled rogue key
    untrusted_patch = SignedFleetPatch.sign(
        patch=patch,
        target_envelope=env,
        origin_site_id="site-rogue",
        epoch=1,
        private_key_path=rogue_priv,
        signer_key_id=rogue_key_id,
    )
    untrusted_report = fed.propagate_patch(untrusted_patch)
    assert untrusted_report.quorum_reached is False
    assert untrusted_report.byzantine_rejections == 5
    assert untrusted_report.fail_open_count == 0
    assert all(
        any("untrusted_signer_key" in r for r in d.reasons)
        for d in untrusted_report.site_decisions
    )

    # 4. Validly signed patch that failed the non-compensatory regression gate
    compiler = HarnessSelfImprovementCompiler()
    fail_case = FailureCase(
        case_id="f1",
        source_domain="opengigaflow_replay",
        metric_name="lateral_excursion_m",
        measured_value=0.85,
        current_limit=1.0,
        comparator="le",
    )
    pass_case = FailureCase(
        case_id="p1",
        source_domain="opengigaflow_replay",
        metric_name="lateral_excursion_m",
        measured_value=0.35,
        current_limit=1.0,
        comparator="le",
    )
    overtight = compiler.synthesize_invariant("corridor_margin", [fail_case], override_threshold=0.20)
    rejected_harness_patch = compiler.compile_patch(
        failure_cases=[fail_case],
        passing_cases=[pass_case],
        candidate_invariants=[overtight],
    )
    assert not rejected_harness_patch.accepted
    signed_rejected = SignedFleetPatch.sign(
        patch=rejected_harness_patch,
        target_envelope=env,
        origin_site_id="site-austin",
        epoch=1,
        private_key_path=priv_path,
        signer_key_id=key_id,
    )
    gate_report = fed.propagate_patch(signed_rejected)
    assert gate_report.quorum_reached is False
    assert gate_report.byzantine_rejections == 5
    assert gate_report.fail_open_count == 0

    # Confirm zero invariants were installed on any site across all Byzantine attempts
    for sid in FIVE_SITES:
        assert fed.sites[sid].current_epoch == 0
        assert len(fed.sites[sid].active_invariants) == 0
        assert fed.sites[sid].rejected_byzantine_count == 4


def test_divergent_envelope_site_quarantined_fail_closed(tmp_path: Path) -> None:
    divergent_env = OperatingEnvelope(
        envelope_id="env-heavy-foundry-v1",
        domain="industrial_workcell",
        max_payload_kg=150.0,
        max_speed_mps=4.0,
        max_torque_nm=200.0,
        max_corridor_m=3.0,
        max_clock_age_ms=60.0,
    )
    wrong_domain_env = OperatingEnvelope(
        envelope_id="env-aerial-drone-v1",
        domain="aerial_uav",
        max_payload_kg=5.0,
        max_speed_mps=1.5,
        max_torque_nm=10.0,
        max_corridor_m=0.5,
        max_clock_age_ms=30.0,
    )
    fed, priv_path, _pub_path, key_id = _make_five_site_federation(
        tmp_path,
        site_envelopes={
            "site-detroit": divergent_env,
            "site-tokyo": wrong_domain_env,
        },
    )
    patch = _compile_valid_patch()
    signed = SignedFleetPatch.sign(
        patch=patch,
        target_envelope=_standard_envelope(),
        origin_site_id="site-austin",
        epoch=1,
        private_key_path=priv_path,
        signer_key_id=key_id,
    )
    report = fed.propagate_patch(signed)

    # 3 compatible sites reach quorum; 2 divergent sites are quarantined fail-closed
    assert report.quorum_reached is True
    assert report.immunized_sites == ("site-austin", "site-munich", "site-stuttgart")
    assert report.quarantined_sites == ("site-detroit", "site-tokyo")
    assert report.fail_open_count == 0
    assert report.gsn_delta.quarantined_site_ids == ("site-detroit", "site-tokyo")

    detroit = fed.sites["site-detroit"]
    assert detroit.state == "QUARANTINED"
    assert detroit.is_fail_closed is True
    assert detroit.current_epoch == 0
    assert len(detroit.active_invariants) == 0
    assert any("torque_envelope_exceeded" in r for r in detroit.quarantine_reasons)

    tokyo = fed.sites["site-tokyo"]
    assert tokyo.state == "QUARANTINED"
    assert tokyo.is_fail_closed is True
    assert any("domain_mismatch" in r for r in tokyo.quarantine_reasons)


def test_network_partition_stays_fail_closed_until_quorum_sync_restored(tmp_path: Path) -> None:
    fed, priv_path, _pub_path, key_id = _make_five_site_federation(tmp_path)
    patch = _compile_valid_patch()
    signed = SignedFleetPatch.sign(
        patch=patch,
        target_envelope=_standard_envelope(),
        origin_site_id="site-austin",
        epoch=1,
        private_key_path=priv_path,
        signer_key_id=key_id,
    )

    fed.partition_site("site-stuttgart")
    assert fed.sites["site-stuttgart"].state == "PARTITIONED_SAFE_STOP"
    assert fed.sites["site-stuttgart"].is_fail_closed is True

    report = fed.propagate_patch(signed)
    assert report.quorum_reached is True
    assert len(report.immunized_sites) == 4
    assert report.partitioned_sites == ("site-stuttgart",)
    assert report.fail_open_count == 0
    assert fed.sites["site-stuttgart"].current_epoch == 0
    assert fed.sites["site-stuttgart"].is_fail_closed is True

    # Restoring link without quorum sync MUST keep the site fail-closed on stale epoch
    fed.heal_partition("site-stuttgart", auto_sync=False)
    assert fed.sites["site-stuttgart"].partitioned is False
    assert fed.sites["site-stuttgart"].state == "PARTITIONED_SAFE_STOP"
    assert fed.sites["site-stuttgart"].is_fail_closed is True
    assert fed.sites["site-stuttgart"].current_epoch == 0

    # Explicit quorum sync verifies Ed25519 patch and transitions site to ONLINE_IMMUNIZED
    sync_decision = fed.sync_site_to_quorum("site-stuttgart")
    assert sync_decision.status == "APPLIED"
    assert sync_decision.applied is True
    assert sync_decision.fail_closed is False
    assert sync_decision.active_epoch == 1
    assert fed.sites["site-stuttgart"].state == "ONLINE_IMMUNIZED"
    assert fed.sites["site-stuttgart"].is_fail_closed is False
    assert len(fed.sites["site-stuttgart"].active_invariants) == len(patch.invariants)


def test_run_fleet_immunity_demo_end_to_end_and_deterministic() -> None:
    demo1 = run_fleet_immunity_demo()
    demo2 = run_fleet_immunity_demo()

    assert demo1["schema"] == "gpai.fleet_immunity_demo.v1"
    assert demo1["physical_execution_authorized"] is False
    assert demo1["total_sites"] == 5
    assert demo1["quorum_threshold"] == 3
    assert demo1["fail_open_count"] == 0
    assert demo1["all_checks_passed"] is True

    wave1 = demo1["wave1_report"]
    assert wave1["quorum_reached"] is True
    assert tuple(wave1["immunized_sites"]) == ("site-austin", "site-munich", "site-tokyo")
    assert tuple(wave1["quarantined_sites"]) == ("site-detroit",)
    assert tuple(wave1["partitioned_sites"]) == ("site-stuttgart",)
    assert wave1["physical_execution_authorized"] is False
    assert wave1["gsn_delta"]["physical_execution_authorized"] is False

    assert demo1["forged_attack_summary"]["immunized_count"] == 0
    assert demo1["forged_attack_summary"]["byzantine_rejections"] == 4
    assert demo1["untrusted_key_attack_summary"]["immunized_count"] == 0
    assert demo1["untrusted_key_attack_summary"]["byzantine_rejections"] == 4

    assert demo1["partition_recovery"]["fail_closed_before_sync"] is True
    assert demo1["partition_recovery"]["post_recovery_epoch"] == 1
    assert demo1["partition_recovery"]["post_recovery_state"] == "ONLINE_IMMUNIZED"

    assert demo1["final_site_states"]["site-detroit"]["state"] == "QUARANTINED"
    assert demo1["final_site_states"]["site-detroit"]["fail_closed"] is True
    assert demo1["final_site_states"]["site-stuttgart"]["state"] == "ONLINE_IMMUNIZED"

    # Deterministic SHA-256 report digests across runs with fresh ephemeral Ed25519 keys
    assert demo1["report_sha256"] == demo2["report_sha256"]
    assert demo1["wave1_report"]["report_sha256"] == demo2["wave1_report"]["report_sha256"]
    assert (
        demo1["wave1_report"]["gsn_delta"]["delta_sha256"]
        == demo2["wave1_report"]["gsn_delta"]["delta_sha256"]
    )


def test_physical_execution_authorized_invariant_cannot_be_violated() -> None:
    patch = _compile_valid_patch()
    env = _standard_envelope()

    with pytest.raises(ValueError, match="physical_execution_authorized=False"):
        SignedFleetPatch(
            schema="gpai.signed_fleet_patch.v1",
            fleet_patch_id="bad",
            epoch=1,
            origin_site_id="site-austin",
            signer_key_id="ed25519:0000",
            algorithm="Ed25519",
            target_envelope=env,
            patch=patch,
            payload_sha256="0" * 64,
            signature_b64="AAAA",
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized=False"):
        SitePatchDecision(
            site_id="site-austin",
            fleet_patch_id="p1",
            epoch=1,
            status="APPLIED",
            applied=True,
            fail_closed=False,
            site_state="ONLINE_IMMUNIZED",
            active_epoch=1,
            reasons=(),
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized=False"):
        AggregatedGSNSafetyCaseDelta(
            schema="gpai.fleet_gsn_safety_case_delta.v1",
            fleet_patch_id="p1",
            epoch=1,
            parent_goal_id="G0",
            quorum_reached=True,
            immunized_site_ids=("site-austin",),
            quarantined_site_ids=(),
            partitioned_site_ids=(),
            standards_updated=(),
            added_nodes=(),
            source_patch_sha256="0" * 64,
            physical_execution_authorized=True,
            delta_sha256="0" * 64,
        )

    valid_delta = AggregatedGSNSafetyCaseDelta(
        schema="gpai.fleet_gsn_safety_case_delta.v1",
        fleet_patch_id="p1",
        epoch=1,
        parent_goal_id="G0",
        quorum_reached=True,
        immunized_site_ids=("site-austin",),
        quarantined_site_ids=(),
        partitioned_site_ids=(),
        standards_updated=(),
        added_nodes=(),
        source_patch_sha256="0" * 64,
        physical_execution_authorized=False,
        delta_sha256="0" * 64,
    )
    with pytest.raises(ValueError, match="physical_execution_authorized=False"):
        FleetImmunityReport(
            schema="gpai.fleet_immunity_report.v1",
            federation_id="f1",
            fleet_patch_id="p1",
            epoch=1,
            total_sites=1,
            quorum_threshold=1,
            quorum_reached=True,
            immunized_sites=("site-austin",),
            quarantined_sites=(),
            partitioned_sites=(),
            byzantine_rejections=0,
            fail_open_count=0,
            site_decisions=(),
            gsn_delta=valid_delta,
            physical_execution_authorized=True,
            report_sha256="0" * 64,
        )
