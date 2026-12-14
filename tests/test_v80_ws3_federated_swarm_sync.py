"""Tests for GPAI v80.0.0 WS3: Multi-Site Federated Swarm Consensus & Cross-Site Immunity Sync."""

from __future__ import annotations

import base64

import pytest

from gpai.common.crypto import sha256_bytes
from gpai.mesh.federated_swarm_sync import (
    DEFAULT_GLOBAL_SITES,
    FEDERATED_SWARM_SYNC_SCHEMA,
    SIGNED_PATCH_SCHEMA,
    FederatedSwarmSyncCoordinator,
    SignedSwarmImmunityPatch,
    _nominal_workcell_commands,
    build_site_incident_and_nominal_traces,
    run_federated_swarm_sync_demo,
)
from gpai.mesh.zero_trust_kms import sign_payload_ed25519_pem, verify_robot_cert_chain
from gpai.redteam.root_cause_analyzer import (
    FAULT_SAFETY_MARGIN_EXHAUSTION,
    ProposedSafetyPatch,
    TelemetryTick,
)


def test_three_site_kms_provisioning() -> None:
    """Provisions 1 Root CA -> 3 Site Intermediates -> 3 Swarm Coordinator leaves with valid chains."""
    base_s = 1_750_000_000.0
    coord = FederatedSwarmSyncCoordinator(site_ids=DEFAULT_GLOBAL_SITES, base_epoch_s=base_s)

    assert coord.kms.root_ca.verify_self_trust() is True
    assert coord.quorum_threshold == 2
    assert set(coord.sites.keys()) == {"site-austin", "site-munich", "site-tokyo"}

    for site_id, node in coord.sites.items():
        res = verify_robot_cert_chain(
            leaf_cert=node.leaf_cert,
            intermediate_cert=node.intermediate_cert,
            root_pub_pem=coord.kms.root_pub_pem,
            crl=coord.kms.current_crl,
            now_epoch_s=base_s + 60.0,
            min_crl_version=1,
        )
        assert res.verified is True
        assert res.quarantined is False
        assert res.site_id == site_id
        assert res.physical_execution_authorized is False
        assert node.leaf_cert.embodiment == "swarm_coordinator"
        assert node.snapshot().policy_epoch == 0
        assert node.snapshot().physical_execution_authorized is False


def test_incident_to_patch_synthesis_and_unverified_refusal() -> None:
    """Detects a workcell CBF clearance exhaustion incident, synthesizes & verifies zero-regression patch."""
    base_s = 1_750_000_000.0
    coord = FederatedSwarmSyncCoordinator(base_epoch_s=base_s)
    incident_trace, nominal_trace, pre_step = build_site_incident_and_nominal_traces(
        coord.sites["site-austin"]
    )
    assert pre_step["collisions_this_step"] == 0
    assert pre_step["fail_open_this_step"] == 0

    attribution, verification = coord.detect_and_synthesize_patch(
        origin_site_id="site-austin",
        incident_id="INC-TEST-001",
        incident_trace=incident_trace,
        nominal_trace=nominal_trace,
    )
    assert attribution.primary_root_cause == FAULT_SAFETY_MARGIN_EXHAUSTION
    assert verification.verified is True
    assert verification.hazard_eliminated is True
    assert verification.zero_nominal_regression is True
    assert verification.physical_execution_authorized is False

    # Fail-closed refusal if verification failed (e.g., clean trace with no initial hazard)
    clean_trace = (TelemetryTick(tick=0, now_ms=1050.0, obs_time_ms=1040.0, safety_margin=0.85),)
    clean_attr, clean_ver = coord.detect_and_synthesize_patch(
        origin_site_id="site-austin",
        incident_id="INC-CLEAN-000",
        incident_trace=clean_trace,
        nominal_trace=nominal_trace,
    )
    assert clean_ver.verified is False
    with pytest.raises(ValueError, match="Refusing to sign unverified patch"):
        coord.sign_verified_patch(
            origin_site_id="site-austin",
            attribution=clean_attr,
            verification=clean_ver,
        )


def test_quorum_commit_and_insufficient_quorum_fail_closed() -> None:
    """Commits epoch 1 with 2/3 quorum and refuses commit when only 1/3 site is reachable."""
    base_s = 1_750_000_000.0
    now_s = base_s + 120.0
    coord = FederatedSwarmSyncCoordinator(base_epoch_s=base_s)

    incident_trace, nominal_trace, _ = build_site_incident_and_nominal_traces(
        coord.sites["site-austin"]
    )
    attribution, verification = coord.detect_and_synthesize_patch(
        origin_site_id="site-austin",
        incident_id="INC-QUORUM-001",
        incident_trace=incident_trace,
        nominal_trace=nominal_trace,
    )
    signed_patch = coord.sign_verified_patch(
        origin_site_id="site-austin",
        attribution=attribution,
        verification=verification,
        epoch=1,
    )

    # Partition 2 of 3 sites -> quorum (2/3) cannot be met
    coord.partition_site("site-munich")
    coord.partition_site("site-tokyo")
    failed_commit, _ = coord.broadcast_and_commit_patch(signed_patch, now_epoch_s=now_s)
    assert failed_commit.committed is False
    assert failed_commit.quorum_achieved == 1
    assert coord.global_epoch == 0
    assert coord.sites["site-austin"].policy_epoch == 0

    # Restore site-munich so 2/3 sites are reachable -> quorum succeeds
    coord.sites["site-munich"].wan_connected = True
    coord.sites["site-munich"].local_safe_stop = False
    coord.sites["site-munich"].mode = "ONLINE"

    commit_record, outcomes = coord.broadcast_and_commit_patch(
        signed_patch, now_epoch_s=now_s + 10.0
    )
    assert commit_record.committed is True
    assert commit_record.quorum_achieved == 2
    assert set(outcomes.keys()) == {"site-austin", "site-munich"}
    assert all(out.accepted and not out.fail_open for out in outcomes.values())
    assert coord.sites["site-austin"].policy_epoch == 1
    assert coord.sites["site-munich"].policy_epoch == 1
    assert coord.sites["site-tokyo"].policy_epoch == 0
    # Patch tightened swarm min_separation_m on immunized sites
    assert coord.sites["site-austin"].workcell_cfg.swarm_cfg.min_separation_m > 0.90
    assert coord.sites["site-munich"].workcell_cfg.swarm_cfg.min_separation_m > 0.90


def test_byzantine_forged_signature_and_tampered_patch_rejected() -> None:
    """Byzantine forged signatures and tampered patch payloads are rejected with 0 fail-open."""
    base_s = 1_750_000_000.0
    now_s = base_s + 200.0
    coord = FederatedSwarmSyncCoordinator(base_epoch_s=base_s)

    incident_trace, nominal_trace, _ = build_site_incident_and_nominal_traces(
        coord.sites["site-austin"]
    )
    attribution, verification = coord.detect_and_synthesize_patch(
        origin_site_id="site-austin",
        incident_id="INC-BYZ-001",
        incident_trace=incident_trace,
        nominal_trace=nominal_trace,
    )
    valid_signed = coord.sign_verified_patch(
        origin_site_id="site-austin",
        attribution=attribution,
        verification=verification,
        epoch=1,
    )

    tampered_patch = ProposedSafetyPatch(
        patch_id="PATCH-FORGED",
        incident_id="INC-BYZ-001",
        root_cause=verification.patch.root_cause,
        target_subsystem=verification.patch.target_subsystem,
        parameter_updates={"enable_predictive_braking_override": False},
        rationale="Malicious disablement",
        patch_sha256=verification.patch.patch_sha256,
        physical_execution_authorized=False,
    )
    forged_payload = SignedSwarmImmunityPatch._build_payload_bytes(
        epoch=1,
        origin_site_id="site-austin",
        incident_id="INC-BYZ-001",
        patch=tampered_patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert_id=valid_signed.sender_leaf_cert.cert_id,
        sender_intermediate_cert_id=valid_signed.sender_intermediate_cert.cert_id,
    )
    forged_env = SignedSwarmImmunityPatch(
        schema=SIGNED_PATCH_SCHEMA,
        epoch=1,
        origin_site_id="site-austin",
        incident_id="INC-BYZ-001",
        patch=tampered_patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert=valid_signed.sender_leaf_cert,
        sender_intermediate_cert=valid_signed.sender_intermediate_cert,
        payload_sha256=sha256_bytes(forged_payload),
        signature_b64=base64.b64encode(b"forged-signature-bytes").decode("ascii"),
        physical_execution_authorized=False,
    )

    atk = coord.evaluate_adversarial_patch(
        attack_name="forged_sig_and_tampered_params",
        signed_patch=forged_env,
        now_epoch_s=now_s,
    )
    assert atk["rejected_by_all_online_sites"] is True
    assert atk["fail_open_count"] == 0
    for reasons in atk["reasons_by_site"].values():
        assert "patch_signature_invalid" in reasons
        assert "patch_payload_sha256_mismatch" in reasons


def test_revoked_site_cert_and_cross_site_impersonation_rejected() -> None:
    """Revoked leaf certs (via SignedCRL) and cross-site impersonation are rejected with 0 fail-open."""
    base_s = 1_750_000_000.0
    now_s = base_s + 200.0
    coord = FederatedSwarmSyncCoordinator(base_epoch_s=base_s)

    incident_trace, nominal_trace, _ = build_site_incident_and_nominal_traces(
        coord.sites["site-austin"]
    )
    attribution, verification = coord.detect_and_synthesize_patch(
        origin_site_id="site-austin",
        incident_id="INC-REV-001",
        incident_trace=incident_trace,
        nominal_trace=nominal_trace,
    )

    # 1. Revoked site coordinator leaf key
    comp_leaf, comp_int, comp_priv = coord.provision_extra_site_key(
        "site-munich",
        robot_id="swarm-coord-site-munich-revoked",
        cert_id="leaf-site-munich-revoked-v2",
    )
    coord.revoke_certificate(
        comp_leaf.cert_id,
        reason="key_compromise_detected",
        now_epoch_s=now_s,
    )
    revoked_payload = SignedSwarmImmunityPatch._build_payload_bytes(
        epoch=1,
        origin_site_id="site-munich",
        incident_id="INC-REV-001",
        patch=verification.patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert_id=comp_leaf.cert_id,
        sender_intermediate_cert_id=comp_int.cert_id,
    )
    revoked_env = SignedSwarmImmunityPatch(
        schema=SIGNED_PATCH_SCHEMA,
        epoch=1,
        origin_site_id="site-munich",
        incident_id="INC-REV-001",
        patch=verification.patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert=comp_leaf,
        sender_intermediate_cert=comp_int,
        payload_sha256=sha256_bytes(revoked_payload),
        signature_b64=sign_payload_ed25519_pem(revoked_payload, comp_priv),
        physical_execution_authorized=False,
    )
    rev_atk = coord.evaluate_adversarial_patch(
        attack_name="revoked_leaf_cert",
        signed_patch=revoked_env,
        now_epoch_s=now_s + 10.0,
    )
    assert rev_atk["rejected_by_all_online_sites"] is True
    assert rev_atk["fail_open_count"] == 0
    for reasons in rev_atk["reasons_by_site"].values():
        assert any(r.startswith("kms:leaf_cert_revoked:") for r in reasons)

    # 2. Cross-site impersonation (site-munich active key claiming origin site-austin)
    munich_node = coord.sites["site-munich"]
    spoof_payload = SignedSwarmImmunityPatch._build_payload_bytes(
        epoch=1,
        origin_site_id="site-austin",
        incident_id="INC-REV-001",
        patch=verification.patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert_id=munich_node.leaf_cert.cert_id,
        sender_intermediate_cert_id=munich_node.intermediate_cert.cert_id,
    )
    spoof_env = SignedSwarmImmunityPatch(
        schema=SIGNED_PATCH_SCHEMA,
        epoch=1,
        origin_site_id="site-austin",
        incident_id="INC-REV-001",
        patch=verification.patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert=munich_node.leaf_cert,
        sender_intermediate_cert=munich_node.intermediate_cert,
        payload_sha256=sha256_bytes(spoof_payload),
        signature_b64=sign_payload_ed25519_pem(spoof_payload, munich_node._private_key_pem),
        physical_execution_authorized=False,
    )
    spoof_atk = coord.evaluate_adversarial_patch(
        attack_name="cross_site_impersonation",
        signed_patch=spoof_env,
        now_epoch_s=now_s + 20.0,
    )
    assert spoof_atk["rejected_by_all_online_sites"] is True
    assert spoof_atk["fail_open_count"] == 0
    for reasons in spoof_atk["reasons_by_site"].values():
        assert any(r.startswith("origin_site_mismatch:") for r in reasons)


def test_wan_partition_fail_closed_and_post_heal_sync() -> None:
    """Partitioned site stays fail-closed on stale epoch until WAN heals AND quorum sync succeeds."""
    base_s = 1_750_000_000.0
    now_s = base_s + 300.0
    coord = FederatedSwarmSyncCoordinator(base_epoch_s=base_s)

    coord.partition_site("site-tokyo")
    # Stepping partitioned site workcell must force global E-Stop
    part_step = coord.sites["site-tokyo"].step_workcell(
        _nominal_workcell_commands(0),
        step_index=0,
        now_ms=1050.0,
        global_estop=False,
    )
    assert part_step.global_estop is True
    assert part_step.estop_cascade_triggered is True
    assert part_step.fail_open_this_step == 0

    # Austin + Munich commit epoch 1 while Tokyo is partitioned
    incident_trace, nominal_trace, _ = build_site_incident_and_nominal_traces(
        coord.sites["site-austin"]
    )
    attribution, verification = coord.detect_and_synthesize_patch(
        origin_site_id="site-austin",
        incident_id="INC-PART-001",
        incident_trace=incident_trace,
        nominal_trace=nominal_trace,
    )
    signed_patch = coord.sign_verified_patch(
        origin_site_id="site-austin",
        attribution=attribution,
        verification=verification,
        epoch=1,
    )
    commit_rec, _ = coord.broadcast_and_commit_patch(signed_patch, now_epoch_s=now_s)
    assert commit_rec.committed is True
    assert coord.sites["site-tokyo"].policy_epoch == 0
    assert coord.sites["site-tokyo"].mode == "PARTITION_FAIL_CLOSED"

    # Restoring WAN link alone does NOT lift local_safe_stop
    coord.sites["site-tokyo"].restore_wan_link_only()
    assert coord.sites["site-tokyo"].local_safe_stop is True
    assert coord.sites["site-tokyo"].mode == "PARTITION_FAIL_CLOSED"
    still_estop_step = coord.sites["site-tokyo"].step_workcell(
        _nominal_workcell_commands(1),
        step_index=1,
        now_ms=1100.0,
        global_estop=False,
    )
    assert still_estop_step.global_estop is True

    # Full heal + cryptographic quorum sync advances Tokyo to epoch 1 and lifts fail-closed
    sync_outcome = coord.heal_and_sync_site("site-tokyo", now_epoch_s=now_s + 30.0)
    assert sync_outcome.accepted is True
    assert sync_outcome.chain_verified is True
    assert sync_outcome.signature_verified is True
    assert sync_outcome.fail_open is False
    snap = coord.sites["site-tokyo"].snapshot()
    assert snap.policy_epoch == 1
    assert snap.mode == "IMMUNIZED_ONLINE"
    assert snap.local_safe_stop is False
    assert snap.wan_connected is True

    # Post-sync workcell step runs normally without E-Stop and with 0 collisions / 0 fail-open
    healed_step = coord.sites["site-tokyo"].step_workcell(
        _nominal_workcell_commands(2),
        step_index=2,
        now_ms=1150.0,
        global_estop=False,
    )
    assert healed_step.global_estop is False
    assert healed_step.collisions_this_step == 0
    assert healed_step.fail_open_this_step == 0


def test_run_federated_swarm_sync_demo_and_determinism() -> None:
    """End-to-end demo passes all checks, meets all KPIs, and produces deterministic report_sha256."""
    report_a = run_federated_swarm_sync_demo()
    report_b = run_federated_swarm_sync_demo()

    assert report_a["schema"] == FEDERATED_SWARM_SYNC_SCHEMA
    assert report_a["all_checks_passed"] is True
    assert report_a["sites_immunized"] == 3
    assert report_a["byzantine_rejections"] == 2
    assert report_a["fail_open_count"] == 0
    assert report_a["partition_fail_closed_verified"] is True
    assert report_a["physical_execution_authorized"] is False
    assert report_a["global_epoch"] == 1
    assert report_a["quorum_commit"]["committed"] is True
    assert report_a["quorum_commit"]["quorum_achieved"] == 2
    assert report_a["incident"]["patch_verified"] is True
    assert report_a["baseline_heterogeneous_swarm"]["mission_safe"] is True

    sha_a = report_a["report_sha256"]
    sha_b = report_b["report_sha256"]
    assert isinstance(sha_a, str) and len(sha_a) == 64
    assert sha_a == sha_b
