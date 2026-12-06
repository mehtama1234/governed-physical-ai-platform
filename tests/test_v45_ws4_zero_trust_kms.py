"""Tests for Zero-Trust Fleet KMS, Ed25519 Certificate Chains, CRL Revocation & Key Rotation (GPAI v45.0.0 WS4)."""

from __future__ import annotations

import base64
from dataclasses import replace

import pytest

from gpai.mesh.zero_trust_kms import (
    ChainVerificationResult,
    FleetKMSManager,
    RevokedCertEntry,
    RobotLeafCert,
    RootCA,
    SignedCRL,
    SiteIntermediateCert,
    run_zero_trust_kms_demo,
    verify_robot_cert_chain,
)


BASE_EPOCH_S = 1_750_000_000.0
NOW_EPOCH_S = BASE_EPOCH_S + 1_000.0


def _build_two_site_fleet() -> tuple[
    FleetKMSManager,
    dict[str, RobotLeafCert],
]:
    kms = FleetKMSManager(initial_epoch_s=BASE_EPOCH_S)
    kms.provision_site(
        site_id="site-austin",
        not_before_epoch_s=BASE_EPOCH_S,
        not_after_epoch_s=BASE_EPOCH_S + 31_536_000.0,
        key_version=1,
    )
    kms.provision_site(
        site_id="site-munich",
        not_before_epoch_s=BASE_EPOCH_S,
        not_after_epoch_s=BASE_EPOCH_S + 31_536_000.0,
        key_version=1,
    )
    certs = {
        "robot-austin-01": kms.provision_robot(
            robot_id="robot-austin-01",
            site_id="site-austin",
            embodiment="humanoid_biped",
            not_before_epoch_s=BASE_EPOCH_S,
            not_after_epoch_s=BASE_EPOCH_S + 86_400.0,
        ),
        "robot-austin-02": kms.provision_robot(
            robot_id="robot-austin-02",
            site_id="site-austin",
            embodiment="manipulator_6dof",
            not_before_epoch_s=BASE_EPOCH_S,
            not_after_epoch_s=BASE_EPOCH_S + 86_400.0,
        ),
        "robot-munich-01": kms.provision_robot(
            robot_id="robot-munich-01",
            site_id="site-munich",
            embodiment="amr_diff_drive",
            not_before_epoch_s=BASE_EPOCH_S,
            not_after_epoch_s=BASE_EPOCH_S + 86_400.0,
        ),
        "robot-munich-02": kms.provision_robot(
            robot_id="robot-munich-02",
            site_id="site-munich",
            embodiment="quadrotor_3d",
            not_before_epoch_s=BASE_EPOCH_S,
            not_after_epoch_s=BASE_EPOCH_S + 86_400.0,
        ),
    }
    return kms, certs


def test_valid_three_tier_chain_across_multiple_sites_and_robots() -> None:
    kms, certs = _build_two_site_fleet()
    assert kms.root_ca.verify_self_trust() is True

    for robot_id, leaf_cert in certs.items():
        res = kms.verify_robot(leaf_cert, now_epoch_s=NOW_EPOCH_S)
        assert isinstance(res, ChainVerificationResult)
        assert res.verified is True
        assert res.quarantined is False
        assert res.reasons == ()
        assert res.robot_id == robot_id
        assert res.physical_execution_authorized is False

    # Site-intermediate-signed CRL also verifies cleanly for that site
    austin_ca = kms.get_active_site_ca("site-austin")
    site_crl = austin_ca.issue_crl(
        revoked_entries=(),
        crl_version=1,
        issued_at_epoch_s=NOW_EPOCH_S,
    )
    res_site_crl = verify_robot_cert_chain(
        leaf_cert=certs["robot-austin-01"],
        intermediate_cert=austin_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=site_crl,
        now_epoch_s=NOW_EPOCH_S,
    )
    assert res_site_crl.verified is True
    assert res_site_crl.quarantined is False
    assert res_site_crl.physical_execution_authorized is False


def test_forged_intermediate_and_leaf_signatures_rejected() -> None:
    kms, certs = _build_two_site_fleet()
    austin_ca = kms.get_active_site_ca("site-austin")
    leaf = certs["robot-austin-01"]

    # 1. Forged leaf signature
    forged_leaf = replace(
        leaf,
        signature_b64=base64.b64encode(b"forged-leaf-sig").decode("ascii"),
    )
    res_leaf = verify_robot_cert_chain(
        leaf_cert=forged_leaf,
        intermediate_cert=austin_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=NOW_EPOCH_S,
    )
    assert res_leaf.verified is False
    assert res_leaf.quarantined is True
    assert "leaf_signature_invalid" in res_leaf.reasons
    assert res_leaf.physical_execution_authorized is False

    # 2. Forged intermediate signature
    forged_int = replace(
        austin_ca.cert,
        signature_b64=base64.b64encode(b"forged-intermediate-sig").decode("ascii"),
    )
    res_int = verify_robot_cert_chain(
        leaf_cert=leaf,
        intermediate_cert=forged_int,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=NOW_EPOCH_S,
    )
    assert res_int.verified is False
    assert res_int.quarantined is True
    assert "intermediate_signature_invalid" in res_int.reasons
    assert res_int.physical_execution_authorized is False

    # 3. Wrong/rogue Root CA public key
    rogue_root = RootCA.create(ca_id="rogue-root-ca")
    res_rogue_root = verify_robot_cert_chain(
        leaf_cert=leaf,
        intermediate_cert=austin_ca.cert,
        root_pub_pem=rogue_root.public_key_pem,
        crl=kms.current_crl,
        now_epoch_s=NOW_EPOCH_S,
    )
    assert res_rogue_root.verified is False
    assert res_rogue_root.quarantined is True
    assert "intermediate_signature_invalid" in res_rogue_root.reasons


def test_expired_and_not_yet_valid_certs_rejected() -> None:
    kms, certs = _build_two_site_fleet()
    austin_ca = kms.get_active_site_ca("site-austin")
    leaf = certs["robot-austin-01"]

    # Expired leaf
    res_leaf_exp = verify_robot_cert_chain(
        leaf_cert=leaf,
        intermediate_cert=austin_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=leaf.not_after_epoch_s + 1.0,
    )
    assert res_leaf_exp.verified is False
    assert res_leaf_exp.quarantined is True
    assert "leaf_cert_expired" in res_leaf_exp.reasons

    # Not-yet-valid leaf (and intermediate)
    res_early = verify_robot_cert_chain(
        leaf_cert=leaf,
        intermediate_cert=austin_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=BASE_EPOCH_S - 10.0,
    )
    assert res_early.verified is False
    assert res_early.quarantined is True
    assert "intermediate_cert_not_yet_valid" in res_early.reasons
    assert "leaf_cert_not_yet_valid" in res_early.reasons

    # Expired intermediate even if leaf claims longer validity
    short_int = kms.root_ca.provision_site_intermediate(
        site_id="site-short",
        not_before_epoch_s=BASE_EPOCH_S,
        not_after_epoch_s=BASE_EPOCH_S + 500.0,
    )
    long_leaf, _ = short_int.provision_robot_leaf(
        robot_id="robot-short-01",
        embodiment="amr_diff_drive",
        not_before_epoch_s=BASE_EPOCH_S,
        not_after_epoch_s=BASE_EPOCH_S + 86_400.0,
    )
    res_int_exp = verify_robot_cert_chain(
        leaf_cert=long_leaf,
        intermediate_cert=short_int.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=BASE_EPOCH_S + 600.0,
    )
    assert res_int_exp.verified is False
    assert res_int_exp.quarantined is True
    assert "intermediate_cert_expired" in res_int_exp.reasons


def test_cross_site_spoofing_rejected() -> None:
    kms, certs = _build_two_site_fleet()
    austin_ca = kms.get_active_site_ca("site-austin")
    munich_ca = kms.get_active_site_ca("site-munich")

    # 1. Austin leaf verified against Munich intermediate
    res_mismatch = verify_robot_cert_chain(
        leaf_cert=certs["robot-austin-01"],
        intermediate_cert=munich_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=NOW_EPOCH_S,
    )
    assert res_mismatch.verified is False
    assert res_mismatch.quarantined is True
    assert any(r.startswith("cross_site_spoofing:") for r in res_mismatch.reasons)

    # 2. Compromised Austin intermediate attempts to mint a leaf claiming site-munich
    spoofed_leaf = austin_ca.issue_robot_leaf_cert(
        robot_id="robot-spoof-01",
        embodiment="quadrotor_3d",
        subject_pub_pem=certs["robot-munich-01"].subject_pub_pem,
        not_before_epoch_s=BASE_EPOCH_S,
        not_after_epoch_s=BASE_EPOCH_S + 86_400.0,
        site_id_override="site-munich",
    )
    res_spoof = verify_robot_cert_chain(
        leaf_cert=spoofed_leaf,
        intermediate_cert=austin_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=kms.current_crl,
        now_epoch_s=NOW_EPOCH_S,
    )
    assert res_spoof.verified is False
    assert res_spoof.quarantined is True
    assert "cross_site_spoofing:site-munich!=site-austin" in res_spoof.reasons


def test_revoked_leaf_and_cascading_intermediate_revocation() -> None:
    kms, certs = _build_two_site_fleet()

    # Revoke a single leaf in Austin
    crl_v2 = kms.revoke_certificate(
        certs["robot-austin-01"].cert_id,
        reason="key_compromise",
        now_epoch_s=NOW_EPOCH_S,
    )
    assert crl_v2.crl_version == 2
    res_revoked_leaf = kms.verify_robot(certs["robot-austin-01"], now_epoch_s=NOW_EPOCH_S + 1.0)
    assert res_revoked_leaf.verified is False
    assert res_revoked_leaf.quarantined is True
    assert any(r.startswith("leaf_cert_revoked:") for r in res_revoked_leaf.reasons)

    # Sibling robot in Austin still verifies
    res_sibling = kms.verify_robot(certs["robot-austin-02"], now_epoch_s=NOW_EPOCH_S + 1.0)
    assert res_sibling.verified is True

    # Revoke Munich intermediate -> cascading quarantine for ALL Munich robots
    munich_ca = kms.get_active_site_ca("site-munich")
    crl_v3 = kms.revoke_certificate(
        munich_ca.cert.cert_id,
        reason="site_ca_compromise",
        now_epoch_s=NOW_EPOCH_S + 10.0,
    )
    assert crl_v3.crl_version == 3
    for rid in ("robot-munich-01", "robot-munich-02"):
        res_cascade = kms.verify_robot(certs[rid], now_epoch_s=NOW_EPOCH_S + 11.0)
        assert res_cascade.verified is False
        assert res_cascade.quarantined is True
        assert any(r.startswith("intermediate_cert_revoked:") for r in res_cascade.reasons)

    # Austin sibling remains unaffected
    assert kms.verify_robot(certs["robot-austin-02"], now_epoch_s=NOW_EPOCH_S + 11.0).verified is True


def test_tampered_forged_and_downgraded_crl_rejected() -> None:
    kms, certs = _build_two_site_fleet()
    austin_ca = kms.get_active_site_ca("site-austin")
    leaf = certs["robot-austin-01"]

    old_crl = kms.current_crl
    kms.revoke_certificate(leaf.cert_id, reason="compromised", now_epoch_s=NOW_EPOCH_S)

    # 1. Downgraded / stale CRL replay rejected
    res_downgrade = kms.verify_robot(leaf, now_epoch_s=NOW_EPOCH_S + 5.0, crl=old_crl)
    assert res_downgrade.verified is False
    assert res_downgrade.quarantined is True
    assert any(r.startswith("stale_or_downgraded_crl_version:") for r in res_downgrade.reasons)

    # 2. Tampered CRL entries (attacker removes revocation entry from signed CRL)
    tampered_crl = replace(kms.current_crl, entries=())
    res_tampered = verify_robot_cert_chain(
        leaf_cert=leaf,
        intermediate_cert=austin_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=tampered_crl,
        now_epoch_s=NOW_EPOCH_S + 5.0,
        min_crl_version=kms.highest_seen_crl_version,
    )
    assert res_tampered.verified is False
    assert res_tampered.quarantined is True
    assert "crl_signature_invalid" in res_tampered.reasons

    # 3. Forged CRL signed by a rogue Root CA
    rogue_root = RootCA.create(ca_id="rogue-root")
    rogue_crl = rogue_root.issue_crl(
        revoked_entries=(),
        crl_version=99,
        issued_at_epoch_s=NOW_EPOCH_S + 5.0,
    )
    res_rogue_crl = verify_robot_cert_chain(
        leaf_cert=leaf,
        intermediate_cert=austin_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=rogue_crl,
        now_epoch_s=NOW_EPOCH_S + 5.0,
        min_crl_version=kms.highest_seen_crl_version,
    )
    assert res_rogue_crl.verified is False
    assert res_rogue_crl.quarantined is True
    assert "crl_root_issuer_key_id_mismatch" in res_rogue_crl.reasons

    # 4. Missing CRL fails closed
    res_missing = verify_robot_cert_chain(
        leaf_cert=leaf,
        intermediate_cert=austin_ca.cert,
        root_pub_pem=kms.root_pub_pem,
        crl=None,
        now_epoch_s=NOW_EPOCH_S + 5.0,
    )
    assert res_missing.verified is False
    assert res_missing.quarantined is True
    assert "missing_signed_crl" in res_missing.reasons


def test_zero_downtime_key_rotation_v1_to_v2_and_revocation() -> None:
    kms, certs = _build_two_site_fleet()

    # Step 1: Rotate robot-austin-01 from key_version 1 -> 2
    old_v1, new_v2 = kms.rotate_robot_key(
        "robot-austin-01",
        now_epoch_s=NOW_EPOCH_S,
        validity_s=86_400.0,
    )
    assert old_v1.key_version == 1
    assert new_v2.key_version == 2
    assert old_v1.cert_id != new_v2.cert_id

    # Step 2: Overlapping grace window — BOTH v1 and v2 verify with zero downtime
    grace_t = NOW_EPOCH_S + 30.0
    assert kms.verify_robot(old_v1, now_epoch_s=grace_t).verified is True
    assert kms.verify_robot(new_v2, now_epoch_s=grace_t).verified is True

    # Step 3: Revoke superseded v1 via SignedCRL
    revoke_t = NOW_EPOCH_S + 120.0
    crl = kms.complete_robot_key_rotation(old_v1.cert_id, now_epoch_s=revoke_t)
    assert crl.find_revocation(old_v1.cert_id) is not None

    # v2 continues cleanly; any replay of v1 is immediately quarantined
    res_v2 = kms.verify_robot(new_v2, now_epoch_s=revoke_t + 1.0)
    res_v1_replay = kms.verify_robot(old_v1, now_epoch_s=revoke_t + 1.0)
    assert res_v2.verified is True
    assert res_v2.quarantined is False
    assert res_v1_replay.verified is False
    assert res_v1_replay.quarantined is True
    assert any(r.startswith("leaf_cert_revoked:") for r in res_v1_replay.reasons)

    # Site intermediate rotation also preserves active robots during grace window
    old_int, new_int = kms.rotate_site_intermediate(
        "site-austin",
        now_epoch_s=revoke_t + 10.0,
    )
    assert old_int.cert.key_version == 1
    assert new_int.cert.key_version == 2
    assert kms.verify_robot(new_v2, now_epoch_s=revoke_t + 20.0).verified is True


def test_run_zero_trust_kms_demo() -> None:
    report = run_zero_trust_kms_demo()
    assert report["schema"] == "gpai.zero_trust_kms_demo.v1"
    assert report["all_checks_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["root_self_trust_verified"] is True
    assert report["provisioned_sites"] == ["site-austin", "site-munich"]
    assert len(report["provisioned_robots"]) == 4
    assert isinstance(report["report_sha256"], str)
    assert len(report["report_sha256"]) == 64

    rot = report["zero_downtime_rotation"]
    assert rot["old_key_version"] == 1
    assert rot["new_key_version"] == 2
    assert rot["grace_window_v1_verified"] is True
    assert rot["grace_window_v2_verified"] is True
    assert rot["post_revocation_v2_verified"] is True
    assert rot["post_revocation_v1_quarantined"] is True

    for attack_name, summary in report["adversarial_checks"].items():
        assert summary["verified"] is False, f"{attack_name} failed open!"
        assert summary["quarantined"] is True, f"{attack_name} was not quarantined!"
        assert summary["physical_execution_authorized"] is False
