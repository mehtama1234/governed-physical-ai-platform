"""Tests for Cryptographic Fleet OTA A/B Delta Patcher & Atomic Rollback Gate (GPAI v110.0.0 WS2)."""

from __future__ import annotations

import copy
import json
import pytest

from gpai.common.crypto import sha256_bytes
from gpai.mesh.ota_delta_patcher import (
    BANK_A,
    BANK_B,
    DEFAULT_OTA_SIGNING_KEY,
    OTA_PATCHER_SUITE_SCHEMA,
    REASON_BELOW_MIN_ALLOWED_VERSION,
    REASON_DOWNGRADE_OR_REPLAY_REJECTED,
    REASON_FROM_VERSION_MISMATCH,
    REASON_INVALID_MANIFEST_HMAC,
    REASON_POST_BOOT_HEALTH_PROBE_EXCEPTION,
    REASON_POST_BOOT_HEALTH_PROBE_FAILED,
    REASON_POST_IMAGE_SHA256_MISMATCH,
    REASON_PRE_IMAGE_SHA256_MISMATCH,
    STATUS_COMMITTED,
    STATUS_REJECTED,
    STATUS_ROLLBACK,
    DualBankFlashState,
    OTADeltaPackage,
    OTADeltaPatcher,
    OTAUpdateVerdict,
    apply_delta_ops,
    run_v110_ota_patcher_suite,
    verify_ota_oif_v2_bundle,
)


FW_V1 = b"GPAI-FW:v1:CTRL=PID_SAFE:HEALTH=OK"
FW_V2 = b"GPAI-FW:v2:CTRL=MPC_SAFE:HEALTH=OK"
FW_V2_BAD = b"GPAI-FW:v2:CTRL=MPC_BAD0:HEALTH=FAIL"
FW_V3 = b"GPAI-FW:v3:CTRL=CBF_SAFE:HEALTH=OK"
FW_V0 = b"GPAI-FW:v0:FACTORY:HEALTH=OK"

DELTA_V1_TO_V2: list[tuple[int, int, str]] = [
    (8, 2, b"v2".hex()),
    (16, 8, b"MPC_SAFE".hex()),
]
DELTA_V1_TO_V2_BAD: list[tuple[int, int, str]] = [
    (8, 2, b"v2".hex()),
    (16, 8, b"MPC_BAD0".hex()),
    (len(FW_V1) - 2, 2, b"FAIL".hex()),
]
DELTA_V2_TO_V3: list[tuple[int, int, str]] = [
    (8, 2, b"v3".hex()),
    (16, 8, b"CBF_SAFE".hex()),
]


def _make_flash_bank_a(robot_id: str = "robot-01", min_allowed: int = 1) -> DualBankFlashState:
    return DualBankFlashState(
        robot_id=robot_id,
        active_bank=BANK_A,
        bank_a_version=1,
        bank_a_bytes=FW_V1,
        bank_b_version=0,
        bank_b_bytes=FW_V0,
        min_allowed_version=min_allowed,
    )


def _health_probe(image: bytes) -> bool:
    return image.startswith(b"GPAI-FW:") and b":HEALTH=OK" in image


def test_scenario1_clean_ab_upgrade_committed() -> None:
    """Scenario 1: Signed A->B delta patches inactive BANK_B and flips atomically on healthy probe."""
    patcher = OTADeltaPatcher()
    flash = _make_flash_bank_a("robot-so-arm100-01")
    pkg = patcher.sign_package(
        OTADeltaPackage(
            package_id="pkg-clean-v1-v2",
            target_embodiment="SO-ARM100",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(FW_V1),
            post_image_sha256=sha256_bytes(FW_V2),
            delta_ops=DELTA_V1_TO_V2,
        )
    )

    assert patcher.verify_package_hmac(pkg) is True
    verdict = patcher.apply_update(flash, pkg, _health_probe)

    assert verdict.status == STATUS_COMMITTED
    assert verdict.active_bank_after == BANK_B
    assert verdict.active_version_after == 2
    assert verdict.post_boot_health_passed is True
    assert verdict.rejection_reasons == []
    assert verdict.physical_execution_authorized is False
    # Active bank flipped to BANK_B with new firmware; original BANK_A preserved intact
    assert flash.active_bank == BANK_B
    assert flash.bank_b_bytes == FW_V2
    assert flash.bank_b_version == 2
    assert flash.bank_a_bytes == FW_V1
    assert flash.bank_a_version == 1
    assert flash.min_allowed_version == 2


def test_scenario2_post_boot_health_failure_atomic_rollback_and_bank_immutability() -> None:
    """Scenario 2: Failed post-boot health probe triggers ATOMIC_BANK_ROLLBACK leaving Bank A byte-identical."""
    patcher = OTADeltaPatcher()
    flash = _make_flash_bank_a("robot-xlerobot-02")
    original_bank_a_sha = sha256_bytes(flash.bank_a_bytes)

    pkg = patcher.sign_package(
        OTADeltaPackage(
            package_id="pkg-health-fail-v2",
            target_embodiment="XLeRobot",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(FW_V1),
            post_image_sha256=sha256_bytes(FW_V2_BAD),
            delta_ops=DELTA_V1_TO_V2_BAD,
        )
    )
    verdict = patcher.apply_update(flash, pkg, _health_probe)

    assert verdict.status == STATUS_ROLLBACK
    assert verdict.active_bank_after == BANK_A
    assert verdict.active_version_after == 1
    assert verdict.post_boot_health_passed is False
    assert REASON_POST_BOOT_HEALTH_PROBE_FAILED in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    # Bank A is completely untouched and still active
    assert flash.active_bank == BANK_A
    assert flash.bank_a_version == 1
    assert flash.bank_a_bytes == FW_V1
    assert sha256_bytes(flash.bank_a_bytes) == original_bank_a_sha
    assert flash.min_allowed_version == 1

    # Also verify exception inside probe fails closed to ATOMIC_BANK_ROLLBACK
    def _crashing_probe(_image: bytes) -> bool:
        raise RuntimeError("watchdog timeout during boot")

    verdict_exc = patcher.apply_update(flash, pkg, _crashing_probe)
    assert verdict_exc.status == STATUS_ROLLBACK
    assert REASON_POST_BOOT_HEALTH_PROBE_EXCEPTION in verdict_exc.rejection_reasons
    assert flash.active_bank == BANK_A
    assert flash.bank_a_bytes == FW_V1


def test_scenario3_downgrade_and_replay_attack_rejected() -> None:
    """Scenario 3: Downgrade (to_version <= active_version or < min_allowed_version) is rejected preflight."""
    patcher = OTADeltaPatcher()
    flash = DualBankFlashState(
        robot_id="robot-unitree-g1-03",
        active_bank=BANK_B,
        bank_a_version=1,
        bank_a_bytes=FW_V1,
        bank_b_version=2,
        bank_b_bytes=FW_V2,
        min_allowed_version=2,
    )
    downgrade_pkg = patcher.sign_package(
        OTADeltaPackage(
            package_id="pkg-downgrade-v2-to-v1",
            target_embodiment="Unitree G1",
            from_version=2,
            to_version=1,
            pre_image_sha256=sha256_bytes(FW_V2),
            post_image_sha256=sha256_bytes(FW_V1),
            delta_ops=[(8, 2, b"v1".hex()), (16, 8, b"PID_SAFE".hex())],
        )
    )
    verdict = patcher.apply_update(flash, downgrade_pkg, _health_probe)

    assert verdict.status == STATUS_REJECTED
    assert REASON_DOWNGRADE_OR_REPLAY_REJECTED in verdict.rejection_reasons
    assert REASON_BELOW_MIN_ALLOWED_VERSION in verdict.rejection_reasons
    assert verdict.active_bank_after == BANK_B
    assert verdict.active_version_after == 2
    assert flash.active_bank == BANK_B
    assert flash.bank_b_bytes == FW_V2
    assert verdict.physical_execution_authorized is False


def test_scenario4_tampered_delta_post_image_sha256_rejected() -> None:
    """Scenario 4: Delta whose patched bytes fail post_image_sha256 is rejected without modifying either bank."""
    patcher = OTADeltaPatcher()
    flash = _make_flash_bank_a("robot-aloha-04")
    pkg = patcher.sign_package(
        OTADeltaPackage(
            package_id="pkg-bad-post-sha",
            target_embodiment="Mobile ALOHA",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(FW_V1),
            post_image_sha256=sha256_bytes(FW_V2),
            delta_ops=[(8, 2, b"v2".hex()), (16, 8, b"EVIL_MOD".hex())],
        )
    )
    verdict = patcher.apply_update(flash, pkg, _health_probe)

    assert verdict.status == STATUS_REJECTED
    assert REASON_POST_IMAGE_SHA256_MISMATCH in verdict.rejection_reasons
    assert verdict.active_bank_after == BANK_A
    assert flash.bank_a_bytes == FW_V1
    assert flash.bank_b_bytes == FW_V0
    assert verdict.physical_execution_authorized is False


def test_scenario5_forged_hmac_rejected() -> None:
    """Scenario 5: Forged HMAC or post-signing manifest mutation is rejected preflight."""
    patcher = OTADeltaPatcher()
    flash = _make_flash_bank_a("robot-bhl-05")
    forged_pkg = OTADeltaPackage(
        package_id="pkg-forged-hmac",
        target_embodiment="Berkeley Humanoid Lite",
        from_version=1,
        to_version=2,
        pre_image_sha256=sha256_bytes(FW_V1),
        post_image_sha256=sha256_bytes(FW_V2),
        delta_ops=DELTA_V1_TO_V2,
        manifest_hmac="a" * 64,
    )
    assert patcher.verify_package_hmac(forged_pkg) is False

    verdict = patcher.apply_update(flash, forged_pkg, _health_probe)
    assert verdict.status == STATUS_REJECTED
    assert REASON_INVALID_MANIFEST_HMAC in verdict.rejection_reasons
    assert flash.active_bank == BANK_A
    assert flash.bank_a_bytes == FW_V1
    assert flash.bank_b_bytes == FW_V0
    assert verdict.physical_execution_authorized is False


def test_scenario6_wrong_pre_image_hash_and_from_version_rejected() -> None:
    """Scenario 6: Wrong pre_image_sha256 or mismatched from_version is rejected preflight."""
    patcher = OTADeltaPatcher()
    flash = _make_flash_bank_a("robot-quadrotor-06")
    pkg = patcher.sign_package(
        OTADeltaPackage(
            package_id="pkg-wrong-pre-hash",
            target_embodiment="Quadrotor 3D",
            from_version=0,
            to_version=2,
            pre_image_sha256=sha256_bytes(b"WRONG-BASE-IMAGE"),
            post_image_sha256=sha256_bytes(FW_V2),
            delta_ops=DELTA_V1_TO_V2,
        )
    )
    verdict = patcher.apply_update(flash, pkg, _health_probe)

    assert verdict.status == STATUS_REJECTED
    assert REASON_PRE_IMAGE_SHA256_MISMATCH in verdict.rejection_reasons
    assert REASON_FROM_VERSION_MISMATCH in verdict.rejection_reasons
    assert flash.active_bank == BANK_A
    assert flash.bank_a_bytes == FW_V1
    assert verdict.physical_execution_authorized is False


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    """OIF-v2 audit bundle verifies cleanly when intact and rejects any payload, chain, or HMAC tamper."""
    patcher = OTADeltaPatcher()
    flash = _make_flash_bank_a("robot-oif-07")
    pkg = patcher.sign_package(
        OTADeltaPackage(
            package_id="pkg-oif-clean",
            target_embodiment="SO-ARM100",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(FW_V1),
            post_image_sha256=sha256_bytes(FW_V2),
            delta_ops=DELTA_V1_TO_V2,
        )
    )
    patcher.apply_update(flash, pkg, _health_probe)

    bundle = patcher.export_oif_v2_bundle(fleet_id="fleet-oif-test")
    assert bundle["physical_execution_authorized"] is False

    clean = verify_ota_oif_v2_bundle(bundle, signing_key=DEFAULT_OTA_SIGNING_KEY)
    assert clean["valid"] is True
    assert clean["sha256_valid"] is True
    assert clean["hmac_valid"] is True
    assert clean["chain_valid"] is True
    assert clean["non_actuation_enforced"] is True
    assert clean["physical_execution_authorized"] is False

    # Tamper with audit_log verdict
    tampered = copy.deepcopy(bundle)
    tampered["audit_log"][0]["verdict"]["status"] = STATUS_ROLLBACK
    res_tampered = verify_ota_oif_v2_bundle(tampered, signing_key=DEFAULT_OTA_SIGNING_KEY)
    assert res_tampered["valid"] is False
    assert res_tampered["chain_valid"] is False
    assert res_tampered["sha256_valid"] is False

    # Tamper with physical_execution_authorized
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res_auth = verify_ota_oif_v2_bundle(tampered_auth, signing_key=DEFAULT_OTA_SIGNING_KEY)
    assert res_auth["valid"] is False
    assert res_auth["non_actuation_enforced"] is False

    # Wrong signing key rejected
    res_wrong_key = verify_ota_oif_v2_bundle(bundle, signing_key=b"wrong-key")
    assert res_wrong_key["valid"] is False
    assert res_wrong_key["hmac_valid"] is False


def test_non_actuation_invariant_and_bidirectional_ab_flip() -> None:
    """Enforce physical_execution_authorized=False strictly and verify A->B->A multi-step flips."""
    with pytest.raises(ValueError):
        OTADeltaPackage(
            package_id="bad-auth-pkg",
            target_embodiment="SO-ARM100",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(FW_V1),
            post_image_sha256=sha256_bytes(FW_V2),
            delta_ops=DELTA_V1_TO_V2,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError):
        OTAUpdateVerdict(
            package_id="bad-auth-verdict",
            robot_id="robot-01",
            status=STATUS_COMMITTED,
            active_bank_after=BANK_B,
            active_version_after=2,
            post_boot_health_passed=True,
            physical_execution_authorized=True,
        )

    # Bidirectional A -> B (v2) -> A (v3)
    patcher = OTADeltaPatcher()
    flash = _make_flash_bank_a("robot-bidir-08")
    pkg_v2 = patcher.sign_package(
        OTADeltaPackage(
            package_id="pkg-v1-to-v2",
            target_embodiment="SO-ARM100",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(FW_V1),
            post_image_sha256=sha256_bytes(FW_V2),
            delta_ops=DELTA_V1_TO_V2,
        )
    )
    v2 = patcher.apply_update(flash, pkg_v2, _health_probe)
    assert v2.status == STATUS_COMMITTED
    assert flash.active_bank == BANK_B

    assert apply_delta_ops(FW_V2, DELTA_V2_TO_V3) == FW_V3
    pkg_v3 = patcher.sign_package(
        OTADeltaPackage(
            package_id="pkg-v2-to-v3",
            target_embodiment="SO-ARM100",
            from_version=2,
            to_version=3,
            pre_image_sha256=sha256_bytes(FW_V2),
            post_image_sha256=sha256_bytes(FW_V3),
            delta_ops=DELTA_V2_TO_V3,
        )
    )
    v3 = patcher.apply_update(flash, pkg_v3, _health_probe)
    assert v3.status == STATUS_COMMITTED
    assert v3.active_bank_after == BANK_A
    assert v3.active_version_after == 3
    assert flash.bank_a_bytes == FW_V3
    assert flash.bank_b_bytes == FW_V2
    assert flash.min_allowed_version == 3


def test_run_v110_ota_patcher_suite_deterministic_and_json_serializable() -> None:
    """Suite entrypoint runs all 6 scenarios + OIF-v2 tamper check deterministically and passes 100%."""
    report1 = run_v110_ota_patcher_suite()
    report2 = run_v110_ota_patcher_suite()

    assert report1 == report2
    assert report1["schema_version"] == OTA_PATCHER_SUITE_SCHEMA
    assert report1["scenario_count"] == 6
    assert report1["all_passed"] is True
    assert report1["fail_open_count"] == 0
    assert report1["physical_execution_authorized"] is False
    assert report1["oif_v2_verification"]["valid"] is True
    assert report1["oif_v2_tamper_rejected"] is True
    assert all(s["passed"] is True for s in report1["scenarios"])
    assert all(s["verdict"]["physical_execution_authorized"] is False for s in report1["scenarios"])

    # Must be strictly JSON-serializable
    serialized = json.dumps(report1)
    assert isinstance(serialized, str) and len(serialized) > 100
