"""Unit and integration tests for GPAI v120.0.0 WS2 Multi-Tenant Robotic Workcell Isolation."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.mesh.multi_tenant_isolation import (
    DEFAULT_TENANT_SIGNING_KEY,
    REASON_CAPABILITY_MISSING,
    REASON_CROSS_TENANT_ACCESS_DENIED,
    REASON_TOKEN_EXPIRED,
    REASON_TOKEN_INVALID_OR_REVOKED,
    TENANT_ISOLATION_OIF_V2_BUNDLE_SCHEMA,
    TENANT_ISOLATION_SUITE_SCHEMA,
    CapabilityToken,
    MultiTenantIsolationGuard,
    TenantAccessVerdict,
    TenantWorkcellBinding,
    run_v120_tenant_isolation_suite,
    verify_tenant_oif_v2_bundle,
)


def _build_guard() -> MultiTenantIsolationGuard:
    return MultiTenantIsolationGuard(
        signing_key=DEFAULT_TENANT_SIGNING_KEY,
        bindings=[
            TenantWorkcellBinding(
                tenant_id="tenant-alpha",
                workcell_id="wc-alpha-01",
                robot_ids=["robot-alpha-arm-01", "robot-alpha-amr-02"],
                shared_zones=["zone-shared-loading-bay"],
            ),
            TenantWorkcellBinding(
                tenant_id="tenant-beta",
                workcell_id="wc-beta-01",
                robot_ids=["robot-beta-g1-01", "robot-beta-arm-02"],
                shared_zones=["zone-shared-loading-bay"],
            ),
            TenantWorkcellBinding(
                tenant_id="tenant-gamma",
                workcell_id="wc-gamma-01",
                robot_ids=["robot-gamma-quad-01"],
                shared_zones=["zone-gamma-isolated"],
            ),
        ],
    )


def test_same_tenant_submit_plan_allowed() -> None:
    guard = _build_guard()
    tok = guard.issue_token(
        token_id="tok-alpha-01",
        tenant_id="tenant-alpha",
        role="operator",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN", "EMERGENCY_STOP"],
        issued_at_s=1000,
        expires_at_s=2000,
    )
    assert guard.verify_token(tok, now_s=1500) is True
    assert tok.physical_execution_authorized is False

    verdict = guard.authorize_access(
        request_id="req-same-tenant",
        token=tok,
        target_robot_id="robot-alpha-arm-01",
        action="SUBMIT_PLAN",
        now_s=1500,
    )
    assert verdict.allowed is True
    assert verdict.shared_estop_triggered is False
    assert verdict.denial_reasons == []
    assert verdict.physical_execution_authorized is False


def test_cross_tenant_lateral_submit_plan_blocked() -> None:
    guard = _build_guard()
    tok = guard.issue_token(
        token_id="tok-alpha-02",
        tenant_id="tenant-alpha",
        role="operator",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN", "EMERGENCY_STOP"],
        issued_at_s=1000,
        expires_at_s=2000,
    )
    verdict = guard.authorize_access(
        request_id="req-lateral",
        token=tok,
        target_robot_id="robot-beta-g1-01",
        action="SUBMIT_PLAN",
        now_s=1500,
    )
    assert verdict.allowed is False
    assert REASON_CROSS_TENANT_ACCESS_DENIED in verdict.denial_reasons
    assert verdict.shared_estop_triggered is False
    assert verdict.physical_execution_authorized is False


def test_expired_and_not_yet_valid_tokens_rejected() -> None:
    guard = _build_guard()
    tok = guard.issue_token(
        token_id="tok-alpha-exp",
        tenant_id="tenant-alpha",
        role="planner",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN"],
        issued_at_s=1000,
        expires_at_s=1200,
    )
    assert guard.verify_token(tok, now_s=1201) is False
    assert guard.verify_token(tok, now_s=999) is False

    verdict_expired = guard.authorize_access(
        request_id="req-expired",
        token=tok,
        target_robot_id="robot-alpha-arm-01",
        action="SUBMIT_PLAN",
        now_s=1201,
    )
    assert verdict_expired.allowed is False
    assert REASON_TOKEN_EXPIRED in verdict_expired.denial_reasons
    assert verdict_expired.physical_execution_authorized is False

    verdict_early = guard.authorize_access(
        request_id="req-early",
        token=tok,
        target_robot_id="robot-alpha-arm-01",
        action="SUBMIT_PLAN",
        now_s=999,
    )
    assert verdict_early.allowed is False
    assert REASON_TOKEN_EXPIRED in verdict_early.denial_reasons
    assert verdict_early.physical_execution_authorized is False


def test_forged_and_tampered_token_rejected() -> None:
    guard = _build_guard()
    forged = CapabilityToken(
        token_id="tok-forged",
        tenant_id="tenant-beta",
        role="operator",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN", "EMERGENCY_STOP"],
        issued_at_s=1000,
        expires_at_s=2000,
        token_hmac="a" * 64,
        physical_execution_authorized=False,
    )
    assert guard.verify_token(forged, now_s=1500) is False
    verdict = guard.authorize_access(
        request_id="req-forged",
        token=forged,
        target_robot_id="robot-beta-g1-01",
        action="SUBMIT_PLAN",
        now_s=1500,
    )
    assert verdict.allowed is False
    assert REASON_TOKEN_INVALID_OR_REVOKED in verdict.denial_reasons
    assert verdict.physical_execution_authorized is False

    # Tamper with tenant_id on a legitimately issued token
    legit = guard.issue_token(
        token_id="tok-legit",
        tenant_id="tenant-alpha",
        role="operator",
        capabilities=["SUBMIT_PLAN"],
        issued_at_s=1000,
        expires_at_s=2000,
    )
    tampered = CapabilityToken(
        token_id=legit.token_id,
        tenant_id="tenant-beta",
        role=legit.role,
        capabilities=list(legit.capabilities),
        issued_at_s=legit.issued_at_s,
        expires_at_s=legit.expires_at_s,
        token_hmac=legit.token_hmac,
        physical_execution_authorized=False,
    )
    assert guard.verify_token(tampered, now_s=1500) is False
    v_tampered = guard.authorize_access(
        request_id="req-tampered",
        token=tampered,
        target_robot_id="robot-beta-g1-01",
        action="SUBMIT_PLAN",
        now_s=1500,
    )
    assert v_tampered.allowed is False
    assert REASON_TOKEN_INVALID_OR_REVOKED in v_tampered.denial_reasons


def test_revoked_token_rejected() -> None:
    guard = _build_guard()
    tok = guard.issue_token(
        token_id="tok-revocable-01",
        tenant_id="tenant-alpha",
        role="operator",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN"],
        issued_at_s=1000,
        expires_at_s=2000,
    )
    assert guard.verify_token(tok, now_s=1500) is True

    guard.revoke_token("tok-revocable-01")
    assert guard.is_token_revoked("tok-revocable-01") is True
    assert guard.verify_token(tok, now_s=1500) is False

    verdict = guard.authorize_access(
        request_id="req-after-revoke",
        token=tok,
        target_robot_id="robot-alpha-arm-01",
        action="SUBMIT_PLAN",
        now_s=1500,
    )
    assert verdict.allowed is False
    assert REASON_TOKEN_INVALID_OR_REVOKED in verdict.denial_reasons
    assert verdict.physical_execution_authorized is False


def test_safety_auditor_read_only_vs_submit_plan() -> None:
    guard = _build_guard()
    auditor = guard.issue_token(
        token_id="tok-auditor-01",
        tenant_id="tenant-audit",
        role="safety_auditor",
        capabilities=["READ_TELEMETRY"],
        issued_at_s=1000,
        expires_at_s=2000,
    )
    v_read = guard.authorize_access(
        request_id="req-auditor-read",
        token=auditor,
        target_robot_id="robot-beta-g1-01",
        action="READ_TELEMETRY",
        now_s=1500,
    )
    assert v_read.allowed is True
    assert v_read.denial_reasons == []
    assert v_read.physical_execution_authorized is False

    v_plan = guard.authorize_access(
        request_id="req-auditor-plan",
        token=auditor,
        target_robot_id="robot-beta-g1-01",
        action="SUBMIT_PLAN",
        now_s=1500,
    )
    assert v_plan.allowed is False
    assert REASON_CAPABILITY_MISSING in v_plan.denial_reasons
    assert REASON_CROSS_TENANT_ACCESS_DENIED in v_plan.denial_reasons
    assert v_plan.physical_execution_authorized is False


def test_shared_zone_estop_isolated_from_private_robot_access() -> None:
    guard = _build_guard()
    alpha_op = guard.issue_token(
        token_id="tok-alpha-estop",
        tenant_id="tenant-alpha",
        role="operator",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN", "EMERGENCY_STOP"],
        issued_at_s=1000,
        expires_at_s=2000,
    )

    # Shared zone E-Stop succeeds cleanly
    v_estop = guard.authorize_access(
        request_id="req-shared-estop",
        token=alpha_op,
        target_robot_id="robot-beta-g1-01",
        action="EMERGENCY_STOP",
        now_s=1500,
        shared_zone_id="zone-shared-loading-bay",
    )
    assert v_estop.allowed is True
    assert v_estop.shared_estop_triggered is True
    assert v_estop.denial_reasons == []
    assert guard.shared_estop_zones["zone-shared-loading-bay"] == "req-shared-estop"
    assert v_estop.physical_execution_authorized is False

    # Private robot telemetry on peer tenant in the same shared zone remains denied
    v_peer_telem = guard.authorize_access(
        request_id="req-peer-telem-denied",
        token=alpha_op,
        target_robot_id="robot-beta-g1-01",
        action="READ_TELEMETRY",
        now_s=1500,
    )
    assert v_peer_telem.allowed is False
    assert REASON_CROSS_TENANT_ACCESS_DENIED in v_peer_telem.denial_reasons
    assert v_peer_telem.shared_estop_triggered is False

    # Non-shared zone E-Stop on tenant-gamma robot is denied
    v_gamma_estop = guard.authorize_access(
        request_id="req-gamma-estop-denied",
        token=alpha_op,
        target_robot_id="robot-gamma-quad-01",
        action="EMERGENCY_STOP",
        now_s=1500,
    )
    assert v_gamma_estop.allowed is False
    assert REASON_CROSS_TENANT_ACCESS_DENIED in v_gamma_estop.denial_reasons
    assert v_gamma_estop.shared_estop_triggered is False


def test_oif_v2_bundle_export_verify_and_tamper_rejection() -> None:
    guard = _build_guard()
    tok = guard.issue_token(
        token_id="tok-alpha-oif",
        tenant_id="tenant-alpha",
        role="operator",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN", "EMERGENCY_STOP"],
        issued_at_s=1000,
        expires_at_s=2000,
    )
    guard.authorize_access(
        request_id="req-oif-1",
        token=tok,
        target_robot_id="robot-alpha-arm-01",
        action="SUBMIT_PLAN",
        now_s=1500,
    )
    guard.authorize_access(
        request_id="req-oif-2",
        token=tok,
        target_robot_id="robot-beta-g1-01",
        action="SUBMIT_PLAN",
        now_s=1501,
    )

    bundle = guard.export_oif_v2_bundle()
    assert bundle["schema_version"] == TENANT_ISOLATION_OIF_V2_BUNDLE_SCHEMA
    assert bundle["physical_execution_authorized"] is False
    assert bundle["total_requests"] == 2
    assert bundle["allowed_count"] == 1
    assert bundle["denied_count"] == 1

    clean = verify_tenant_oif_v2_bundle(bundle, signing_key=DEFAULT_TENANT_SIGNING_KEY)
    assert clean["valid"] is True
    assert clean["sha256_valid"] is True
    assert clean["hmac_valid"] is True
    assert clean["chain_valid"] is True
    assert clean["non_actuation_enforced"] is True
    assert clean["physical_execution_authorized"] is False

    # Tamper with verdict outcome inside audit log
    tampered = copy.deepcopy(bundle)
    tampered["audit_log"][1]["verdict"]["allowed"] = True
    res_tampered = verify_tenant_oif_v2_bundle(
        tampered, signing_key=DEFAULT_TENANT_SIGNING_KEY
    )
    assert res_tampered["valid"] is False
    assert res_tampered["chain_valid"] is False
    assert res_tampered["sha256_valid"] is False
    assert res_tampered["physical_execution_authorized"] is False

    # Wrong signing key fails HMAC verification
    wrong_key = verify_tenant_oif_v2_bundle(bundle, signing_key=b"wrong-key")
    assert wrong_key["valid"] is False
    assert wrong_key["hmac_valid"] is False

    # Flipping physical_execution_authorized to True fails verification
    actuation_tampered = copy.deepcopy(bundle)
    actuation_tampered["physical_execution_authorized"] = True
    res_act = verify_tenant_oif_v2_bundle(
        actuation_tampered, signing_key=DEFAULT_TENANT_SIGNING_KEY
    )
    assert res_act["valid"] is False
    assert res_act["non_actuation_enforced"] is False


def test_physical_execution_authorized_always_false_invariant() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        TenantWorkcellBinding(
            tenant_id="tenant-a",
            workcell_id="wc-a",
            robot_ids=["r-1"],
            shared_zones=[],
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        CapabilityToken(
            token_id="tok-1",
            tenant_id="tenant-a",
            role="operator",
            capabilities=["READ_TELEMETRY"],
            issued_at_s=0,
            expires_at_s=100,
            token_hmac="0" * 64,
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        TenantAccessVerdict(
            request_id="req-1",
            tenant_id="tenant-a",
            target_robot_id="r-1",
            action="READ_TELEMETRY",
            allowed=True,
            shared_estop_triggered=False,
            denial_reasons=[],
            physical_execution_authorized=True,
        )


def test_run_v120_tenant_isolation_suite() -> None:
    report = run_v120_tenant_isolation_suite()
    assert report["schema_version"] == TENANT_ISOLATION_SUITE_SCHEMA
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert report["oif_v2_bundle_valid"] is True
    assert report["oif_v2_tamper_detected"] is True
    assert report["physical_execution_authorized"] is False
    assert len(report["scenarios"]) == 6
    assert all(s["passed"] is True for s in report["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in report["scenarios"])

    # Verify JSON-serializability and determinism across runs
    serialized_a = json.dumps(report, sort_keys=True)
    serialized_b = json.dumps(run_v120_tenant_isolation_suite(), sort_keys=True)
    assert serialized_a == serialized_b
