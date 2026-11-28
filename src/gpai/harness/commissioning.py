"""Site Commissioning & Hardware Safety-PLC Interlock Handshake Gate (V3 Epic 7).

Formalizes the L0 -> L4 claim-boundary promotion ladder. Software/twin/HIL
qualification ALWAYS remains at L0/L1/L2 with physical_execution_authorized=False.
Scoped physical workcell authorization (L3/L4) requires:
  1. Distinct dual-operator Separation of Duties (safety_officer_id != controls_engineer_id),
  2. Certified hardware Safety PLC rating (SIL-2 / SIL-3 / PLd / PLe),
  3. Non-expired commissioning certificate bound to a verified Conformity Dossier SHA-256,
  4. Live healthy hardware interlocks (light curtain, dual-channel E-Stop relay,
     Safe Torque Off feedback, guard door closed, and fresh PLC heartbeat).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


VALID_SAFETY_PLC_RATINGS = frozenset({"SIL-2", "SIL-3", "PLd", "PLe"})


class DeploymentRung(IntEnum):
    L0_PHYSICS_TWIN = 0
    L1_LOOPBACK_HIL = 1
    L2_SHADOW_MODE = 2
    L3_GUARDED_WORKCELL = 3
    L4_FLEET_PRODUCTION = 4


@dataclass(frozen=True)
class SafetyPLCInterlockState:
    """Real-time hardware safety-PLC interlock feedback."""

    light_curtain_clear: bool
    dual_estop_relay_closed: bool
    safe_torque_off_ready: bool
    guard_door_closed: bool
    heartbeat_age_ms: float
    max_heartbeat_age_ms: float = 100.0


@dataclass(frozen=True)
class CommissioningCertificate:
    """Dual-signed site commissioning certificate binding software dossier to hardware PLC."""

    site_id: str
    asset_id: str
    hardware_plc_model: str
    safety_rating: str
    conformity_dossier_sha256: str
    safety_officer_id: str
    controls_engineer_id: str
    issued_at_ms: float
    expires_at_ms: float


@dataclass(frozen=True)
class CommissioningDecision:
    rung: DeploymentRung
    physical_execution_authorized: bool
    reasons: tuple[str, ...]


class SiteCommissioningGate:
    """Fail-closed authority gate enforcing hardware Safety-PLC & SoD commissioning."""

    def __init__(self, *, expected_dossier_sha256: str) -> None:
        self.expected_dossier_sha256 = expected_dossier_sha256.strip()

    def evaluate(
        self,
        *,
        certificate: CommissioningCertificate | None,
        interlocks: SafetyPLCInterlockState | None,
        now_ms: float,
        fleet_mode: bool = False,
    ) -> CommissioningDecision:
        if certificate is None:
            return CommissioningDecision(
                rung=DeploymentRung.L1_LOOPBACK_HIL,
                physical_execution_authorized=False,
                reasons=("no_commissioning_certificate",),
            )

        reasons: list[str] = []
        if not certificate.site_id.strip() or not certificate.asset_id.strip():
            reasons.append("missing_site_or_asset_id")
        if not certificate.hardware_plc_model.strip():
            reasons.append("missing_hardware_plc_model")
        if certificate.safety_rating not in VALID_SAFETY_PLC_RATINGS:
            reasons.append(f"invalid_safety_rating:{certificate.safety_rating}")

        so = certificate.safety_officer_id.strip()
        ce = certificate.controls_engineer_id.strip()
        if not so or not ce or so == ce:
            reasons.append("separation_of_duties_violation")

        if (
            not self.expected_dossier_sha256
            or len(certificate.conformity_dossier_sha256) != 64
            or certificate.conformity_dossier_sha256 != self.expected_dossier_sha256
        ):
            reasons.append("conformity_dossier_sha256_mismatch")

        if now_ms < certificate.issued_at_ms or now_ms >= certificate.expires_at_ms:
            reasons.append("certificate_expired_or_not_yet_valid")

        if interlocks is None:
            reasons.append("missing_hardware_plc_interlocks")
        else:
            if not interlocks.light_curtain_clear:
                reasons.append("interlock_light_curtain_breached")
            if not interlocks.dual_estop_relay_closed:
                reasons.append("interlock_dual_estop_open")
            if not interlocks.safe_torque_off_ready:
                reasons.append("interlock_sto_not_ready")
            if not interlocks.guard_door_closed:
                reasons.append("interlock_guard_door_open")
            if interlocks.heartbeat_age_ms < 0.0 or interlocks.heartbeat_age_ms > interlocks.max_heartbeat_age_ms:
                reasons.append("interlock_plc_heartbeat_stale")

        if reasons:
            return CommissioningDecision(
                rung=DeploymentRung.L2_SHADOW_MODE,
                physical_execution_authorized=False,
                reasons=tuple(reasons),
            )

        target_rung = DeploymentRung.L4_FLEET_PRODUCTION if fleet_mode else DeploymentRung.L3_GUARDED_WORKCELL
        return CommissioningDecision(
            rung=target_rung,
            physical_execution_authorized=True,
            reasons=("hardware_safety_plc_and_sod_verified",),
        )
