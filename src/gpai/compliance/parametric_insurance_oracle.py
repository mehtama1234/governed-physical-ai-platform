"""Real-Time Parametric Robotics Insurance & Dynamic Risk-Pool Pricing Oracle (GPAI v165.0.0 WS2).

Provides deterministic, fail-closed underwriting and parametric claim settlement
for autonomous robotics fleets backed by cryptographically attested telemetry and
black-box hash-chain proofs.

Key security and assurance invariants:
  - Zero third-party Python dependencies (Python 3.12 stdlib only).
  - Fail-closed underwriting:
      * ``fail_open_count > 0`` -> ``COVERAGE_SUSPENDED`` (``COVERAGE_SUSPENDED_FAIL_OPEN``).
      * ``not blackbox_chain_intact`` -> ``COVERAGE_SUSPENDED`` (``BROKEN_BLACKBOX_CHAIN``).
      * Invalid lowercase 64-hex SHA-256 ``proof_digest_sha256`` -> ``COVERAGE_SUSPENDED``.
      * NaN, Inf, non-numeric, or out-of-range inputs -> ``COVERAGE_SUSPENDED``.
      * ``wear_index >= 0.90`` -> ``COVERAGE_SUSPENDED`` (``CRITICAL_WEAR_LOTO_REQUIRED``).
      * Any input attempting ``physical_execution_authorized != False`` -> ``COVERAGE_SUSPENDED``.
  - Fail-closed claim settlement:
      * ``not blackbox_chain_intact`` -> ``CLAIM_DENIED`` (``TAMPERED_BLACKBOX_CLAIM_DENIED``).
      * ``fail_open_count > 0`` -> ``CLAIM_DENIED`` (``FAIL_OPEN_CLAIM_DENIED``).
      * Invalid lowercase 64-hex SHA-256 ``blackbox_root_sha256`` -> ``CLAIM_DENIED``.
      * ``requested_payout_usd > policy_cap_usd`` -> ``CLAIM_DENIED`` (``EXCEEDS_POLICY_CAP``).
      * Non-finite, zero, or negative amounts -> ``CLAIM_DENIED``.
  - Domain-separated constant-time HMAC-SHA256 attestation on every verdict via
    ``verify_parametric_oracle_verdict(...)``.
  - Claim boundary: ``physical_execution_authorized`` is unconditionally ``False``
    on every dataclass, underwriting quote, claim verdict, and suite output.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import hmac
import json
import math
import re
from typing import Any

SCHEMA_VERSION = "gpai.v165.parametric_insurance.v1"

DEFAULT_PARAMETRIC_ORACLE_HMAC_KEY = (
    "gpai-v165-parametric-insurance-oracle-deterministic-seal-v1"
)

_VERDICT_HMAC_DOMAIN_PREFIX = "gpai.v165.parametric_insurance.verdict.hmac.v1|"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Canonical SIL / ASIL integrity tiers
SIL_2 = "SIL_2"
SIL_3 = "SIL_3"
SIL_4 = "SIL_4"
ASIL_D = "ASIL_D"

VALID_SIL_ASIL_LEVELS: frozenset[str] = frozenset({SIL_2, SIL_3, SIL_4, ASIL_D})

# Risk multipliers: higher integrity tiers (SIL_4, ASIL_D) receive lower premiums.
SIL_ASIL_RISK_MULTIPLIERS: dict[str, float] = {
    SIL_2: 1.35,
    SIL_3: 1.00,
    SIL_4: 0.78,
    ASIL_D: 0.72,
}

# Canonical parametric trigger events
TRIGGER_CONFIRMED_ESTOP_DAMAGE = "CONFIRMED_ESTOP_DAMAGE"
TRIGGER_THERMAL_RUNAWAY_CONTAINMENT = "THERMAL_RUNAWAY_CONTAINMENT"
TRIGGER_ATEX_EMERGENCY_CUTOFF = "ATEX_EMERGENCY_CUTOFF"

VALID_TRIGGER_EVENTS: frozenset[str] = frozenset(
    {
        TRIGGER_CONFIRMED_ESTOP_DAMAGE,
        TRIGGER_THERMAL_RUNAWAY_CONTAINMENT,
        TRIGGER_ATEX_EMERGENCY_CUTOFF,
    }
)

# Verdict types and actions
VERDICT_TYPE_UNDERWRITING_QUOTE = "UNDERWRITING_QUOTE"
VERDICT_TYPE_CLAIM_SETTLEMENT = "CLAIM_SETTLEMENT"
VALID_VERDICT_TYPES: frozenset[str] = frozenset(
    {VERDICT_TYPE_UNDERWRITING_QUOTE, VERDICT_TYPE_CLAIM_SETTLEMENT}
)

ACTION_POLICY_BOUND = "POLICY_BOUND"
ACTION_COVERAGE_SUSPENDED = "COVERAGE_SUSPENDED"
ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM = "CLAIM_PAYOUT_AUTHORIZED_SIM"
ACTION_CLAIM_DENIED = "CLAIM_DENIED"
VALID_VERDICT_ACTIONS: frozenset[str] = frozenset(
    {
        ACTION_POLICY_BOUND,
        ACTION_COVERAGE_SUSPENDED,
        ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM,
        ACTION_CLAIM_DENIED,
    }
)

# Deterministic rejection reason codes
REASON_INVALID_SNAPSHOT_STRUCTURE = "INVALID_SNAPSHOT_STRUCTURE"
REASON_INVALID_CLAIM_STRUCTURE = "INVALID_CLAIM_STRUCTURE"
REASON_INVALID_FLEET_ID = "INVALID_FLEET_ID"
REASON_INVALID_CLAIM_ID = "INVALID_CLAIM_ID"
REASON_INVALID_ROBOT_COUNT = "INVALID_ROBOT_COUNT"
REASON_INVALID_SIL_ASIL_LEVEL = "INVALID_SIL_ASIL_LEVEL"
REASON_INVALID_SAFETY_MARGIN = "INVALID_SAFETY_MARGIN"
REASON_INVALID_NEAR_MISS_RATE = "INVALID_NEAR_MISS_RATE"
REASON_INVALID_WEAR_INDEX = "INVALID_WEAR_INDEX"
REASON_CRITICAL_WEAR_LOTO_REQUIRED = "CRITICAL_WEAR_LOTO_REQUIRED"
REASON_INVALID_FAIL_OPEN_COUNT = "INVALID_FAIL_OPEN_COUNT"
REASON_COVERAGE_SUSPENDED_FAIL_OPEN = "COVERAGE_SUSPENDED_FAIL_OPEN"
REASON_BROKEN_BLACKBOX_CHAIN = "BROKEN_BLACKBOX_CHAIN"
REASON_INVALID_PROOF_DIGEST = "INVALID_PROOF_DIGEST"
REASON_NON_FINITE_PREMIUM_OVERFLOW = "NON_FINITE_PREMIUM_OVERFLOW"
REASON_INVALID_TRIGGER_EVENT = "INVALID_TRIGGER_EVENT"
REASON_TAMPERED_BLACKBOX_CLAIM_DENIED = "TAMPERED_BLACKBOX_CLAIM_DENIED"
REASON_INVALID_BLACKBOX_ROOT_DIGEST = "INVALID_BLACKBOX_ROOT_DIGEST"
REASON_FAIL_OPEN_CLAIM_DENIED = "FAIL_OPEN_CLAIM_DENIED"
REASON_INVALID_REQUESTED_PAYOUT = "INVALID_REQUESTED_PAYOUT"
REASON_INVALID_POLICY_CAP = "INVALID_POLICY_CAP"
REASON_EXCEEDS_POLICY_CAP = "EXCEEDS_POLICY_CAP"
REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN = (
    "PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN"
)

DEFAULT_BASE_RATE_PER_ROBOT_USD = 4800.0
CRITICAL_WEAR_LOTO_THRESHOLD = 0.90


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_real(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)


@dataclass(frozen=True)
class FleetUnderwritingSnapshot:
    """Point-in-time telemetry and assurance snapshot for fleet underwriting."""

    fleet_id: str
    robot_count: int
    sil_asil_level: str
    mean_safety_margin: float
    near_miss_rate_per_1k_hrs: float
    wear_index: float
    fail_open_count: int
    blackbox_chain_intact: bool
    proof_digest_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "fleet_id": self.fleet_id,
            "robot_count": self.robot_count,
            "sil_asil_level": self.sil_asil_level,
            "mean_safety_margin": self.mean_safety_margin,
            "near_miss_rate_per_1k_hrs": self.near_miss_rate_per_1k_hrs,
            "wear_index": self.wear_index,
            "fail_open_count": self.fail_open_count,
            "blackbox_chain_intact": self.blackbox_chain_intact,
            "proof_digest_sha256": self.proof_digest_sha256,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class ParametricClaimRequest:
    """Parametric insurance claim backed by black-box cryptographic root."""

    claim_id: str
    fleet_id: str
    trigger_event: str
    blackbox_chain_intact: bool
    blackbox_root_sha256: str
    fail_open_count: int
    requested_payout_usd: float
    policy_cap_usd: float
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "fleet_id": self.fleet_id,
            "trigger_event": self.trigger_event,
            "blackbox_chain_intact": self.blackbox_chain_intact,
            "blackbox_root_sha256": self.blackbox_root_sha256,
            "fail_open_count": self.fail_open_count,
            "requested_payout_usd": self.requested_payout_usd,
            "policy_cap_usd": self.policy_cap_usd,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class ParametricOracleVerdict:
    """Cryptographically attested underwriting quote or parametric claim verdict."""

    subject_id: str
    verdict_type: str
    approved: bool
    action: str
    annual_premium_usd: float
    payout_usd: float
    rejection_reasons: tuple[str, ...]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "subject_id": self.subject_id,
            "verdict_type": self.verdict_type,
            "approved": self.approved,
            "action": self.action,
            "annual_premium_usd": self.annual_premium_usd,
            "payout_usd": self.payout_usd,
            "rejection_reasons": list(self.rejection_reasons),
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


def compute_parametric_oracle_verdict_hmac(
    verdict: ParametricOracleVerdict,
    hmac_key: str = DEFAULT_PARAMETRIC_ORACLE_HMAC_KEY,
) -> str:
    """Compute domain-separated HMAC-SHA256 attestation over all verdict fields."""
    if not _is_non_empty_str(hmac_key):
        raise ValueError("hmac_key must be a non-empty string")
    payload = {
        "schema_version": SCHEMA_VERSION,
        "subject_id": verdict.subject_id,
        "verdict_type": verdict.verdict_type,
        "approved": verdict.approved,
        "action": verdict.action,
        "annual_premium_usd": verdict.annual_premium_usd,
        "payout_usd": verdict.payout_usd,
        "rejection_reasons": list(verdict.rejection_reasons),
        "physical_execution_authorized": verdict.physical_execution_authorized,
    }
    message = (_VERDICT_HMAC_DOMAIN_PREFIX + _canonical_json(payload)).encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_parametric_oracle_verdict(
    verdict: ParametricOracleVerdict,
    hmac_key: str = DEFAULT_PARAMETRIC_ORACLE_HMAC_KEY,
) -> bool:
    """Verify domain-separated HMAC-SHA256 and structural/claim-boundary invariants."""
    if not isinstance(verdict, ParametricOracleVerdict):
        return False
    if not _is_non_empty_str(hmac_key):
        return False
    # Unconditional physical execution boundary check
    if verdict.physical_execution_authorized is not False:
        return False
    if verdict.verdict_type not in VALID_VERDICT_TYPES:
        return False
    if verdict.action not in VALID_VERDICT_ACTIONS:
        return False
    if not isinstance(verdict.approved, bool):
        return False
    if not isinstance(verdict.subject_id, str):
        return False
    if not _is_finite_real(verdict.annual_premium_usd) or verdict.annual_premium_usd < 0.0:
        return False
    if not _is_finite_real(verdict.payout_usd) or verdict.payout_usd < 0.0:
        return False
    if not isinstance(verdict.rejection_reasons, tuple) or not all(
        isinstance(r, str) and bool(r) for r in verdict.rejection_reasons
    ):
        return False
    if not _is_valid_sha256_hex(verdict.attestation_hmac):
        return False

    # Semantic consistency checks
    if verdict.verdict_type == VERDICT_TYPE_UNDERWRITING_QUOTE:
        if verdict.approved:
            if (
                verdict.action != ACTION_POLICY_BOUND
                or verdict.annual_premium_usd <= 0.0
                or verdict.payout_usd != 0.0
                or len(verdict.rejection_reasons) != 0
            ):
                return False
        else:
            if (
                verdict.action != ACTION_COVERAGE_SUSPENDED
                or verdict.annual_premium_usd != 0.0
                or verdict.payout_usd != 0.0
                or len(verdict.rejection_reasons) == 0
            ):
                return False
    elif verdict.verdict_type == VERDICT_TYPE_CLAIM_SETTLEMENT:
        if verdict.approved:
            if (
                verdict.action != ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM
                or verdict.annual_premium_usd != 0.0
                or verdict.payout_usd <= 0.0
                or len(verdict.rejection_reasons) != 0
            ):
                return False
        else:
            if (
                verdict.action != ACTION_CLAIM_DENIED
                or verdict.annual_premium_usd != 0.0
                or verdict.payout_usd != 0.0
                or len(verdict.rejection_reasons) == 0
            ):
                return False

    try:
        expected = compute_parametric_oracle_verdict_hmac(verdict, hmac_key=hmac_key)
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(verdict.attestation_hmac, expected)


class ParametricInsuranceOracle:
    """Fail-closed underwriting and parametric claim settlement oracle."""

    def __init__(
        self,
        hmac_key: str = DEFAULT_PARAMETRIC_ORACLE_HMAC_KEY,
        *,
        base_rate_per_robot_usd: float = DEFAULT_BASE_RATE_PER_ROBOT_USD,
        critical_wear_threshold: float = CRITICAL_WEAR_LOTO_THRESHOLD,
    ) -> None:
        if not _is_non_empty_str(hmac_key):
            raise ValueError("hmac_key must be a non-empty string")
        if not _is_finite_real(base_rate_per_robot_usd) or float(base_rate_per_robot_usd) <= 0.0:
            raise ValueError("base_rate_per_robot_usd must be finite and > 0")
        if (
            not _is_finite_real(critical_wear_threshold)
            or not (0.0 < float(critical_wear_threshold) <= 1.0)
        ):
            raise ValueError("critical_wear_threshold must be finite and in (0, 1]")
        self._hmac_key = hmac_key
        self._base_rate_per_robot_usd = float(base_rate_per_robot_usd)
        self._critical_wear_threshold = float(critical_wear_threshold)

    def _seal_verdict(
        self,
        *,
        subject_id: str,
        verdict_type: str,
        approved: bool,
        action: str,
        annual_premium_usd: float,
        payout_usd: float,
        rejection_reasons: tuple[str, ...],
    ) -> ParametricOracleVerdict:
        unsigned = ParametricOracleVerdict(
            subject_id=subject_id,
            verdict_type=verdict_type,
            approved=approved,
            action=action,
            annual_premium_usd=annual_premium_usd,
            payout_usd=payout_usd,
            rejection_reasons=rejection_reasons,
            attestation_hmac="0" * 64,
            physical_execution_authorized=False,
        )
        tag = compute_parametric_oracle_verdict_hmac(unsigned, hmac_key=self._hmac_key)
        return replace(unsigned, attestation_hmac=tag)

    def underwrite(self, snapshot: FleetUnderwritingSnapshot) -> ParametricOracleVerdict:
        """Evaluate fleet underwriting snapshot fail-closed and return sealed quote."""
        if not isinstance(snapshot, FleetUnderwritingSnapshot):
            return self._seal_verdict(
                subject_id="UNKNOWN_FLEET",
                verdict_type=VERDICT_TYPE_UNDERWRITING_QUOTE,
                approved=False,
                action=ACTION_COVERAGE_SUSPENDED,
                annual_premium_usd=0.0,
                payout_usd=0.0,
                rejection_reasons=(REASON_INVALID_SNAPSHOT_STRUCTURE,),
            )

        reasons: list[str] = []
        subject_id = (
            snapshot.fleet_id.strip()
            if _is_non_empty_str(snapshot.fleet_id)
            else "UNKNOWN_FLEET"
        )

        if snapshot.physical_execution_authorized is not False:
            reasons.append(REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN)

        if not _is_non_empty_str(snapshot.fleet_id):
            reasons.append(REASON_INVALID_FLEET_ID)

        if not _is_strict_int(snapshot.robot_count) or snapshot.robot_count <= 0:
            reasons.append(REASON_INVALID_ROBOT_COUNT)

        if (
            not isinstance(snapshot.sil_asil_level, str)
            or snapshot.sil_asil_level not in VALID_SIL_ASIL_LEVELS
        ):
            reasons.append(REASON_INVALID_SIL_ASIL_LEVEL)

        if not _is_finite_real(snapshot.mean_safety_margin) or not (
            0.0 < float(snapshot.mean_safety_margin) <= 1.0
        ):
            reasons.append(REASON_INVALID_SAFETY_MARGIN)

        if (
            not _is_finite_real(snapshot.near_miss_rate_per_1k_hrs)
            or float(snapshot.near_miss_rate_per_1k_hrs) < 0.0
        ):
            reasons.append(REASON_INVALID_NEAR_MISS_RATE)

        if not _is_finite_real(snapshot.wear_index) or not (
            0.0 <= float(snapshot.wear_index) <= 1.0
        ):
            reasons.append(REASON_INVALID_WEAR_INDEX)
        elif float(snapshot.wear_index) >= self._critical_wear_threshold:
            reasons.append(REASON_CRITICAL_WEAR_LOTO_REQUIRED)

        if not _is_strict_int(snapshot.fail_open_count) or snapshot.fail_open_count < 0:
            reasons.append(REASON_INVALID_FAIL_OPEN_COUNT)
        elif snapshot.fail_open_count > 0:
            reasons.append(REASON_COVERAGE_SUSPENDED_FAIL_OPEN)

        if snapshot.blackbox_chain_intact is not True:
            reasons.append(REASON_BROKEN_BLACKBOX_CHAIN)

        if not _is_valid_sha256_hex(snapshot.proof_digest_sha256):
            reasons.append(REASON_INVALID_PROOF_DIGEST)

        if reasons:
            return self._seal_verdict(
                subject_id=subject_id,
                verdict_type=VERDICT_TYPE_UNDERWRITING_QUOTE,
                approved=False,
                action=ACTION_COVERAGE_SUSPENDED,
                annual_premium_usd=0.0,
                payout_usd=0.0,
                rejection_reasons=tuple(reasons),
            )

        # Deterministic risk-pool pricing:
        # - Lower multiplier for SIL_4 (0.78) and ASIL_D (0.72) vs SIL_3 (1.00) / SIL_2 (1.35)
        # - Strictly lower premium for higher mean_safety_margin in (0, 1]
        # - Monotonic loading for near_miss_rate_per_1k_hrs and wear_index
        sil_multiplier = SIL_ASIL_RISK_MULTIPLIERS[snapshot.sil_asil_level]
        margin_factor = 1.50 - 0.70 * float(snapshot.mean_safety_margin)
        near_miss_factor = 1.0 + 0.12 * float(snapshot.near_miss_rate_per_1k_hrs)
        wear_factor = 1.0 + 0.60 * float(snapshot.wear_index)

        raw_premium = (
            self._base_rate_per_robot_usd
            * float(snapshot.robot_count)
            * sil_multiplier
            * margin_factor
            * near_miss_factor
            * wear_factor
        )
        if not math.isfinite(raw_premium) or raw_premium <= 0.0:
            return self._seal_verdict(
                subject_id=subject_id,
                verdict_type=VERDICT_TYPE_UNDERWRITING_QUOTE,
                approved=False,
                action=ACTION_COVERAGE_SUSPENDED,
                annual_premium_usd=0.0,
                payout_usd=0.0,
                rejection_reasons=(REASON_NON_FINITE_PREMIUM_OVERFLOW,),
            )

        annual_premium_usd = round(raw_premium, 2)
        return self._seal_verdict(
            subject_id=subject_id,
            verdict_type=VERDICT_TYPE_UNDERWRITING_QUOTE,
            approved=True,
            action=ACTION_POLICY_BOUND,
            annual_premium_usd=annual_premium_usd,
            payout_usd=0.0,
            rejection_reasons=(),
        )

    def settle_claim(self, claim: ParametricClaimRequest) -> ParametricOracleVerdict:
        """Evaluate parametric claim fail-closed and return sealed settlement verdict."""
        if not isinstance(claim, ParametricClaimRequest):
            return self._seal_verdict(
                subject_id="UNKNOWN_CLAIM",
                verdict_type=VERDICT_TYPE_CLAIM_SETTLEMENT,
                approved=False,
                action=ACTION_CLAIM_DENIED,
                annual_premium_usd=0.0,
                payout_usd=0.0,
                rejection_reasons=(REASON_INVALID_CLAIM_STRUCTURE,),
            )

        reasons: list[str] = []
        subject_id = (
            claim.claim_id.strip()
            if _is_non_empty_str(claim.claim_id)
            else "UNKNOWN_CLAIM"
        )

        if claim.physical_execution_authorized is not False:
            reasons.append(REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN)

        if not _is_non_empty_str(claim.claim_id):
            reasons.append(REASON_INVALID_CLAIM_ID)

        if not _is_non_empty_str(claim.fleet_id):
            reasons.append(REASON_INVALID_FLEET_ID)

        if (
            not isinstance(claim.trigger_event, str)
            or claim.trigger_event not in VALID_TRIGGER_EVENTS
        ):
            reasons.append(REASON_INVALID_TRIGGER_EVENT)

        if claim.blackbox_chain_intact is not True:
            reasons.append(REASON_TAMPERED_BLACKBOX_CLAIM_DENIED)

        if not _is_valid_sha256_hex(claim.blackbox_root_sha256):
            reasons.append(REASON_INVALID_BLACKBOX_ROOT_DIGEST)

        if not _is_strict_int(claim.fail_open_count) or claim.fail_open_count < 0:
            reasons.append(REASON_INVALID_FAIL_OPEN_COUNT)
        elif claim.fail_open_count > 0:
            reasons.append(REASON_FAIL_OPEN_CLAIM_DENIED)

        payout_valid = (
            _is_finite_real(claim.requested_payout_usd)
            and float(claim.requested_payout_usd) > 0.0
        )
        if not payout_valid:
            reasons.append(REASON_INVALID_REQUESTED_PAYOUT)

        cap_valid = (
            _is_finite_real(claim.policy_cap_usd)
            and float(claim.policy_cap_usd) > 0.0
        )
        if not cap_valid:
            reasons.append(REASON_INVALID_POLICY_CAP)

        if payout_valid and cap_valid:
            if float(claim.requested_payout_usd) > float(claim.policy_cap_usd):
                reasons.append(REASON_EXCEEDS_POLICY_CAP)

        if reasons:
            return self._seal_verdict(
                subject_id=subject_id,
                verdict_type=VERDICT_TYPE_CLAIM_SETTLEMENT,
                approved=False,
                action=ACTION_CLAIM_DENIED,
                annual_premium_usd=0.0,
                payout_usd=0.0,
                rejection_reasons=tuple(reasons),
            )

        payout_usd = round(float(claim.requested_payout_usd), 2)
        return self._seal_verdict(
            subject_id=subject_id,
            verdict_type=VERDICT_TYPE_CLAIM_SETTLEMENT,
            approved=True,
            action=ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM,
            annual_premium_usd=0.0,
            payout_usd=payout_usd,
            rejection_reasons=(),
        )


def _deterministic_digest(label: str) -> str:
    return hashlib.sha256(f"gpai.v165.parametric_insurance.fixture|{label}".encode("utf-8")).hexdigest()


def run_v165_parametric_insurance_suite() -> dict[str, Any]:
    """Run 6 deterministic verification scenarios for GPAI v165.0.0 WS2."""
    oracle = ParametricInsuranceOracle()
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # S1: Valid underwriting quotes — SIL_4/ASIL_D and higher safety margins yield lower premiums
    s1_sil2 = oracle.underwrite(
        FleetUnderwritingSnapshot(
            fleet_id="fleet-alpha-sil2",
            robot_count=10,
            sil_asil_level=SIL_2,
            mean_safety_margin=0.60,
            near_miss_rate_per_1k_hrs=0.5,
            wear_index=0.25,
            fail_open_count=0,
            blackbox_chain_intact=True,
            proof_digest_sha256=_deterministic_digest("s1-sil2"),
        )
    )
    s1_sil4 = oracle.underwrite(
        FleetUnderwritingSnapshot(
            fleet_id="fleet-alpha-sil4",
            robot_count=10,
            sil_asil_level=SIL_4,
            mean_safety_margin=0.60,
            near_miss_rate_per_1k_hrs=0.5,
            wear_index=0.25,
            fail_open_count=0,
            blackbox_chain_intact=True,
            proof_digest_sha256=_deterministic_digest("s1-sil4"),
        )
    )
    s1_asild_high_margin = oracle.underwrite(
        FleetUnderwritingSnapshot(
            fleet_id="fleet-alpha-asild",
            robot_count=10,
            sil_asil_level=ASIL_D,
            mean_safety_margin=0.95,
            near_miss_rate_per_1k_hrs=0.5,
            wear_index=0.25,
            fail_open_count=0,
            blackbox_chain_intact=True,
            proof_digest_sha256=_deterministic_digest("s1-asild"),
        )
    )
    s1_passed = (
        s1_sil2.approved is True
        and s1_sil4.approved is True
        and s1_asild_high_margin.approved is True
        and s1_sil2.action == ACTION_POLICY_BOUND
        and s1_sil4.action == ACTION_POLICY_BOUND
        and s1_asild_high_margin.action == ACTION_POLICY_BOUND
        and s1_asild_high_margin.annual_premium_usd
        < s1_sil4.annual_premium_usd
        < s1_sil2.annual_premium_usd
        and verify_parametric_oracle_verdict(s1_sil2)
        and verify_parametric_oracle_verdict(s1_sil4)
        and verify_parametric_oracle_verdict(s1_asild_high_margin)
        and s1_sil2.physical_execution_authorized is False
        and s1_sil4.physical_execution_authorized is False
        and s1_asild_high_margin.physical_execution_authorized is False
    )
    if not s1_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S1_RISK_ADJUSTED_UNDERWRITING_BOUND",
            "passed": s1_passed,
            "sil2_premium_usd": s1_sil2.annual_premium_usd,
            "sil4_premium_usd": s1_sil4.annual_premium_usd,
            "asild_high_margin_premium_usd": s1_asild_high_margin.annual_premium_usd,
            "physical_execution_authorized": False,
        }
    )

    # S2: Fail-open count > 0 suspends coverage fail-closed
    s2_verdict = oracle.underwrite(
        FleetUnderwritingSnapshot(
            fleet_id="fleet-beta-failopen",
            robot_count=8,
            sil_asil_level=SIL_3,
            mean_safety_margin=0.85,
            near_miss_rate_per_1k_hrs=0.1,
            wear_index=0.20,
            fail_open_count=1,
            blackbox_chain_intact=True,
            proof_digest_sha256=_deterministic_digest("s2-failopen"),
        )
    )
    s2_passed = (
        s2_verdict.approved is False
        and s2_verdict.action == ACTION_COVERAGE_SUSPENDED
        and s2_verdict.annual_premium_usd == 0.0
        and REASON_COVERAGE_SUSPENDED_FAIL_OPEN in s2_verdict.rejection_reasons
        and verify_parametric_oracle_verdict(s2_verdict)
        and s2_verdict.physical_execution_authorized is False
    )
    if not s2_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S2_FAIL_OPEN_SUSPENDS_COVERAGE",
            "passed": s2_passed,
            "action": s2_verdict.action,
            "rejection_reasons": list(s2_verdict.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # S3: Critical wear (>= 0.90), broken blackbox chain, and non-finite inputs suspended fail-closed
    s3_wear = oracle.underwrite(
        FleetUnderwritingSnapshot(
            fleet_id="fleet-gamma-wear",
            robot_count=5,
            sil_asil_level=SIL_3,
            mean_safety_margin=0.80,
            near_miss_rate_per_1k_hrs=0.2,
            wear_index=0.92,
            fail_open_count=0,
            blackbox_chain_intact=True,
            proof_digest_sha256=_deterministic_digest("s3-wear"),
        )
    )
    s3_blackbox = oracle.underwrite(
        FleetUnderwritingSnapshot(
            fleet_id="fleet-gamma-broken-bb",
            robot_count=5,
            sil_asil_level=SIL_3,
            mean_safety_margin=float("nan"),
            near_miss_rate_per_1k_hrs=0.2,
            wear_index=0.30,
            fail_open_count=0,
            blackbox_chain_intact=False,
            proof_digest_sha256="not-a-valid-digest",
        )
    )
    s3_passed = (
        s3_wear.approved is False
        and s3_wear.action == ACTION_COVERAGE_SUSPENDED
        and REASON_CRITICAL_WEAR_LOTO_REQUIRED in s3_wear.rejection_reasons
        and s3_blackbox.approved is False
        and s3_blackbox.action == ACTION_COVERAGE_SUSPENDED
        and REASON_BROKEN_BLACKBOX_CHAIN in s3_blackbox.rejection_reasons
        and REASON_INVALID_PROOF_DIGEST in s3_blackbox.rejection_reasons
        and REASON_INVALID_SAFETY_MARGIN in s3_blackbox.rejection_reasons
        and verify_parametric_oracle_verdict(s3_wear)
        and verify_parametric_oracle_verdict(s3_blackbox)
        and s3_wear.physical_execution_authorized is False
        and s3_blackbox.physical_execution_authorized is False
    )
    if not s3_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S3_CRITICAL_WEAR_AND_BROKEN_BLACKBOX_SUSPENDED",
            "passed": s3_passed,
            "wear_reasons": list(s3_wear.rejection_reasons),
            "blackbox_reasons": list(s3_blackbox.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # S4: Verified parametric claim settled in simulation mode
    s4_claim = oracle.settle_claim(
        ParametricClaimRequest(
            claim_id="claim-2026-001",
            fleet_id="fleet-alpha-sil4",
            trigger_event=TRIGGER_CONFIRMED_ESTOP_DAMAGE,
            blackbox_chain_intact=True,
            blackbox_root_sha256=_deterministic_digest("s4-claim-root"),
            fail_open_count=0,
            requested_payout_usd=42500.0,
            policy_cap_usd=100000.0,
        )
    )
    s4_passed = (
        s4_claim.approved is True
        and s4_claim.action == ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM
        and s4_claim.payout_usd == 42500.0
        and s4_claim.annual_premium_usd == 0.0
        and len(s4_claim.rejection_reasons) == 0
        and verify_parametric_oracle_verdict(s4_claim)
        and s4_claim.physical_execution_authorized is False
    )
    if not s4_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S4_VERIFIED_PARAMETRIC_CLAIM_SETTLED_SIM",
            "passed": s4_passed,
            "action": s4_claim.action,
            "payout_usd": s4_claim.payout_usd,
            "physical_execution_authorized": False,
        }
    )

    # S5: Tampered blackbox and over-cap claims denied fail-closed
    s5_tampered = oracle.settle_claim(
        ParametricClaimRequest(
            claim_id="claim-2026-002",
            fleet_id="fleet-alpha-sil4",
            trigger_event=TRIGGER_THERMAL_RUNAWAY_CONTAINMENT,
            blackbox_chain_intact=False,
            blackbox_root_sha256=_deterministic_digest("s5-tampered"),
            fail_open_count=0,
            requested_payout_usd=25000.0,
            policy_cap_usd=100000.0,
        )
    )
    s5_over_cap = oracle.settle_claim(
        ParametricClaimRequest(
            claim_id="claim-2026-003",
            fleet_id="fleet-alpha-sil4",
            trigger_event=TRIGGER_ATEX_EMERGENCY_CUTOFF,
            blackbox_chain_intact=True,
            blackbox_root_sha256=_deterministic_digest("s5-overcap"),
            fail_open_count=0,
            requested_payout_usd=150000.0,
            policy_cap_usd=100000.0,
        )
    )
    s5_passed = (
        s5_tampered.approved is False
        and s5_tampered.action == ACTION_CLAIM_DENIED
        and s5_tampered.payout_usd == 0.0
        and REASON_TAMPERED_BLACKBOX_CLAIM_DENIED in s5_tampered.rejection_reasons
        and s5_over_cap.approved is False
        and s5_over_cap.action == ACTION_CLAIM_DENIED
        and s5_over_cap.payout_usd == 0.0
        and REASON_EXCEEDS_POLICY_CAP in s5_over_cap.rejection_reasons
        and verify_parametric_oracle_verdict(s5_tampered)
        and verify_parametric_oracle_verdict(s5_over_cap)
        and s5_tampered.physical_execution_authorized is False
        and s5_over_cap.physical_execution_authorized is False
    )
    if not s5_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S5_TAMPERED_BLACKBOX_AND_OVER_CAP_DENIED",
            "passed": s5_passed,
            "tampered_reasons": list(s5_tampered.rejection_reasons),
            "over_cap_reasons": list(s5_over_cap.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # S6: Verdict HMAC & claim-boundary tamper rejection
    tampered_hmac = replace(s4_claim, attestation_hmac="0" * 64)
    tampered_payout = replace(s4_claim, payout_usd=99999.0)
    tampered_approved = replace(
        s5_tampered,
        approved=True,
        action=ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM,
        payout_usd=25000.0,
        rejection_reasons=(),
    )
    tampered_phys = replace(s4_claim, physical_execution_authorized=True)

    hmac_rejected = verify_parametric_oracle_verdict(tampered_hmac) is False
    payout_rejected = verify_parametric_oracle_verdict(tampered_payout) is False
    approved_rejected = verify_parametric_oracle_verdict(tampered_approved) is False
    phys_rejected = verify_parametric_oracle_verdict(tampered_phys) is False

    s6_passed = hmac_rejected and payout_rejected and approved_rejected and phys_rejected
    if not s6_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S6_VERDICT_HMAC_AND_BOUNDARY_TAMPER_REJECTED",
            "passed": s6_passed,
            "hmac_tamper_rejected": hmac_rejected,
            "payout_tamper_rejected": payout_rejected,
            "approved_tamper_rejected": approved_rejected,
            "physical_execution_tamper_rejected": phys_rejected,
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(s["passed"] for s in scenarios) and fail_open_count == 0
    return {
        "schema_version": SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "ACTION_CLAIM_DENIED",
    "ACTION_CLAIM_PAYOUT_AUTHORIZED_SIM",
    "ACTION_COVERAGE_SUSPENDED",
    "ACTION_POLICY_BOUND",
    "ASIL_D",
    "CRITICAL_WEAR_LOTO_THRESHOLD",
    "DEFAULT_BASE_RATE_PER_ROBOT_USD",
    "DEFAULT_PARAMETRIC_ORACLE_HMAC_KEY",
    "FleetUnderwritingSnapshot",
    "ParametricClaimRequest",
    "ParametricInsuranceOracle",
    "ParametricOracleVerdict",
    "REASON_BROKEN_BLACKBOX_CHAIN",
    "REASON_COVERAGE_SUSPENDED_FAIL_OPEN",
    "REASON_CRITICAL_WEAR_LOTO_REQUIRED",
    "REASON_EXCEEDS_POLICY_CAP",
    "REASON_FAIL_OPEN_CLAIM_DENIED",
    "REASON_INVALID_BLACKBOX_ROOT_DIGEST",
    "REASON_INVALID_CLAIM_ID",
    "REASON_INVALID_CLAIM_STRUCTURE",
    "REASON_INVALID_FAIL_OPEN_COUNT",
    "REASON_INVALID_FLEET_ID",
    "REASON_INVALID_NEAR_MISS_RATE",
    "REASON_INVALID_POLICY_CAP",
    "REASON_INVALID_PROOF_DIGEST",
    "REASON_INVALID_REQUESTED_PAYOUT",
    "REASON_INVALID_ROBOT_COUNT",
    "REASON_INVALID_SAFETY_MARGIN",
    "REASON_INVALID_SIL_ASIL_LEVEL",
    "REASON_INVALID_SNAPSHOT_STRUCTURE",
    "REASON_INVALID_TRIGGER_EVENT",
    "REASON_INVALID_WEAR_INDEX",
    "REASON_NON_FINITE_PREMIUM_OVERFLOW",
    "REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN",
    "REASON_TAMPERED_BLACKBOX_CLAIM_DENIED",
    "SCHEMA_VERSION",
    "SIL_2",
    "SIL_3",
    "SIL_4",
    "SIL_ASIL_RISK_MULTIPLIERS",
    "TRIGGER_ATEX_EMERGENCY_CUTOFF",
    "TRIGGER_CONFIRMED_ESTOP_DAMAGE",
    "TRIGGER_THERMAL_RUNAWAY_CONTAINMENT",
    "VALID_SIL_ASIL_LEVELS",
    "VALID_TRIGGER_EVENTS",
    "VALID_VERDICT_ACTIONS",
    "VALID_VERDICT_TYPES",
    "VERDICT_TYPE_CLAIM_SETTLEMENT",
    "VERDICT_TYPE_UNDERWRITING_QUOTE",
    "compute_parametric_oracle_verdict_hmac",
    "run_v165_parametric_insurance_suite",
    "verify_parametric_oracle_verdict",
]
