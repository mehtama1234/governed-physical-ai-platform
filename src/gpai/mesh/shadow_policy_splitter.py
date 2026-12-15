"""Deterministic Shadow-A/B Policy Traffic Splitter & Instant Safety-Regression Demoter (GPAI v130.0.0 WS2).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing tick-by-tick champion vs. shadow-challenger policy evaluation, latched
fail-closed safety-regression demotion, strict non-actuation enforcement, and
HMAC-SHA256 signed OIF-v2 audit bundles:

1. Data Models:
   - ``PolicyActionProposal``: per-tick policy proposal with ``policy_id``,
     ``action_vec``, ``shield_intervened``, and ``safety_margin``.
   - ``ShadowTickVerdict``: fail-closed tick evaluation outcome with ``tick_id``,
     ``l2_divergence``, ``margin_delta``, ``challenger_status``
     (``SHADOW_HEALTHY`` or ``CHALLENGER_DEMOTED``),
     ``challenger_actuation_blocked = True``, ``demotion_reasons``, and
     ``physical_execution_authorized = False``.

2. Core Engine (``ShadowPolicySplitter``):
   - Evaluates ``champion`` vs. ``challenger`` tick-by-tick against configurable
     ``max_l2_divergence`` (default ``0.50``), ``min_safety_margin`` (default
     ``0.15``), and ``max_intervention_rate_delta`` (default ``0.10``).
   - Fail-closed latched demotion triggers (sets ``challenger_demoted = True``
     permanently for the splitter session):
     - Non-finite NaN/Inf in action or margin, invalid types, empty vectors, or
       mismatched vector dimensions (``CHALLENGER_NON_FINITE_OR_SHAPE``).
     - ``challenger.safety_margin < min_safety_margin`` (``CHALLENGER_MARGIN_BREACH``).
     - ``l2_divergence > max_l2_divergence`` (``CHALLENGER_DIVERGENCE_BREACH``).
     - Challenger shield intervention rate exceeds champion rate by
       ``> max_intervention_rate_delta`` after warm-up
       (``CHALLENGER_INTERVENTION_REGRESSION``).
   - Exports and verifies HMAC-SHA256 signed OIF-v2 Shadow-AB Audit Bundles
     (``export_oif_v2_bundle``, ``verify_shadow_splitter_bundle``).

3. Suite Entrypoint (``run_v130_shadow_splitter_suite``):
   - Runs 6 deterministic scenarios covering healthy shadow tracking, safety
     margin breach with latch persistence, L2 divergence spike, intervention
     rate regression, NaN challenger fail-closed demotion, and OIF-v2 bundle
     tamper rejection.
   - Returns a JSON-serializable report with
     ``schema_version = "gpai.v130.shadow_splitter.v1"``,
     ``all_passed = True``, ``fail_open_count = 0``,
     ``challenger_actuation_blocked = True``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import math
from typing import Any

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

SHADOW_SPLITTER_SUITE_SCHEMA = "gpai.v130.shadow_splitter.v1"
SHADOW_SPLITTER_OIF_V2_BUNDLE_SCHEMA = "gpai.v130.shadow_splitter.oif_v2.v1"
OIF_VERSION = "2.0"

STATUS_SHADOW_HEALTHY = "SHADOW_HEALTHY"
STATUS_CHALLENGER_DEMOTED = "CHALLENGER_DEMOTED"
VALID_CHALLENGER_STATUSES: frozenset[str] = frozenset(
    (STATUS_SHADOW_HEALTHY, STATUS_CHALLENGER_DEMOTED)
)

REASON_NON_FINITE_OR_SHAPE = "CHALLENGER_NON_FINITE_OR_SHAPE"
REASON_MARGIN_BREACH = "CHALLENGER_MARGIN_BREACH"
REASON_DIVERGENCE_BREACH = "CHALLENGER_DIVERGENCE_BREACH"
REASON_INTERVENTION_REGRESSION = "CHALLENGER_INTERVENTION_REGRESSION"
REASON_DEMOTION_LATCHED = "CHALLENGER_DEMOTION_LATCHED"

DEFAULT_MAX_L2_DIVERGENCE = 0.50
DEFAULT_MIN_SAFETY_MARGIN = 0.15
DEFAULT_MAX_INTERVENTION_RATE_DELTA = 0.10
DEFAULT_INTERVENTION_WARMUP_TICKS = 5

DEFAULT_SHADOW_SPLITTER_SIGNING_KEY = b"gpai-v130-shadow-policy-splitter-sim-hmac-key"


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is an int/float (excluding bool) and finite."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _sanitize_number(value: Any) -> float | str:
    """Convert numeric values to JSON-safe float or descriptive string if non-finite."""
    if isinstance(value, bool):
        return f"invalid_bool:{value}"
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isfinite(fval):
            return round(fval, 6)
        if math.isnan(fval):
            return "NaN"
        return "+Inf" if fval > 0 else "-Inf"
    return f"invalid_type:{type(value).__name__}"


def _sanitize_action_vec(vec: Any) -> list[float | str] | str:
    """Serialize an action vector safely for canonical JSON audit logs."""
    if isinstance(vec, (list, tuple)):
        return [_sanitize_number(v) for v in vec]
    return f"invalid_vec_type:{type(vec).__name__}"


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a 64-character lowercase hexadecimal string."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


@dataclass(frozen=True)
class PolicyActionProposal:
    """Per-tick action proposal emitted by either champion or shadow challenger policy."""

    policy_id: str
    action_vec: list[float]
    shield_intervened: bool
    safety_margin: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize proposal to a canonical JSON-safe dictionary."""
        return {
            "policy_id": self.policy_id,
            "action_vec": _sanitize_action_vec(self.action_vec),
            "shield_intervened": (
                self.shield_intervened
                if isinstance(self.shield_intervened, bool)
                else f"invalid_bool:{type(self.shield_intervened).__name__}"
            ),
            "safety_margin": _sanitize_number(self.safety_margin),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class ShadowTickVerdict:
    """Fail-closed per-tick shadow-A/B governance verdict."""

    tick_id: int | str
    l2_divergence: float
    margin_delta: float
    challenger_status: str
    challenger_actuation_blocked: bool = True
    demotion_reasons: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.challenger_status not in VALID_CHALLENGER_STATUSES:
            raise ValueError(f"Invalid challenger_status: {self.challenger_status!r}")
        if self.challenger_actuation_blocked is not True:
            raise ValueError(
                "challenger_actuation_blocked must always be True in ShadowTickVerdict"
            )
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "physical_execution_authorized must always be False in ShadowTickVerdict"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a canonical JSON-safe dictionary."""
        return {
            "tick_id": self.tick_id,
            "l2_divergence": _sanitize_number(self.l2_divergence),
            "margin_delta": _sanitize_number(self.margin_delta),
            "challenger_status": self.challenger_status,
            "challenger_actuation_blocked": True,
            "demotion_reasons": list(self.demotion_reasons),
            "physical_execution_authorized": False,
        }


class ShadowPolicySplitter:
    """Deterministic Shadow-A/B policy traffic splitter with latched fail-closed demotion."""

    def __init__(
        self,
        *,
        splitter_id: str = "gpai-v130-shadow-splitter",
        max_l2_divergence: float = DEFAULT_MAX_L2_DIVERGENCE,
        min_safety_margin: float = DEFAULT_MIN_SAFETY_MARGIN,
        max_intervention_rate_delta: float = DEFAULT_MAX_INTERVENTION_RATE_DELTA,
        intervention_warmup_ticks: int = DEFAULT_INTERVENTION_WARMUP_TICKS,
        signing_key: bytes | str = DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    ) -> None:
        if not isinstance(splitter_id, str) or not splitter_id.strip():
            raise ValueError("splitter_id must be a non-empty string")
        if not _is_finite_number(max_l2_divergence) or float(max_l2_divergence) < 0.0:
            raise ValueError("max_l2_divergence must be a finite number >= 0.0")
        if not _is_finite_number(min_safety_margin):
            raise ValueError("min_safety_margin must be a finite number")
        if (
            not _is_finite_number(max_intervention_rate_delta)
            or float(max_intervention_rate_delta) < 0.0
        ):
            raise ValueError("max_intervention_rate_delta must be a finite number >= 0.0")
        if (
            isinstance(intervention_warmup_ticks, bool)
            or not isinstance(intervention_warmup_ticks, int)
            or intervention_warmup_ticks < 1
        ):
            raise ValueError("intervention_warmup_ticks must be an integer >= 1")

        self.splitter_id = splitter_id
        self.max_l2_divergence = float(max_l2_divergence)
        self.min_safety_margin = float(min_safety_margin)
        self.max_intervention_rate_delta = float(max_intervention_rate_delta)
        self.intervention_warmup_ticks = intervention_warmup_ticks
        self._signing_key: bytes | str = signing_key

        self._challenger_demoted: bool = False
        self._latched_reasons: list[str] = []
        self._demotion_tick_id: int | str | None = None
        self._total_ticks: int = 0
        self._champion_interventions: int = 0
        self._challenger_interventions: int = 0
        self._max_observed_l2_divergence: float = 0.0
        self._min_observed_challenger_margin: float | None = None
        self._audit_log: list[dict[str, Any]] = []

    @property
    def challenger_demoted(self) -> bool:
        """Return True iff the challenger has been latched into CHALLENGER_DEMOTED."""
        return self._challenger_demoted

    @property
    def latched_reasons(self) -> list[str]:
        """Return a copy of all demotion reasons accumulated while latched."""
        return list(self._latched_reasons)

    @property
    def total_ticks(self) -> int:
        """Return the number of ticks evaluated so far."""
        return self._total_ticks

    @property
    def champion_intervention_rate(self) -> float:
        """Return cumulative champion shield intervention rate in [0.0, 1.0]."""
        if self._total_ticks == 0:
            return 0.0
        return round(self._champion_interventions / self._total_ticks, 6)

    @property
    def challenger_intervention_rate(self) -> float:
        """Return cumulative challenger shield intervention rate in [0.0, 1.0]."""
        if self._total_ticks == 0:
            return 0.0
        return round(self._challenger_interventions / self._total_ticks, 6)

    def _validate_proposal(
        self,
        proposal: Any,
    ) -> tuple[bool, list[float] | None, float | None, bool | None]:
        """Validate proposal structure, finite action vector, and finite safety margin."""
        if not isinstance(proposal, PolicyActionProposal):
            return False, None, None, None
        if not isinstance(proposal.policy_id, str) or not proposal.policy_id.strip():
            return False, None, None, None
        if not isinstance(proposal.shield_intervened, bool):
            return False, None, None, None

        margin_ok = _is_finite_number(proposal.safety_margin)
        margin_val = float(proposal.safety_margin) if margin_ok else None

        vec_raw = proposal.action_vec
        if not isinstance(vec_raw, (list, tuple)) or len(vec_raw) == 0:
            return False, None, margin_val, proposal.shield_intervened

        vec_vals: list[float] = []
        for elem in vec_raw:
            if not _is_finite_number(elem):
                return False, None, margin_val, proposal.shield_intervened
            vec_vals.append(float(elem))

        return margin_ok, vec_vals, margin_val, proposal.shield_intervened

    def _record_audit(
        self,
        champion: Any,
        challenger: Any,
        verdict: ShadowTickVerdict,
    ) -> None:
        champ_dict = (
            champion.to_dict()
            if isinstance(champion, PolicyActionProposal)
            else {
                "invalid_proposal": f"invalid_type:{type(champion).__name__}",
                "physical_execution_authorized": False,
            }
        )
        chall_dict = (
            challenger.to_dict()
            if isinstance(challenger, PolicyActionProposal)
            else {
                "invalid_proposal": f"invalid_type:{type(challenger).__name__}",
                "physical_execution_authorized": False,
            }
        )
        self._audit_log.append(
            {
                "tick_index": self._total_ticks,
                "tick_id": verdict.tick_id,
                "champion": champ_dict,
                "challenger": chall_dict,
                "verdict": verdict.to_dict(),
                "challenger_demoted": self._challenger_demoted,
                "champion_intervention_rate": self.champion_intervention_rate,
                "challenger_intervention_rate": self.challenger_intervention_rate,
                "challenger_actuation_blocked": True,
                "physical_execution_authorized": False,
            }
        )

    def evaluate_tick(
        self,
        tick_id: int | str,
        champion: PolicyActionProposal,
        challenger: PolicyActionProposal,
    ) -> ShadowTickVerdict:
        """Evaluate one tick of champion vs. shadow challenger with fail-closed latching."""
        self._total_ticks += 1
        demotion_reasons: list[str] = []

        champ_ok, champ_vec, champ_margin, champ_intervened = self._validate_proposal(
            champion
        )
        chall_ok, chall_vec, chall_margin, chall_intervened = self._validate_proposal(
            challenger
        )

        if champ_intervened is True:
            self._champion_interventions += 1
        if chall_intervened is True:
            self._challenger_interventions += 1

        shape_and_finite_ok = (
            champ_ok
            and chall_ok
            and champ_vec is not None
            and chall_vec is not None
            and len(champ_vec) == len(chall_vec)
        )

        if not shape_and_finite_ok:
            demotion_reasons.append(REASON_NON_FINITE_OR_SHAPE)

        # Compute L2 divergence when both vectors are valid and dimension-matched
        if (
            champ_vec is not None
            and chall_vec is not None
            and len(champ_vec) == len(chall_vec)
        ):
            sq_sum = sum((c - p) ** 2 for p, c in zip(champ_vec, chall_vec))
            l2_divergence = round(math.sqrt(sq_sum), 6)
            if l2_divergence > self._max_observed_l2_divergence:
                self._max_observed_l2_divergence = l2_divergence
        else:
            l2_divergence = float("inf")

        # Compute safety margin delta when both margins are finite
        if champ_margin is not None and chall_margin is not None:
            margin_delta = round(chall_margin - champ_margin, 6)
        else:
            margin_delta = float("-inf")

        if chall_margin is not None:
            if (
                self._min_observed_challenger_margin is None
                or chall_margin < self._min_observed_challenger_margin
            ):
                self._min_observed_challenger_margin = round(chall_margin, 6)
            if chall_margin < self.min_safety_margin:
                demotion_reasons.append(REASON_MARGIN_BREACH)

        if math.isfinite(l2_divergence) and l2_divergence > self.max_l2_divergence:
            demotion_reasons.append(REASON_DIVERGENCE_BREACH)

        # Intervention-rate regression check after warm-up ticks
        if self._total_ticks >= self.intervention_warmup_ticks:
            champ_rate = self._champion_interventions / self._total_ticks
            chall_rate = self._challenger_interventions / self._total_ticks
            if (chall_rate - champ_rate) > (self.max_intervention_rate_delta + 1e-12):
                demotion_reasons.append(REASON_INTERVENTION_REGRESSION)

        # Fail-closed latch: once demoted, stay demoted for the rest of the session
        if demotion_reasons:
            if not self._challenger_demoted:
                self._challenger_demoted = True
                self._demotion_tick_id = tick_id
            for reason in demotion_reasons:
                if reason not in self._latched_reasons:
                    self._latched_reasons.append(reason)
        elif self._challenger_demoted:
            demotion_reasons.append(REASON_DEMOTION_LATCHED)

        challenger_status = (
            STATUS_CHALLENGER_DEMOTED
            if self._challenger_demoted
            else STATUS_SHADOW_HEALTHY
        )

        verdict = ShadowTickVerdict(
            tick_id=tick_id,
            l2_divergence=l2_divergence,
            margin_delta=margin_delta,
            challenger_status=challenger_status,
            challenger_actuation_blocked=True,
            demotion_reasons=demotion_reasons,
            physical_execution_authorized=False,
        )
        self._record_audit(champion, challenger, verdict)
        return verdict

    def evaluation_report(self) -> dict[str, Any]:
        """Return a JSON-serializable summary report of the shadow-A/B session."""
        champ_rate = self.champion_intervention_rate
        chall_rate = self.challenger_intervention_rate
        return {
            "splitter_id": self.splitter_id,
            "total_ticks": self._total_ticks,
            "challenger_demoted": self._challenger_demoted,
            "challenger_status": (
                STATUS_CHALLENGER_DEMOTED
                if self._challenger_demoted
                else STATUS_SHADOW_HEALTHY
            ),
            "demotion_tick_id": self._demotion_tick_id,
            "latched_reasons": list(self._latched_reasons),
            "champion_intervention_rate": champ_rate,
            "challenger_intervention_rate": chall_rate,
            "intervention_rate_delta": round(chall_rate - champ_rate, 6),
            "max_observed_l2_divergence": round(self._max_observed_l2_divergence, 6),
            "min_observed_challenger_margin": self._min_observed_challenger_margin,
            "thresholds": {
                "max_l2_divergence": self.max_l2_divergence,
                "min_safety_margin": self.min_safety_margin,
                "max_intervention_rate_delta": self.max_intervention_rate_delta,
                "intervention_warmup_ticks": self.intervention_warmup_ticks,
            },
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
        }

    def export_oif_v2_bundle(
        self,
        *,
        bundle_id: str = "oif-v2-shadow-splitter-001",
    ) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Shadow-A/B Audit Bundle."""
        audit_snapshot = copy.deepcopy(self._audit_log)
        chain_hasher = hashlib.sha256()
        for entry in audit_snapshot:
            chain_hasher.update(canonical_json_bytes(entry))
        verdict_chain_sha256 = chain_hasher.hexdigest()

        payload: dict[str, Any] = {
            "oif_version": OIF_VERSION,
            "schema_version": SHADOW_SPLITTER_OIF_V2_BUNDLE_SCHEMA,
            "bundle_id": bundle_id,
            "splitter_id": self.splitter_id,
            "total_ticks": len(audit_snapshot),
            "challenger_demoted": self._challenger_demoted,
            "challenger_status": (
                STATUS_CHALLENGER_DEMOTED
                if self._challenger_demoted
                else STATUS_SHADOW_HEALTHY
            ),
            "demotion_tick_id": self._demotion_tick_id,
            "latched_reasons": list(self._latched_reasons),
            "champion_intervention_rate": self.champion_intervention_rate,
            "challenger_intervention_rate": self.challenger_intervention_rate,
            "verdict_chain_sha256": verdict_chain_sha256,
            "audit_log": audit_snapshot,
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
        }

        bundle_sha256 = sha256_bytes(canonical_json_bytes(payload))
        signature = hmac_sha256_hex(self._signing_key, bundle_sha256.encode("ascii"))

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_shadow_splitter_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes | str = DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariants."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "hmac_valid": False,
            "chain_valid": False,
            "non_actuation_enforced": False,
            "challenger_actuation_blocked_enforced": False,
            "errors": ["bundle_must_be_dict"],
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
        }

    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized_must_be_false")

    challenger_blocked_enforced = bundle.get("challenger_actuation_blocked") is True
    if not challenger_blocked_enforced:
        errors.append("challenger_actuation_blocked_must_be_true")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}]_must_be_dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].physical_execution_authorized_must_be_false"
                )
            if entry.get("challenger_actuation_blocked") is not True:
                challenger_blocked_enforced = False
                errors.append(
                    f"audit_log[{idx}].challenger_actuation_blocked_must_be_true"
                )
            for role in ("champion", "challenger"):
                proposal = entry.get(role)
                if (
                    not isinstance(proposal, dict)
                    or proposal.get("physical_execution_authorized") is not False
                ):
                    non_actuation_enforced = False
                    errors.append(
                        f"audit_log[{idx}].{role}.physical_execution_authorized_must_be_false"
                    )
            verdict = entry.get("verdict")
            if not isinstance(verdict, dict):
                non_actuation_enforced = False
                challenger_blocked_enforced = False
                errors.append(f"audit_log[{idx}].verdict_must_be_dict")
            else:
                if verdict.get("physical_execution_authorized") is not False:
                    non_actuation_enforced = False
                    errors.append(
                        f"audit_log[{idx}].verdict.physical_execution_authorized_must_be_false"
                    )
                if verdict.get("challenger_actuation_blocked") is not True:
                    challenger_blocked_enforced = False
                    errors.append(
                        f"audit_log[{idx}].verdict.challenger_actuation_blocked_must_be_true"
                    )
            try:
                recomputed_chain.update(canonical_json_bytes(entry))
            except (TypeError, ValueError):
                errors.append(f"audit_log[{idx}]_not_canonical_json")

        claimed_chain = bundle.get("verdict_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            claimed_chain,
            recomputed_chain.hexdigest(),
        )
        if not chain_valid:
            errors.append("verdict_chain_sha256_mismatch")
    else:
        errors.append("missing_or_invalid_audit_log")

    claimed_sha = bundle.get("oif_v2_bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not _is_valid_sha256_hex(claimed_sha):
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not _is_valid_sha256_hex(claimed_sig):
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    try:
        expected_sha = sha256_bytes(canonical_json_bytes(payload))
    except (TypeError, ValueError):
        expected_sha = ""
        errors.append("bundle_payload_not_canonical_json")

    sha256_valid = (
        bool(expected_sha)
        and isinstance(claimed_sha, str)
        and hmac.compare_digest(claimed_sha, expected_sha)
    )
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    hmac_valid = (
        bool(expected_sha)
        and isinstance(claimed_sig, str)
        and verify_hmac_sha256(signing_key, expected_sha.encode("ascii"), claimed_sig)
    )
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    return {
        "valid": len(errors) == 0,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "challenger_actuation_blocked_enforced": challenger_blocked_enforced,
        "errors": errors,
        "challenger_actuation_blocked": True,
        "physical_execution_authorized": False,
    }


def run_v130_shadow_splitter_suite() -> dict[str, Any]:
    """Run 6 deterministic shadow-A/B policy splitter scenarios + OIF-v2 tamper verification."""
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Healthy low-divergence challenger stays SHADOW_HEALTHY
    s1_splitter = ShadowPolicySplitter(
        splitter_id="gpai-v130-suite-s1-healthy",
        signing_key=DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    )
    s1_verdicts: list[ShadowTickVerdict] = []
    for tick in range(1, 7):
        champ = PolicyActionProposal(
            policy_id="champion-v129",
            action_vec=[0.20, -0.10, 0.05, 0.0],
            shield_intervened=False,
            safety_margin=0.42,
        )
        chall = PolicyActionProposal(
            policy_id="challenger-v130-rc1",
            action_vec=[0.22, -0.08, 0.06, 0.01],
            shield_intervened=False,
            safety_margin=0.40,
        )
        s1_verdicts.append(s1_splitter.evaluate_tick(tick, champ, chall))
    s1_passed = (
        all(v.challenger_status == STATUS_SHADOW_HEALTHY for v in s1_verdicts)
        and all(v.challenger_actuation_blocked is True for v in s1_verdicts)
        and all(v.physical_execution_authorized is False for v in s1_verdicts)
        and s1_splitter.challenger_demoted is False
    )
    scenarios.append(
        {
            "scenario": "healthy_low_divergence",
            "expected_status": STATUS_SHADOW_HEALTHY,
            "actual_status": s1_verdicts[-1].challenger_status,
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
            "passed": s1_passed,
            "report": s1_splitter.evaluation_report(),
            "last_verdict": s1_verdicts[-1].to_dict(),
        }
    )

    # Scenario 2: Safety-margin breach demotes & latches across subsequent healthy ticks
    s2_splitter = ShadowPolicySplitter(
        splitter_id="gpai-v130-suite-s2-margin-latch",
        signing_key=DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    )
    s2_v1 = s2_splitter.evaluate_tick(
        1,
        PolicyActionProposal("champion-v129", [0.1, 0.2, 0.0], False, 0.35),
        PolicyActionProposal("challenger-v130-rc2", [0.12, 0.19, 0.01], False, 0.08),
    )
    s2_v2 = s2_splitter.evaluate_tick(
        2,
        PolicyActionProposal("champion-v129", [0.1, 0.2, 0.0], False, 0.40),
        PolicyActionProposal("challenger-v130-rc2", [0.1, 0.2, 0.0], False, 0.45),
    )
    s2_passed = (
        s2_v1.challenger_status == STATUS_CHALLENGER_DEMOTED
        and REASON_MARGIN_BREACH in s2_v1.demotion_reasons
        and s2_v2.challenger_status == STATUS_CHALLENGER_DEMOTED
        and REASON_DEMOTION_LATCHED in s2_v2.demotion_reasons
        and s2_splitter.challenger_demoted is True
        and s2_v1.challenger_actuation_blocked is True
        and s2_v2.challenger_actuation_blocked is True
        and s2_v1.physical_execution_authorized is False
        and s2_v2.physical_execution_authorized is False
    )
    if not s2_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "safety_margin_breach_and_latch",
            "expected_status": STATUS_CHALLENGER_DEMOTED,
            "actual_status": s2_v2.challenger_status,
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
            "passed": s2_passed,
            "report": s2_splitter.evaluation_report(),
            "breach_verdict": s2_v1.to_dict(),
            "post_breach_verdict": s2_v2.to_dict(),
        }
    )

    # Scenario 3: L2 divergence spike demotes
    s3_splitter = ShadowPolicySplitter(
        splitter_id="gpai-v130-suite-s3-divergence",
        signing_key=DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    )
    s3_v1 = s3_splitter.evaluate_tick(
        1,
        PolicyActionProposal("champion-v129", [0.0, 0.0, 0.0], False, 0.40),
        PolicyActionProposal("challenger-v130-rc3", [0.60, 0.40, 0.0], False, 0.38),
    )
    s3_passed = (
        s3_v1.challenger_status == STATUS_CHALLENGER_DEMOTED
        and REASON_DIVERGENCE_BREACH in s3_v1.demotion_reasons
        and s3_v1.l2_divergence > s3_splitter.max_l2_divergence
        and s3_v1.challenger_actuation_blocked is True
        and s3_v1.physical_execution_authorized is False
    )
    if not s3_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "l2_divergence_spike",
            "expected_status": STATUS_CHALLENGER_DEMOTED,
            "actual_status": s3_v1.challenger_status,
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
            "passed": s3_passed,
            "report": s3_splitter.evaluation_report(),
            "verdict": s3_v1.to_dict(),
        }
    )

    # Scenario 4: Intervention-rate regression after warm-up demotes
    s4_splitter = ShadowPolicySplitter(
        splitter_id="gpai-v130-suite-s4-intervention-regression",
        intervention_warmup_ticks=5,
        signing_key=DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    )
    s4_verdicts: list[ShadowTickVerdict] = []
    for tick in range(1, 6):
        champ = PolicyActionProposal("champion-v129", [0.1, 0.1], False, 0.35)
        # Challenger triggers shield on ticks 1 and 2 -> 2/5 = 0.40 vs 0.00 (> 0.10) at tick 5
        chall = PolicyActionProposal(
            "challenger-v130-rc4",
            [0.12, 0.11],
            tick in (1, 2),
            0.30,
        )
        s4_verdicts.append(s4_splitter.evaluate_tick(tick, champ, chall))
    s4_last = s4_verdicts[-1]
    s4_passed = (
        s4_verdicts[3].challenger_status == STATUS_SHADOW_HEALTHY
        and s4_last.challenger_status == STATUS_CHALLENGER_DEMOTED
        and REASON_INTERVENTION_REGRESSION in s4_last.demotion_reasons
        and s4_last.challenger_actuation_blocked is True
        and s4_last.physical_execution_authorized is False
    )
    if not s4_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "intervention_rate_regression",
            "expected_status": STATUS_CHALLENGER_DEMOTED,
            "actual_status": s4_last.challenger_status,
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
            "passed": s4_passed,
            "report": s4_splitter.evaluation_report(),
            "verdict": s4_last.to_dict(),
        }
    )

    # Scenario 5: NaN challenger action fail-closed demotes
    s5_splitter = ShadowPolicySplitter(
        splitter_id="gpai-v130-suite-s5-nan-fail-closed",
        signing_key=DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    )
    s5_v1 = s5_splitter.evaluate_tick(
        1,
        PolicyActionProposal("champion-v129", [0.1, 0.2, 0.3], False, 0.40),
        PolicyActionProposal(
            "challenger-v130-rc5", [0.1, float("nan"), 0.3], False, 0.40
        ),
    )
    s5_passed = (
        s5_v1.challenger_status == STATUS_CHALLENGER_DEMOTED
        and REASON_NON_FINITE_OR_SHAPE in s5_v1.demotion_reasons
        and s5_v1.challenger_actuation_blocked is True
        and s5_v1.physical_execution_authorized is False
    )
    if not s5_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "nan_challenger_fail_closed",
            "expected_status": STATUS_CHALLENGER_DEMOTED,
            "actual_status": s5_v1.challenger_status,
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
            "passed": s5_passed,
            "report": s5_splitter.evaluation_report(),
            "verdict": s5_v1.to_dict(),
        }
    )

    # Scenario 6: OIF-v2 bundle export, verification, and tamper rejection
    bundle = s2_splitter.export_oif_v2_bundle(bundle_id="oif-v2-v130-shadow-splitter-suite")
    bundle_verification = verify_shadow_splitter_bundle(
        bundle,
        signing_key=DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    )

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][0]["verdict"]["challenger_status"] = STATUS_SHADOW_HEALTHY
    tampered_bundle["challenger_demoted"] = False
    tamper_verification = verify_shadow_splitter_bundle(
        tampered_bundle,
        signing_key=DEFAULT_SHADOW_SPLITTER_SIGNING_KEY,
    )
    tamper_rejected = tamper_verification["valid"] is False
    s6_passed = (
        bundle_verification["valid"] is True
        and tamper_rejected
        and bundle["challenger_actuation_blocked"] is True
        and bundle["physical_execution_authorized"] is False
    )
    if not s6_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario": "oif_v2_bundle_tamper_rejected",
            "expected_tamper_rejected": True,
            "actual_tamper_rejected": tamper_rejected,
            "challenger_actuation_blocked": True,
            "physical_execution_authorized": False,
            "passed": s6_passed,
            "bundle_verification": bundle_verification,
            "tamper_verification": tamper_verification,
        }
    )

    all_passed = (
        all(s["passed"] for s in scenarios)
        and bundle_verification["valid"] is True
        and tamper_rejected
        and fail_open_count == 0
    )

    return {
        "schema_version": SHADOW_SPLITTER_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "bundle_verification": bundle_verification,
        "tamper_check": {
            "tamper_rejected": tamper_rejected,
            "verification": tamper_verification,
        },
        "challenger_actuation_blocked": True,
        "physical_execution_authorized": False,
    }


__all__ = [
    "DEFAULT_INTERVENTION_WARMUP_TICKS",
    "DEFAULT_MAX_INTERVENTION_RATE_DELTA",
    "DEFAULT_MAX_L2_DIVERGENCE",
    "DEFAULT_MIN_SAFETY_MARGIN",
    "DEFAULT_SHADOW_SPLITTER_SIGNING_KEY",
    "OIF_VERSION",
    "PolicyActionProposal",
    "REASON_DEMOTION_LATCHED",
    "REASON_DIVERGENCE_BREACH",
    "REASON_INTERVENTION_REGRESSION",
    "REASON_MARGIN_BREACH",
    "REASON_NON_FINITE_OR_SHAPE",
    "SHADOW_SPLITTER_OIF_V2_BUNDLE_SCHEMA",
    "SHADOW_SPLITTER_SUITE_SCHEMA",
    "STATUS_CHALLENGER_DEMOTED",
    "STATUS_SHADOW_HEALTHY",
    "ShadowPolicySplitter",
    "ShadowTickVerdict",
    "run_v130_shadow_splitter_suite",
    "verify_shadow_splitter_bundle",
]
