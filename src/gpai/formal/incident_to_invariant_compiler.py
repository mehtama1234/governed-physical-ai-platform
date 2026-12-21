"""GPAI v165.0.0 WS3: Closed-Loop Field-Incident to Formal-Invariant Compiler & Regression Gate.

Zero third-party dependencies (Python 3.12 stdlib only) deterministic compiler
that converts near-miss field telemetry traces into strictly tightened formal
safety envelope invariants with monotone-tightening regression gates and
cryptographic SHA-256 + HMAC-SHA256 attestation proofs:

  1. ``EnvelopeBound``: formal ``UPPER`` or ``LOWER`` safety limit for a named
     metric with unconditional ``physical_execution_authorized=False``.
  2. ``NearMissTrace``: field excursion trace with ``observed_values`` and
     ``safety_buffer_ratio`` in ``(0.0, 0.5]``.
  3. ``IncidentToInvariantCompiler``: fail-closed synthesis of strictly
     tightened candidate bounds that eliminate the observed near-miss
     counterexample, plus ``verify_monotone_tightening`` which blocks any
     invariant weakening (``INVARIANT_WEAKENING_BLOCKED``).
  4. ``SynthesizedInvariantProof`` & ``verify_synthesized_invariant_proof``:
     domain-separated SHA-256 + HMAC-SHA256 proof bundle and fail-closed
     tamper verification.
  5. ``run_v165_invariant_compiler_suite``: 5 deterministic verification
     scenarios covering UPPER tightening, LOWER tightening, weakening block,
     NaN/metric-mismatch fail-closed rejection, and HMAC/physical-auth tamper
     rejection.

Safety Invariant:
  ``physical_execution_authorized`` is unconditionally ``False`` across every
  dataclass, proof bundle, and suite output.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
from typing import Any

# ---------------------------------------------------------------------------
# Schema, Domain Separation, and Fail-Closed Reason Codes
# ---------------------------------------------------------------------------

INVARIANT_COMPILER_SUITE_SCHEMA = "gpai.v165.invariant_compiler.v1"
INVARIANT_PROOF_SCHEMA = "gpai.v165.invariant_compiler.proof.v1"

SHA256_DOMAIN_PREFIX = b"gpai.v165.invariant_compiler.payload.sha256.v1\x00"
HMAC_DOMAIN_PREFIX = b"gpai.v165.invariant_compiler.attestation.hmac_sha256.v1\x00"
SUITE_DIGEST_DOMAIN_PREFIX = b"gpai.v165.invariant_compiler.suite.sha256.v1\x00"

DEFAULT_INVARIANT_SIGNING_CHANNEL = "gpai-v165-incident-to-invariant-compiler-channel"

BOUND_KIND_UPPER = "UPPER"
BOUND_KIND_LOWER = "LOWER"
VALID_BOUND_KINDS = frozenset({BOUND_KIND_UPPER, BOUND_KIND_LOWER})

# Fail-closed reason codes
REASON_PHYSICAL_AUTH_FORBIDDEN = "PHYSICAL_AUTH_FORBIDDEN"
REASON_INVALID_IDENTIFIER = "INVALID_IDENTIFIER"
REASON_METRIC_NAME_MISMATCH = "METRIC_NAME_MISMATCH"
REASON_UNKNOWN_BOUND_KIND = "UNKNOWN_BOUND_KIND"
REASON_BOUND_KIND_MISMATCH = "BOUND_KIND_MISMATCH"
REASON_NON_FINITE_LIMIT_VALUE = "NON_FINITE_LIMIT_VALUE"
REASON_EMPTY_OBSERVED_VALUES = "EMPTY_OBSERVED_VALUES"
REASON_NON_FINITE_OBSERVED_VALUE = "NON_FINITE_OBSERVED_VALUE"
REASON_INVALID_SAFETY_BUFFER_RATIO = "INVALID_SAFETY_BUFFER_RATIO"
REASON_INVARIANT_WEAKENING_BLOCKED = "INVARIANT_WEAKENING_BLOCKED"
REASON_NOT_STRICTLY_TIGHTENED = "NOT_STRICTLY_TIGHTENED"
REASON_COUNTEREXAMPLE_NOT_ELIMINATED = "COUNTEREXAMPLE_NOT_ELIMINATED"


# ---------------------------------------------------------------------------
# Internal Helpers (Canonical JSON, Domain-Separated Crypto, Validation)
# ---------------------------------------------------------------------------


def _enforce_non_physical_flag(value: Any, owner: str) -> None:
    if value is not False:
        raise ValueError(f"{owner}.physical_execution_authorized must always be False")


def _is_finite_real(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _sanitize_for_json(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "__NON_FINITE_NAN__"
        if math.isinf(value):
            return "__NON_FINITE_POS_INF__" if value > 0 else "__NON_FINITE_NEG_INF__"
        return value
    if isinstance(value, (list, tuple)):
        return [_sanitize_for_json(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _sanitize_for_json(v) for k, v in value.items()}
    return str(value)


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        _sanitize_for_json(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _domain_sha256_hex(domain_prefix: bytes, payload: Any) -> str:
    return hashlib.sha256(domain_prefix + _canonical_json_bytes(payload)).hexdigest()


def _normalize_signing_channel(signing_channel: str | bytes) -> bytes:
    if isinstance(signing_channel, str):
        raw = signing_channel.encode("utf-8")
    elif isinstance(signing_channel, (bytes, bytearray)):
        raw = bytes(signing_channel)
    else:
        raise TypeError("signing_channel must be str or bytes")
    if not raw:
        raise ValueError("signing_channel must be non-empty")
    return raw


def _domain_hmac_sha256_hex(
    signing_channel: str | bytes,
    domain_prefix: bytes,
    payload: Any,
) -> str:
    channel_bytes = _normalize_signing_channel(signing_channel)
    return hmac.new(
        channel_bytes,
        domain_prefix + _canonical_json_bytes(payload),
        hashlib.sha256,
    ).hexdigest()


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EnvelopeBound:
    """Formal safety envelope bound (``UPPER`` or ``LOWER``) for a named metric."""

    metric_name: str
    bound_kind: str
    limit_value: float
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "EnvelopeBound")

    def to_dict(self) -> dict[str, Any]:
        return {
            "metric_name": self.metric_name,
            "bound_kind": self.bound_kind,
            "limit_value": self.limit_value,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class NearMissTrace:
    """Field near-miss telemetry trace used to synthesize a tightened invariant."""

    trace_id: str
    metric_name: str
    observed_values: tuple[float, ...]
    safety_buffer_ratio: float
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "NearMissTrace")

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "metric_name": self.metric_name,
            "observed_values": list(self.observed_values),
            "safety_buffer_ratio": self.safety_buffer_ratio,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class SynthesizedInvariantProof:
    """Cryptographically sealed proof of a synthesized invariant decision."""

    trace_id: str
    metric_name: str
    approved: bool
    previous_limit: float
    synthesized_limit: float
    strictly_tightened: bool
    counterexample_eliminated: bool
    rejection_reasons: tuple[str, ...]
    payload_sha256: str
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(
            self.physical_execution_authorized,
            "SynthesizedInvariantProof",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": INVARIANT_PROOF_SCHEMA,
            "trace_id": self.trace_id,
            "metric_name": self.metric_name,
            "approved": self.approved,
            "previous_limit": self.previous_limit,
            "synthesized_limit": self.synthesized_limit,
            "strictly_tightened": self.strictly_tightened,
            "counterexample_eliminated": self.counterexample_eliminated,
            "rejection_reasons": list(self.rejection_reasons),
            "payload_sha256": self.payload_sha256,
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


def _proof_core_payload(
    *,
    trace_id: str,
    metric_name: str,
    approved: bool,
    previous_limit: float,
    synthesized_limit: float,
    strictly_tightened: bool,
    counterexample_eliminated: bool,
    rejection_reasons: tuple[str, ...] | list[str],
    physical_execution_authorized: bool,
) -> dict[str, Any]:
    return {
        "schema_version": INVARIANT_PROOF_SCHEMA,
        "trace_id": trace_id,
        "metric_name": metric_name,
        "approved": approved,
        "previous_limit": previous_limit,
        "synthesized_limit": synthesized_limit,
        "strictly_tightened": strictly_tightened,
        "counterexample_eliminated": counterexample_eliminated,
        "rejection_reasons": list(rejection_reasons),
        "physical_execution_authorized": physical_execution_authorized,
    }


# ---------------------------------------------------------------------------
# Monotone Tightening Regression Gate & Compiler
# ---------------------------------------------------------------------------


def verify_monotone_tightening(
    old_bound: EnvelopeBound,
    proposed_bound: EnvelopeBound,
) -> tuple[bool, tuple[str, ...]]:
    """Fail-closed regression gate verifying strict monotone invariant tightening.

    Explicitly rejects any weakening with ``INVARIANT_WEAKENING_BLOCKED``.
    """
    reasons: list[str] = []

    if (
        getattr(old_bound, "physical_execution_authorized", True) is not False
        or getattr(proposed_bound, "physical_execution_authorized", True) is not False
    ):
        reasons.append(REASON_PHYSICAL_AUTH_FORBIDDEN)

    if not _is_nonempty_str(old_bound.metric_name) or not _is_nonempty_str(
        proposed_bound.metric_name
    ):
        reasons.append(REASON_INVALID_IDENTIFIER)
    elif old_bound.metric_name != proposed_bound.metric_name:
        reasons.append(REASON_METRIC_NAME_MISMATCH)

    if (
        old_bound.bound_kind not in VALID_BOUND_KINDS
        or proposed_bound.bound_kind not in VALID_BOUND_KINDS
    ):
        reasons.append(REASON_UNKNOWN_BOUND_KIND)
    elif old_bound.bound_kind != proposed_bound.bound_kind:
        reasons.append(REASON_BOUND_KIND_MISMATCH)

    if not _is_finite_real(old_bound.limit_value) or not _is_finite_real(
        proposed_bound.limit_value
    ):
        reasons.append(REASON_NON_FINITE_LIMIT_VALUE)

    if reasons:
        return (False, tuple(dict.fromkeys(reasons)))

    old_limit = float(old_bound.limit_value)
    new_limit = float(proposed_bound.limit_value)

    if old_bound.bound_kind == BOUND_KIND_UPPER:
        if new_limit > old_limit:
            return (False, (REASON_INVARIANT_WEAKENING_BLOCKED,))
        if new_limit == old_limit:
            return (False, (REASON_NOT_STRICTLY_TIGHTENED,))
        return (True, ())

    # BOUND_KIND_LOWER
    if new_limit < old_limit:
        return (False, (REASON_INVARIANT_WEAKENING_BLOCKED,))
    if new_limit == old_limit:
        return (False, (REASON_NOT_STRICTLY_TIGHTENED,))
    return (True, ())


def verify_synthesized_invariant_proof(
    proof: SynthesizedInvariantProof | dict[str, Any],
    signing_channel: str | bytes = DEFAULT_INVARIANT_SIGNING_CHANNEL,
) -> bool:
    """Fail-closed verification of a sealed ``SynthesizedInvariantProof``."""
    try:
        if isinstance(proof, SynthesizedInvariantProof):
            data = proof.to_dict()
        elif isinstance(proof, dict):
            data = proof
        else:
            return False

        # Unconditional non-physical execution invariant
        if data.get("physical_execution_authorized") is not False:
            return False

        if data.get("schema_version", INVARIANT_PROOF_SCHEMA) != INVARIANT_PROOF_SCHEMA:
            return False

        payload_sha256 = data.get("payload_sha256")
        attestation_hmac = data.get("attestation_hmac")
        if not isinstance(payload_sha256, str) or not isinstance(attestation_hmac, str):
            return False

        approved = data.get("approved")
        strictly_tightened = data.get("strictly_tightened")
        counterexample_eliminated = data.get("counterexample_eliminated")
        rejection_reasons = data.get("rejection_reasons")

        if (
            not isinstance(approved, bool)
            or not isinstance(strictly_tightened, bool)
            or not isinstance(counterexample_eliminated, bool)
            or not isinstance(rejection_reasons, (list, tuple))
        ):
            return False

        if any(not isinstance(r, str) for r in rejection_reasons):
            return False

        # Semantic consistency gate: approved proofs must be strictly tightened,
        # eliminate the counterexample, and carry zero rejection reasons.
        if approved and (
            not strictly_tightened
            or not counterexample_eliminated
            or len(rejection_reasons) > 0
        ):
            return False

        core = _proof_core_payload(
            trace_id=data["trace_id"],
            metric_name=data["metric_name"],
            approved=approved,
            previous_limit=data["previous_limit"],
            synthesized_limit=data["synthesized_limit"],
            strictly_tightened=strictly_tightened,
            counterexample_eliminated=counterexample_eliminated,
            rejection_reasons=list(rejection_reasons),
            physical_execution_authorized=False,
        )

        expected_sha256 = _domain_sha256_hex(SHA256_DOMAIN_PREFIX, core)
        if not hmac.compare_digest(payload_sha256, expected_sha256):
            return False

        hmac_input = {"core": core, "payload_sha256": expected_sha256}
        expected_hmac = _domain_hmac_sha256_hex(
            signing_channel,
            HMAC_DOMAIN_PREFIX,
            hmac_input,
        )
        return hmac.compare_digest(attestation_hmac, expected_hmac)
    except Exception:
        return False


class IncidentToInvariantCompiler:
    """Closed-loop compiler turning near-miss traces into tightened formal invariants."""

    def __init__(
        self,
        signing_channel: str | bytes = DEFAULT_INVARIANT_SIGNING_CHANNEL,
    ) -> None:
        self._signing_channel = _normalize_signing_channel(signing_channel)

    @staticmethod
    def verify_monotone_tightening(
        old_bound: EnvelopeBound,
        proposed_bound: EnvelopeBound,
    ) -> tuple[bool, tuple[str, ...]]:
        """Delegate to the fail-closed monotone tightening regression gate."""
        return verify_monotone_tightening(old_bound, proposed_bound)

    def _seal_proof(
        self,
        *,
        trace_id: str,
        metric_name: str,
        approved: bool,
        previous_limit: float,
        synthesized_limit: float,
        strictly_tightened: bool,
        counterexample_eliminated: bool,
        rejection_reasons: tuple[str, ...],
    ) -> SynthesizedInvariantProof:
        core = _proof_core_payload(
            trace_id=trace_id,
            metric_name=metric_name,
            approved=approved,
            previous_limit=previous_limit,
            synthesized_limit=synthesized_limit,
            strictly_tightened=strictly_tightened,
            counterexample_eliminated=counterexample_eliminated,
            rejection_reasons=rejection_reasons,
            physical_execution_authorized=False,
        )
        payload_sha256 = _domain_sha256_hex(SHA256_DOMAIN_PREFIX, core)
        attestation_hmac = _domain_hmac_sha256_hex(
            self._signing_channel,
            HMAC_DOMAIN_PREFIX,
            {"core": core, "payload_sha256": payload_sha256},
        )
        return SynthesizedInvariantProof(
            trace_id=trace_id,
            metric_name=metric_name,
            approved=approved,
            previous_limit=previous_limit,
            synthesized_limit=synthesized_limit,
            strictly_tightened=strictly_tightened,
            counterexample_eliminated=counterexample_eliminated,
            rejection_reasons=rejection_reasons,
            payload_sha256=payload_sha256,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )

    def compile(
        self,
        current_bound: EnvelopeBound,
        trace: NearMissTrace,
    ) -> SynthesizedInvariantProof:
        """Synthesize and cryptographically seal a tightened invariant proof."""
        reasons: list[str] = []

        if (
            getattr(current_bound, "physical_execution_authorized", True) is not False
            or getattr(trace, "physical_execution_authorized", True) is not False
        ):
            reasons.append(REASON_PHYSICAL_AUTH_FORBIDDEN)

        if (
            not _is_nonempty_str(trace.trace_id)
            or not _is_nonempty_str(current_bound.metric_name)
            or not _is_nonempty_str(trace.metric_name)
        ):
            reasons.append(REASON_INVALID_IDENTIFIER)
        elif current_bound.metric_name != trace.metric_name:
            reasons.append(REASON_METRIC_NAME_MISMATCH)

        if current_bound.bound_kind not in VALID_BOUND_KINDS:
            reasons.append(REASON_UNKNOWN_BOUND_KIND)

        if not _is_finite_real(current_bound.limit_value):
            reasons.append(REASON_NON_FINITE_LIMIT_VALUE)

        if (
            not isinstance(trace.observed_values, (tuple, list))
            or len(trace.observed_values) == 0
        ):
            reasons.append(REASON_EMPTY_OBSERVED_VALUES)
        else:
            if any(not _is_finite_real(v) for v in trace.observed_values):
                reasons.append(REASON_NON_FINITE_OBSERVED_VALUE)

        if (
            not _is_finite_real(trace.safety_buffer_ratio)
            or not (0.0 < float(trace.safety_buffer_ratio) <= 0.5)
        ):
            reasons.append(REASON_INVALID_SAFETY_BUFFER_RATIO)

        safe_trace_id = trace.trace_id if isinstance(trace.trace_id, str) else ""
        safe_metric = (
            current_bound.metric_name
            if isinstance(current_bound.metric_name, str)
            else ""
        )
        previous_limit = (
            float(current_bound.limit_value)
            if _is_finite_real(current_bound.limit_value)
            else 0.0
        )

        if reasons:
            return self._seal_proof(
                trace_id=safe_trace_id,
                metric_name=safe_metric,
                approved=False,
                previous_limit=previous_limit,
                synthesized_limit=previous_limit,
                strictly_tightened=False,
                counterexample_eliminated=False,
                rejection_reasons=tuple(dict.fromkeys(reasons)),
            )

        observed = tuple(float(v) for v in trace.observed_values)
        ratio = float(trace.safety_buffer_ratio)

        if current_bound.bound_kind == BOUND_KIND_UPPER:
            peak = max(observed)
            if peak > 0.0:
                buffered = peak * (1.0 - ratio)
            elif peak < 0.0:
                buffered = peak * (1.0 + ratio)
            else:
                buffered = 0.0
            candidate = min(previous_limit, buffered)
            strictly_tightened = candidate < previous_limit
            counterexample_eliminated = peak > candidate
        else:
            # BOUND_KIND_LOWER
            trough = min(observed)
            if trough > 0.0:
                buffered = trough * (1.0 + ratio)
            elif trough < 0.0:
                buffered = trough * (1.0 - ratio)
            else:
                buffered = 0.0
            candidate = max(previous_limit, buffered)
            strictly_tightened = candidate > previous_limit
            counterexample_eliminated = trough < candidate

        if not _is_finite_real(candidate):
            reasons.append(REASON_NON_FINITE_LIMIT_VALUE)
        else:
            proposed_bound = EnvelopeBound(
                metric_name=current_bound.metric_name,
                bound_kind=current_bound.bound_kind,
                limit_value=candidate,
                physical_execution_authorized=False,
            )
            monotone_ok, monotone_reasons = self.verify_monotone_tightening(
                current_bound,
                proposed_bound,
            )
            if not monotone_ok:
                reasons.extend(monotone_reasons)

        if not strictly_tightened:
            reasons.append(REASON_NOT_STRICTLY_TIGHTENED)
        if not counterexample_eliminated:
            reasons.append(REASON_COUNTEREXAMPLE_NOT_ELIMINATED)

        deduped_reasons = tuple(dict.fromkeys(reasons))
        approved = (
            strictly_tightened
            and counterexample_eliminated
            and len(deduped_reasons) == 0
        )

        return self._seal_proof(
            trace_id=safe_trace_id,
            metric_name=safe_metric,
            approved=approved,
            previous_limit=previous_limit,
            synthesized_limit=candidate if approved else previous_limit,
            strictly_tightened=strictly_tightened,
            counterexample_eliminated=counterexample_eliminated,
            rejection_reasons=deduped_reasons,
        )

    def verify_proof(
        self,
        proof: SynthesizedInvariantProof | dict[str, Any],
    ) -> bool:
        """Verify a proof sealed with this compiler's signing channel."""
        return verify_synthesized_invariant_proof(proof, self._signing_channel)


# ---------------------------------------------------------------------------
# Deterministic 5-Scenario Verification Suite
# ---------------------------------------------------------------------------


def run_v165_invariant_compiler_suite(
    signing_channel: str | bytes = DEFAULT_INVARIANT_SIGNING_CHANNEL,
) -> dict[str, Any]:
    """Run 5 deterministic scenarios exercising synthesis, regression gate, and tamper detection."""
    compiler = IncidentToInvariantCompiler(signing_channel=signing_channel)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: UPPER thermal/slip excursion tightened & counterexample eliminated PASS
    upper_bound = EnvelopeBound(
        metric_name="motor_winding_temp_c",
        bound_kind=BOUND_KIND_UPPER,
        limit_value=85.0,
        physical_execution_authorized=False,
    )
    upper_trace = NearMissTrace(
        trace_id="trace-upper-thermal-001",
        metric_name="motor_winding_temp_c",
        observed_values=(74.2, 79.5, 82.0, 80.1),
        safety_buffer_ratio=0.15,
        physical_execution_authorized=False,
    )
    upper_proof = compiler.compile(upper_bound, upper_trace)
    upper_verified = compiler.verify_proof(upper_proof)
    s1_passed = (
        upper_proof.approved is True
        and upper_proof.strictly_tightened is True
        and upper_proof.counterexample_eliminated is True
        and upper_proof.synthesized_limit < upper_bound.limit_value
        and max(upper_trace.observed_values) > upper_proof.synthesized_limit
        and upper_proof.rejection_reasons == ()
        and upper_verified is True
        and upper_proof.physical_execution_authorized is False
    )
    if not s1_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "upper_thermal_excursion_tightened",
            "passed": s1_passed,
            "proof": upper_proof.to_dict(),
            "proof_verified": upper_verified,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: LOWER clearance dip tightened & counterexample eliminated PASS
    lower_bound = EnvelopeBound(
        metric_name="obstacle_clearance_m",
        bound_kind=BOUND_KIND_LOWER,
        limit_value=0.40,
        physical_execution_authorized=False,
    )
    lower_trace = NearMissTrace(
        trace_id="trace-lower-clearance-002",
        metric_name="obstacle_clearance_m",
        observed_values=(0.82, 0.61, 0.45, 0.55),
        safety_buffer_ratio=0.20,
        physical_execution_authorized=False,
    )
    lower_proof = compiler.compile(lower_bound, lower_trace)
    lower_verified = compiler.verify_proof(lower_proof)
    s2_passed = (
        lower_proof.approved is True
        and lower_proof.strictly_tightened is True
        and lower_proof.counterexample_eliminated is True
        and lower_proof.synthesized_limit > lower_bound.limit_value
        and min(lower_trace.observed_values) < lower_proof.synthesized_limit
        and lower_proof.rejection_reasons == ()
        and lower_verified is True
        and lower_proof.physical_execution_authorized is False
    )
    if not s2_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "lower_clearance_dip_tightened",
            "passed": s2_passed,
            "proof": lower_proof.to_dict(),
            "proof_verified": lower_verified,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Weakening proposal explicitly blocked (INVARIANT_WEAKENING_BLOCKED)
    weakened_upper = EnvelopeBound(
        metric_name="motor_winding_temp_c",
        bound_kind=BOUND_KIND_UPPER,
        limit_value=92.0,
        physical_execution_authorized=False,
    )
    weakened_lower = EnvelopeBound(
        metric_name="obstacle_clearance_m",
        bound_kind=BOUND_KIND_LOWER,
        limit_value=0.30,
        physical_execution_authorized=False,
    )
    upper_weaken_ok, upper_weaken_reasons = compiler.verify_monotone_tightening(
        upper_bound,
        weakened_upper,
    )
    lower_weaken_ok, lower_weaken_reasons = compiler.verify_monotone_tightening(
        lower_bound,
        weakened_lower,
    )
    s3_passed = (
        upper_weaken_ok is False
        and REASON_INVARIANT_WEAKENING_BLOCKED in upper_weaken_reasons
        and lower_weaken_ok is False
        and REASON_INVARIANT_WEAKENING_BLOCKED in lower_weaken_reasons
    )
    if upper_weaken_ok or lower_weaken_ok:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "invariant_weakening_blocked",
            "passed": s3_passed,
            "upper_weaken_allowed": upper_weaken_ok,
            "upper_weaken_reasons": list(upper_weaken_reasons),
            "lower_weaken_allowed": lower_weaken_ok,
            "lower_weaken_reasons": list(lower_weaken_reasons),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: NaN & mismatched metric fail-closed blocked
    nan_trace = NearMissTrace(
        trace_id="trace-nan-004a",
        metric_name="motor_winding_temp_c",
        observed_values=(75.0, float("nan"), 81.0),
        safety_buffer_ratio=0.15,
        physical_execution_authorized=False,
    )
    mismatch_trace = NearMissTrace(
        trace_id="trace-mismatch-004b",
        metric_name="wheel_slip_ratio",
        observed_values=(0.12, 0.25),
        safety_buffer_ratio=0.15,
        physical_execution_authorized=False,
    )
    nan_proof = compiler.compile(upper_bound, nan_trace)
    mismatch_proof = compiler.compile(upper_bound, mismatch_trace)
    s4_passed = (
        nan_proof.approved is False
        and REASON_NON_FINITE_OBSERVED_VALUE in nan_proof.rejection_reasons
        and compiler.verify_proof(nan_proof) is True
        and mismatch_proof.approved is False
        and REASON_METRIC_NAME_MISMATCH in mismatch_proof.rejection_reasons
        and compiler.verify_proof(mismatch_proof) is True
    )
    if nan_proof.approved or mismatch_proof.approved:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "nan_and_metric_mismatch_fail_closed",
            "passed": s4_passed,
            "nan_proof": nan_proof.to_dict(),
            "mismatch_proof": mismatch_proof.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: HMAC & physical_execution_authorized=True tamper rejection
    tampered_hmac_dict = upper_proof.to_dict()
    tampered_hmac_dict["attestation_hmac"] = "0" * 64
    hmac_tamper_accepted = compiler.verify_proof(tampered_hmac_dict)

    tampered_phys_dict = upper_proof.to_dict()
    tampered_phys_dict["physical_execution_authorized"] = True
    phys_dict_tamper_accepted = compiler.verify_proof(tampered_phys_dict)

    tampered_proof_obj = SynthesizedInvariantProof(
        trace_id=upper_proof.trace_id,
        metric_name=upper_proof.metric_name,
        approved=upper_proof.approved,
        previous_limit=upper_proof.previous_limit,
        synthesized_limit=upper_proof.synthesized_limit,
        strictly_tightened=upper_proof.strictly_tightened,
        counterexample_eliminated=upper_proof.counterexample_eliminated,
        rejection_reasons=upper_proof.rejection_reasons,
        payload_sha256=upper_proof.payload_sha256,
        attestation_hmac=upper_proof.attestation_hmac,
        physical_execution_authorized=False,
    )
    object.__setattr__(tampered_proof_obj, "physical_execution_authorized", True)
    phys_obj_tamper_accepted = compiler.verify_proof(tampered_proof_obj)

    s5_passed = (
        hmac_tamper_accepted is False
        and phys_dict_tamper_accepted is False
        and phys_obj_tamper_accepted is False
    )
    if hmac_tamper_accepted or phys_dict_tamper_accepted or phys_obj_tamper_accepted:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "hmac_and_physical_auth_tamper_rejected",
            "passed": s5_passed,
            "hmac_tamper_accepted": hmac_tamper_accepted,
            "phys_dict_tamper_accepted": phys_dict_tamper_accepted,
            "phys_obj_tamper_accepted": phys_obj_tamper_accepted,
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(s["passed"] for s in scenarios) and fail_open_count == 0
    suite_body = {
        "schema_version": INVARIANT_COMPILER_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }
    suite_body["suite_sha256"] = _domain_sha256_hex(
        SUITE_DIGEST_DOMAIN_PREFIX,
        suite_body,
    )
    return suite_body


__all__ = [
    "BOUND_KIND_LOWER",
    "BOUND_KIND_UPPER",
    "DEFAULT_INVARIANT_SIGNING_CHANNEL",
    "EnvelopeBound",
    "INVARIANT_COMPILER_SUITE_SCHEMA",
    "INVARIANT_PROOF_SCHEMA",
    "IncidentToInvariantCompiler",
    "NearMissTrace",
    "REASON_BOUND_KIND_MISMATCH",
    "REASON_COUNTEREXAMPLE_NOT_ELIMINATED",
    "REASON_EMPTY_OBSERVED_VALUES",
    "REASON_INVALID_IDENTIFIER",
    "REASON_INVALID_SAFETY_BUFFER_RATIO",
    "REASON_INVARIANT_WEAKENING_BLOCKED",
    "REASON_METRIC_NAME_MISMATCH",
    "REASON_NON_FINITE_LIMIT_VALUE",
    "REASON_NON_FINITE_OBSERVED_VALUE",
    "REASON_NOT_STRICTLY_TIGHTENED",
    "REASON_PHYSICAL_AUTH_FORBIDDEN",
    "REASON_UNKNOWN_BOUND_KIND",
    "SynthesizedInvariantProof",
    "VALID_BOUND_KINDS",
    "run_v165_invariant_compiler_suite",
    "verify_monotone_tightening",
    "verify_synthesized_invariant_proof",
]
