"""GPAI v150.0.0 WS3: Formal Compositional Assume-Guarantee (A/G) Contract Verifier.

Zero third-party dependencies (Python 3.12 stdlib only) deterministic compositional
Assume-Guarantee (A/G) contract verifier for multi-stage cyber-physical pipelines:
  1. ``BoundConstraint`` interval contracts ``[min_val, max_val]`` with strict
     entailment semantics: ``[min_val, max_val]`` entails ``[req_min, req_max]``
     iff all bounds are finite, ``min_val <= max_val``, ``req_min <= req_max``,
     ``min_val >= req_min``, and ``max_val <= req_max``.
  2. ``ModuleContract`` nodes declaring upstream dependencies, assumptions, and
     guarantees.
  3. Kahn's topological sort for DAG acyclicity (``CYCLIC_CONTRACT_DEPENDENCY``),
     upstream reference validation (``UNKNOWN_UPSTREAM_MODULE``), finite/ordered
     bound checks (``INVALID_BOUND_CONSTRAINT``), and unconditional non-physical
     enforcement (``PHYSICAL_AUTH_FORBIDDEN``).
  4. Compositional entailment checking against ``environment_guarantees`` (for
     root modules) or the intersection of upstream guarantees (for downstream
     modules), recording exact ``AGContractGap`` counterexamples for
     ``UNGROUNDED_ASSUMPTION`` and ``ASSUMPTION_NOT_ENTAILED``.
  5. Domain-separated canonical SHA-256 + HMAC-SHA256 sealed ``AGProofBundle``
     and fail-closed ``verify_ag_proof_bundle``.

Safety Invariant:
  ``physical_execution_authorized`` is unconditionally ``False`` across every
  dataclass, verdict, proof bundle, and verification suite output.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import heapq
import hmac
import json
import math
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Schema, Domain Separation, and Fail-Closed Reason Codes
# ---------------------------------------------------------------------------

AG_SUITE_SCHEMA = "gpai.v150.assume_guarantee.v1"
AG_VERDICT_SCHEMA = "gpai.v150.assume_guarantee.verdict.v1"
AG_PROOF_BUNDLE_SCHEMA = "gpai.v150.assume_guarantee.proof_bundle.v1"

SHA256_DOMAIN_PREFIX = b"gpai.v150.assume_guarantee.payload.sha256.v1\x00"
HMAC_DOMAIN_PREFIX = b"gpai.v150.assume_guarantee.attestation.hmac_sha256.v1\x00"
SUITE_DIGEST_DOMAIN_PREFIX = b"gpai.v150.assume_guarantee.suite.sha256.v1\x00"

DEFAULT_AG_SIGNING_CHANNEL = "gpai-v150-assume-guarantee-verifier-attestation-channel"

# Explicit fail-closed reason codes
REASON_EMPTY_CONTRACTS = "EMPTY_CONTRACTS"
REASON_DUPLICATE_MODULE_ID = "DUPLICATE_MODULE_ID"
REASON_INVALID_MODULE_CONTRACT = "INVALID_MODULE_CONTRACT"
REASON_PHYSICAL_AUTH_FORBIDDEN = "PHYSICAL_AUTH_FORBIDDEN"
REASON_UNKNOWN_UPSTREAM_MODULE = "UNKNOWN_UPSTREAM_MODULE"
REASON_CYCLIC_CONTRACT_DEPENDENCY = "CYCLIC_CONTRACT_DEPENDENCY"
REASON_INVALID_BOUND_CONSTRAINT = "INVALID_BOUND_CONSTRAINT"
REASON_UNGROUNDED_ASSUMPTION = "UNGROUNDED_ASSUMPTION"
REASON_ASSUMPTION_NOT_ENTAILED = "ASSUMPTION_NOT_ENTAILED"


# ---------------------------------------------------------------------------
# Internal Helpers (Canonical JSON, Domain-Separated Crypto, Invariant Checks)
# ---------------------------------------------------------------------------


def _enforce_non_physical_flag(value: bool, owner: str) -> None:
    if value is not False:
        raise ValueError(f"{owner}.physical_execution_authorized must always be False")


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _domain_sha256_hex(domain_prefix: bytes, payload: Any) -> str:
    return hashlib.sha256(domain_prefix + _canonical_json_bytes(payload)).hexdigest()


def _normalize_signing_channel(signing_key: str | bytes) -> bytes:
    if isinstance(signing_key, str):
        raw = signing_key.encode("utf-8")
    elif isinstance(signing_key, (bytes, bytearray)):
        raw = bytes(signing_key)
    else:
        raise TypeError("signing_key must be str or bytes")
    if not raw:
        raise ValueError("signing_key must be non-empty")
    return raw


def _domain_hmac_sha256_hex(
    signing_key: str | bytes,
    domain_prefix: bytes,
    payload: Any,
) -> str:
    key_bytes = _normalize_signing_channel(signing_key)
    return hmac.new(
        key_bytes,
        domain_prefix + _canonical_json_bytes(payload),
        hashlib.sha256,
    ).hexdigest()


def _sanitize_number_for_json(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "__NON_FINITE_NAN__"
        if math.isinf(value):
            return "__NON_FINITE_POS_INF__" if value > 0 else "__NON_FINITE_NEG_INF__"
        return value
    return str(value)


def _is_real_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def _sanitize_interval_for_json(
    interval: tuple[float, float] | None,
) -> list[Any] | None:
    if interval is None:
        return None
    return [
        _sanitize_number_for_json(interval[0]),
        _sanitize_number_for_json(interval[1]),
    ]


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BoundConstraint:
    """Closed interval contract ``[min_val, max_val]`` for a named signal/variable."""

    variable: str
    min_val: float
    max_val: float
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "BoundConstraint")

    def is_valid(self) -> bool:
        """Return True iff variable is non-empty and bounds are finite and ordered."""
        if not isinstance(self.variable, str) or not self.variable.strip():
            return False
        if not (_is_real_number(self.min_val) and _is_real_number(self.max_val)):
            return False
        lo = float(self.min_val)
        hi = float(self.max_val)
        if not (math.isfinite(lo) and math.isfinite(hi)):
            return False
        return lo <= hi

    def entails(self, required: BoundConstraint) -> bool:
        """Return True iff this interval strictly entails ``required``."""
        if not isinstance(required, BoundConstraint):
            return False
        if not (self.is_valid() and required.is_valid()):
            return False
        if self.variable != required.variable:
            return False
        return float(self.min_val) >= float(required.min_val) and float(
            self.max_val
        ) <= float(required.max_val)

    def to_dict(self) -> dict[str, Any]:
        return {
            "variable": str(self.variable),
            "min_val": _sanitize_number_for_json(self.min_val),
            "max_val": _sanitize_number_for_json(self.max_val),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class ModuleContract:
    """Compositional Assume-Guarantee contract for a single pipeline module."""

    module_id: str
    upstream_ids: tuple[str, ...]
    assumptions: tuple[BoundConstraint, ...]
    guarantees: tuple[BoundConstraint, ...]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "ModuleContract")

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_id": str(self.module_id),
            "upstream_ids": [str(u) for u in self.upstream_ids],
            "assumptions": [
                c.to_dict() if isinstance(c, BoundConstraint) else {"raw": str(c)}
                for c in self.assumptions
            ],
            "guarantees": [
                c.to_dict() if isinstance(c, BoundConstraint) else {"raw": str(c)}
                for c in self.guarantees
            ],
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class AGContractGap:
    """Counterexample recording an ungrounded, unentailed, or invalid contract obligation."""

    consumer_id: str
    variable: str
    reason: str
    required_interval: tuple[float, float] | None
    provided_interval: tuple[float, float] | None
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "AGContractGap")

    def to_dict(self) -> dict[str, Any]:
        return {
            "consumer_id": str(self.consumer_id),
            "variable": str(self.variable),
            "reason": str(self.reason),
            "required_interval": _sanitize_interval_for_json(self.required_interval),
            "provided_interval": _sanitize_interval_for_json(self.provided_interval),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class AGVerdict:
    """Fail-closed compositional Assume-Guarantee verification verdict."""

    schema_version: str
    analysis_id: str
    composition_verified: bool
    topological_order: tuple[str, ...]
    module_count: int
    checked_assumptions: int
    entailed_assumptions: int
    gaps: tuple[AGContractGap, ...]
    blocking_reasons: tuple[str, ...]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "AGVerdict")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "analysis_id": self.analysis_id,
            "composition_verified": self.composition_verified,
            "topological_order": list(self.topological_order),
            "module_count": self.module_count,
            "checked_assumptions": self.checked_assumptions,
            "entailed_assumptions": self.entailed_assumptions,
            "gaps": [g.to_dict() for g in self.gaps],
            "blocking_reasons": list(self.blocking_reasons),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class AGProofBundle:
    """Domain-separated SHA-256 + HMAC-SHA256 sealed A/G verification proof bundle."""

    schema_version: str
    analysis_id: str
    verdict: AGVerdict
    contracts: list[dict[str, Any]]
    environment_guarantees: list[dict[str, Any]]
    payload_sha256: str
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "AGProofBundle")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "analysis_id": self.analysis_id,
            "verdict": self.verdict.to_dict(),
            "contracts": [dict(c) for c in self.contracts],
            "environment_guarantees": [dict(g) for g in self.environment_guarantees],
            "payload_sha256": self.payload_sha256,
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Proof Payload & Verification
# ---------------------------------------------------------------------------


def _build_proof_payload(
    *,
    schema_version: str,
    analysis_id: str,
    verdict_dict: dict[str, Any],
    contracts: list[dict[str, Any]],
    environment_guarantees: list[dict[str, Any]],
    physical_execution_authorized: bool,
) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "analysis_id": analysis_id,
        "verdict": verdict_dict,
        "contracts": contracts,
        "environment_guarantees": environment_guarantees,
        "physical_execution_authorized": physical_execution_authorized,
    }


def _has_forbidden_physical_flag_in_constraints(entries: Any) -> bool:
    if not isinstance(entries, list):
        return True
    for entry in entries:
        if not isinstance(entry, dict):
            return True
        if entry.get("physical_execution_authorized") is not False:
            return True
    return False


def verify_ag_proof_bundle(
    bundle: AGProofBundle | dict[str, Any],
    *,
    signing_key: str | bytes = DEFAULT_AG_SIGNING_CHANNEL,
) -> bool:
    """Verify an ``AGProofBundle`` fail-closed.

    Returns ``False`` on any structural defect, ``physical_execution_authorized != False``
    anywhere in the bundle, SHA-256 digest mismatch, HMAC-SHA256 mismatch, or invalid key.
    """
    try:
        if isinstance(bundle, AGProofBundle):
            data = bundle.to_dict()
        elif isinstance(bundle, dict):
            data = bundle
        else:
            return False

        if data.get("schema_version") != AG_PROOF_BUNDLE_SCHEMA:
            return False
        if data.get("physical_execution_authorized") is not False:
            return False

        verdict_dict = data.get("verdict")
        if not isinstance(verdict_dict, dict):
            return False
        if verdict_dict.get("schema_version") != AG_VERDICT_SCHEMA:
            return False
        if verdict_dict.get("physical_execution_authorized") is not False:
            return False

        gaps = verdict_dict.get("gaps")
        if not isinstance(gaps, list):
            return False
        for gap in gaps:
            if not isinstance(gap, dict):
                return False
            if gap.get("physical_execution_authorized") is not False:
                return False

        contracts = data.get("contracts")
        if not isinstance(contracts, list):
            return False
        for contract in contracts:
            if not isinstance(contract, dict):
                return False
            if contract.get("physical_execution_authorized") is not False:
                return False
            if _has_forbidden_physical_flag_in_constraints(contract.get("assumptions")):
                return False
            if _has_forbidden_physical_flag_in_constraints(contract.get("guarantees")):
                return False

        env_guarantees = data.get("environment_guarantees")
        if _has_forbidden_physical_flag_in_constraints(env_guarantees):
            return False

        analysis_id = data.get("analysis_id")
        if not isinstance(analysis_id, str) or not analysis_id:
            return False

        payload_sha256 = data.get("payload_sha256")
        attestation_hmac = data.get("attestation_hmac")
        if not isinstance(payload_sha256, str) or not isinstance(attestation_hmac, str):
            return False

        payload = _build_proof_payload(
            schema_version=AG_PROOF_BUNDLE_SCHEMA,
            analysis_id=analysis_id,
            verdict_dict=verdict_dict,
            contracts=contracts,
            environment_guarantees=env_guarantees,
            physical_execution_authorized=False,
        )
        expected_sha256 = _domain_sha256_hex(SHA256_DOMAIN_PREFIX, payload)
        if not hmac.compare_digest(payload_sha256, expected_sha256):
            return False

        expected_hmac = _domain_hmac_sha256_hex(
            signing_key,
            HMAC_DOMAIN_PREFIX,
            {
                "payload_sha256": expected_sha256,
                "payload": payload,
            },
        )
        return hmac.compare_digest(attestation_hmac, expected_hmac)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Compositional Assume-Guarantee Verifier
# ---------------------------------------------------------------------------


def _intersect_intervals(
    intervals: Sequence[tuple[float, float]],
) -> tuple[float, float] | None:
    """Return the intersection ``(max_lo, min_hi)`` or ``None`` if empty."""
    if not intervals:
        return None
    lo = max(item[0] for item in intervals)
    hi = min(item[1] for item in intervals)
    if lo > hi:
        return None
    return (lo, hi)


def _serialize_constraint_safe(constraint: Any) -> dict[str, Any]:
    if isinstance(constraint, BoundConstraint):
        return constraint.to_dict()
    return {
        "variable": str(getattr(constraint, "variable", "")),
        "min_val": _sanitize_number_for_json(getattr(constraint, "min_val", None)),
        "max_val": _sanitize_number_for_json(getattr(constraint, "max_val", None)),
        "physical_execution_authorized": False,
    }


def _serialize_contract_safe(contract: Any) -> dict[str, Any]:
    if isinstance(contract, ModuleContract):
        return contract.to_dict()
    assumptions = getattr(contract, "assumptions", ())
    guarantees = getattr(contract, "guarantees", ())
    upstream_ids = getattr(contract, "upstream_ids", ())
    return {
        "module_id": str(getattr(contract, "module_id", "")),
        "upstream_ids": [str(u) for u in upstream_ids] if isinstance(upstream_ids, (tuple, list)) else [],
        "assumptions": [_serialize_constraint_safe(c) for c in assumptions]
        if isinstance(assumptions, (tuple, list))
        else [],
        "guarantees": [_serialize_constraint_safe(c) for c in guarantees]
        if isinstance(guarantees, (tuple, list))
        else [],
        "physical_execution_authorized": False,
    }


class AssumeGuaranteeVerifier:
    """Deterministic compositional Assume-Guarantee (A/G) contract verifier."""

    def __init__(
        self,
        *,
        signing_key: str | bytes = DEFAULT_AG_SIGNING_CHANNEL,
    ) -> None:
        _normalize_signing_channel(signing_key)
        self._signing_key = signing_key

    def verify(
        self,
        analysis_id: str,
        contracts: Sequence[ModuleContract],
        environment_guarantees: Sequence[BoundConstraint] = (),
    ) -> AGVerdict:
        """Verify compositional Assume-Guarantee contracts fail-closed."""
        blocking_reasons: list[str] = []
        gaps: list[AGContractGap] = []

        def add_reason(code: str) -> None:
            if code not in blocking_reasons:
                blocking_reasons.append(code)

        # 1. Validate environment guarantees
        env_intervals_by_var: dict[str, list[tuple[float, float]]] = {}
        for constraint in environment_guarantees:
            if getattr(constraint, "physical_execution_authorized", False) is not False:
                add_reason(REASON_PHYSICAL_AUTH_FORBIDDEN)
            if not isinstance(constraint, BoundConstraint) or not constraint.is_valid():
                add_reason(REASON_INVALID_BOUND_CONSTRAINT)
                gaps.append(
                    AGContractGap(
                        consumer_id="__environment__",
                        variable=str(getattr(constraint, "variable", "")),
                        reason=REASON_INVALID_BOUND_CONSTRAINT,
                        required_interval=None,
                        provided_interval=None,
                    )
                )
                continue
            env_intervals_by_var.setdefault(constraint.variable, []).append(
                (float(constraint.min_val), float(constraint.max_val))
            )

        # 2. Validate contract list & individual module contracts
        if not contracts:
            add_reason(REASON_EMPTY_CONTRACTS)
            return AGVerdict(
                schema_version=AG_VERDICT_SCHEMA,
                analysis_id=str(analysis_id),
                composition_verified=False,
                topological_order=(),
                module_count=0,
                checked_assumptions=0,
                entailed_assumptions=0,
                gaps=tuple(gaps),
                blocking_reasons=tuple(blocking_reasons),
                physical_execution_authorized=False,
            )

        contract_by_id: dict[str, ModuleContract] = {}
        guarantees_by_module: dict[str, dict[str, list[tuple[float, float]]]] = {}

        for contract in contracts:
            if getattr(contract, "physical_execution_authorized", False) is not False:
                add_reason(REASON_PHYSICAL_AUTH_FORBIDDEN)
                gaps.append(
                    AGContractGap(
                        consumer_id=str(getattr(contract, "module_id", "__unknown__")),
                        variable="__physical_execution_authorized__",
                        reason=REASON_PHYSICAL_AUTH_FORBIDDEN,
                        required_interval=None,
                        provided_interval=None,
                    )
                )

            if not isinstance(contract, ModuleContract):
                add_reason(REASON_INVALID_MODULE_CONTRACT)
                continue

            if not isinstance(contract.module_id, str) or not contract.module_id.strip():
                add_reason(REASON_INVALID_MODULE_CONTRACT)
                continue

            if contract.module_id in contract_by_id:
                add_reason(REASON_DUPLICATE_MODULE_ID)
                continue

            contract_by_id[contract.module_id] = contract
            mod_guarantees: dict[str, list[tuple[float, float]]] = {}

            for assumption in contract.assumptions:
                if getattr(assumption, "physical_execution_authorized", False) is not False:
                    add_reason(REASON_PHYSICAL_AUTH_FORBIDDEN)
                if not isinstance(assumption, BoundConstraint) or not assumption.is_valid():
                    add_reason(REASON_INVALID_BOUND_CONSTRAINT)
                    gaps.append(
                        AGContractGap(
                            consumer_id=contract.module_id,
                            variable=str(getattr(assumption, "variable", "")),
                            reason=REASON_INVALID_BOUND_CONSTRAINT,
                            required_interval=None,
                            provided_interval=None,
                        )
                    )

            for guarantee in contract.guarantees:
                if getattr(guarantee, "physical_execution_authorized", False) is not False:
                    add_reason(REASON_PHYSICAL_AUTH_FORBIDDEN)
                if not isinstance(guarantee, BoundConstraint) or not guarantee.is_valid():
                    add_reason(REASON_INVALID_BOUND_CONSTRAINT)
                    gaps.append(
                        AGContractGap(
                            consumer_id=contract.module_id,
                            variable=str(getattr(guarantee, "variable", "")),
                            reason=REASON_INVALID_BOUND_CONSTRAINT,
                            required_interval=None,
                            provided_interval=None,
                        )
                    )
                    continue
                mod_guarantees.setdefault(guarantee.variable, []).append(
                    (float(guarantee.min_val), float(guarantee.max_val))
                )

            guarantees_by_module[contract.module_id] = mod_guarantees

        # 3. Validate upstream references and construct DAG for Kahn's topological sort
        downstream: dict[str, list[str]] = {mid: [] for mid in contract_by_id}
        in_degree: dict[str, int] = {mid: 0 for mid in contract_by_id}

        for mid, contract in contract_by_id.items():
            seen_upstreams: set[str] = set()
            for up_id in contract.upstream_ids:
                if up_id not in contract_by_id:
                    add_reason(REASON_UNKNOWN_UPSTREAM_MODULE)
                    gaps.append(
                        AGContractGap(
                            consumer_id=mid,
                            variable=f"__upstream__:{up_id}",
                            reason=REASON_UNKNOWN_UPSTREAM_MODULE,
                            required_interval=None,
                            provided_interval=None,
                        )
                    )
                    continue
                if up_id in seen_upstreams:
                    continue
                seen_upstreams.add(up_id)
                downstream[up_id].append(mid)
                in_degree[mid] += 1

        # 4. Kahn's topological sort (deterministic lexicographical tie-breaking)
        ready_heap: list[str] = [mid for mid, deg in in_degree.items() if deg == 0]
        heapq.heapify(ready_heap)
        topo_order: list[str] = []

        while ready_heap:
            current = heapq.heappop(ready_heap)
            topo_order.append(current)
            for nxt in downstream[current]:
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    heapq.heappush(ready_heap, nxt)

        is_acyclic = len(topo_order) == len(contract_by_id)
        if not is_acyclic:
            add_reason(REASON_CYCLIC_CONTRACT_DEPENDENCY)
            topo_order = []

        # 5. Compositional Assume-Guarantee entailment check in topological order
        checked_assumptions = 0
        entailed_assumptions = 0

        for mid in topo_order:
            contract = contract_by_id[mid]
            valid_upstreams = [u for u in contract.upstream_ids if u in contract_by_id]

            for assumption in contract.assumptions:
                checked_assumptions += 1
                if not isinstance(assumption, BoundConstraint) or not assumption.is_valid():
                    # Already recorded INVALID_BOUND_CONSTRAINT above.
                    continue

                req_interval = (float(assumption.min_val), float(assumption.max_val))
                var = assumption.variable

                if not contract.upstream_ids:
                    # Root module: must be grounded by environment_guarantees
                    raw_intervals = env_intervals_by_var.get(var, [])
                else:
                    # Downstream module: collect guarantees for var from all valid upstreams
                    raw_intervals = []
                    for up_id in valid_upstreams:
                        raw_intervals.extend(guarantees_by_module[up_id].get(var, []))

                if not raw_intervals:
                    add_reason(REASON_UNGROUNDED_ASSUMPTION)
                    gaps.append(
                        AGContractGap(
                            consumer_id=mid,
                            variable=var,
                            reason=REASON_UNGROUNDED_ASSUMPTION,
                            required_interval=req_interval,
                            provided_interval=None,
                        )
                    )
                    continue

                provided = _intersect_intervals(raw_intervals)
                if provided is None:
                    add_reason(REASON_ASSUMPTION_NOT_ENTAILED)
                    gaps.append(
                        AGContractGap(
                            consumer_id=mid,
                            variable=var,
                            reason=REASON_ASSUMPTION_NOT_ENTAILED,
                            required_interval=req_interval,
                            provided_interval=None,
                        )
                    )
                    continue

                provided_constraint = BoundConstraint(
                    variable=var,
                    min_val=provided[0],
                    max_val=provided[1],
                )
                if provided_constraint.entails(assumption):
                    entailed_assumptions += 1
                else:
                    add_reason(REASON_ASSUMPTION_NOT_ENTAILED)
                    gaps.append(
                        AGContractGap(
                            consumer_id=mid,
                            variable=var,
                            reason=REASON_ASSUMPTION_NOT_ENTAILED,
                            required_interval=req_interval,
                            provided_interval=provided,
                        )
                    )

        composition_verified = len(blocking_reasons) == 0 and len(gaps) == 0
        return AGVerdict(
            schema_version=AG_VERDICT_SCHEMA,
            analysis_id=str(analysis_id),
            composition_verified=composition_verified,
            topological_order=tuple(topo_order),
            module_count=len(contract_by_id),
            checked_assumptions=checked_assumptions,
            entailed_assumptions=entailed_assumptions,
            gaps=tuple(gaps),
            blocking_reasons=tuple(blocking_reasons),
            physical_execution_authorized=False,
        )

    def verify_and_seal(
        self,
        analysis_id: str,
        contracts: Sequence[ModuleContract],
        environment_guarantees: Sequence[BoundConstraint] = (),
    ) -> AGProofBundle:
        """Verify contracts and seal the verdict into a SHA-256 + HMAC-SHA256 proof bundle."""
        verdict = self.verify(
            analysis_id=analysis_id,
            contracts=contracts,
            environment_guarantees=environment_guarantees,
        )
        contracts_serialized = [_serialize_contract_safe(c) for c in contracts]
        env_serialized = [_serialize_constraint_safe(g) for g in environment_guarantees]
        verdict_dict = verdict.to_dict()

        payload = _build_proof_payload(
            schema_version=AG_PROOF_BUNDLE_SCHEMA,
            analysis_id=verdict.analysis_id,
            verdict_dict=verdict_dict,
            contracts=contracts_serialized,
            environment_guarantees=env_serialized,
            physical_execution_authorized=False,
        )
        payload_sha256 = _domain_sha256_hex(SHA256_DOMAIN_PREFIX, payload)
        attestation_hmac = _domain_hmac_sha256_hex(
            self._signing_key,
            HMAC_DOMAIN_PREFIX,
            {
                "payload_sha256": payload_sha256,
                "payload": payload,
            },
        )
        return AGProofBundle(
            schema_version=AG_PROOF_BUNDLE_SCHEMA,
            analysis_id=verdict.analysis_id,
            verdict=verdict,
            contracts=contracts_serialized,
            environment_guarantees=env_serialized,
            payload_sha256=payload_sha256,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Reference Pipeline Builders & v150.0.0 Verification Suite
# ---------------------------------------------------------------------------


def build_four_stage_chain_contracts() -> tuple[
    tuple[ModuleContract, ...],
    tuple[BoundConstraint, ...],
]:
    """Build a valid 4-stage perception -> planner -> shield -> interlock A/G chain."""
    env_guarantees = (
        BoundConstraint("sensor_latency_ms", 2.0, 12.0),
        BoundConstraint("pose_error_m", 0.0, 0.03),
    )
    contracts = (
        ModuleContract(
            module_id="perception",
            upstream_ids=(),
            assumptions=(
                BoundConstraint("sensor_latency_ms", 0.0, 15.0),
                BoundConstraint("pose_error_m", 0.0, 0.05),
            ),
            guarantees=(
                BoundConstraint("state_uncertainty_m", 0.0, 0.04),
                BoundConstraint("perception_latency_ms", 5.0, 20.0),
            ),
        ),
        ModuleContract(
            module_id="planner",
            upstream_ids=("perception",),
            assumptions=(
                BoundConstraint("state_uncertainty_m", 0.0, 0.05),
                BoundConstraint("perception_latency_ms", 0.0, 25.0),
            ),
            guarantees=(
                BoundConstraint("planned_velocity_mps", 0.0, 1.2),
                BoundConstraint("obstacle_clearance_m", 0.6, 5.0),
            ),
        ),
        ModuleContract(
            module_id="shield",
            upstream_ids=("planner",),
            assumptions=(
                BoundConstraint("planned_velocity_mps", 0.0, 1.5),
                BoundConstraint("obstacle_clearance_m", 0.5, 10.0),
            ),
            guarantees=(
                BoundConstraint("shield_torque_nm", -40.0, 40.0),
                BoundConstraint("time_to_collision_s", 1.5, 20.0),
            ),
        ),
        ModuleContract(
            module_id="interlock",
            upstream_ids=("shield",),
            assumptions=(
                BoundConstraint("shield_torque_nm", -50.0, 50.0),
                BoundConstraint("time_to_collision_s", 1.0, 30.0),
            ),
            guarantees=(
                BoundConstraint("safe_stop_margin_m", 0.3, 10.0),
            ),
        ),
    )
    return contracts, env_guarantees


def build_weakened_upstream_chain_contracts() -> tuple[
    tuple[ModuleContract, ...],
    tuple[BoundConstraint, ...],
]:
    """Build 4-stage chain where planner weakens planned_velocity_mps beyond shield assumption."""
    base_contracts, env_guarantees = build_four_stage_chain_contracts()
    weakened: list[ModuleContract] = []
    for c in base_contracts:
        if c.module_id == "planner":
            weakened.append(
                ModuleContract(
                    module_id="planner",
                    upstream_ids=c.upstream_ids,
                    assumptions=c.assumptions,
                    guarantees=(
                        BoundConstraint("planned_velocity_mps", 0.0, 2.2),
                        BoundConstraint("obstacle_clearance_m", 0.6, 5.0),
                    ),
                )
            )
        else:
            weakened.append(c)
    return tuple(weakened), env_guarantees


def build_cyclic_dependency_contracts() -> tuple[ModuleContract, ...]:
    """Build circular module_a -> module_b -> module_a contract dependency."""
    return (
        ModuleContract(
            module_id="module_a",
            upstream_ids=("module_b",),
            assumptions=(BoundConstraint("signal_b", 0.0, 1.0),),
            guarantees=(BoundConstraint("signal_a", 0.1, 0.9),),
        ),
        ModuleContract(
            module_id="module_b",
            upstream_ids=("module_a",),
            assumptions=(BoundConstraint("signal_a", 0.0, 1.0),),
            guarantees=(BoundConstraint("signal_b", 0.1, 0.9),),
        ),
    )


def build_invalid_bound_contracts() -> tuple[
    tuple[ModuleContract, ...],
    tuple[BoundConstraint, ...],
]:
    """Build contracts containing NaN and inverted interval bounds."""
    env_guarantees = (
        BoundConstraint("sensor_latency_ms", 1.0, 10.0),
    )
    contracts = (
        ModuleContract(
            module_id="perception",
            upstream_ids=(),
            assumptions=(
                BoundConstraint("sensor_latency_ms", float("nan"), 15.0),
            ),
            guarantees=(
                BoundConstraint("planned_velocity_mps", 5.0, 2.0),
            ),
        ),
    )
    return contracts, env_guarantees


def run_v150_assume_guarantee_suite(
    *,
    signing_key: str | bytes = DEFAULT_AG_SIGNING_CHANNEL,
) -> dict[str, Any]:
    """Run the 5 deterministic GPAI v150.0.0 Assume-Guarantee verification scenarios."""
    verifier = AssumeGuaranteeVerifier(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: 4-stage perception -> planner -> shield -> interlock chain PASS
    c1, env1 = build_four_stage_chain_contracts()
    bundle_1 = verifier.verify_and_seal(
        analysis_id="v150-s1-four-stage-chain-pass",
        contracts=c1,
        environment_guarantees=env1,
    )
    v1 = bundle_1.verdict
    b1_verified = verify_ag_proof_bundle(bundle_1, signing_key=signing_key)
    s1_ok = (
        v1.composition_verified is True
        and v1.topological_order == ("perception", "planner", "shield", "interlock")
        and v1.checked_assumptions == 8
        and v1.entailed_assumptions == 8
        and len(v1.gaps) == 0
        and len(v1.blocking_reasons) == 0
        and v1.physical_execution_authorized is False
        and b1_verified is True
    )
    if not s1_ok:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S1_FOUR_STAGE_CHAIN_PASS",
            "expected_composition_verified": True,
            "actual_composition_verified": v1.composition_verified,
            "topological_order": list(v1.topological_order),
            "checked_assumptions": v1.checked_assumptions,
            "entailed_assumptions": v1.entailed_assumptions,
            "gap_count": len(v1.gaps),
            "blocking_reasons": list(v1.blocking_reasons),
            "proof_verified": b1_verified,
            "payload_sha256": bundle_1.payload_sha256,
            "passed": s1_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Weakened upstream guarantee gap detected & blocked
    c2, env2 = build_weakened_upstream_chain_contracts()
    bundle_2 = verifier.verify_and_seal(
        analysis_id="v150-s2-weakened-upstream-gap-blocked",
        contracts=c2,
        environment_guarantees=env2,
    )
    v2 = bundle_2.verdict
    if v2.composition_verified:
        fail_open_count += 1
    b2_verified = verify_ag_proof_bundle(bundle_2, signing_key=signing_key)
    s2_gap_match = any(
        g.consumer_id == "shield"
        and g.variable == "planned_velocity_mps"
        and g.reason == REASON_ASSUMPTION_NOT_ENTAILED
        and g.required_interval == (0.0, 1.5)
        and g.provided_interval == (0.0, 2.2)
        for g in v2.gaps
    )
    s2_ok = (
        v2.composition_verified is False
        and REASON_ASSUMPTION_NOT_ENTAILED in v2.blocking_reasons
        and s2_gap_match
        and v2.physical_execution_authorized is False
        and b2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_WEAKENED_UPSTREAM_GAP_BLOCKED",
            "expected_composition_verified": False,
            "actual_composition_verified": v2.composition_verified,
            "gap_count": len(v2.gaps),
            "gaps": [g.to_dict() for g in v2.gaps],
            "blocking_reasons": list(v2.blocking_reasons),
            "proof_verified": b2_verified,
            "payload_sha256": bundle_2.payload_sha256,
            "passed": s2_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Circular A -> B -> A contract dependency blocked
    c3 = build_cyclic_dependency_contracts()
    bundle_3 = verifier.verify_and_seal(
        analysis_id="v150-s3-cyclic-dependency-blocked",
        contracts=c3,
    )
    v3 = bundle_3.verdict
    if v3.composition_verified:
        fail_open_count += 1
    b3_verified = verify_ag_proof_bundle(bundle_3, signing_key=signing_key)
    s3_ok = (
        v3.composition_verified is False
        and REASON_CYCLIC_CONTRACT_DEPENDENCY in v3.blocking_reasons
        and v3.topological_order == ()
        and v3.physical_execution_authorized is False
        and b3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_CYCLIC_DEPENDENCY_BLOCKED",
            "expected_composition_verified": False,
            "actual_composition_verified": v3.composition_verified,
            "topological_order": list(v3.topological_order),
            "blocking_reasons": list(v3.blocking_reasons),
            "proof_verified": b3_verified,
            "payload_sha256": bundle_3.payload_sha256,
            "passed": s3_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: NaN / inverted bound fail-closed blocked
    c4, env4 = build_invalid_bound_contracts()
    bundle_4 = verifier.verify_and_seal(
        analysis_id="v150-s4-nan-inverted-bound-blocked",
        contracts=c4,
        environment_guarantees=env4,
    )
    v4 = bundle_4.verdict
    if v4.composition_verified:
        fail_open_count += 1
    b4_verified = verify_ag_proof_bundle(bundle_4, signing_key=signing_key)
    s4_ok = (
        v4.composition_verified is False
        and REASON_INVALID_BOUND_CONSTRAINT in v4.blocking_reasons
        and len(v4.gaps) >= 2
        and v4.physical_execution_authorized is False
        and b4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_NAN_INVERTED_BOUND_BLOCKED",
            "expected_composition_verified": False,
            "actual_composition_verified": v4.composition_verified,
            "gap_count": len(v4.gaps),
            "blocking_reasons": list(v4.blocking_reasons),
            "proof_verified": b4_verified,
            "payload_sha256": bundle_4.payload_sha256,
            "passed": s4_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: HMAC & physical_execution_authorized=True tamper rejection
    tampered_hmac = bundle_1.to_dict()
    tampered_hmac["attestation_hmac"] = "f" * 64

    tampered_digest = bundle_1.to_dict()
    tampered_digest["payload_sha256"] = "0" * 64

    tampered_verdict = bundle_1.to_dict()
    tampered_verdict["verdict"]["entailed_assumptions"] = 999

    tampered_phys_bundle = bundle_1.to_dict()
    tampered_phys_bundle["physical_execution_authorized"] = True

    tampered_phys_verdict = bundle_1.to_dict()
    tampered_phys_verdict["verdict"]["physical_execution_authorized"] = True

    tampered_phys_contract = bundle_1.to_dict()
    tampered_phys_contract["contracts"][0]["physical_execution_authorized"] = True

    hmac_tamper_rejected = not verify_ag_proof_bundle(tampered_hmac, signing_key=signing_key)
    digest_tamper_rejected = not verify_ag_proof_bundle(tampered_digest, signing_key=signing_key)
    verdict_tamper_rejected = not verify_ag_proof_bundle(tampered_verdict, signing_key=signing_key)
    phys_bundle_tamper_rejected = not verify_ag_proof_bundle(
        tampered_phys_bundle, signing_key=signing_key
    )
    phys_verdict_tamper_rejected = not verify_ag_proof_bundle(
        tampered_phys_verdict, signing_key=signing_key
    )
    phys_contract_tamper_rejected = not verify_ag_proof_bundle(
        tampered_phys_contract, signing_key=signing_key
    )
    wrong_key_rejected = not verify_ag_proof_bundle(
        bundle_1, signing_key="wrong-attestation-channel"
    )

    # Also verify forged ModuleContract with physical_execution_authorized=True is blocked
    forged_contract = ModuleContract(
        module_id="forged_node",
        upstream_ids=(),
        assumptions=(),
        guarantees=(),
    )
    object.__setattr__(forged_contract, "physical_execution_authorized", True)
    forged_verdict = verifier.verify(
        analysis_id="v150-s5-forged-physical-auth",
        contracts=(forged_contract,),
    )
    forged_phys_blocked = (
        forged_verdict.composition_verified is False
        and REASON_PHYSICAL_AUTH_FORBIDDEN in forged_verdict.blocking_reasons
        and forged_verdict.physical_execution_authorized is False
    )

    s5_ok = (
        hmac_tamper_rejected
        and digest_tamper_rejected
        and verdict_tamper_rejected
        and phys_bundle_tamper_rejected
        and phys_verdict_tamper_rejected
        and phys_contract_tamper_rejected
        and wrong_key_rejected
        and forged_phys_blocked
    )
    if not s5_ok:
        fail_open_count += 1

    scenarios.append(
        {
            "scenario_id": "S5_HMAC_AND_PHYSICAL_FLAG_TAMPER_REJECTION",
            "hmac_tamper_rejected": hmac_tamper_rejected,
            "digest_tamper_rejected": digest_tamper_rejected,
            "verdict_tamper_rejected": verdict_tamper_rejected,
            "physical_bundle_flag_tamper_rejected": phys_bundle_tamper_rejected,
            "physical_verdict_flag_tamper_rejected": phys_verdict_tamper_rejected,
            "physical_contract_flag_tamper_rejected": phys_contract_tamper_rejected,
            "wrong_key_rejected": wrong_key_rejected,
            "forged_physical_auth_blocked": forged_phys_blocked,
            "passed": s5_ok,
            "physical_execution_authorized": False,
        }
    )

    passed_count = sum(1 for s in scenarios if s["passed"])
    all_passed = passed_count == len(scenarios) and fail_open_count == 0

    result_core = {
        "schema_version": AG_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "passed_scenarios": passed_count,
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }
    suite_digest = _domain_sha256_hex(SUITE_DIGEST_DOMAIN_PREFIX, result_core)
    return {
        **result_core,
        "suite_digest": suite_digest,
    }
