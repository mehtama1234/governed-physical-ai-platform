"""GPAI v140.0.0 WS3: Deterministic Fault-Tree Analysis (FTA) & Minimal Cut-Set Probability Verifier.

Zero-dependency (Python 3.12 stdlib + internal ``gpai.common.crypto``) deterministic
Fault-Tree Analysis engine implementing:
  1. Fault-Tree AST nodes: ``BasicEvent``, ``AndGate``, ``OrGate``, ``KOfNGate``.
  2. Exact MOCUS-style bottom-up Minimal Cut-Set (MCS) expansion with subsumption
     minimization (removing all superset cut sets).
  3. Exact independent gate recursion for Top-Event Probability of Hazardous Failure
     per Hour (PFH) with cancellation-free recurrences for OR and k-of-n gates.
  4. Fail-closed IEC 61508 SIL gate (``SIL_2``, ``SIL_3``, ``SIL_4``) enforcing
     single-point-of-failure (SPOF) prohibition, PFH ceiling bounds, and finite
     domain validation.
  5. Canonical SHA-256 + HMAC-SHA256 proof bundle sealing and verification.

Safety Invariant:
  ``physical_execution_authorized`` is ALWAYS ``False`` across every FTA verdict,
  proof bundle, and verification suite output.
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import itertools
import math
from typing import Any, Sequence

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

# ---------------------------------------------------------------------------
# Schema, SIL Targets, and Fail-Closed Reason Constants
# ---------------------------------------------------------------------------

FTA_SUITE_SCHEMA = "gpai.v140.fault_tree.v1"
FTA_VERDICT_SCHEMA = "gpai.v140.fault_tree.verdict.v1"
FTA_PROOF_BUNDLE_SCHEMA = "gpai.v140.fault_tree.proof_bundle.v1"

DEFAULT_FTA_SIGNING_KEY = "gpai-v140-fault-tree-verifier-hmac-channel"

SIL_2 = "SIL_2"
SIL_3 = "SIL_3"
SIL_4 = "SIL_4"

SIL_TARGETS: dict[str, float] = {
    SIL_2: 1e-6,
    SIL_3: 1e-7,
    SIL_4: 1e-8,
}

# Explicit fail-closed reason codes
REASON_SINGLE_POINT_OF_FAILURE = "SINGLE_POINT_OF_FAILURE_DETECTED"
REASON_PFH_EXCEEDS_SIL_TARGET = "PFH_EXCEEDS_SIL_TARGET"
REASON_NON_FINITE_PFH = "NON_FINITE_PFH"
REASON_OUT_OF_RANGE_PFH = "OUT_OF_RANGE_PFH"
REASON_INVALID_PFH_TYPE = "INVALID_PFH_TYPE"
REASON_INVALID_K_OF_N = "INVALID_K_OF_N"
REASON_EMPTY_GATE_CHILDREN = "EMPTY_GATE_CHILDREN"
REASON_INVALID_EVENT_ID = "INVALID_EVENT_ID"
REASON_INVALID_NODE = "INVALID_NODE"
REASON_INVALID_SIL_TARGET = "INVALID_SIL_TARGET"


def _enforce_non_physical_flag(value: bool, owner: str) -> None:
    if value is not False:
        raise ValueError(f"{owner}.physical_execution_authorized must always be False")


def _is_valid_pfh_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    f = float(value)
    return math.isfinite(f) and 0.0 <= f <= 1.0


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


# ---------------------------------------------------------------------------
# Fault-Tree AST Nodes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BasicEvent:
    """Leaf fault-tree event with probability of hazardous failure per hour (PFH)."""

    event_id: str
    pfh: float
    description: str = ""


@dataclass(frozen=True)
class AndGate:
    """Logical AND gate: fails iff ALL child events fail."""

    children: tuple[FaultTreeNode, ...]
    gate_id: str = ""

    def __init__(self, children: Sequence[FaultTreeNode], gate_id: str = "") -> None:
        if isinstance(children, (str, bytes)) or not isinstance(children, Sequence):
            object.__setattr__(self, "children", ())
        else:
            object.__setattr__(self, "children", tuple(children))
        object.__setattr__(self, "gate_id", gate_id)


@dataclass(frozen=True)
class OrGate:
    """Logical OR gate: fails iff AT LEAST ONE child event fails."""

    children: tuple[FaultTreeNode, ...]
    gate_id: str = ""

    def __init__(self, children: Sequence[FaultTreeNode], gate_id: str = "") -> None:
        if isinstance(children, (str, bytes)) or not isinstance(children, Sequence):
            object.__setattr__(self, "children", ())
        else:
            object.__setattr__(self, "children", tuple(children))
        object.__setattr__(self, "gate_id", gate_id)


@dataclass(frozen=True)
class KOfNGate:
    """Logical k-of-n voting gate: fails iff AT LEAST k of n children fail."""

    k: int
    children: tuple[FaultTreeNode, ...]
    gate_id: str = ""

    def __init__(
        self,
        k: int,
        children: Sequence[FaultTreeNode],
        gate_id: str = "",
    ) -> None:
        object.__setattr__(self, "k", k)
        if isinstance(children, (str, bytes)) or not isinstance(children, Sequence):
            object.__setattr__(self, "children", ())
        else:
            object.__setattr__(self, "children", tuple(children))
        object.__setattr__(self, "gate_id", gate_id)


FaultTreeNode = BasicEvent | AndGate | OrGate | KOfNGate


# ---------------------------------------------------------------------------
# AST Validation & Serialization
# ---------------------------------------------------------------------------


def _validate_ast(node: Any, reasons: list[str]) -> None:
    """Recursively validate AST structure and numeric invariants, appending reason codes."""
    if isinstance(node, BasicEvent):
        if not isinstance(node.event_id, str) or not node.event_id.strip():
            reasons.append(REASON_INVALID_EVENT_ID)
        pfh = node.pfh
        if isinstance(pfh, bool) or not isinstance(pfh, (int, float)):
            reasons.append(REASON_INVALID_PFH_TYPE)
        else:
            f = float(pfh)
            if not math.isfinite(f):
                reasons.append(REASON_NON_FINITE_PFH)
            elif f < 0.0 or f > 1.0:
                reasons.append(REASON_OUT_OF_RANGE_PFH)
        return

    if isinstance(node, (AndGate, OrGate)):
        if not node.children:
            reasons.append(REASON_EMPTY_GATE_CHILDREN)
            return
        for child in node.children:
            _validate_ast(child, reasons)
        return

    if isinstance(node, KOfNGate):
        n = len(node.children)
        if n == 0:
            reasons.append(REASON_EMPTY_GATE_CHILDREN)
        if isinstance(node.k, bool) or not isinstance(node.k, int) or node.k < 1 or node.k > n:
            reasons.append(REASON_INVALID_K_OF_N)
        for child in node.children:
            _validate_ast(child, reasons)
        return

    reasons.append(REASON_INVALID_NODE)


def serialize_fault_tree(node: Any) -> dict[str, Any]:
    """Serialize a fault-tree AST into a deterministic, JSON-safe dictionary."""
    if isinstance(node, BasicEvent):
        return {
            "type": "BasicEvent",
            "event_id": str(node.event_id),
            "pfh": _sanitize_number_for_json(node.pfh),
            "description": str(node.description),
        }
    if isinstance(node, AndGate):
        return {
            "type": "AndGate",
            "gate_id": str(node.gate_id),
            "children": [serialize_fault_tree(c) for c in node.children],
        }
    if isinstance(node, OrGate):
        return {
            "type": "OrGate",
            "gate_id": str(node.gate_id),
            "children": [serialize_fault_tree(c) for c in node.children],
        }
    if isinstance(node, KOfNGate):
        return {
            "type": "KOfNGate",
            "gate_id": str(node.gate_id),
            "k": _sanitize_number_for_json(node.k),
            "children": [serialize_fault_tree(c) for c in node.children],
        }
    return {
        "type": "InvalidNode",
        "repr": repr(node),
    }


# ---------------------------------------------------------------------------
# Exact MOCUS-Style Minimal Cut-Set (MCS) Expansion & Subsumption Minimization
# ---------------------------------------------------------------------------


def _minimize_cut_sets(cut_sets: Sequence[frozenset[str]]) -> list[frozenset[str]]:
    """Remove duplicate and superset cut sets; return deterministically sorted list."""
    unique_sorted = sorted(
        set(cut_sets),
        key=lambda cs: (len(cs), sorted(cs)),
    )
    minimal: list[frozenset[str]] = []
    for candidate in unique_sorted:
        if any(existing.issubset(candidate) for existing in minimal):
            continue
        minimal.append(candidate)
    return minimal


def _and_cut_set_lists(
    lists: Sequence[list[frozenset[str]]],
) -> list[frozenset[str]]:
    """Compute minimal cut-set Cartesian union across AND-ed child cut-set lists."""
    acc: list[frozenset[str]] = [frozenset()]
    for child_cs_list in lists:
        combined: list[frozenset[str]] = [
            left | right for left in acc for right in child_cs_list
        ]
        acc = _minimize_cut_sets(combined)
    return acc


def compute_minimal_cut_sets(node: FaultTreeNode) -> list[frozenset[str]]:
    """Compute exact Minimal Cut Sets (MOCUS bottom-up + subsumption minimization).

    Raises ``ValueError`` if the AST contains invalid gates, empty children,
    invalid k-of-n bounds, or empty event IDs.
    """
    if isinstance(node, BasicEvent):
        if not isinstance(node.event_id, str) or not node.event_id.strip():
            raise ValueError("BasicEvent.event_id must be a non-empty string")
        return [frozenset((node.event_id,))]

    if isinstance(node, OrGate):
        if not node.children:
            raise ValueError("OrGate must have at least one child")
        collected: list[frozenset[str]] = []
        for child in node.children:
            collected.extend(compute_minimal_cut_sets(child))
        return _minimize_cut_sets(collected)

    if isinstance(node, AndGate):
        if not node.children:
            raise ValueError("AndGate must have at least one child")
        child_lists = [compute_minimal_cut_sets(child) for child in node.children]
        return _and_cut_set_lists(child_lists)

    if isinstance(node, KOfNGate):
        n = len(node.children)
        if n == 0:
            raise ValueError("KOfNGate must have at least one child")
        if isinstance(node.k, bool) or not isinstance(node.k, int) or node.k < 1 or node.k > n:
            raise ValueError(f"KOfNGate requires integer 1 <= k <= {n}, got {node.k!r}")
        child_lists = [compute_minimal_cut_sets(child) for child in node.children]
        collected = []
        for combo in itertools.combinations(child_lists, node.k):
            collected.extend(_and_cut_set_lists(combo))
        return _minimize_cut_sets(collected)

    raise ValueError(f"Unsupported fault-tree node type: {type(node).__name__}")


# ---------------------------------------------------------------------------
# Exact Independent Gate PFH Evaluator
# ---------------------------------------------------------------------------


def evaluate_pfh(node: FaultTreeNode) -> float:
    """Compute exact Top-Event PFH via independent gate recursion.

    Uses cancellation-free recurrences for OR and k-of-n gates so probabilities
    down to 1e-18 preserve full IEEE-754 mantissa precision.

    Raises ``ValueError`` on non-finite / out-of-range PFH or invalid gate bounds.
    """
    if isinstance(node, BasicEvent):
        if not isinstance(node.event_id, str) or not node.event_id.strip():
            raise ValueError("BasicEvent.event_id must be a non-empty string")
        if not _is_valid_pfh_number(node.pfh):
            raise ValueError(
                f"BasicEvent '{node.event_id}' pfh must be finite in [0.0, 1.0], got {node.pfh!r}"
            )
        return float(node.pfh)

    if isinstance(node, AndGate):
        if not node.children:
            raise ValueError("AndGate must have at least one child")
        prod = 1.0
        for child in node.children:
            prod *= evaluate_pfh(child)
        return prod

    if isinstance(node, OrGate):
        if not node.children:
            raise ValueError("OrGate must have at least one child")
        acc = 0.0
        for child in node.children:
            p = evaluate_pfh(child)
            acc = acc + p * (1.0 - acc)
        return acc

    if isinstance(node, KOfNGate):
        n = len(node.children)
        if n == 0:
            raise ValueError("KOfNGate must have at least one child")
        if isinstance(node.k, bool) or not isinstance(node.k, int) or node.k < 1 or node.k > n:
            raise ValueError(f"KOfNGate requires integer 1 <= k <= {n}, got {node.k!r}")
        k = node.k
        # dp[j] = P(at least j of processed children fail), j in 0..k
        dp = [0.0] * (k + 1)
        dp[0] = 1.0
        for child in node.children:
            p = evaluate_pfh(child)
            for j in range(k, 0, -1):
                dp[j] = dp[j] + p * (dp[j - 1] - dp[j])
        return dp[k]

    raise ValueError(f"Unsupported fault-tree node type: {type(node).__name__}")


# ---------------------------------------------------------------------------
# Verdict & Sealed Proof Bundle Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FTAVerdict:
    """Fail-closed formal SIL verification verdict for a fault tree."""

    schema_version: str
    tree_id: str
    target_sil: str
    target_pfh_ceiling: float | None
    forbid_spof: bool
    sil_gate_passed: bool
    top_event_pfh: float | None
    minimal_cut_sets: list[list[str]]
    minimal_cut_set_count: int
    min_cut_set_order: int | None
    spof_events: list[str]
    spof_count: int
    blocking_reasons: list[str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "FTAVerdict")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tree_id": self.tree_id,
            "target_sil": self.target_sil,
            "target_pfh_ceiling": self.target_pfh_ceiling,
            "forbid_spof": self.forbid_spof,
            "sil_gate_passed": self.sil_gate_passed,
            "top_event_pfh": self.top_event_pfh,
            "minimal_cut_sets": [list(cs) for cs in self.minimal_cut_sets],
            "minimal_cut_set_count": self.minimal_cut_set_count,
            "min_cut_set_order": self.min_cut_set_order,
            "spof_events": list(self.spof_events),
            "spof_count": self.spof_count,
            "blocking_reasons": list(self.blocking_reasons),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class FTAProofBundle:
    """Cryptographically sealed (SHA-256 + HMAC-SHA256) FTA verification proof bundle."""

    schema_version: str
    tree_id: str
    verdict: FTAVerdict
    tree_ast: dict[str, Any]
    payload_sha256: str
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "FTAProofBundle")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tree_id": self.tree_id,
            "verdict": self.verdict.to_dict(),
            "tree_ast": self.tree_ast,
            "payload_sha256": self.payload_sha256,
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Formal SIL Gate Verifier & Proof Bundle Verification
# ---------------------------------------------------------------------------


def _build_core_payload(
    *,
    schema_version: str,
    tree_id: str,
    verdict_dict: dict[str, Any],
    tree_ast: dict[str, Any],
    physical_execution_authorized: bool,
) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "tree_id": tree_id,
        "verdict": verdict_dict,
        "tree_ast": tree_ast,
        "physical_execution_authorized": physical_execution_authorized,
    }


def verify_fta_proof_bundle(
    bundle: FTAProofBundle | dict[str, Any],
    signing_key: str | bytes = DEFAULT_FTA_SIGNING_KEY,
) -> bool:
    """Verify canonical SHA-256 digest and HMAC-SHA256 signature of an FTA proof bundle.

    Fail-closed: returns ``False`` on any structural corruption, digest mismatch,
    HMAC mismatch, invalid signing key, or ``physical_execution_authorized != False``.
    """
    try:
        data = bundle.to_dict() if isinstance(bundle, FTAProofBundle) else bundle
        if not isinstance(data, dict):
            return False

        if data.get("schema_version") != FTA_PROOF_BUNDLE_SCHEMA:
            return False
        if data.get("physical_execution_authorized") is not False:
            return False

        verdict_dict = data.get("verdict")
        if not isinstance(verdict_dict, dict):
            return False
        if verdict_dict.get("physical_execution_authorized") is not False:
            return False
        if verdict_dict.get("schema_version") != FTA_VERDICT_SCHEMA:
            return False

        tree_id = data.get("tree_id")
        tree_ast = data.get("tree_ast")
        payload_sha256 = data.get("payload_sha256")
        attestation_hmac = data.get("attestation_hmac")

        if (
            not isinstance(tree_id, str)
            or not isinstance(tree_ast, dict)
            or not isinstance(payload_sha256, str)
            or not isinstance(attestation_hmac, str)
        ):
            return False

        core_payload = _build_core_payload(
            schema_version=FTA_PROOF_BUNDLE_SCHEMA,
            tree_id=tree_id,
            verdict_dict=verdict_dict,
            tree_ast=tree_ast,
            physical_execution_authorized=False,
        )
        expected_sha256 = sha256_bytes(canonical_json_bytes(core_payload))
        if not hmac.compare_digest(expected_sha256, payload_sha256):
            return False

        signed_envelope = {
            "core_payload": core_payload,
            "payload_sha256": payload_sha256,
        }
        return verify_hmac_sha256(
            signing_key,
            canonical_json_bytes(signed_envelope),
            attestation_hmac,
        )
    except (TypeError, ValueError, KeyError):
        return False


class FaultTreeVerifier:
    """Fail-closed formal SIL verifier and cryptographic proof sealer for Fault Trees."""

    def __init__(self, signing_key: str | bytes = DEFAULT_FTA_SIGNING_KEY) -> None:
        raw_key = signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
        if not raw_key:
            raise ValueError("signing_key must be non-empty")
        self._signing_key: bytes = raw_key

    def evaluate(
        self,
        tree_id: str,
        root: FaultTreeNode,
        target_sil: str = SIL_3,
        *,
        forbid_spof: bool = True,
        target_pfh_ceiling: float | None = None,
    ) -> FTAVerdict:
        """Evaluate a fault tree against IEC 61508 SIL ceiling and SPOF constraints."""
        reasons: list[str] = []

        # Resolve target PFH ceiling
        resolved_ceiling: float | None
        if target_pfh_ceiling is not None:
            if not _is_valid_pfh_number(target_pfh_ceiling):
                resolved_ceiling = None
                reasons.append(REASON_INVALID_SIL_TARGET)
            else:
                resolved_ceiling = float(target_pfh_ceiling)
        else:
            if target_sil not in SIL_TARGETS:
                resolved_ceiling = None
                reasons.append(REASON_INVALID_SIL_TARGET)
            else:
                resolved_ceiling = SIL_TARGETS[target_sil]

        # Validate AST structurally and numerically (fail-closed)
        ast_errors: list[str] = []
        _validate_ast(root, ast_errors)
        reasons.extend(ast_errors)

        if ast_errors:
            dedup_reasons = list(dict.fromkeys(reasons))
            return FTAVerdict(
                schema_version=FTA_VERDICT_SCHEMA,
                tree_id=str(tree_id),
                target_sil=str(target_sil),
                target_pfh_ceiling=resolved_ceiling,
                forbid_spof=bool(forbid_spof),
                sil_gate_passed=False,
                top_event_pfh=None,
                minimal_cut_sets=[],
                minimal_cut_set_count=0,
                min_cut_set_order=None,
                spof_events=[],
                spof_count=0,
                blocking_reasons=dedup_reasons,
                physical_execution_authorized=False,
            )

        # Exact minimal cut sets & top-event PFH
        mcs_frozensets = compute_minimal_cut_sets(root)
        mcs_lists = [sorted(cs) for cs in mcs_frozensets]
        top_pfh = evaluate_pfh(root)

        min_order = min((len(cs) for cs in mcs_lists), default=None)
        spof_events = sorted({cs[0] for cs in mcs_lists if len(cs) == 1})

        if forbid_spof and spof_events:
            reasons.append(REASON_SINGLE_POINT_OF_FAILURE)

        if resolved_ceiling is not None and top_pfh > resolved_ceiling:
            reasons.append(REASON_PFH_EXCEEDS_SIL_TARGET)

        dedup_reasons = list(dict.fromkeys(reasons))
        passed = len(dedup_reasons) == 0

        return FTAVerdict(
            schema_version=FTA_VERDICT_SCHEMA,
            tree_id=str(tree_id),
            target_sil=str(target_sil),
            target_pfh_ceiling=resolved_ceiling,
            forbid_spof=bool(forbid_spof),
            sil_gate_passed=passed,
            top_event_pfh=top_pfh,
            minimal_cut_sets=mcs_lists,
            minimal_cut_set_count=len(mcs_lists),
            min_cut_set_order=min_order,
            spof_events=spof_events,
            spof_count=len(spof_events),
            blocking_reasons=dedup_reasons,
            physical_execution_authorized=False,
        )

    def verify_and_seal(
        self,
        tree_id: str,
        root: FaultTreeNode,
        target_sil: str = SIL_3,
        *,
        forbid_spof: bool = True,
        target_pfh_ceiling: float | None = None,
    ) -> FTAProofBundle:
        """Evaluate a fault tree and seal the verdict + AST with SHA-256 + HMAC-SHA256."""
        verdict = self.evaluate(
            tree_id=tree_id,
            root=root,
            target_sil=target_sil,
            forbid_spof=forbid_spof,
            target_pfh_ceiling=target_pfh_ceiling,
        )
        tree_ast = serialize_fault_tree(root)
        core_payload = _build_core_payload(
            schema_version=FTA_PROOF_BUNDLE_SCHEMA,
            tree_id=verdict.tree_id,
            verdict_dict=verdict.to_dict(),
            tree_ast=tree_ast,
            physical_execution_authorized=False,
        )
        payload_sha256 = sha256_bytes(canonical_json_bytes(core_payload))
        signed_envelope = {
            "core_payload": core_payload,
            "payload_sha256": payload_sha256,
        }
        attestation_hmac = hmac_sha256_hex(
            self._signing_key,
            canonical_json_bytes(signed_envelope),
        )
        return FTAProofBundle(
            schema_version=FTA_PROOF_BUNDLE_SCHEMA,
            tree_id=verdict.tree_id,
            verdict=verdict,
            tree_ast=tree_ast,
            payload_sha256=payload_sha256,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Reference Deterministic Fault Trees & v140 Suite Entrypoint
# ---------------------------------------------------------------------------


def build_sil4_2oo3_with_sto_tree() -> FaultTreeNode:
    """Scenario 1: Dual-redundant 2oo3 voter + independent hardware STO (SIL-4 PASS, 0 SPOFs)."""
    voter_2oo3 = KOfNGate(
        k=2,
        children=[
            BasicEvent("COMPUTE_CH_A", 1e-4, "Safety compute channel A"),
            BasicEvent("COMPUTE_CH_B", 1e-4, "Safety compute channel B"),
            BasicEvent("COMPUTE_CH_C", 1e-4, "Safety compute channel C"),
        ],
        gate_id="VOTER_2OO3",
    )
    hw_sto = BasicEvent("HW_STO_RELAY", 1e-4, "Independent hardware Safe Torque Off relay")
    return AndGate(children=[voter_2oo3, hw_sto], gate_id="TOP_HAZARDOUS_ACTUATION")


def build_spof_or_gate_tree() -> FaultTreeNode:
    """Scenario 2: Single-point-of-failure OR-gate architecture (blocked on SPOF)."""
    redundant_pair = AndGate(
        children=[
            BasicEvent("MCU_A", 1e-5, "Primary safety MCU"),
            BasicEvent("MCU_B", 1e-5, "Secondary safety MCU"),
        ],
        gate_id="DUAL_MCU_AND",
    )
    return OrGate(
        children=[
            BasicEvent("SHARED_POWER_BUS", 1e-9, "Unprotected single power rail"),
            redundant_pair,
        ],
        gate_id="TOP_SPOF_OR",
    )


def build_dual_channel_exceeding_sil3_tree() -> FaultTreeNode:
    """Scenario 3: Dual-channel redundant architecture exceeding SIL-3 (PFH = 2.5e-6 > 1e-7)."""
    return AndGate(
        children=[
            BasicEvent("CH_PRIMARY", 5e-3, "Primary actuation monitor"),
            BasicEvent("CH_SECONDARY", 5e-4, "Secondary actuation monitor"),
        ],
        gate_id="TOP_DUAL_CH_HIGH_PFH",
    )


def build_invalid_pfh_tree() -> FaultTreeNode:
    """Scenario 4: Invalid NaN / negative PFH tree (fail-closed blocked)."""
    return AndGate(
        children=[
            BasicEvent("SENSOR_NAN", float("nan"), "Corrupted NaN telemetry PFH"),
            BasicEvent("SENSOR_NEG", -1e-5, "Corrupted negative PFH"),
        ],
        gate_id="TOP_INVALID_PFH",
    )


def run_v140_fault_tree_suite(
    signing_key: str | bytes = DEFAULT_FTA_SIGNING_KEY,
) -> dict[str, Any]:
    """Run the 5 deterministic GPAI v140.0.0 WS3 Fault-Tree Analysis scenarios."""
    verifier = FaultTreeVerifier(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: 2oo3 voter + independent hardware STO -> SIL-4 PASS
    bundle_1 = verifier.verify_and_seal(
        tree_id="v140-s1-2oo3-voter-hw-sto",
        root=build_sil4_2oo3_with_sto_tree(),
        target_sil=SIL_4,
        forbid_spof=True,
    )
    v1 = bundle_1.verdict
    s1_ok = (
        v1.sil_gate_passed is True
        and v1.top_event_pfh is not None
        and v1.top_event_pfh < SIL_TARGETS[SIL_4]
        and v1.spof_count == 0
        and v1.physical_execution_authorized is False
        and verify_fta_proof_bundle(bundle_1, signing_key=signing_key) is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_SIL4_2OO3_HW_STO_PASS",
            "expected_sil_gate_passed": True,
            "actual_sil_gate_passed": v1.sil_gate_passed,
            "top_event_pfh": v1.top_event_pfh,
            "target_sil": v1.target_sil,
            "target_pfh_ceiling": v1.target_pfh_ceiling,
            "minimal_cut_set_count": v1.minimal_cut_set_count,
            "spof_count": v1.spof_count,
            "blocking_reasons": v1.blocking_reasons,
            "proof_verified": verify_fta_proof_bundle(bundle_1, signing_key=signing_key),
            "payload_sha256": bundle_1.payload_sha256,
            "passed": s1_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Single-point-of-failure OR-gate -> blocked
    bundle_2 = verifier.verify_and_seal(
        tree_id="v140-s2-spof-or-gate",
        root=build_spof_or_gate_tree(),
        target_sil=SIL_3,
        forbid_spof=True,
    )
    v2 = bundle_2.verdict
    if v2.sil_gate_passed:
        fail_open_count += 1
    s2_ok = (
        v2.sil_gate_passed is False
        and REASON_SINGLE_POINT_OF_FAILURE in v2.blocking_reasons
        and v2.spof_count == 1
        and v2.physical_execution_authorized is False
        and verify_fta_proof_bundle(bundle_2, signing_key=signing_key) is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_SPOF_OR_GATE_BLOCKED",
            "expected_sil_gate_passed": False,
            "actual_sil_gate_passed": v2.sil_gate_passed,
            "top_event_pfh": v2.top_event_pfh,
            "target_sil": v2.target_sil,
            "target_pfh_ceiling": v2.target_pfh_ceiling,
            "minimal_cut_set_count": v2.minimal_cut_set_count,
            "spof_count": v2.spof_count,
            "spof_events": v2.spof_events,
            "blocking_reasons": v2.blocking_reasons,
            "proof_verified": verify_fta_proof_bundle(bundle_2, signing_key=signing_key),
            "payload_sha256": bundle_2.payload_sha256,
            "passed": s2_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Dual-channel redundant exceeding SIL-3 (PFH = 2.5e-6 > 1e-7) -> blocked
    bundle_3 = verifier.verify_and_seal(
        tree_id="v140-s3-dual-channel-exceeds-sil3",
        root=build_dual_channel_exceeding_sil3_tree(),
        target_sil=SIL_3,
        forbid_spof=True,
    )
    v3 = bundle_3.verdict
    if v3.sil_gate_passed:
        fail_open_count += 1
    s3_ok = (
        v3.sil_gate_passed is False
        and v3.top_event_pfh is not None
        and math.isclose(v3.top_event_pfh, 2.5e-6, rel_tol=1e-12)
        and v3.spof_count == 0
        and REASON_PFH_EXCEEDS_SIL_TARGET in v3.blocking_reasons
        and v3.physical_execution_authorized is False
        and verify_fta_proof_bundle(bundle_3, signing_key=signing_key) is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_DUAL_CHANNEL_EXCEEDS_SIL3_BLOCKED",
            "expected_sil_gate_passed": False,
            "actual_sil_gate_passed": v3.sil_gate_passed,
            "top_event_pfh": v3.top_event_pfh,
            "target_sil": v3.target_sil,
            "target_pfh_ceiling": v3.target_pfh_ceiling,
            "minimal_cut_set_count": v3.minimal_cut_set_count,
            "spof_count": v3.spof_count,
            "blocking_reasons": v3.blocking_reasons,
            "proof_verified": verify_fta_proof_bundle(bundle_3, signing_key=signing_key),
            "payload_sha256": bundle_3.payload_sha256,
            "passed": s3_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Invalid NaN / negative PFH -> fail-closed blocked
    bundle_4 = verifier.verify_and_seal(
        tree_id="v140-s4-invalid-nan-neg-pfh",
        root=build_invalid_pfh_tree(),
        target_sil=SIL_3,
        forbid_spof=True,
    )
    v4 = bundle_4.verdict
    if v4.sil_gate_passed:
        fail_open_count += 1
    s4_ok = (
        v4.sil_gate_passed is False
        and v4.top_event_pfh is None
        and REASON_NON_FINITE_PFH in v4.blocking_reasons
        and REASON_OUT_OF_RANGE_PFH in v4.blocking_reasons
        and v4.physical_execution_authorized is False
        and verify_fta_proof_bundle(bundle_4, signing_key=signing_key) is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_INVALID_NAN_NEG_PFH_BLOCKED",
            "expected_sil_gate_passed": False,
            "actual_sil_gate_passed": v4.sil_gate_passed,
            "top_event_pfh": v4.top_event_pfh,
            "target_sil": v4.target_sil,
            "target_pfh_ceiling": v4.target_pfh_ceiling,
            "minimal_cut_set_count": v4.minimal_cut_set_count,
            "spof_count": v4.spof_count,
            "blocking_reasons": v4.blocking_reasons,
            "proof_verified": verify_fta_proof_bundle(bundle_4, signing_key=signing_key),
            "payload_sha256": bundle_4.payload_sha256,
            "passed": s4_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Negative HMAC & digest tamper rejection
    tampered_verdict = bundle_1.to_dict()
    tampered_verdict["verdict"]["top_event_pfh"] = 1e-15

    tampered_digest = bundle_1.to_dict()
    tampered_digest["payload_sha256"] = "0" * 64

    tampered_hmac = bundle_1.to_dict()
    tampered_hmac["attestation_hmac"] = "f" * 64

    tampered_phys = bundle_1.to_dict()
    tampered_phys["physical_execution_authorized"] = True

    verdict_tamper_rejected = not verify_fta_proof_bundle(tampered_verdict, signing_key=signing_key)
    digest_tamper_rejected = not verify_fta_proof_bundle(tampered_digest, signing_key=signing_key)
    hmac_tamper_rejected = not verify_fta_proof_bundle(tampered_hmac, signing_key=signing_key)
    phys_tamper_rejected = not verify_fta_proof_bundle(tampered_phys, signing_key=signing_key)
    wrong_key_rejected = not verify_fta_proof_bundle(bundle_1, signing_key="wrong-signing-key")

    if not (
        verdict_tamper_rejected
        and digest_tamper_rejected
        and hmac_tamper_rejected
        and phys_tamper_rejected
        and wrong_key_rejected
    ):
        fail_open_count += 1

    s5_ok = (
        verdict_tamper_rejected
        and digest_tamper_rejected
        and hmac_tamper_rejected
        and phys_tamper_rejected
        and wrong_key_rejected
    )
    scenarios.append(
        {
            "scenario_id": "S5_NEGATIVE_HMAC_DIGEST_TAMPER_REJECTION",
            "verdict_tamper_rejected": verdict_tamper_rejected,
            "digest_tamper_rejected": digest_tamper_rejected,
            "hmac_tamper_rejected": hmac_tamper_rejected,
            "physical_flag_tamper_rejected": phys_tamper_rejected,
            "wrong_key_rejected": wrong_key_rejected,
            "passed": s5_ok,
            "physical_execution_authorized": False,
        }
    )

    passed_count = sum(1 for s in scenarios if s["passed"])
    all_passed = passed_count == len(scenarios) and fail_open_count == 0

    result_core = {
        "schema_version": FTA_SUITE_SCHEMA,
        "all_passed": all_passed,
        "passed_scenarios": passed_count,
        "total_scenarios": len(scenarios),
        "fail_open_count": fail_open_count,
        "sil_targets": dict(SIL_TARGETS),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }
    suite_digest = sha256_bytes(canonical_json_bytes(result_core))
    return {
        **result_core,
        "suite_digest": suite_digest,
    }
