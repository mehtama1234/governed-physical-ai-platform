"""GPAI v170.0.0 WS3: Deterministic Multi-Agent Control Barrier Function (CBF) Conflict Arbiter.

Zero third-party dependencies (Python 3.12 stdlib only) deterministic multi-agent
safety arbiter using pairwise Control Barrier Functions (CBFs) with fail-closed
all-stop fallback and cryptographic SHA-256 + HMAC-SHA256 attestation proofs:

  1. ``AgentKinematics2D``: 2D agent state and nominal velocity command with
     ``max_speed_mps`` and unconditional ``physical_execution_authorized=False``.
  2. ``CBFProofBundle``: sealed arbitration proof bundle containing ``action``
     (``NOMINAL_SAFE_PASS``, ``CBF_SAFE_PROJECTION``, or
     ``MULTI_AGENT_ALL_STOP``), ``safe_velocities``, ``min_barrier_h``,
     ``min_cbf_margin``, ``rejection_reasons``, ``payload_sha256``,
     ``attestation_hmac``, and unconditional ``physical_execution_authorized=False``.
  3. ``MultiAgentCBFArbiter``: enforces pairwise barrier
     ``h_ij = (x_i - x_j)^2 + (y_i - y_j)^2 - R^2`` and CBF derivative condition
     ``h_dot_ij + alpha * h_ij >= 0`` via deterministic iterative normal-vector
     projection, with fail-closed ``MULTI_AGENT_ALL_STOP`` on invalid inputs,
     initial barrier breach (``INITIAL_SAFETY_RADIUS_BREACHED``), or infeasible
     projection.
  4. ``verify_cbf_proof_bundle``: fail-closed verification of SHA-256 payload
     digest, HMAC-SHA256 attestation, and ``physical_execution_authorized is False``.
  5. ``run_v170_cbf_arbiter_suite``: 5 deterministic verification scenarios.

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
from typing import Any, Mapping, Sequence

# ---------------------------------------------------------------------------
# Schema, Actions, Domain Separation, and Fail-Closed Reason Codes
# ---------------------------------------------------------------------------

CBF_ARBITER_SUITE_SCHEMA = "gpai.v170.cbf_arbiter.v1"
CBF_PROOF_BUNDLE_SCHEMA = "gpai.v170.cbf_arbiter.proof.v1"

SHA256_DOMAIN_PREFIX = b"gpai.v170.cbf_arbiter.payload.sha256.v1\x00"
HMAC_DOMAIN_PREFIX = b"gpai.v170.cbf_arbiter.attestation.hmac_sha256.v1\x00"
SUITE_DIGEST_DOMAIN_PREFIX = b"gpai.v170.cbf_arbiter.suite.sha256.v1\x00"

DEFAULT_CBF_SIGNING_CHANNEL = "gpai-v170-multi-agent-cbf-arbiter-channel"

ACTION_NOMINAL_SAFE_PASS = "NOMINAL_SAFE_PASS"
ACTION_CBF_SAFE_PROJECTION = "CBF_SAFE_PROJECTION"
ACTION_MULTI_AGENT_ALL_STOP = "MULTI_AGENT_ALL_STOP"
VALID_ACTIONS = frozenset(
    {
        ACTION_NOMINAL_SAFE_PASS,
        ACTION_CBF_SAFE_PROJECTION,
        ACTION_MULTI_AGENT_ALL_STOP,
    }
)

# Fail-closed reason codes
REASON_PHYSICAL_AUTH_FORBIDDEN = "PHYSICAL_AUTH_FORBIDDEN"
REASON_INVALID_SCENARIO_ID = "INVALID_SCENARIO_ID"
REASON_INSUFFICIENT_AGENTS = "INSUFFICIENT_AGENTS"
REASON_INVALID_AGENT_ID = "INVALID_AGENT_ID"
REASON_DUPLICATE_AGENT_ID = "DUPLICATE_AGENT_ID"
REASON_NON_FINITE_KINEMATICS = "NON_FINITE_KINEMATICS"
REASON_INVALID_MAX_SPEED = "INVALID_MAX_SPEED"
REASON_INITIAL_SAFETY_RADIUS_BREACHED = "INITIAL_SAFETY_RADIUS_BREACHED"
REASON_CBF_PROJECTION_INFEASIBLE = "CBF_PROJECTION_INFEASIBLE"


# ---------------------------------------------------------------------------
# Internal Helpers (Validation, Canonical JSON, Domain-Separated Crypto)
# ---------------------------------------------------------------------------


def _enforce_non_physical_flag(value: Any, owner: str) -> None:
    if value is not False:
        raise ValueError(f"{owner}.physical_execution_authorized must always be False")


def _is_finite_real(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _sanitize_for_json(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "__NON_FINITE_NAN__"
        if math.isinf(value):
            return "__NON_FINITE_POS_INF__" if value > 0 else "__NON_FINITE_NEG_INF__"
        return 0.0 if value == 0.0 else value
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


def _clamp_velocity(vx: float, vy: float, max_speed_mps: float) -> tuple[float, float]:
    speed = math.hypot(vx, vy)
    if speed > max_speed_mps and speed > 0.0:
        scale = max_speed_mps / speed
        vx = vx * scale
        vy = vy * scale
    return (0.0 if vx == 0.0 else float(vx), 0.0 if vy == 0.0 else float(vy))


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AgentKinematics2D:
    """2D agent position, nominal velocity command, and speed bound."""

    agent_id: str
    x: float
    y: float
    vx_cmd: float
    vy_cmd: float
    max_speed_mps: float
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(
            self.physical_execution_authorized,
            "AgentKinematics2D",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "x": _sanitize_for_json(self.x),
            "y": _sanitize_for_json(self.y),
            "vx_cmd": _sanitize_for_json(self.vx_cmd),
            "vy_cmd": _sanitize_for_json(self.vy_cmd),
            "max_speed_mps": _sanitize_for_json(self.max_speed_mps),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class CBFProofBundle:
    """Cryptographically sealed multi-agent CBF arbitration proof bundle."""

    scenario_id: str
    approved: bool
    action: str
    safe_velocities: dict[str, tuple[float, float]]
    min_barrier_h: float
    min_cbf_margin: float
    rejection_reasons: tuple[str, ...]
    payload_sha256: str
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(
            self.physical_execution_authorized,
            "CBFProofBundle",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CBF_PROOF_BUNDLE_SCHEMA,
            "scenario_id": self.scenario_id,
            "approved": bool(self.approved),
            "action": self.action,
            "safe_velocities": {
                aid: [
                    0.0 if float(vel[0]) == 0.0 else float(vel[0]),
                    0.0 if float(vel[1]) == 0.0 else float(vel[1]),
                ]
                for aid, vel in sorted(self.safe_velocities.items())
            },
            "min_barrier_h": 0.0 if float(self.min_barrier_h) == 0.0 else float(self.min_barrier_h),
            "min_cbf_margin": 0.0 if float(self.min_cbf_margin) == 0.0 else float(self.min_cbf_margin),
            "rejection_reasons": list(self.rejection_reasons),
            "payload_sha256": self.payload_sha256,
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": False,
        }


def _canonical_proof_payload(
    *,
    scenario_id: str,
    approved: bool,
    action: str,
    safe_velocities: Mapping[str, Sequence[float]],
    min_barrier_h: float,
    min_cbf_margin: float,
    rejection_reasons: Sequence[str],
    physical_execution_authorized: bool,
) -> dict[str, Any]:
    return {
        "schema_version": CBF_PROOF_BUNDLE_SCHEMA,
        "scenario_id": scenario_id,
        "approved": bool(approved),
        "action": action,
        "safe_velocities": {
            str(aid): [
                0.0 if float(vel[0]) == 0.0 else float(vel[0]),
                0.0 if float(vel[1]) == 0.0 else float(vel[1]),
            ]
            for aid, vel in sorted(safe_velocities.items(), key=lambda kv: str(kv[0]))
        },
        "min_barrier_h": 0.0 if float(min_barrier_h) == 0.0 else float(min_barrier_h),
        "min_cbf_margin": 0.0 if float(min_cbf_margin) == 0.0 else float(min_cbf_margin),
        "rejection_reasons": [str(r) for r in rejection_reasons],
        "physical_execution_authorized": bool(physical_execution_authorized),
    }


def verify_cbf_proof_bundle(
    proof: CBFProofBundle | Mapping[str, Any],
    *,
    signing_channel: str | bytes = DEFAULT_CBF_SIGNING_CHANNEL,
) -> bool:
    """Fail-closed verification of a ``CBFProofBundle`` or its serialized dict."""
    try:
        if isinstance(proof, CBFProofBundle):
            scenario_id = proof.scenario_id
            approved = proof.approved
            action = proof.action
            safe_velocities = proof.safe_velocities
            min_barrier_h = proof.min_barrier_h
            min_cbf_margin = proof.min_cbf_margin
            rejection_reasons = proof.rejection_reasons
            payload_sha256 = proof.payload_sha256
            attestation_hmac = proof.attestation_hmac
            physical_auth = proof.physical_execution_authorized
        elif isinstance(proof, Mapping):
            scenario_id = proof["scenario_id"]
            approved = proof["approved"]
            action = proof["action"]
            safe_velocities = proof["safe_velocities"]
            min_barrier_h = proof["min_barrier_h"]
            min_cbf_margin = proof["min_cbf_margin"]
            rejection_reasons = proof["rejection_reasons"]
            payload_sha256 = proof["payload_sha256"]
            attestation_hmac = proof["attestation_hmac"]
            physical_auth = proof["physical_execution_authorized"]
        else:
            return False

        if physical_auth is not False:
            return False
        if not isinstance(scenario_id, str):
            return False
        if not isinstance(approved, bool):
            return False
        if action not in VALID_ACTIONS:
            return False
        if not isinstance(safe_velocities, Mapping):
            return False
        for aid, vel in safe_velocities.items():
            if not isinstance(aid, str) or not isinstance(vel, (list, tuple)) or len(vel) != 2:
                return False
            if not _is_finite_real(vel[0]) or not _is_finite_real(vel[1]):
                return False
        if not _is_finite_real(min_barrier_h) or not _is_finite_real(min_cbf_margin):
            return False
        if not isinstance(rejection_reasons, (list, tuple)) or not all(
            isinstance(r, str) for r in rejection_reasons
        ):
            return False
        if not isinstance(payload_sha256, str) or not isinstance(attestation_hmac, str):
            return False

        canonical_payload = _canonical_proof_payload(
            scenario_id=scenario_id,
            approved=approved,
            action=action,
            safe_velocities=safe_velocities,
            min_barrier_h=float(min_barrier_h),
            min_cbf_margin=float(min_cbf_margin),
            rejection_reasons=rejection_reasons,
            physical_execution_authorized=False,
        )
        expected_sha = _domain_sha256_hex(SHA256_DOMAIN_PREFIX, canonical_payload)
        if not hmac.compare_digest(payload_sha256, expected_sha):
            return False
        expected_hmac = _domain_hmac_sha256_hex(
            signing_channel,
            HMAC_DOMAIN_PREFIX,
            {
                "payload_sha256": expected_sha,
                "payload": canonical_payload,
            },
        )
        return hmac.compare_digest(attestation_hmac, expected_hmac)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Multi-Agent CBF Conflict Arbiter
# ---------------------------------------------------------------------------


class MultiAgentCBFArbiter:
    """Deterministic pairwise Control Barrier Function (CBF) conflict arbiter."""

    def __init__(
        self,
        safe_radius_m: float = 1.5,
        alpha: float = 1.0,
        *,
        max_iterations: int = 64,
        tolerance: float = 1e-9,
        signing_channel: str | bytes = DEFAULT_CBF_SIGNING_CHANNEL,
    ) -> None:
        if not _is_finite_real(safe_radius_m) or float(safe_radius_m) <= 0.0:
            raise ValueError("safe_radius_m must be a finite float > 0")
        if not _is_finite_real(alpha) or float(alpha) <= 0.0:
            raise ValueError("alpha must be a finite float > 0")
        if isinstance(max_iterations, bool) or not isinstance(max_iterations, int) or max_iterations < 0:
            raise ValueError("max_iterations must be an integer >= 0")
        if not _is_finite_real(tolerance) or float(tolerance) < 0.0:
            raise ValueError("tolerance must be a finite float >= 0")
        _normalize_signing_channel(signing_channel)

        self.safe_radius_m = float(safe_radius_m)
        self.alpha = float(alpha)
        self.max_iterations = max_iterations
        self.tolerance = float(tolerance)
        self._signing_channel = signing_channel

    def _seal_bundle(
        self,
        *,
        scenario_id: str,
        approved: bool,
        action: str,
        safe_velocities: dict[str, tuple[float, float]],
        min_barrier_h: float,
        min_cbf_margin: float,
        rejection_reasons: Sequence[str],
    ) -> CBFProofBundle:
        ordered_velocities: dict[str, tuple[float, float]] = {
            aid: (
                0.0 if float(vel[0]) == 0.0 else float(vel[0]),
                0.0 if float(vel[1]) == 0.0 else float(vel[1]),
            )
            for aid, vel in sorted(safe_velocities.items())
        }
        reasons_tuple = tuple(dict.fromkeys(str(r) for r in rejection_reasons))
        clean_h = 0.0 if float(min_barrier_h) == 0.0 else float(min_barrier_h)
        clean_margin = 0.0 if float(min_cbf_margin) == 0.0 else float(min_cbf_margin)

        canonical_payload = _canonical_proof_payload(
            scenario_id=scenario_id,
            approved=approved,
            action=action,
            safe_velocities=ordered_velocities,
            min_barrier_h=clean_h,
            min_cbf_margin=clean_margin,
            rejection_reasons=reasons_tuple,
            physical_execution_authorized=False,
        )
        payload_sha256 = _domain_sha256_hex(SHA256_DOMAIN_PREFIX, canonical_payload)
        attestation_hmac = _domain_hmac_sha256_hex(
            self._signing_channel,
            HMAC_DOMAIN_PREFIX,
            {
                "payload_sha256": payload_sha256,
                "payload": canonical_payload,
            },
        )
        return CBFProofBundle(
            scenario_id=scenario_id,
            approved=approved,
            action=action,
            safe_velocities=ordered_velocities,
            min_barrier_h=clean_h,
            min_cbf_margin=clean_margin,
            rejection_reasons=reasons_tuple,
            payload_sha256=payload_sha256,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )

    def _pairwise_metrics(
        self,
        agents: list[AgentKinematics2D],
        velocities: Mapping[str, tuple[float, float]],
    ) -> tuple[float, float]:
        r_sq = self.safe_radius_m * self.safe_radius_m
        min_h = math.inf
        min_margin = math.inf
        count = len(agents)
        for i in range(count):
            ai = agents[i]
            vxi, vyi = velocities[ai.agent_id]
            for j in range(i + 1, count):
                aj = agents[j]
                vxj, vyj = velocities[aj.agent_id]
                dx = float(ai.x) - float(aj.x)
                dy = float(ai.y) - float(aj.y)
                h_ij = dx * dx + dy * dy - r_sq
                h_dot_ij = 2.0 * (dx * (vxi - vxj) + dy * (vyi - vyj))
                margin_ij = h_dot_ij + self.alpha * h_ij
                if h_ij < min_h:
                    min_h = h_ij
                if margin_ij < min_margin:
                    min_margin = margin_ij
        return min_h, min_margin

    def verify_proof(self, proof: CBFProofBundle | Mapping[str, Any]) -> bool:
        return verify_cbf_proof_bundle(proof, signing_channel=self._signing_channel)

    def arbitrate(
        self,
        agents: Sequence[AgentKinematics2D],
        *,
        scenario_id: str = "unnamed_scenario",
    ) -> CBFProofBundle:
        """Arbitrate 2D multi-agent velocity commands under pairwise CBF constraints."""
        reasons: list[str] = []

        clean_scenario_id = scenario_id if isinstance(scenario_id, str) else ""
        if not _is_nonempty_str(clean_scenario_id):
            reasons.append(REASON_INVALID_SCENARIO_ID)

        agent_list = list(agents)
        if len(agent_list) < 2:
            reasons.append(REASON_INSUFFICIENT_AGENTS)

        seen_ids: set[str] = set()
        zero_velocities: dict[str, tuple[float, float]] = {}

        for agent in agent_list:
            if not isinstance(agent, AgentKinematics2D):
                reasons.append(REASON_NON_FINITE_KINEMATICS)
                continue
            if agent.physical_execution_authorized is not False:
                reasons.append(REASON_PHYSICAL_AUTH_FORBIDDEN)
            if not _is_nonempty_str(agent.agent_id):
                reasons.append(REASON_INVALID_AGENT_ID)
            else:
                if agent.agent_id in seen_ids:
                    reasons.append(REASON_DUPLICATE_AGENT_ID)
                seen_ids.add(agent.agent_id)
                zero_velocities[agent.agent_id] = (0.0, 0.0)

            numeric_fields = (
                agent.x,
                agent.y,
                agent.vx_cmd,
                agent.vy_cmd,
                agent.max_speed_mps,
            )
            if not all(_is_finite_real(v) for v in numeric_fields):
                reasons.append(REASON_NON_FINITE_KINEMATICS)
            elif float(agent.max_speed_mps) <= 0.0:
                reasons.append(REASON_INVALID_MAX_SPEED)

        if reasons:
            return self._seal_bundle(
                scenario_id=clean_scenario_id,
                approved=False,
                action=ACTION_MULTI_AGENT_ALL_STOP,
                safe_velocities=zero_velocities,
                min_barrier_h=0.0,
                min_cbf_margin=0.0,
                rejection_reasons=reasons,
            )

        ordered_agents = sorted(agent_list, key=lambda a: a.agent_id)
        zero_velocities = {a.agent_id: (0.0, 0.0) for a in ordered_agents}

        # Check initial barrier h_ij >= 0 across all pairs
        initial_min_h, stop_min_margin = self._pairwise_metrics(ordered_agents, zero_velocities)
        if initial_min_h < 0.0:
            return self._seal_bundle(
                scenario_id=clean_scenario_id,
                approved=False,
                action=ACTION_MULTI_AGENT_ALL_STOP,
                safe_velocities=zero_velocities,
                min_barrier_h=initial_min_h,
                min_cbf_margin=stop_min_margin,
                rejection_reasons=(REASON_INITIAL_SAFETY_RADIUS_BREACHED,),
            )

        # Clamp nominal commands to max_speed_mps
        nominal_velocities: dict[str, tuple[float, float]] = {
            a.agent_id: _clamp_velocity(float(a.vx_cmd), float(a.vy_cmd), float(a.max_speed_mps))
            for a in ordered_agents
        }

        nom_min_h, nom_min_margin = self._pairwise_metrics(ordered_agents, nominal_velocities)
        if nom_min_margin >= 0.0:
            return self._seal_bundle(
                scenario_id=clean_scenario_id,
                approved=True,
                action=ACTION_NOMINAL_SAFE_PASS,
                safe_velocities=nominal_velocities,
                min_barrier_h=nom_min_h,
                min_cbf_margin=nom_min_margin,
                rejection_reasons=(),
            )

        # Iterative pairwise projection along separating normal vectors
        velocities = dict(nominal_velocities)
        r_sq = self.safe_radius_m * self.safe_radius_m
        count = len(ordered_agents)
        projection_slack = max(self.tolerance, 1e-9)

        for _ in range(self.max_iterations):
            any_violation = False
            for i in range(count):
                ai = ordered_agents[i]
                for j in range(i + 1, count):
                    aj = ordered_agents[j]
                    vxi, vyi = velocities[ai.agent_id]
                    vxj, vyj = velocities[aj.agent_id]
                    dx = float(ai.x) - float(aj.x)
                    dy = float(ai.y) - float(aj.y)
                    dist_sq = dx * dx + dy * dy
                    h_ij = dist_sq - r_sq
                    h_dot_ij = 2.0 * (dx * (vxi - vxj) + dy * (vyi - vyj))
                    margin_ij = h_dot_ij + self.alpha * h_ij
                    if margin_ij < 0.0:
                        any_violation = True
                        dist = math.sqrt(dist_sq)
                        nx = dx / dist
                        ny = dy / dist
                        # Required increase in relative normal velocity (v_i - v_j) . n
                        delta_v_n = (-margin_ij) / (2.0 * dist) + projection_slack
                        half_dv = 0.5 * delta_v_n
                        vxi_new, vyi_new = _clamp_velocity(
                            vxi + half_dv * nx,
                            vyi + half_dv * ny,
                            float(ai.max_speed_mps),
                        )
                        vxj_new, vyj_new = _clamp_velocity(
                            vxj - half_dv * nx,
                            vyj - half_dv * ny,
                            float(aj.max_speed_mps),
                        )
                        velocities[ai.agent_id] = (vxi_new, vyi_new)
                        velocities[aj.agent_id] = (vxj_new, vyj_new)
            if not any_violation:
                break

        proj_min_h, proj_min_margin = self._pairwise_metrics(ordered_agents, velocities)
        speeds_valid = all(
            math.hypot(velocities[a.agent_id][0], velocities[a.agent_id][1])
            <= float(a.max_speed_mps) + 1e-9
            for a in ordered_agents
        )

        if proj_min_margin >= -self.tolerance and speeds_valid:
            return self._seal_bundle(
                scenario_id=clean_scenario_id,
                approved=True,
                action=ACTION_CBF_SAFE_PROJECTION,
                safe_velocities=velocities,
                min_barrier_h=proj_min_h,
                min_cbf_margin=proj_min_margin,
                rejection_reasons=(),
            )

        # Fail-closed fallback to MULTI_AGENT_ALL_STOP
        return self._seal_bundle(
            scenario_id=clean_scenario_id,
            approved=False,
            action=ACTION_MULTI_AGENT_ALL_STOP,
            safe_velocities=zero_velocities,
            min_barrier_h=initial_min_h,
            min_cbf_margin=stop_min_margin,
            rejection_reasons=(REASON_CBF_PROJECTION_INFEASIBLE,),
        )


# ---------------------------------------------------------------------------
# Deterministic v170.0.0 Verification Suite (5 Scenarios)
# ---------------------------------------------------------------------------


def run_v170_cbf_arbiter_suite() -> dict[str, Any]:
    """Run the 5 deterministic GPAI v170.0.0 multi-agent CBF arbiter scenarios."""
    arbiter = MultiAgentCBFArbiter(safe_radius_m=1.5, alpha=1.0)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Nominal safe pass (diverging agents outside safe radius)
    s1_agents = [
        AgentKinematics2D("amr_alpha", x=-2.0, y=0.0, vx_cmd=-0.8, vy_cmd=0.2, max_speed_mps=2.0),
        AgentKinematics2D("amr_beta", x=2.0, y=0.0, vx_cmd=0.8, vy_cmd=-0.2, max_speed_mps=2.0),
    ]
    s1_bundle = arbiter.arbitrate(s1_agents, scenario_id="nominal_safe_pass")
    s1_passed = (
        s1_bundle.approved is True
        and s1_bundle.action == ACTION_NOMINAL_SAFE_PASS
        and s1_bundle.min_barrier_h > 0.0
        and s1_bundle.min_cbf_margin >= 0.0
        and s1_bundle.physical_execution_authorized is False
        and arbiter.verify_proof(s1_bundle) is True
    )
    scenarios.append(
        {
            "scenario_id": "nominal_safe_pass",
            "passed": s1_passed,
            "proof": s1_bundle.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Head-on collision course resolved via CBF safe projection
    s2_agents = [
        AgentKinematics2D("amr_left", x=-1.0, y=0.0, vx_cmd=2.0, vy_cmd=0.0, max_speed_mps=2.0),
        AgentKinematics2D("amr_right", x=1.0, y=0.0, vx_cmd=-2.0, vy_cmd=0.0, max_speed_mps=2.0),
    ]
    s2_bundle = arbiter.arbitrate(s2_agents, scenario_id="head_on_cbf_safe_projection")
    s2_passed = (
        s2_bundle.approved is True
        and s2_bundle.action == ACTION_CBF_SAFE_PROJECTION
        and s2_bundle.min_barrier_h > 0.0
        and s2_bundle.min_cbf_margin >= -1e-9
        and s2_bundle.physical_execution_authorized is False
        and arbiter.verify_proof(s2_bundle) is True
    )
    scenarios.append(
        {
            "scenario_id": "head_on_cbf_safe_projection",
            "passed": s2_passed,
            "proof": s2_bundle.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: 3-agent symmetric intersection convergence resolved via projection
    s3_agents = [
        AgentKinematics2D("drone_a", x=1.5, y=0.0, vx_cmd=-1.8, vy_cmd=0.0, max_speed_mps=2.0),
        AgentKinematics2D("drone_b", x=-0.75, y=1.3, vx_cmd=0.9, vy_cmd=-1.56, max_speed_mps=2.0),
        AgentKinematics2D("drone_c", x=-0.75, y=-1.3, vx_cmd=0.9, vy_cmd=1.56, max_speed_mps=2.0),
    ]
    s3_bundle = arbiter.arbitrate(s3_agents, scenario_id="three_agent_intersection_projection")
    s3_passed = (
        s3_bundle.approved is True
        and s3_bundle.action == ACTION_CBF_SAFE_PROJECTION
        and s3_bundle.min_barrier_h >= 0.0
        and s3_bundle.min_cbf_margin >= -1e-9
        and len(s3_bundle.safe_velocities) == 3
        and s3_bundle.physical_execution_authorized is False
        and arbiter.verify_proof(s3_bundle) is True
    )
    scenarios.append(
        {
            "scenario_id": "three_agent_intersection_projection",
            "passed": s3_passed,
            "proof": s3_bundle.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Initial safety radius breach triggers fail-closed MULTI_AGENT_ALL_STOP
    s4_agents = [
        AgentKinematics2D("agv_1", x=0.0, y=0.0, vx_cmd=0.5, vy_cmd=0.0, max_speed_mps=1.5),
        AgentKinematics2D("agv_2", x=1.0, y=0.0, vx_cmd=-0.5, vy_cmd=0.0, max_speed_mps=1.5),
    ]
    s4_bundle = arbiter.arbitrate(s4_agents, scenario_id="initial_safety_radius_breached_all_stop")
    s4_all_zero = all(v == (0.0, 0.0) for v in s4_bundle.safe_velocities.values())
    s4_passed = (
        s4_bundle.approved is False
        and s4_bundle.action == ACTION_MULTI_AGENT_ALL_STOP
        and REASON_INITIAL_SAFETY_RADIUS_BREACHED in s4_bundle.rejection_reasons
        and s4_bundle.min_barrier_h < 0.0
        and s4_all_zero
        and s4_bundle.physical_execution_authorized is False
        and arbiter.verify_proof(s4_bundle) is True
    )
    if s4_bundle.approved or not s4_all_zero:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "initial_safety_radius_breached_all_stop",
            "passed": s4_passed,
            "proof": s4_bundle.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Malformed kinematics (NaN / duplicate ID) fail-closed + tamper rejection
    nan_bundle = arbiter.arbitrate(
        [
            AgentKinematics2D("bot_1", x=0.0, y=0.0, vx_cmd=float("nan"), vy_cmd=0.0, max_speed_mps=1.0),
            AgentKinematics2D("bot_2", x=3.0, y=0.0, vx_cmd=0.0, vy_cmd=0.0, max_speed_mps=1.0),
        ],
        scenario_id="nan_kinematics_fail_closed",
    )
    dup_bundle = arbiter.arbitrate(
        [
            AgentKinematics2D("dup_bot", x=0.0, y=0.0, vx_cmd=0.0, vy_cmd=0.0, max_speed_mps=1.0),
            AgentKinematics2D("dup_bot", x=3.0, y=0.0, vx_cmd=0.0, vy_cmd=0.0, max_speed_mps=1.0),
        ],
        scenario_id="duplicate_id_fail_closed",
    )

    tampered_hmac_dict = s2_bundle.to_dict()
    tampered_hmac_dict["attestation_hmac"] = "0" * 64
    hmac_tamper_accepted = arbiter.verify_proof(tampered_hmac_dict)

    tampered_phys_dict = s2_bundle.to_dict()
    tampered_phys_dict["physical_execution_authorized"] = True
    phys_tamper_accepted = arbiter.verify_proof(tampered_phys_dict)

    s5_passed = (
        nan_bundle.approved is False
        and nan_bundle.action == ACTION_MULTI_AGENT_ALL_STOP
        and REASON_NON_FINITE_KINEMATICS in nan_bundle.rejection_reasons
        and all(v == (0.0, 0.0) for v in nan_bundle.safe_velocities.values())
        and arbiter.verify_proof(nan_bundle) is True
        and dup_bundle.approved is False
        and dup_bundle.action == ACTION_MULTI_AGENT_ALL_STOP
        and REASON_DUPLICATE_AGENT_ID in dup_bundle.rejection_reasons
        and arbiter.verify_proof(dup_bundle) is True
        and hmac_tamper_accepted is False
        and phys_tamper_accepted is False
    )
    if nan_bundle.approved or dup_bundle.approved or hmac_tamper_accepted or phys_tamper_accepted:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "malformed_inputs_and_tamper_rejected",
            "passed": s5_passed,
            "nan_proof": nan_bundle.to_dict(),
            "duplicate_proof": dup_bundle.to_dict(),
            "hmac_tamper_accepted": hmac_tamper_accepted,
            "phys_tamper_accepted": phys_tamper_accepted,
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(s["passed"] for s in scenarios) and fail_open_count == 0
    suite_body: dict[str, Any] = {
        "schema_version": CBF_ARBITER_SUITE_SCHEMA,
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
    "ACTION_CBF_SAFE_PROJECTION",
    "ACTION_MULTI_AGENT_ALL_STOP",
    "ACTION_NOMINAL_SAFE_PASS",
    "AgentKinematics2D",
    "CBFProofBundle",
    "CBF_ARBITER_SUITE_SCHEMA",
    "CBF_PROOF_BUNDLE_SCHEMA",
    "DEFAULT_CBF_SIGNING_CHANNEL",
    "MultiAgentCBFArbiter",
    "REASON_CBF_PROJECTION_INFEASIBLE",
    "REASON_DUPLICATE_AGENT_ID",
    "REASON_INITIAL_SAFETY_RADIUS_BREACHED",
    "REASON_INSUFFICIENT_AGENTS",
    "REASON_INVALID_AGENT_ID",
    "REASON_INVALID_MAX_SPEED",
    "REASON_INVALID_SCENARIO_ID",
    "REASON_NON_FINITE_KINEMATICS",
    "REASON_PHYSICAL_AUTH_FORBIDDEN",
    "VALID_ACTIONS",
    "run_v170_cbf_arbiter_suite",
    "verify_cbf_proof_bundle",
]
