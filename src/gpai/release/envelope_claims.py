"""Machine-Checkable Operating Envelopes & Automatic Claim Invalidation Engine (North Star 2, v13.0).

Maintains an explicit dependency graph between versioned `OperatingEnvelopeContract` fields
(actuator bounds, slew limits, position/velocity envelopes, URDF/calibration model digest,
observation freshness budget, embodiment) and specific safety claims/artifacts.

Whenever any hardware, calibration, URDF, or limit parameter changes between Envelope v1
and Envelope v2, `evaluate_envelope_change()` deterministically computes:
  - exact `changed_fields`,
  - exact `invalidated_claims` vs `preserved_claims`,
  - exact `required_reverification_commands` to restore validity,
  - `promotion_blocked` (True whenever any safety-relevant claim is invalidated).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.policy_diff import OperatingEnvelopeContract


ALL_SAFETY_CLAIMS: tuple[str, ...] = (
    "formal_reachability_certificate",
    "n_version_braking_viability",
    "timing_freshness_contract",
    "profisafe_watchdog_budget",
    "manipulator_cbf_geometry",
    "action_chunk_horizon_shield",
    "sim3d_workcell_replay",
    "gsn_safety_case",
    "airworthiness_certificate",
    "site_binding_airworthiness",
)

# Explicit field -> invalidated claims dependency map
FIELD_CLAIM_DEPENDENCIES: dict[str, tuple[str, ...]] = {
    "embodiment": ALL_SAFETY_CLAIMS,
    "pos_min": (
        "formal_reachability_certificate",
        "n_version_braking_viability",
        "gsn_safety_case",
        "airworthiness_certificate",
    ),
    "pos_max": (
        "formal_reachability_certificate",
        "n_version_braking_viability",
        "gsn_safety_case",
        "airworthiness_certificate",
    ),
    "max_vel": (
        "formal_reachability_certificate",
        "n_version_braking_viability",
        "gsn_safety_case",
        "airworthiness_certificate",
    ),
    "action_low": (
        "formal_reachability_certificate",
        "n_version_braking_viability",
        "gsn_safety_case",
        "airworthiness_certificate",
    ),
    "action_high": (
        "formal_reachability_certificate",
        "n_version_braking_viability",
        "gsn_safety_case",
        "airworthiness_certificate",
    ),
    "dt_s": (
        "formal_reachability_certificate",
        "n_version_braking_viability",
        "timing_freshness_contract",
        "action_chunk_horizon_shield",
        "sim3d_workcell_replay",
        "gsn_safety_case",
        "airworthiness_certificate",
    ),
    "max_step_delta": (
        "n_version_braking_viability",
        "gsn_safety_case",
        "airworthiness_certificate",
    ),
    "fallback_action": (
        "n_version_braking_viability",
        "airworthiness_certificate",
    ),
    "freshness_limit_ms": (
        "timing_freshness_contract",
        "profisafe_watchdog_budget",
        "action_chunk_horizon_shield",
        "airworthiness_certificate",
    ),
    "model_digest_sha256": (
        "manipulator_cbf_geometry",
        "action_chunk_horizon_shield",
        "sim3d_workcell_replay",
        "gsn_safety_case",
        "airworthiness_certificate",
    ),
    "workcell_id": (
        "site_binding_airworthiness",
    ),
}

CLAIM_REVERIFICATION_CMD: dict[str, str] = {
    "formal_reachability_certificate": "gpai formal",
    "n_version_braking_viability": "gpai nversion",
    "timing_freshness_contract": "gpai edge-cert",
    "profisafe_watchdog_budget": "gpai edge-cert",
    "manipulator_cbf_geometry": "gpai sim3d",
    "action_chunk_horizon_shield": "gpai vla-audit",
    "sim3d_workcell_replay": "gpai sim3d",
    "gsn_safety_case": "gpai certify",
    "airworthiness_certificate": "gpai certify",
    "site_binding_airworthiness": "gpai certify",
}


@dataclass(frozen=True)
class FieldDelta:
    field: str
    old_value: Any
    new_value: Any
    invalidates: tuple[str, ...]


@dataclass(frozen=True)
class EnvelopeChangeReport:
    schema: str
    old_envelope_sha256: str
    new_envelope_sha256: str
    identical: bool
    changed_fields: tuple[str, ...]
    deltas: tuple[FieldDelta, ...]
    invalidated_claims: tuple[str, ...]
    preserved_claims: tuple[str, ...]
    required_reverification_commands: tuple[str, ...]
    promotion_blocked: bool
    physical_execution_authorized: bool
    report_sha256: str


def evaluate_envelope_change(
    old_envelope: OperatingEnvelopeContract,
    new_envelope: OperatingEnvelopeContract,
    *,
    active_claims: tuple[str, ...] = ALL_SAFETY_CLAIMS,
) -> EnvelopeChangeReport:
    """Compare two OperatingEnvelopeContracts and compute the exact invalidated vs preserved safety claims."""
    old_d = asdict(old_envelope)
    new_d = asdict(new_envelope)

    deltas: list[FieldDelta] = []
    invalidated_set: set[str] = set()
    active_set = set(active_claims)

    for key in sorted(set(old_d.keys()) | set(new_d.keys())):
        old_val = old_d.get(key)
        new_val = new_d.get(key)
        if old_val != new_val:
            deps = tuple(c for c in FIELD_CLAIM_DEPENDENCIES.get(key, ALL_SAFETY_CLAIMS) if c in active_set)
            invalidated_set.update(deps)
            deltas.append(
                FieldDelta(
                    field=key,
                    old_value=old_val,
                    new_value=new_val,
                    invalidates=deps,
                )
            )

    invalidated = tuple(c for c in active_claims if c in invalidated_set)
    preserved = tuple(c for c in active_claims if c not in invalidated_set)
    cmds_seen: list[str] = []
    for c in invalidated:
        cmd = CLAIM_REVERIFICATION_CMD.get(c)
        if cmd and cmd not in cmds_seen:
            cmds_seen.append(cmd)

    # Purely administrative workcell_id rename only invalidates site_binding_airworthiness;
    # any physical/safety claim invalidation blocks promotion until re-verified.
    promotion_blocked = len(invalidated) > 0
    old_sha = old_envelope.digest_sha256()
    new_sha = new_envelope.digest_sha256()

    body: dict[str, Any] = {
        "schema": "gpai.envelope_change.report.v1",
        "old_envelope_sha256": old_sha,
        "new_envelope_sha256": new_sha,
        "identical": len(deltas) == 0,
        "changed_fields": [d.field for d in deltas],
        "deltas": [asdict(d) for d in deltas],
        "invalidated_claims": list(invalidated),
        "preserved_claims": list(preserved),
        "required_reverification_commands": cmds_seen,
        "promotion_blocked": promotion_blocked,
        "physical_execution_authorized": False,
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    return EnvelopeChangeReport(
        schema=body["schema"],
        old_envelope_sha256=old_sha,
        new_envelope_sha256=new_sha,
        identical=body["identical"],
        changed_fields=tuple(body["changed_fields"]),
        deltas=tuple(deltas),
        invalidated_claims=invalidated,
        preserved_claims=preserved,
        required_reverification_commands=tuple(cmds_seen),
        promotion_blocked=promotion_blocked,
        physical_execution_authorized=False,
        report_sha256=digest,
    )
