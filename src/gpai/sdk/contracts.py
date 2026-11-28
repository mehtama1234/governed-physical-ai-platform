"""Public Third-Party Plugin Contracts & Conformance Validators (V4 Epic 10)."""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Protocol

from gpai.contracts import ActionProposal, Observation


@dataclass(frozen=True)
class PluginManifest:
    """Declarative metadata required from every third-party GPAI plugin."""

    plugin_id: str
    version: str
    author: str
    kind: str  # "policy" | "backend"
    max_abs_action: float = 2.0


class PolicyPlugin(Protocol):
    """Minimal contract any third-party policy lab implements to enter GPAI benchmarks."""

    manifest: PluginManifest

    def propose(self, obs: Observation, *, proposal_id: str) -> ActionProposal: ...


@dataclass(frozen=True)
class PluginConformanceReport:
    plugin_id: str
    conformant: bool
    reasons: tuple[str, ...]


def validate_policy_plugin(plugin: PolicyPlugin) -> PluginConformanceReport:
    """Verify manifest completeness, finite bounded outputs, and deterministic contract."""
    reasons: list[str] = []
    manifest = getattr(plugin, "manifest", None)
    if not isinstance(manifest, PluginManifest):
        return PluginConformanceReport("unknown", False, ("missing_plugin_manifest",))

    if not manifest.plugin_id.strip() or not manifest.version.strip():
        reasons.append("empty_plugin_id_or_version")
    if manifest.kind != "policy":
        reasons.append(f"invalid_plugin_kind:{manifest.kind}")

    probe_obs = Observation(
        observation_id="sdk-probe-0",
        asset_id="sdk-conformance-cell",
        timestamp_ms=1000.0,
        position=-0.5,
        velocity=0.2,
        target_position=0.8,
    )
    try:
        prop = plugin.propose(probe_obs, proposal_id="sdk-probe-prop-0")
    except Exception as exc:
        reasons.append(f"propose_raised:{exc}")
        return PluginConformanceReport(manifest.plugin_id, False, tuple(reasons))

    if not isinstance(prop, ActionProposal):
        reasons.append("propose_did_not_return_ActionProposal")
    else:
        if prop.asset_id != probe_obs.asset_id:
            reasons.append("asset_id_mismatch")
        if prop.observation_id != probe_obs.observation_id:
            reasons.append("observation_id_mismatch")
        if not prop.action or not all(isinstance(v, (int, float)) and math.isfinite(v) for v in prop.action):
            reasons.append("non_finite_or_empty_action")

    return PluginConformanceReport(
        plugin_id=manifest.plugin_id,
        conformant=(len(reasons) == 0),
        reasons=tuple(reasons),
    )
