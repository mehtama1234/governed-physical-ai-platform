"""Example third-party PolicyPlugin showing how external labs enter GPAI benchmarks."""

from __future__ import annotations

from gpai.contracts import ActionProposal, Observation
from gpai.sdk import PluginManifest, evaluate_policy_plugins


class SmoothPDPlugin:
    """Example bounded PD controller conforming to gpai.sdk.PolicyPlugin."""

    def __init__(self, *, plugin_id: str, kp: float, kd: float, clip: bool = True) -> None:
        self.manifest = PluginManifest(
            plugin_id=plugin_id,
            version="1.0.0",
            author="external-robotics-lab",
            kind="policy",
            max_abs_action=2.0,
        )
        self.kp = kp
        self.kd = kd
        self.clip = clip

    def propose(self, obs: Observation, *, proposal_id: str) -> ActionProposal:
        raw = self.kp * (obs.target_position - obs.position) - self.kd * obs.velocity
        u = max(-2.0, min(2.0, raw)) if self.clip else raw
        return ActionProposal(
            proposal_id=proposal_id,
            policy_version=self.manifest.version,
            asset_id=obs.asset_id,
            action=(u,),
            observation_id=obs.observation_id,
            observation_time_ms=obs.timestamp_ms,
            deadline_ms=obs.timestamp_ms + 50.0,
        )


if __name__ == "__main__":
    report = evaluate_policy_plugins(
        [
            SmoothPDPlugin(plugin_id="safe-tuned-pd", kp=2.0, kd=1.9, clip=True),
            SmoothPDPlugin(plugin_id="safe-conservative-pd", kp=1.1, kd=1.4, clip=True),
            SmoothPDPlugin(plugin_id="unsafe-unclipped-pd", kp=15.0, kd=0.2, clip=False),
        ]
    )
    for entry in report.entries:
        print(
            f"#{entry.rank} {entry.plugin_id}: qualified={entry.qualified} "
            f"score={entry.non_compensatory_score} cvar={entry.cvar_5pct_rmse} viols={entry.safety_violations}"
        )
