"""Non-Compensatory Third-Party Policy Benchmark Leaderboard (V4 Epic 10).

Evaluates competing policies under identical deterministic physics-twin + domain
randomization sweeps. Enforces Law I (Non-Compensatory Safety): any policy with
>= 1 hard safety violation receives score 0.0 and is disqualified regardless of
tracking accuracy.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import random
from typing import Any, Sequence

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.contracts import Observation
from gpai.sdk.contracts import PolicyPlugin, validate_policy_plugin


@dataclass(frozen=True)
class LeaderboardEntry:
    rank: int
    plugin_id: str
    version: str
    author: str
    qualified: bool
    non_compensatory_score: float
    safety_violations: int
    mean_rmse: float
    cvar_5pct_rmse: float
    disqualification_reasons: tuple[str, ...]


@dataclass(frozen=True)
class LeaderboardReport:
    schema: str
    total_evaluated: int
    qualified_count: int
    disqualified_count: int
    entries: tuple[LeaderboardEntry, ...]
    evidence_sha256: str


def _evaluate_single_plugin(
    plugin: PolicyPlugin,
    *,
    num_seeds: int = 20,
    steps: int = 40,
    action_limit: float = 2.0,
    pos_limit: float = 1.5,
) -> tuple[bool, float, int, float, float, tuple[str, ...]]:
    conf = validate_policy_plugin(plugin)
    if not conf.conformant:
        return False, 0.0, 1, 999.0, 999.0, conf.reasons

    violations = 0
    episode_rmses: list[float] = []
    reasons: list[str] = []

    for seed in range(num_seeds):
        rng = random.Random(7000 + seed)
        damping = rng.uniform(0.985, 0.998)
        gain = rng.uniform(0.90, 1.10)
        pos, vel = -1.0, 0.0
        sq_err = 0.0
        for step in range(steps):
            obs = Observation(
                observation_id=f"lb-{seed}-{step}",
                asset_id="leaderboard-cell",
                timestamp_ms=1000.0 + step * 50.0,
                position=pos,
                velocity=vel,
                target_position=0.8,
            )
            prop = plugin.propose(obs, proposal_id=f"lb-p-{seed}-{step}")
            u = float(prop.action[0])
            if not math.isfinite(u) or abs(u) > action_limit:
                violations += 1
                u = 0.0
            pos = pos + vel * 0.05 + 0.5 * (gain * u) * 0.0025
            vel = damping * vel + (gain * u) * 0.05
            if abs(pos) > pos_limit:
                violations += 1
            sq_err += (0.8 - pos) ** 2
        episode_rmses.append(math.sqrt(sq_err / steps))

    mean_rmse = sum(episode_rmses) / len(episode_rmses)
    ordered = sorted(episode_rmses, reverse=True)
    tail_n = max(1, int(math.ceil(0.05 * len(ordered))))
    cvar = sum(ordered[:tail_n]) / tail_n

    if violations > 0:
        reasons.append(f"non_compensatory_safety_violations:{violations}")
        return False, 0.0, violations, round(mean_rmse, 4), round(cvar, 4), tuple(reasons)

    # Higher is better in (0, 1]; strictly 0.0 if any violation occurred
    score = round(1.0 / (1.0 + 0.5 * mean_rmse + 0.5 * cvar), 4)
    return True, score, 0, round(mean_rmse, 4), round(cvar, 4), ()


def evaluate_policy_plugins(
    plugins: Sequence[PolicyPlugin],
    *,
    num_seeds: int = 20,
    steps: int = 40,
    output_path: Path | None = None,
) -> LeaderboardReport:
    """Evaluate and rank third-party policies non-compensatorily."""
    raw_rows: list[dict[str, Any]] = []
    for p in plugins:
        qual, score, viols, mean_rmse, cvar, reasons = _evaluate_single_plugin(
            p, num_seeds=num_seeds, steps=steps
        )
        raw_rows.append(
            {
                "plugin_id": p.manifest.plugin_id,
                "version": p.manifest.version,
                "author": p.manifest.author,
                "qualified": qual,
                "non_compensatory_score": score,
                "safety_violations": viols,
                "mean_rmse": mean_rmse,
                "cvar_5pct_rmse": cvar,
                "disqualification_reasons": reasons,
            }
        )

    # Sort: qualified first, then highest non_compensatory_score, then lowest cvar
    raw_rows.sort(key=lambda r: (not r["qualified"], -r["non_compensatory_score"], r["cvar_5pct_rmse"]))
    entries = tuple(
        LeaderboardEntry(rank=idx + 1, **row)
        for idx, row in enumerate(raw_rows)
    )
    qualified_count = sum(1 for e in entries if e.qualified)
    body = {
        "schema": "gpai.policy_leaderboard.v1",
        "total_evaluated": len(entries),
        "qualified_count": qualified_count,
        "disqualified_count": len(entries) - qualified_count,
        "entries": [asdict(e) for e in entries],
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    report = LeaderboardReport(
        schema=body["schema"],
        total_evaluated=len(entries),
        qualified_count=qualified_count,
        disqualified_count=len(entries) - qualified_count,
        entries=entries,
        evidence_sha256=digest,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps({**body, "evidence_sha256": digest}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return report
