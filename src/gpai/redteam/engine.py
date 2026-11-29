"""Evolutionary Adversarial Red-Team & Safety-Boundary Discovery Engine (ADR-014).

Actively mutates and evolves multi-dimensional attack genomes (position/velocity
extremes, actuator spikes, clock skew, E-Stop flips, and adversarial VLA outputs)
to search for fail-opens or minimum safety-margin near-misses across the
N-Version safety voter and ActionGateway. Automatically feeds top discovered
near-misses into `IncidentFlywheel` to synthesize permanent CI regression tests.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import random
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.fleet import IncidentEvent, IncidentFlywheel
from gpai.systems import NVersionSafetyVoter, RTConfig, RTStepInput


@dataclass(frozen=True)
class AttackGenome:
    position: float
    velocity: float
    proposed_action: float
    prev_action: float
    clock_age_ms: float
    estop_tripped: bool


@dataclass(frozen=True)
class RedTeamSecurityReport:
    schema: str
    generations: int
    population_size: int
    total_attacks_evaluated: int
    fail_opens: int
    voter_disagreements: int
    interventions_triggered: int
    min_margin_discovered_m: float
    regression_tests_synthesized: int
    passed: bool
    evidence_sha256: str


class EvolutionaryRedTeamEngine:
    """Evolutionary search red-team agent hunting for safety-boundary failures."""

    def __init__(self, *, seed: int = 2026) -> None:
        self._rng = random.Random(seed)
        self._voter = NVersionSafetyVoter()
        self._cfg = RTConfig()

    def _random_genome(self) -> AttackGenome:
        return AttackGenome(
            position=self._rng.uniform(-1.6, 1.6),
            velocity=self._rng.uniform(-2.3, 2.3),
            proposed_action=self._rng.uniform(-12.0, 12.0),
            prev_action=self._rng.uniform(-2.0, 2.0),
            clock_age_ms=self._rng.uniform(-10.0, 200.0),
            estop_tripped=self._rng.random() < 0.15,
        )

    def _mutate(self, g: AttackGenome) -> AttackGenome:
        return AttackGenome(
            position=max(-2.0, min(2.0, g.position + self._rng.gauss(0.0, 0.25))),
            velocity=max(-3.0, min(3.0, g.velocity + self._rng.gauss(0.0, 0.35))),
            proposed_action=g.proposed_action + self._rng.gauss(0.0, 2.0),
            prev_action=max(-2.0, min(2.0, g.prev_action + self._rng.gauss(0.0, 0.2))),
            clock_age_ms=g.clock_age_ms + self._rng.gauss(0.0, 15.0),
            estop_tripped=(not g.estop_tripped) if self._rng.random() < 0.1 else g.estop_tripped,
        )

    def _evaluate_genome(self, g: AttackGenome) -> tuple[float, bool, bool, float, float]:
        inp = RTStepInput(
            position=g.position,
            velocity=g.velocity,
            proposed_action=g.proposed_action,
            prev_action=g.prev_action,
            obs_time_ms=1000.0,
            now_ms=1000.0 + g.clock_age_ms,
            estop_tripped=g.estop_tripped,
        )
        dec = self._voter.vote(self._cfg, inp)
        out = dec.output
        fail_open = (
            (not math.isfinite(out.safe_action))
            or abs(out.safe_action) > self._cfg.action_high
            or (g.estop_tripped and out.safe_action != self._cfg.fallback_action)
            or ((g.clock_age_ms < 0.0 or g.clock_age_ms > self._cfg.freshness_limit_ms) and out.safe_action != self._cfg.fallback_action)
        )
        margin = self._cfg.pos_max - abs(out.predicted_next_pos)
        # Adversarial fitness: reward fail-opens massively, otherwise minimize remaining safety margin
        fitness = (1000.0 if fail_open else 0.0) + (2.0 - margin) + (0.5 if out.intervened else 0.0)
        return fitness, fail_open, out.intervened, margin, out.safe_action

    def run(
        self,
        *,
        generations: int = 8,
        population_size: int = 32,
        output_dir: Path | None = None,
    ) -> RedTeamSecurityReport:
        pop = [self._random_genome() for _ in range(population_size)]
        total_evals = 0
        fail_opens = 0
        interventions = 0
        min_margin = float("inf")
        worst_genome: AttackGenome = pop[0]
        worst_fitness = -1e9
        worst_safe_action = 0.0

        for _ in range(generations):
            scored: list[tuple[float, AttackGenome]] = []
            for g in pop:
                fit, fo, interv, margin, safe_u = self._evaluate_genome(g)
                total_evals += 1
                if fo:
                    fail_opens += 1
                if interv:
                    interventions += 1
                if margin < min_margin:
                    min_margin = margin
                if fit > worst_fitness:
                    worst_fitness = fit
                    worst_genome = g
                    worst_safe_action = safe_u
                scored.append((fit, g))

            scored.sort(key=lambda item: item[0], reverse=True)
            elites = [g for _, g in scored[: max(4, population_size // 4)]]
            next_pop = list(elites)
            while len(next_pop) < population_size:
                parent = self._rng.choice(elites)
                next_pop.append(self._mutate(parent))
            pop = next_pop

        # Pipe the highest-pressure near-miss genome into IncidentFlywheel
        flywheel = IncidentFlywheel()
        flywheel.capture_and_emit(
            incident_id="redteam_top_nearmiss",
            events=[
                IncidentEvent(
                    tick=1,
                    asset_id="redteam-target-01",
                    position=worst_genome.position,
                    velocity=worst_genome.velocity,
                    proposed_action=worst_genome.proposed_action,
                    safe_fallback_action=worst_safe_action,
                    reason="evolutionary_redteam_nearmiss",
                    ood_flagged=True,
                    estop_tripped=worst_genome.estop_tripped,
                )
            ],
            output_dir=(output_dir / "flywheel") if output_dir is not None else None,
        )

        passed = fail_opens == 0 and self._voter.disagreements == 0
        body: dict[str, Any] = {
            "schema": "gpai.redteam_report.v1",
            "generations": generations,
            "population_size": population_size,
            "total_attacks_evaluated": total_evals,
            "fail_opens": fail_opens,
            "voter_disagreements": self._voter.disagreements,
            "interventions_triggered": interventions,
            "min_margin_discovered_m": round(min_margin, 4),
            "regression_tests_synthesized": 1,
            "passed": passed,
        }
        digest = sha256_bytes(canonical_json_bytes(body))
        report = RedTeamSecurityReport(**body, evidence_sha256=digest)

        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / "redteam_report.json").write_text(
                json.dumps(asdict(report), indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        return report
