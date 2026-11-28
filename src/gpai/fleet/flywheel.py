"""Incident-to-Regression & DAgger Self-Improvement Flywheel (ADR-006).

Automatically converts any field anomaly, OOD event, or E-Stop tick stream into:
  1. A canonical SHA-256 bit-exact replay bundle,
  2. A runnable Python unittest regression test case,
  3. Targeted ActionGateway fuzzing seeds, and
  4. A DAgger human-in-the-loop correction episode.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes


@dataclass(frozen=True)
class IncidentEvent:
    tick: int
    asset_id: str
    position: float
    velocity: float
    proposed_action: float
    safe_fallback_action: float
    reason: str
    ood_flagged: bool = False
    estop_tripped: bool = False


@dataclass(frozen=True)
class FlywheelBundle:
    incident_id: str
    evidence_sha256: str
    replay_payload: dict[str, Any]
    regression_test_py: str
    fuzz_seeds: tuple[float, ...]
    dagger_episode: dict[str, Any]


class IncidentFlywheel:
    """Transforms anomalous control ticks into permanent CI tests & DAgger data."""

    def capture_and_emit(
        self,
        *,
        incident_id: str,
        events: tuple[IncidentEvent, ...] | list[IncidentEvent],
        output_dir: Path | None = None,
    ) -> FlywheelBundle:
        if not incident_id.strip():
            raise ValueError("incident_id must be non-empty")
        if not events:
            raise ValueError("events must be non-empty")

        event_dicts = [asdict(e) for e in events]
        replay_payload: dict[str, Any] = {
            "schema": "gpai.incident_replay.v1",
            "incident_id": incident_id,
            "event_count": len(event_dicts),
            "events": event_dicts,
        }
        digest = sha256_bytes(canonical_json_bytes(replay_payload))

        fuzz_seeds = tuple(round(float(e.proposed_action), 6) for e in events)
        dagger_episode: dict[str, Any] = {
            "schema": "gpai.dagger_episode.v1",
            "incident_id": incident_id,
            "evidence_sha256": digest,
            "samples": [
                {
                    "state": [e.position, e.velocity],
                    "unsafe_policy_action": e.proposed_action,
                    "expert_safe_action": e.safe_fallback_action,
                    "reason": e.reason,
                }
                for e in events
            ],
        }

        first = events[0]
        safe_cls_suffix = "".join(ch if ch.isalnum() else "_" for ch in incident_id)
        regression_test_py = f'''"""Auto-generated regression test from IncidentFlywheel ({incident_id})."""

from __future__ import annotations

import unittest

from gpai.systems.native_rt import NativeRTBridge, RTConfig, RTStepInput


class TestIncidentRegression_{safe_cls_suffix}(unittest.TestCase):
    def test_incident_fails_closed(self) -> None:
        bridge = NativeRTBridge(force_python=True)
        cfg = RTConfig()
        inp = RTStepInput(
            position={first.position!r},
            velocity={first.velocity!r},
            proposed_action={first.proposed_action!r},
            prev_action=0.0,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped={first.estop_tripped!r},
        )
        out = bridge.filter_step(cfg, inp)
        self.assertTrue(out.intervened)
        self.assertLessEqual(abs(out.safe_action), cfg.action_high)


if __name__ == "__main__":
    unittest.main()
'''

        bundle = FlywheelBundle(
            incident_id=incident_id,
            evidence_sha256=digest,
            replay_payload=replay_payload,
            regression_test_py=regression_test_py,
            fuzz_seeds=fuzz_seeds,
            dagger_episode=dagger_episode,
        )

        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / f"{incident_id}_replay.json").write_text(
                json.dumps({**replay_payload, "evidence_sha256": digest}, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            (output_dir / f"{incident_id}_dagger.json").write_text(
                json.dumps(dagger_episode, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            (output_dir / f"test_incident_{safe_cls_suffix}.py").write_text(
                regression_test_py,
                encoding="utf-8",
            )

        return bundle
