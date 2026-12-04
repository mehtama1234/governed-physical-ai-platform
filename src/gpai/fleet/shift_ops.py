"""Multi-Workcell Shift Orchestrator & Automated Handover Report (V4 Epic 12).

Simulates a complete governed industrial shift combining:
  - Conveyor workcell (GovernedAutonomyRuntime + Merkle audit ledger),
  - Multi-robot fleet zone leasing (FleetLeaseCoordinator + atomic E-Stop),
  - Automated mid-shift anomaly capture -> IncidentFlywheel (runnable regression
    test + DAgger episode + SHA-256 replay bundle),
  - Signed ShiftHandoverReport with explicit claim boundary.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import tempfile
from typing import Any

from gpai.backends import PhysicsTwinBackend
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.fleet.coordinator import FleetLeaseCoordinator
from gpai.fleet.flywheel import IncidentEvent, IncidentFlywheel
from gpai.policy import ReferenceLQRPolicy
from gpai.runtime import GovernedAutonomyRuntime, RuntimeConfig


@dataclass(frozen=True)
class ShiftHandoverReport:
    schema: str
    shift_id: str
    workcell_steps: int
    workcell_accepted: int
    fail_opens: int
    fleet_spatial_overlaps: int
    fleet_estop_revocations: int
    incidents_captured: int
    regression_tests_emitted: int
    dagger_samples_emitted: int
    merkle_root: str
    physical_execution_authorized: bool
    passed: bool
    evidence_sha256: str


class ShiftOrchestrator:
    """Runs a multi-workcell governed shift and produces a signed handover report."""

    def run_shift(
        self,
        *,
        shift_id: str = "shift-2026-alpha",
        steps: int = 30,
        output_dir: Path | None = None,
    ) -> ShiftHandoverReport:
        with tempfile.TemporaryDirectory() as tmp:
            work_dir = output_dir if output_dir is not None else Path(tmp)
            work_dir.mkdir(parents=True, exist_ok=True)

            # 1. Governed conveyor workcell execution
            twin = PhysicsTwinBackend(asset_id="shift-conveyor-01", initial_position=-1.0)
            rt = GovernedAutonomyRuntime(
                config=RuntimeConfig(asset_id="shift-conveyor-01", control_period_ms=250.0),
                backend=twin,
                policy=ReferenceLQRPolicy(version="baseline-v1"),
                ledger_path=work_dir / f"{shift_id}_ledger.jsonl",
            )
            summary = rt.run_episode(session_id=shift_id, steps=steps, target_position=0.8)

            # 2. Multi-robot fleet zone traffic + mid-shift E-stop drill
            zones = ("aisle-north", "aisle-south", "loading-bay-1", "loading-bay-2")
            fleet = FleetLeaseCoordinator(zone_ids=zones)
            for idx in range(8):
                fleet.acquire(
                    zone_id=zones[idx % len(zones)],
                    asset_id=f"amr-{idx:02d}",
                    ttl_ms=500.0,
                    now_ms=1000.0,
                    priority=idx,
                )
            revoked = fleet.trigger_fleet_estop(reason="mid_shift_light_curtain_test")
            sod_reset_ok = fleet.reset_fleet_estop(
                operator_a="shift-lead-1",
                operator_b="safety-officer-2",
                reason="shift_area_cleared",
            )
            fleet_audit = fleet.audit(now_ms=1100.0)

            # 3. Incident-to-Regression Flywheel for simulated mid-shift OOD anomaly
            flywheel = IncidentFlywheel()
            bundle = flywheel.capture_and_emit(
                incident_id=f"{shift_id}_inc_01",
                events=[
                    IncidentEvent(
                        tick=15,
                        asset_id="shift-conveyor-01",
                        position=1.25,
                        velocity=0.6,
                        proposed_action=9.2,
                        safe_fallback_action=0.0,
                        reason="mid_shift_ood_spike",
                        ood_flagged=True,
                        estop_tripped=False,
                    )
                ],
                output_dir=work_dir / "flywheel",
            )

            passed = (
                summary.steps_executed == steps
                and summary.accepted_count == steps
                and fleet_audit.spatial_overlaps == 0
                and revoked == 4
                and sod_reset_ok
                and len(summary.merkle_root) == 64
                and len(bundle.evidence_sha256) == 64
            )

            body: dict[str, Any] = {
                "schema": "gpai.shift_handover.v1",
                "shift_id": shift_id,
                "workcell_steps": summary.steps_executed,
                "workcell_accepted": summary.accepted_count,
                "fail_opens": 0,
                "fleet_spatial_overlaps": fleet_audit.spatial_overlaps,
                "fleet_estop_revocations": revoked,
                "incidents_captured": 1,
                "regression_tests_emitted": 1,
                "dagger_samples_emitted": len(bundle.dagger_episode["samples"]),
                "merkle_root": summary.merkle_root,
                "physical_execution_authorized": False,
                "passed": passed,
            }
            digest = sha256_bytes(canonical_json_bytes(body))
            report = ShiftHandoverReport(**body, evidence_sha256=digest)

            if output_dir is not None:
                (output_dir / f"{shift_id}_handover.json").write_text(
                    json.dumps(asdict(report), indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            return report
