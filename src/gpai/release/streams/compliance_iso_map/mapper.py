"""Compliance traceability mapper for ISO 10218, IEC 61508, and NIST AI RMF.

Pure Python 3.12 standard library implementation (``dataclasses``, ``json``,
``pathlib``) aligning Governed Physical AI Platform controls to:

- **ISO 10218**: Industrial robot safety boundaries, E-stop / fail-closed
  action gateway, speed/torque limits, workspace collision clearance, and
  fieldbus safety interlocks.
- **IEC 61508**: Functional safety SIL claim boundary (explicitly separating
  this software governance harness from a certified hardware safety PLC),
  deterministic fault injection, WCET timing guards, and incident containment.
- **NIST AI RMF 1.0**: Govern (audit ledger, RBAC/SoD, delegation budgets),
  Map (offline replay, physics twin, policy lifecycle), Measure (qualification
  reports, shadow/canary evaluation), and Manage (PII/secret gate, CycloneDX
  SBOM, signed release promotion gate).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

STANDARD_ISO_10218 = "ISO 10218"
STANDARD_IEC_61508 = "IEC 61508"
STANDARD_NIST_AI_RMF = "NIST AI RMF"

SUPPORTED_STANDARDS: tuple[str, ...] = (
    STANDARD_ISO_10218,
    STANDARD_IEC_61508,
    STANDARD_NIST_AI_RMF,
)

SOFTWARE_HARNESS_CLAIM_BOUNDARY = (
    "Software governance harness provides deterministic pre-actuation policy "
    "enforcement, fault simulation, and audit traceability only; it is NOT an "
    "IEC 61508 SIL-certified safety PLC or ISO 13849 PLd/PLe hardware E-stop "
    "circuit and must sit upstream of certified hardware safety interlocks."
)


@dataclass(frozen=True)
class ComplianceControl:
    """Single compliance control tracing a standard clause to code and tests."""

    control_id: str
    standard: str
    clause: str
    domain: str
    title: str
    requirement: str
    claim_boundary: str
    code_paths: tuple[str, ...]
    test_paths: tuple[str, ...]
    evidence_artifact: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_boundary": self.claim_boundary,
            "clause": self.clause,
            "code_paths": list(self.code_paths),
            "control_id": self.control_id,
            "domain": self.domain,
            "evidence_artifact": self.evidence_artifact,
            "requirement": self.requirement,
            "standard": self.standard,
            "test_paths": list(self.test_paths),
            "title": self.title,
        }


@dataclass(frozen=True)
class BrokenLink:
    """Record describing an invalid or missing code/test traceability link."""

    control_id: str
    standard: str
    link_type: str
    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            "control_id": self.control_id,
            "link_type": self.link_type,
            "path": self.path,
            "reason": self.reason,
            "standard": self.standard,
        }


@dataclass(frozen=True)
class ComplianceAuditReport:
    """Result of validating a compliance traceability map against a repository."""

    compliant: bool
    repo_root: str
    total_controls: int
    total_links: int
    valid_links: int
    broken_links: tuple[BrokenLink, ...]
    coverage_ratio: float
    standards_covered: tuple[str, ...]
    controls_by_standard: dict[str, int]
    controls: tuple[ComplianceControl, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "broken_links": [link.to_dict() for link in self.broken_links],
            "compliant": self.compliant,
            "controls": [control.to_dict() for control in self.controls],
            "controls_by_standard": dict(sorted(self.controls_by_standard.items())),
            "coverage_ratio": self.coverage_ratio,
            "repo_root": self.repo_root,
            "standards_covered": list(self.standards_covered),
            "total_controls": self.total_controls,
            "total_links": self.total_links,
            "valid_links": self.valid_links,
        }

    def to_json(self) -> str:
        """Serialize this audit report to deterministic canonical JSON."""
        return serialize_compliance_report(self)


def serialize_compliance_report(report: ComplianceAuditReport) -> str:
    """Serialize a ``ComplianceAuditReport`` to deterministic canonical JSON."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"


def build_iso_nist_map() -> tuple[ComplianceControl, ...]:
    """Build the canonical ISO 10218, IEC 61508, and NIST AI RMF traceability map."""
    return (
        # --- ISO 10218: Industrial Robot Safety ---
        ComplianceControl(
            control_id="ISO-10218-1-5.4-SAFETY-ENVELOPE",
            standard=STANDARD_ISO_10218,
            clause="ISO 10218-1 §5.4 / §5.10 (Speed, Torque & Workspace Limits)",
            domain="safety_boundaries",
            title="Safety-Rated Speed, Torque, and Control Barrier Filter",
            requirement=(
                "Clamp and project candidate robot commands onto invariant safe "
                "velocity, torque, and workspace barrier sets before actuation."
            ),
            claim_boundary=(
                "Software CBF/QP and safety filter enforce pre-actuation envelope "
                "constraints in the supervisory controller; hardware axis limit "
                "switches and safety-rated monitored stop remain mandatory on "
                "the physical robot controller."
            ),
            code_paths=(
                "src/gpai/control/safety_filter.py",
                "src/gpai/control/streams/cbf_qp_filter/cbf.py",
            ),
            test_paths=(
                "tests/test_control_and_rl.py",
                "tests/control/test_cbf_qp_filter.py",
            ),
            evidence_artifact="CBF/QP barrier projection and safety filter unit test suite",
        ),
        ComplianceControl(
            control_id="ISO-10218-1-5.5-ESTOP-GATEWAY",
            standard=STANDARD_ISO_10218,
            clause="ISO 10218-1 §5.5 (Emergency Stop & Fail-Closed Interlock)",
            domain="estop_interlock",
            title="Fail-Closed Action Gateway and Actuation Lease Revocation",
            requirement=(
                "Deny or halt actuation immediately when E-stop is latched, "
                "actuation lease expires, or authorization invariants fail."
            ),
            claim_boundary=(
                "Software action gateway enforces fail-closed command gating and "
                "lease expiration; physical Category 0/1 E-stop power removal "
                "must be implemented in hardwired safety relays."
            ),
            code_paths=(
                "src/gpai/harness/action_gateway.py",
                "src/gpai/harness/streams/lease_manager/lease.py",
            ),
            test_paths=(
                "tests/test_action_gateway.py",
                "tests/harness/test_lease_manager.py",
            ),
            evidence_artifact="Action gateway fail-closed and lease expiry verification tests",
        ),
        ComplianceControl(
            control_id="ISO-10218-1-5.10-COLLISION-KINEMATICS",
            standard=STANDARD_ISO_10218,
            clause="ISO 10218-1 §5.10 / §5.12 (Limiting Robot Motion & Collision Avoidance)",
            domain="workspace_clearance",
            title="Capsule Collision Clearance and Joint-Limit Kinematics",
            requirement=(
                "Verify geometric capsule clearance against workspace obstacles "
                "and enforce joint-angle limits during inverse kinematics."
            ),
            claim_boundary=(
                "Software geometric capsule checker and IK solver prevent "
                "commanded self/workspace collisions in planning; physical "
                "light curtains and safety-rated zone scanners provide "
                "certified perimeter protection."
            ),
            code_paths=(
                "src/gpai/robotics/streams/collision_capsule/checker.py",
                "src/gpai/robotics/streams/kinematics_ik/solver.py",
            ),
            test_paths=(
                "tests/robotics/test_collision_capsule.py",
                "tests/robotics/test_kinematics_ik.py",
            ),
            evidence_artifact="Collision capsule clearance and IK joint-limit test suite",
        ),
        ComplianceControl(
            control_id="ISO-10218-2-5.3-PLC-FIELDBUS-INTERLOCK",
            standard=STANDARD_ISO_10218,
            clause="ISO 10218-2 §5.3 (Robot System Integration & Safety Interlocks)",
            domain="fieldbus_interlock",
            title="Modbus HIL Register Framing and Safety Interlock Boundary",
            requirement=(
                "Encode bounded actuation registers with deterministic framing "
                "and validate HIL safety interlock responses prior to motion."
            ),
            claim_boundary=(
                "Modbus HIL adapter and FC16 codec validate software-side "
                "register bounds and CRC/framing; the downstream safety PLC "
                "remains the sole authority for safety-rated fieldbus I/O."
            ),
            code_paths=(
                "src/gpai/backends/modbus_hil.py",
                "src/gpai/backends/streams/modbus_fc16/codec.py",
            ),
            test_paths=(
                "tests/test_modbus_and_e2e.py",
                "tests/backends/test_modbus_fc16.py",
            ),
            evidence_artifact="Modbus HIL end-to-end and FC16 codec boundary test suite",
        ),
        # --- IEC 61508: Functional Safety & SIL Claim Boundary ---
        ComplianceControl(
            control_id="IEC-61508-1-CLAIM-BOUNDARY",
            standard=STANDARD_IEC_61508,
            clause="IEC 61508-1 §7.4 / IEC 61508-3 §7.4 (Safety Scope & SIL Claim Boundary)",
            domain="claim_boundary",
            title="Explicit Software Harness vs. Certified Safety PLC Claim Boundary",
            requirement=(
                "Enforce typed safety contracts, deterministic pre-actuation "
                "verification, and authorization checks while explicitly bounding "
                "claims to non-SIL supervisory software."
            ),
            claim_boundary=SOFTWARE_HARNESS_CLAIM_BOUNDARY,
            code_paths=(
                "src/gpai/contracts.py",
                "src/gpai/harness/verifier.py",
                "src/gpai/harness/authorizer.py",
            ),
            test_paths=(
                "tests/test_action_gateway.py",
                "tests/harness/test_rbac_sod.py",
            ),
            evidence_artifact="Typed contract, verifier, and authorizer boundary tests",
        ),
        ComplianceControl(
            control_id="IEC-61508-2-FAULT-INJECTION",
            standard=STANDARD_IEC_61508,
            clause="IEC 61508-2 §7.4.3 / Annex B (Deterministic Fault Injection)",
            domain="fault_handling",
            title="Deterministic Fault Injection and Fail-Safe Qualification",
            requirement=(
                "Inject repeatable sensor, latency, and actuator faults into the "
                "qualification harness and verify deterministic safe-state fallback."
            ),
            claim_boundary=(
                "Qualification fault injector and property fuzzer validate "
                "software fault-handling logic in simulation/HIL; hardware "
                "diagnostic coverage (DC) and FMEDA for SIL targets require "
                "accredited hardware assessment."
            ),
            code_paths=(
                "src/gpai/qualification/faults.py",
                "src/gpai/qualification/runner.py",
            ),
            test_paths=(
                "tests/test_modbus_and_e2e.py",
                "tests/harness/test_property_fuzzer.py",
            ),
            evidence_artifact="Fault injection qualification runner and property fuzzer tests",
        ),
        ComplianceControl(
            control_id="IEC-61508-3-WCET-DETERMINISM",
            standard=STANDARD_IEC_61508,
            clause="IEC 61508-3 §7.4.2 / Table A.2 (Timing & Resource Determinism)",
            domain="real_time_determinism",
            title="WCET Deadline Guard and Zero-Allocation Ring Buffer",
            requirement=(
                "Monitor worst-case execution time budgets with deadline-overrun "
                "escalation and bound telemetry memory via fixed-capacity rings."
            ),
            claim_boundary=(
                "WCET guard and fixed ring buffer enforce bounded timing and "
                "memory budgets in Python/supervisory execution; hard real-time "
                "RTOS/PLC cycle guarantees require certified real-time targets."
            ),
            code_paths=(
                "src/gpai/systems/streams/wcet_guard/guard.py",
                "src/gpai/systems/streams/zeroalloc_ring/ring.py",
            ),
            test_paths=(
                "tests/systems/test_wcet_guard.py",
                "tests/systems/test_zeroalloc_ring.py",
            ),
            evidence_artifact="WCET overrun guard and zero-allocation ring buffer tests",
        ),
        ComplianceControl(
            control_id="IEC-61508-3-INCIDENT-CONTAINMENT",
            standard=STANDARD_IEC_61508,
            clause="IEC 61508-3 §7.6 / §7.7 (Fault Reaction & Safe Recovery)",
            domain="incident_containment",
            title="Deterministic Incident Runbooks and Occlusion Safe Recovery",
            requirement=(
                "Map fault signatures to deterministic containment runbooks and "
                "execute safe-stop / re-acquisition recovery under perception loss."
            ),
            claim_boundary=(
                "Incident runbooks and occlusion recovery govern software fault "
                "response and operator escalation; physical safe-state reset "
                "requires manual operator acknowledgment per plant safety SOP."
            ),
            code_paths=(
                "src/gpai/release/streams/incident_runbooks/runbooks.py",
                "src/gpai/robotics/streams/occlusion_recovery/recovery.py",
            ),
            test_paths=(
                "tests/release/test_incident_runbooks.py",
                "tests/robotics/test_occlusion_recovery.py",
            ),
            evidence_artifact="Incident runbook containment and occlusion recovery test suite",
        ),
        # --- NIST AI RMF 1.0: Govern, Map, Measure, Manage ---
        ComplianceControl(
            control_id="NIST-AI-RMF-GOVERN-1-LEDGER-RBAC",
            standard=STANDARD_NIST_AI_RMF,
            clause="NIST AI RMF 1.0 GOVERN 1.1 / 1.4 / 2.1",
            domain="govern",
            title="Tamper-Evident Audit Ledger, RBAC SoD, and Delegation Budgets",
            requirement=(
                "Maintain a hash-chained immutable audit ledger for every action "
                "decision, enforce separation-of-duties RBAC, and cap delegated "
                "autonomy budgets."
            ),
            claim_boundary=(
                "Provides verifiable software accountability, cryptographic hash "
                "chaining, and role separation; organizational governance sign-off "
                "and legal accountability remain human-operated processes."
            ),
            code_paths=(
                "src/gpai/harness/audit_ledger.py",
                "src/gpai/harness/streams/rbac_sod/rbac.py",
                "src/gpai/harness/streams/delegation_budget/delegation.py",
            ),
            test_paths=(
                "tests/test_ledger_and_lifecycle.py",
                "tests/harness/test_rbac_sod.py",
                "tests/harness/test_delegation_budget.py",
            ),
            evidence_artifact="Hash-chained audit ledger, RBAC SoD, and delegation budget tests",
        ),
        ComplianceControl(
            control_id="NIST-AI-RMF-MAP-1-LIFECYCLE-REPLAY",
            standard=STANDARD_NIST_AI_RMF,
            clause="NIST AI RMF 1.0 MAP 1.1 / 2.3 / 3.4",
            domain="map",
            title="Offline Replay, Physics Twin Context, and Policy Lifecycle",
            requirement=(
                "Evaluate candidate policies via deterministic offline replay and "
                "physics twin simulation before lifecycle promotion."
            ),
            claim_boundary=(
                "Offline replay and physics twin map operational envelopes and "
                "policy risk prior to hardware deployment; sim-to-real residual "
                "risk must still be bounded by site commissioning tests."
            ),
            code_paths=(
                "src/gpai/harness/lifecycle.py",
                "src/gpai/policy/offline_rl.py",
                "src/gpai/backends/physics_twin.py",
            ),
            test_paths=(
                "tests/test_ledger_and_lifecycle.py",
                "tests/test_control_and_rl.py",
                "tests/policy/test_offline_cql.py",
            ),
            evidence_artifact="Policy lifecycle state machine and offline replay/CQL tests",
        ),
        ComplianceControl(
            control_id="NIST-AI-RMF-MEASURE-1-QUALIFICATION-CANARY",
            standard=STANDARD_NIST_AI_RMF,
            clause="NIST AI RMF 1.0 MEASURE 2.5 / 2.6 / 2.7",
            domain="measure",
            title="Qualification Evidence Reports and Shadow/Canary Evaluation",
            requirement=(
                "Quantify policy safety, regression risk, and verifiable reward "
                "metrics through qualification reports and shadow/canary gating."
            ),
            claim_boundary=(
                "Automated qualification reports and shadow/canary monitors "
                "measure software-observable safety and regression metrics; "
                "field performance drift requires ongoing human review."
            ),
            code_paths=(
                "src/gpai/qualification/report.py",
                "src/gpai/release/streams/shadow_canary/canary.py",
                "src/gpai/policy/streams/grpo_verifiable/grpo.py",
            ),
            test_paths=(
                "tests/release/test_shadow_canary.py",
                "tests/policy/test_grpo_verifiable.py",
            ),
            evidence_artifact="Qualification report, shadow/canary, and GRPO verifier tests",
        ),
        ComplianceControl(
            control_id="NIST-AI-RMF-MANAGE-1-PII-SBOM-RELEASE",
            standard=STANDARD_NIST_AI_RMF,
            clause="NIST AI RMF 1.0 MANAGE 2.2 / 2.4 / 4.1",
            domain="manage",
            title="Promotion Gate, PII/Secret Scanner, SBOM, and Signed Releases",
            requirement=(
                "Block promotion on PII/secret leakage, emit deterministic "
                "CycloneDX 1.5 SBOMs, and require cryptographically signed "
                "release bundles."
            ),
            claim_boundary=(
                "Release gates enforce artifact integrity, secret/PII hygiene, "
                "and SBOM provenance across repository artifacts; key custody "
                "and HSM/KMS lifecycle management sit in deployment infrastructure."
            ),
            code_paths=(
                "src/gpai/release/streams/pii_secret_gate/scanner.py",
                "src/gpai/release/streams/supply_chain_sbom/sbom.py",
                "src/gpai/release/streams/signed_release/bundle.py",
            ),
            test_paths=(
                "tests/release/test_pii_secret_gate.py",
                "tests/release/test_supply_chain_sbom.py",
                "tests/release/test_signed_release.py",
            ),
            evidence_artifact="PII/secret gate, CycloneDX SBOM, and signed release bundle tests",
        ),
    )


def _validate_single_link(
    root: Path,
    control: ComplianceControl,
    link_type: str,
    rel_path: str,
) -> BrokenLink | None:
    cleaned = rel_path.strip()
    if not cleaned:
        return BrokenLink(
            control_id=control.control_id,
            standard=control.standard,
            link_type=link_type,
            path=rel_path,
            reason="empty_path",
        )

    candidate_rel = Path(cleaned)
    if candidate_rel.is_absolute():
        return BrokenLink(
            control_id=control.control_id,
            standard=control.standard,
            link_type=link_type,
            path=rel_path,
            reason="absolute_path_not_allowed",
        )

    resolved = (root / candidate_rel).resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        return BrokenLink(
            control_id=control.control_id,
            standard=control.standard,
            link_type=link_type,
            path=rel_path,
            reason="path_escapes_repo_root",
        )

    if not resolved.is_file():
        return BrokenLink(
            control_id=control.control_id,
            standard=control.standard,
            link_type=link_type,
            path=rel_path,
            reason="missing_file",
        )

    return None


def validate_compliance_map(
    repo_root: str | Path,
    controls: Sequence[ComplianceControl] | None = None,
    *,
    output_path: str | Path | None = None,
) -> ComplianceAuditReport:
    """Validate that 100% of linked code and test files exist under ``repo_root``.

    Parameters
    ----------
    repo_root:
        Path to the repository root against which every relative ``code_paths``
        and ``test_paths`` entry is resolved.
    controls:
        Optional custom sequence of ``ComplianceControl`` items. Defaults to
        ``build_iso_nist_map()``.
    output_path:
        Optional file path where the deterministic JSON audit report is written.
    """
    root = Path(repo_root).resolve()
    active_controls = (
        build_iso_nist_map() if controls is None else tuple(controls)
    )

    broken_links: list[BrokenLink] = []
    controls_by_standard: dict[str, int] = {}
    total_links = 0
    valid_links = 0

    for control in active_controls:
        controls_by_standard[control.standard] = (
            controls_by_standard.get(control.standard, 0) + 1
        )

        if not control.code_paths:
            broken_links.append(
                BrokenLink(
                    control_id=control.control_id,
                    standard=control.standard,
                    link_type="code",
                    path="",
                    reason="empty_path_list",
                )
            )
        if not control.test_paths:
            broken_links.append(
                BrokenLink(
                    control_id=control.control_id,
                    standard=control.standard,
                    link_type="test",
                    path="",
                    reason="empty_path_list",
                )
            )

        for rel_path in control.code_paths:
            total_links += 1
            broken = _validate_single_link(root, control, "code", rel_path)
            if broken is None:
                valid_links += 1
            else:
                broken_links.append(broken)

        for rel_path in control.test_paths:
            total_links += 1
            broken = _validate_single_link(root, control, "test", rel_path)
            if broken is None:
                valid_links += 1
            else:
                broken_links.append(broken)

    coverage_ratio = (valid_links / total_links) if total_links > 0 else 0.0
    standards_covered = tuple(sorted(controls_by_standard.keys()))
    compliant = (
        len(active_controls) > 0
        and total_links > 0
        and len(broken_links) == 0
    )

    report = ComplianceAuditReport(
        compliant=compliant,
        repo_root=root.as_posix(),
        total_controls=len(active_controls),
        total_links=total_links,
        valid_links=valid_links,
        broken_links=tuple(broken_links),
        coverage_ratio=coverage_ratio,
        standards_covered=standards_covered,
        controls_by_standard=dict(sorted(controls_by_standard.items())),
        controls=active_controls,
    )

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(serialize_compliance_report(report), encoding="utf-8")

    return report
