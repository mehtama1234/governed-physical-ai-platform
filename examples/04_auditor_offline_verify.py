"""Example 04 (Safety Officer / Auditor): Offline GSN Safety Case & Regulator Audit Packet Verification."""

from __future__ import annotations

from pathlib import Path

from gpai.release import build_gsn_safety_case, build_regulator_audit_packet


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    gsn = build_gsn_safety_case(repo_root=repo_root)
    packet = build_regulator_audit_packet(repo_root=repo_root, site_id="site-audit-demo")

    print(f"GSN Safety Case valid: {gsn.complete_and_valid} ({len(gsn.nodes)} nodes, {len(gsn.standards_covered)} standards)")
    print(f"Regulator Packet verified: {packet.verified} (read_only={packet.read_only})")
    print(f"Physical execution authorized: {packet.physical_execution_authorized}")
    assert gsn.complete_and_valid and packet.verified and (not packet.physical_execution_authorized)


if __name__ == "__main__":
    main()
