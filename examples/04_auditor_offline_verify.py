"""Example 04 (Safety Officer / Auditor): Independent Offline Verification of Pre-Built Black-Box Archive & GSN."""

from __future__ import annotations

from pathlib import Path

from gpai.release import build_gsn_safety_case, verify_flight_recorder_archive


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    archive_path = repo_root / "artifacts" / "flight_recorder_blackbox.tar.gz"
    bb = verify_flight_recorder_archive(archive_path)
    gsn = build_gsn_safety_case(repo_root=repo_root)

    print(f"Black-Box Archive verified: {bb.verified} (members={bb.member_count}, ledger_entries={bb.ledger_entries})")
    print(f"GSN Safety Case valid:      {gsn.complete_and_valid} ({len(gsn.nodes)} nodes, unverified={gsn.unverified_solutions})")
    print(f"Physical execution auth:    {gsn.physical_execution_authorized}")
    assert bb.verified and bb.manifest_valid and bb.dossier_valid and bb.ledger_chain_valid
    assert gsn.complete_and_valid and (not gsn.physical_execution_authorized)


if __name__ == "__main__":
    main()
