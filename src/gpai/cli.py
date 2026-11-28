"""Unified production CLI (`gpai`) for the Governed Physical AI & Autonomy Platform."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
import tempfile

from gpai import __version__
from gpai.qualification.runner import run_qualification
from gpai.qualification.verify_site import verify_outputs
from gpai.release import (
    audit_supply_chain,
    run_all_incident_drills,
    scan_directory,
    validate_compliance_map,
)
from gpai.systems import SoakConfig, run_compound_chaos_suite, run_load_soak


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _cmd_info(_args: argparse.Namespace) -> int:
    root = _repo_root()
    state_path = root / "factory" / "state.json"
    done, total = 0, 0
    if state_path.is_file():
        st = json.loads(state_path.read_text(encoding="utf-8"))
        total = len(st.get("streams", {}))
        done = sum(1 for v in st.get("streams", {}).values() if v.get("status") == "done")
    print(
        json.dumps(
            {
                "platform": "governed-physical-ai-platform",
                "version": __version__,
                "python_runtime_deps": 0,
                "factory_streams_done": done,
                "factory_streams_total": total,
                "domains": [
                    "gpai.common",
                    "gpai.policy",
                    "gpai.control",
                    "gpai.harness",
                    "gpai.backends",
                    "gpai.robotics",
                    "gpai.systems",
                    "gpai.release",
                    "gpai.runtime",
                    "gpai.qualification",
                ],
            },
            indent=2,
        )
    )
    return 0


def _cmd_qualify(args: argparse.Namespace) -> int:
    packet = run_qualification(output_dir=args.output_dir, site_dir=args.site_dir, steps=args.steps)
    print(
        json.dumps(
            {
                "overall_passed": packet["overall_passed"],
                "hil_baseline_p95_ms": packet["episodes"]["modbus_hil_baseline"]["latency"]["p95_ms"],
                "hil_candidate_p95_ms": packet["episodes"]["modbus_hil_candidate"]["latency"]["p95_ms"],
                "fault_matrix": f"{packet['fault_matrix']['passed']}/{packet['fault_matrix']['total']}",
                "ledger_entries": packet["replay_verification"]["ledger_entries_verified"],
                "physical_execution_authorized": packet["claim_boundary"]["physical_execution_authorized"],
            },
            indent=2,
        )
    )
    return 0 if packet["overall_passed"] else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    verify_outputs(site_dir=args.site_dir, artifacts_dir=args.artifacts_dir)
    print(json.dumps({"verified": True, "site_dir": str(args.site_dir), "artifacts_dir": str(args.artifacts_dir)}, indent=2))
    return 0


def _cmd_security(args: argparse.Namespace) -> int:
    root = args.root
    all_findings = []
    for sub in ("src", "docs", "site", "artifacts", "factory"):
        target = root / sub
        if target.exists():
            rep = scan_directory(target)
            all_findings.extend(rep.findings)
    passed = len(all_findings) == 0
    print(json.dumps({"passed": passed, "finding_count": len(all_findings)}, indent=2))
    return 0 if passed else 1


def _cmd_sbom(args: argparse.Namespace) -> int:
    rep = audit_supply_chain(args.root, sbom_output_path=args.output)
    print(
        json.dumps(
            {
                "compliant": rep.compliant,
                "components": len(rep.sbom["components"]),
                "findings": list(rep.findings),
            },
            indent=2,
        )
    )
    return 0 if rep.compliant else 1


def _cmd_compliance(args: argparse.Namespace) -> int:
    rep = validate_compliance_map(args.root)
    passed = len(rep.broken_links) == 0
    print(
        json.dumps(
            {
                "passed": passed,
                "total_controls": len(rep.controls),
                "broken_links": len(rep.broken_links),
            },
            indent=2,
        )
    )
    return 0 if passed else 1


def _cmd_drills(_args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        report = run_all_incident_drills(Path(tmp))
    print(
        json.dumps(
            {
                "all_passed": report.all_passed,
                "passed_count": report.passed_count,
                "total_count": report.total_count,
                "evidence_sha256": report.evidence_sha256,
            },
            indent=2,
        )
    )
    return 0 if report.all_passed else 1


def _cmd_soak(args: argparse.Namespace) -> int:
    rep = run_load_soak(SoakConfig(steps=args.steps))
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_chaos(args: argparse.Namespace) -> int:
    rep = run_compound_chaos_suite(storm_steps=args.storm_steps, seed=args.seed)
    print(
        json.dumps(
            {
                "all_fail_closed": rep.fail_open_count == 0,
                "fail_open_count": rep.fail_open_count,
                "total_steps": rep.total_steps,
                "ledger_verified": rep.ledger_verified,
            },
            indent=2,
        )
    )
    return 0 if rep.fail_open_count == 0 and rep.ledger_verified else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gpai",
        description="Governed Physical AI & Autonomy Platform CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Print platform metadata and stream inventory")
    p_info.set_defaults(func=_cmd_info)

    p_qual = sub.add_parser("qualify", help="Run live end-to-end HIL qualification & build cockpit")
    p_qual.add_argument("--output-dir", type=Path, default=Path("artifacts"))
    p_qual.add_argument("--site-dir", type=Path, default=Path("site"))
    p_qual.add_argument("--steps", type=int, default=80)
    p_qual.set_defaults(func=_cmd_qualify)

    p_ver = sub.add_parser("verify", help="Verify generated cockpit and release readiness artifacts")
    p_ver.add_argument("--site-dir", type=Path, default=Path("site"))
    p_ver.add_argument("--artifacts-dir", type=Path, default=Path("artifacts"))
    p_ver.set_defaults(func=_cmd_verify)

    p_sec = sub.add_parser("security", help="Run PII & secret CI scan across production directories")
    p_sec.add_argument("--root", type=Path, default=_repo_root())
    p_sec.set_defaults(func=_cmd_security)

    p_sbom = sub.add_parser("sbom", help="Generate and audit CycloneDX 1.5 SBOM")
    p_sbom.add_argument("--root", type=Path, default=_repo_root())
    p_sbom.add_argument("--output", type=Path, default=None)
    p_sbom.set_defaults(func=_cmd_sbom)

    p_comp = sub.add_parser("compliance", help="Validate ISO 10218 / IEC 61508 / NIST AI RMF links")
    p_comp.add_argument("--root", type=Path, default=_repo_root())
    p_comp.set_defaults(func=_cmd_compliance)

    p_drills = sub.add_parser("drills", help="Execute all 4 operational incident runbook drills")
    p_drills.set_defaults(func=_cmd_drills)

    p_soak = sub.add_parser("soak", help="Run continuous load/soak test verifying 0 FD/thread leaks")
    p_soak.add_argument("--steps", type=int, default=2000)
    p_soak.set_defaults(func=_cmd_soak)

    p_chaos = sub.add_parser("chaos", help="Run compound multi-fault chaos suite")
    p_chaos.add_argument("--storm-steps", type=int, default=30)
    p_chaos.add_argument("--seed", type=int, default=42)
    p_chaos.set_defaults(func=_cmd_chaos)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
