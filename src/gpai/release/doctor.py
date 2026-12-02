"""Pre-Flight Systems Diagnostics & Environment Auditor (`gpai doctor`, V5 Epic 14).

Verifies in ~1 second that the entire platform environment, native C99 hot-path
parity, all 11 domain facades, roadmap manifests, and signed cryptographic
evidence artifacts are healthy and consistent before operation or release.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import importlib
import json
from pathlib import Path
import sys
from typing import Any

from gpai.release.blackbox import verify_flight_recorder_archive
from gpai.release.conformity_dossier import verify_conformity_dossier_file
from gpai.systems.native_rt import NativeRTBridge, RTConfig, RTStepInput


DOMAIN_FACADES = (
    "gpai.common",
    "gpai.policy",
    "gpai.control",
    "gpai.harness",
    "gpai.backends",
    "gpai.robotics",
    "gpai.sim",
    "gpai.fleet",
    "gpai.sdk",
    "gpai.formal",
    "gpai.mesh",
    "gpai.attestation",
    "gpai.redteam",
    "gpai.systems",
    "gpai.release",
    "gpai.runtime",
)


@dataclass(frozen=True)
class DoctorCheck:
    check_id: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class DoctorReport:
    schema: str
    healthy: bool
    passed_count: int
    total_count: int
    physical_execution_authorized: bool
    checks: tuple[DoctorCheck, ...]


def run_preflight_doctor(*, repo_root: Path) -> DoctorReport:
    """Run all pre-flight environment, native parity, facade, manifest, and evidence checks."""
    checks: list[DoctorCheck] = []

    # 1. Python version >= 3.11
    py_ok = sys.version_info >= (3, 11)
    checks.append(
        DoctorCheck(
            "python_runtime",
            py_ok,
            f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        )
    )

    # 2. All 13 domain facades importable with non-empty __all__
    missing_facades = []
    for mod_name in DOMAIN_FACADES:
        try:
            mod = importlib.import_module(mod_name)
            if not getattr(mod, "__all__", None):
                missing_facades.append(mod_name)
        except Exception:
            missing_facades.append(mod_name)
    checks.append(
        DoctorCheck(
            "domain_facades",
            len(missing_facades) == 0,
            f"{len(DOMAIN_FACADES) - len(missing_facades)}/{len(DOMAIN_FACADES)} facades verified",
        )
    )

    # 3. N-Version 3-way parity self-test (Python == C99 == Rust)
    from gpai.systems.n_version import NVersionSafetyVoter

    voter = NVersionSafetyVoter()
    probe = RTStepInput(-0.5, 0.2, 0.4, 0.1, 1000.0, 1010.0, False)
    v_dec = voter.vote(RTConfig(), probe)
    checks.append(
        DoctorCheck(
            "native_rt_parity",
            v_dec.unanimous,
            f"backends={v_dec.backends_used}, bit_exact_3way_parity={v_dec.unanimous}",
        )
    )

    # 4. Factory v1 state (56/56) & V2-V4 roadmaps
    state_path = repo_root / "factory" / "state.json"
    v1_done, v1_total = 0, 0
    if state_path.is_file():
        st = json.loads(state_path.read_text(encoding="utf-8"))
        streams = st.get("streams", {})
        v1_total = len(streams)
        v1_done = sum(1 for v in streams.values() if v.get("status") == "done")
    v1_ok = v1_total == 56 and v1_done == 56
    checks.append(DoctorCheck("factory_v1_streams", v1_ok, f"{v1_done}/{v1_total} streams done"))

    epics_done, epics_total = 0, 0
    for rm_name in ("roadmap_v2.json", "roadmap_v3.json", "roadmap_v4.json"):
        rm_path = repo_root / "factory" / rm_name
        if rm_path.is_file():
            rm = json.loads(rm_path.read_text(encoding="utf-8"))
            for ep in rm.get("epics", []):
                epics_total += 1
                if ep.get("status") == "done":
                    epics_done += 1
    epics_ok = epics_total >= 13 and epics_done == epics_total
    checks.append(DoctorCheck("roadmap_v2_v4_epics", epics_ok, f"{epics_done}/{epics_total} epics done"))

    # 5. Live evidence artifacts & cryptographic verification
    artifacts = repo_root / "artifacts"
    readiness_path = artifacts / "release_readiness.json"
    readiness_ok = False
    claim_preserved = True
    if readiness_path.is_file():
        rd = json.loads(readiness_path.read_text(encoding="utf-8"))
        readiness_ok = bool(rd.get("overall_passed", False))
        claim_preserved = rd.get("claim_boundary", {}).get("physical_execution_authorized") is False
    checks.append(
        DoctorCheck(
            "qualification_readiness",
            readiness_ok and claim_preserved,
            f"overall_passed={readiness_ok}, physical_execution_authorized={not claim_preserved}",
        )
    )

    dossier_path = artifacts / "conformity_dossier.json"
    dossier_ok = False
    if dossier_path.is_file():
        dossier_ok = bool(verify_conformity_dossier_file(dossier_path).get("verified", False))
    checks.append(DoctorCheck("conformity_dossier", dossier_ok, f"verified={dossier_ok}"))

    bb_path = artifacts / "flight_recorder_blackbox.tar.gz"
    bb_ok = False
    if bb_path.is_file():
        bb_ok = verify_flight_recorder_archive(bb_path).verified
    checks.append(DoctorCheck("flight_recorder_blackbox", bb_ok, f"verified={bb_ok}"))

    passed_count = sum(1 for c in checks if c.passed)
    return DoctorReport(
        schema="gpai.doctor.v1",
        healthy=(passed_count == len(checks)),
        passed_count=passed_count,
        total_count=len(checks),
        physical_execution_authorized=False,
        checks=tuple(checks),
    )


def run_preflight_doctor_dict(*, repo_root: Path) -> dict[str, Any]:
    return asdict(run_preflight_doctor(repo_root=repo_root))
