"""Automated Adversarial Self-Audit Suite (`gpai self-audit`, v14.0.0).

Executes an automated 8-point adversarial verification checklist on every CI run
(covering every class of defect surfaced by independent staff-level security &
safety audits):
  1. Hard-RT fails closed (`native_unavailable`) when native kernels are unloaded,
  2. Directed-rounding interval arithmetic encloses exact `1e16 + 1`,
  3. Asymmetric braking returns `GPAI_RT_RECOVERY_UNACHIEVABLE` unanimously,
  4. `shield_policy` refuses to fabricate missing safety-critical observation state,
  5. GSN Safety Case rejects empty/missing measured artifacts (`insufficient_evidence`),
  6. External Ed25519 root of trust rejects rogue signers on TPM 2.0 quotes,
  7. PROFIsafe rejects future timestamps and trips on link silence,
  8. Independent Go OIF-v1 binary agrees 100% with Python on all 6 conformance bundles.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from fractions import Fraction
import json
from pathlib import Path
import platform
import subprocess
import tempfile
from typing import Any

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.attestation.tpm2_quote import generate_tpm2_quote, verify_tpm2_quote
from gpai.backends.safety_fieldbus import PROFIsafeDevice, PROFIsafeFrame
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.easy import shield_policy
from gpai.formal.interval import Interval
from gpai.release.gsn_safety_case import build_gsn_safety_case
from gpai.release.policy_diff import verify_incident_bundle
from gpai.systems.hard_rt import HardRTConfig, run_hard_rt_edge_certification
from gpai.systems.n_version import NVersionSafetyVoter, RustRTBridge
from gpai.systems.native_rt import (
    GPAI_RT_RECOVERY_UNACHIEVABLE,
    NativeRTBridge,
    RTConfig,
    RTStepInput,
)


@dataclass(frozen=True)
class SelfAuditCheck:
    check_id: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class SelfAuditReport:
    schema: str
    host_platform: str
    passed_count: int
    total_count: int
    all_passed: bool
    physical_execution_authorized: bool
    checks: tuple[SelfAuditCheck, ...]
    report_sha256: str


def _go_verifier_binary(repo_root: Path) -> Path:
    exe = "gpai-oif-verify.exe" if platform.system().lower().startswith("win") else "gpai-oif-verify"
    return repo_root / "native" / "gpai_oif_verifier" / exe


def run_adversarial_self_audit(repo_root: Path) -> SelfAuditReport:
    checks: list[SelfAuditCheck] = []

    # 1. Hard-RT unloaded fail-closed
    fb_voter = NVersionSafetyVoter(
        c99_bridge=NativeRTBridge(force_python=True),
        rust_bridge=RustRTBridge(force_python=True),
    )
    rt_rep = run_hard_rt_edge_certification(
        repo_root=repo_root,
        config=HardRTConfig(iterations=200),
        voter=fb_voter,
    )
    checks.append(
        SelfAuditCheck(
            "hard_rt_unloaded_fails_closed",
            (not rt_rep.passed) and rt_rep.status == "native_unavailable",
            f"status={rt_rep.status}, passed={rt_rep.passed}",
        )
    )

    # 2. Interval outward rounding at 1e16 + 1
    iv = Interval.point(1e16) + Interval.point(1.0)
    exact = Fraction(10**16) + Fraction(1)
    iv_ok = Fraction(iv.lo) <= exact <= Fraction(iv.hi)
    checks.append(SelfAuditCheck("interval_1e16_plus_1_exact", iv_ok, f"lo={iv.lo}, hi={iv.hi}"))

    # 3. Asymmetric braking recovery unachievable
    voter = NVersionSafetyVoter()
    asym_dec = voter.vote(
        RTConfig(action_low=0.0, action_high=2.0, pos_max=1.5, max_step_delta=0.5),
        RTStepInput(1.2, 1.5, 0.1, 0.1, 1000.0, 1010.0, False),
    )
    asym_ok = asym_dec.unanimous and asym_dec.output.status_code == GPAI_RT_RECOVERY_UNACHIEVABLE
    checks.append(
        SelfAuditCheck(
            "asymmetric_braking_unachievable",
            asym_ok,
            f"unanimous={asym_dec.unanimous}, status_code={asym_dec.output.status_code}",
        )
    )

    # 4. Easy wrapper refuses missing safety-critical state
    sp = shield_policy(lambda p, v: -p, embodiment="conveyor_1d")
    d_miss = sp(-0.5, 0.0)
    checks.append(
        SelfAuditCheck(
            "easy_wrapper_rejects_missing_state",
            d_miss.intervened and d_miss.reason == "missing_required_observation_state",
            f"reason={d_miss.reason}",
        )
    )

    # 5. GSN rejects missing measured artifacts
    with tempfile.TemporaryDirectory() as tmp:
        gsn = build_gsn_safety_case(repo_root=Path(tmp))
    checks.append(
        SelfAuditCheck(
            "gsn_rejects_missing_artifacts",
            (not gsn.complete_and_valid) and gsn.unverified_solutions > 0,
            f"complete={gsn.complete_and_valid}, unverified_solutions={gsn.unverified_solutions}",
        )
    )

    # 6. External Ed25519 root rejects rogue signer (when openssl available)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            _, pub_a = generate_ed25519_keypair(Path(tmp) / "a")
            priv_b, pub_b = generate_ed25519_keypair(Path(tmp) / "b")
            rogue_q = generate_tpm2_quote(repo_root=repo_root, nonce_hex="cafe", private_key_path=priv_b, public_key_path=pub_b)
            ver = verify_tpm2_quote(
                quote=rogue_q,
                expected_nonce_hex="cafe",
                repo_root=repo_root,
                trusted_public_key_pem=pub_a.read_text(encoding="utf-8"),
            )
            root_ok = (not ver.verified) and ("invalid_ed25519_quote_signature" in ver.reasons)
            root_detail = f"verified={ver.verified}, reasons={ver.reasons}"
    except Exception as exc:
        root_ok = False
        root_detail = f"error:{exc}"
    checks.append(SelfAuditCheck("external_root_rejects_rogue_ed25519", root_ok, root_detail))

    # 7. PROFIsafe silence watchdog & future timestamp guard
    dev = PROFIsafeDevice(expected_f_address=0x0101, watchdog_timeout_ms=100.0)
    f_ok = PROFIsafeFrame.build(f_address=0x0101, monitoring_number=1, estop_active=False, torque_cmd_milli=200, timestamp_ms=1000.0)
    dev.receive(f_ok, now_ms=1010.0)
    v_sil = dev.poll_watchdog(now_ms=1250.0)
    dev2 = PROFIsafeDevice(expected_f_address=0x0101, watchdog_timeout_ms=100.0)
    f_fut = PROFIsafeFrame.build(f_address=0x0101, monitoring_number=1, estop_active=False, torque_cmd_milli=200, timestamp_ms=2000.0)
    v_fut = dev2.receive(f_fut, now_ms=1000.0)
    profi_ok = v_sil.fv_activated and (not v_fut.accepted)
    checks.append(
        SelfAuditCheck(
            "profisafe_silence_and_future_ts",
            profi_ok,
            f"silence={v_sil.reason}, future={v_fut.reason}",
        )
    )

    # 8. Dual-implementation OIF-v1 conformance (Python == Independent Go CLI)
    go_bin = _go_verifier_binary(repo_root)
    conf_dir = repo_root / "corpus" / "oif_v1_conformance"
    if go_bin.is_file() and (conf_dir / "expected_verdicts.json").is_file():
        matrix = json.loads((conf_dir / "expected_verdicts.json").read_text(encoding="utf-8"))
        pub_path = conf_dir / "trusted_root.pub.pem"
        pub_pem = pub_path.read_text(encoding="utf-8")
        matched = 0
        total_cases = len(matrix["cases"])
        for case in matrix["cases"]:
            bp = conf_dir / case["bundle"]
            check_sig = bool(case["check_sig"])
            expected = bool(case["expected_verified"])
            py_v = verify_incident_bundle(bp, trusted_public_key_pem=pub_pem if check_sig else None)
            cmd = [str(go_bin)] + (["--pubkey", str(pub_path)] if check_sig else []) + [str(bp)]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            go_v = json.loads(proc.stdout)
            if py_v.verified == go_v["verified"] == expected:
                matched += 1
        checks.append(
            SelfAuditCheck(
                "oif_v1_go_python_conformance",
                matched == total_cases,
                f"agreed={matched}/{total_cases}",
            )
        )
    else:
        checks.append(
            SelfAuditCheck(
                "oif_v1_go_python_conformance",
                False,
                f"go_binary_missing:{go_bin}",
            )
        )

    passed_count = sum(1 for c in checks if c.passed)
    all_ok = passed_count == len(checks)
    body: dict[str, Any] = {
        "schema": "gpai.self_audit.v1",
        "host_platform": platform.platform(),
        "passed_count": passed_count,
        "total_count": len(checks),
        "all_passed": all_ok,
        "physical_execution_authorized": False,
        "checks": [asdict(c) for c in checks],
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    return SelfAuditReport(
        schema=body["schema"],
        host_platform=body["host_platform"],
        passed_count=passed_count,
        total_count=len(checks),
        all_passed=all_ok,
        physical_execution_authorized=False,
        checks=tuple(checks),
        report_sha256=digest,
    )
