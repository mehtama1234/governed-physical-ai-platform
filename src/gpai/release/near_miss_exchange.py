"""Cross-Vendor Near-Miss Regression Exchange & Bundle Sanitizer (North Star 3, v13.0).

Enables robotics and industrial control teams to safely share anonymized near-miss
incident bundles (OIF-v1) without leaking site names, operator identifiers, PII,
secrets, or proprietary model weights, and lets any team run `gpai regression-suite`
against the full near-miss exchange corpus in CI.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any, Callable

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    PolicyDiffReport,
    TraceTick,
    _read_bundle_members,
    diff_policies_on_bundle,
    export_incident_bundle,
    verify_incident_bundle,
)
from gpai.release.streams.pii_secret_gate import scan_text


@dataclass(frozen=True)
class SanitizationResult:
    sanitized_bundle_path: str
    original_workcell_redacted: bool
    redacted_workcell_id: str
    pii_findings_remaining: int
    dropped_extra_members: tuple[str, ...]
    bundle_sha256: str
    tick_count: int


@dataclass(frozen=True)
class RegressionSuiteReport:
    schema: str
    corpus_dir: str
    baseline_name: str
    candidate_name: str
    bundles_evaluated: int
    bundles_verified: int
    bundles_with_regression: int
    pii_leaks_detected: int
    passed: bool
    physical_execution_authorized: bool
    per_bundle: tuple[dict[str, Any], ...]
    report_sha256: str


def sanitize_incident_bundle(
    *,
    input_bundle_path: Path,
    output_bundle_path: Path,
    private_key_path: Path | None = None,
) -> SanitizationResult:
    """Strip site identifiers, extra non-OIF files, and verify 0 PII/secrets before sharing."""
    ver = verify_incident_bundle(input_bundle_path)
    if not ver.verified:
        raise ValueError(f"Cannot sanitize unverified bundle: {', '.join(ver.reasons)}")

    members = _read_bundle_members(input_bundle_path)
    allowed = {"MANIFEST.sha256.json", "MANIFEST.sig", "envelope.json", "trace.jsonl"}
    dropped = tuple(sorted(name for name in members if name not in allowed))

    env_raw = json.loads(members["envelope.json"].decode("utf-8"))
    env_fields = {k: v for k, v in env_raw.items() if k != "envelope_sha256"}
    orig_wc = str(env_fields.get("workcell_id", "unknown"))
    redacted_wc = f"redacted-workcell-{sha256_bytes(orig_wc.encode('utf-8'))[:8]}"
    env_fields["workcell_id"] = redacted_wc
    sanitized_env = OperatingEnvelopeContract(**env_fields)

    ticks: list[TraceTick] = []
    for ln in members["trace.jsonl"].decode("utf-8").splitlines():
        if not ln.strip():
            continue
        rec = json.loads(ln)
        ticks.append(
            TraceTick(
                step_index=int(rec["step_index"]),
                obs_time_ms=float(rec["obs_time_ms"]),
                now_ms=float(rec["now_ms"]),
                position=float(rec["position"]),
                velocity=float(rec["velocity"]),
                target_position=float(rec["target_position"]),
                prev_action=float(rec["prev_action"]),
                estop_tripped=bool(rec.get("estop_tripped", False)),
                sensor_valid=bool(rec.get("sensor_valid", True)),
            )
        )

    export_meta = export_incident_bundle(
        ticks=ticks,
        envelope=sanitized_env,
        output_path=output_bundle_path,
        private_key_path=private_key_path,
    )

    # Post-export PII / secret scan on all text members inside the sanitized bundle
    out_members = _read_bundle_members(output_bundle_path)
    pii_count = 0
    for name in ("MANIFEST.sha256.json", "envelope.json", "trace.jsonl"):
        if name in out_members:
            findings = scan_text(out_members[name].decode("utf-8"), file_path=name)
            pii_count += len(findings)

    return SanitizationResult(
        sanitized_bundle_path=str(output_bundle_path),
        original_workcell_redacted=(orig_wc != redacted_wc),
        redacted_workcell_id=redacted_wc,
        pii_findings_remaining=pii_count,
        dropped_extra_members=dropped,
        bundle_sha256=export_meta["bundle_sha256"],
        tick_count=len(ticks),
    )


def run_near_miss_regression_suite(
    *,
    corpus_dir: Path,
    baseline_policy: Callable[[float, float, float], float],
    candidate_policy: Callable[[float, float, float], float],
    baseline_name: str = "baseline",
    candidate_name: str = "candidate",
) -> RegressionSuiteReport:
    """Verify and replay Baseline vs Candidate policy across all OIF-v1 bundles in `corpus_dir`."""
    bundle_paths = sorted(corpus_dir.glob("*.tar.gz"))
    if not bundle_paths:
        raise FileNotFoundError(f"No OIF-v1 .tar.gz bundles found in {corpus_dir}")

    per_bundle: list[dict[str, Any]] = []
    verified_count = 0
    regressions = 0
    pii_leaks = 0

    for bp in bundle_paths:
        ver = verify_incident_bundle(bp)
        if ver.verified:
            verified_count += 1
        members = _read_bundle_members(bp)
        for name in ("MANIFEST.sha256.json", "envelope.json", "trace.jsonl"):
            if name in members:
                pii_leaks += len(scan_text(members[name].decode("utf-8"), file_path=f"{bp.name}:{name}"))

        diff: PolicyDiffReport = diff_policies_on_bundle(
            bundle_path=bp,
            baseline_policy=baseline_policy,
            candidate_policy=candidate_policy,
            baseline_name=baseline_name,
            candidate_name=candidate_name,
        )
        if diff.regression_detected:
            regressions += 1
        per_bundle.append(
            {
                "bundle": bp.name,
                "verified": ver.verified,
                "total_ticks": diff.total_ticks,
                "divergent_ticks": diff.divergent_ticks,
                "baseline_interventions": diff.baseline_interventions,
                "candidate_interventions": diff.candidate_interventions,
                "regression_detected": diff.regression_detected,
                "first_divergence_step": diff.first_divergence.step_index if diff.first_divergence else None,
                "first_divergence_consequence": diff.first_divergence.consequence if diff.first_divergence else None,
            }
        )

    passed = (verified_count == len(bundle_paths)) and (regressions == 0) and (pii_leaks == 0)
    body: dict[str, Any] = {
        "schema": "gpai.near_miss_regression_suite.v1",
        "corpus_dir": str(corpus_dir),
        "baseline_name": baseline_name,
        "candidate_name": candidate_name,
        "bundles_evaluated": len(bundle_paths),
        "bundles_verified": verified_count,
        "bundles_with_regression": regressions,
        "pii_leaks_detected": pii_leaks,
        "passed": passed,
        "physical_execution_authorized": False,
        "per_bundle": per_bundle,
    }
    digest = sha256_bytes(canonical_json_bytes(body))
    return RegressionSuiteReport(
        schema=body["schema"],
        corpus_dir=str(corpus_dir),
        baseline_name=baseline_name,
        candidate_name=candidate_name,
        bundles_evaluated=len(bundle_paths),
        bundles_verified=verified_count,
        bundles_with_regression=regressions,
        pii_leaks_detected=pii_leaks,
        passed=passed,
        physical_execution_authorized=False,
        per_bundle=tuple(per_bundle),
        report_sha256=digest,
    )
