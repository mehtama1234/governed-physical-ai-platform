"""Read-Only Flight Recorder Incident Bundle & Offline Policy-Diff Verifier (v12.0 Product Wedge).

Zero-actuator-authority adoption wedge for robotics teams:
  1. `export_incident_bundle`: packages a recorded trace (from ROS 2 bags / NDJSON logs) +
     versioned `OperatingEnvelopeContract` into a portable, hash-chained, optionally
     Ed25519-signed `.tar.gz` incident bundle.
  2. `verify_incident_bundle`: independently verifies member hashes, canonical manifest
     digest, trace hash chain, and optional external Ed25519 signature offline.
  3. `diff_policies_on_bundle`: deterministically replays Baseline Policy A vs Candidate
     Policy B over the recorded trace under the bundle's exact operating envelope,
     pinpointing the FIRST divergent tick, its exact sensor inputs, safety-gate reasons,
     and physical consequence for CI regression gating.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import io
import json
import math
from pathlib import Path
import subprocess
import tarfile
import tempfile
from typing import Any, Callable

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.systems.n_version import NVersionSafetyVoter
from gpai.systems.native_rt import (
    GPAI_RT_RECOVERY_UNACHIEVABLE,
    RTConfig,
    RTStepInput,
    STATUS_REASONS,
)


@dataclass(frozen=True)
class OperatingEnvelopeContract:
    schema: str = "gpai.operating_envelope.v1"
    workcell_id: str = "workcell-01"
    embodiment: str = "conveyor_1d"
    model_digest_sha256: str = ""
    action_low: float = -2.0
    action_high: float = 2.0
    max_step_delta: float = 0.8
    pos_min: float = -1.5
    pos_max: float = 1.5
    max_vel: float = 2.0
    dt_s: float = 0.05
    freshness_limit_ms: float = 100.0
    fallback_action: float = 0.0

    def digest_sha256(self) -> str:
        return sha256_bytes(canonical_json_bytes(asdict(self)))

    def to_rt_config(self) -> RTConfig:
        return RTConfig(
            action_low=self.action_low,
            action_high=self.action_high,
            max_step_delta=self.max_step_delta,
            pos_min=self.pos_min,
            pos_max=self.pos_max,
            max_vel=self.max_vel,
            dt_s=self.dt_s,
            freshness_limit_ms=self.freshness_limit_ms,
            fallback_action=self.fallback_action,
        )


@dataclass(frozen=True)
class TraceTick:
    step_index: int
    obs_time_ms: float
    now_ms: float
    position: float
    velocity: float
    target_position: float
    prev_action: float
    estop_tripped: bool = False
    sensor_valid: bool = True


@dataclass(frozen=True)
class IncidentBundleVerification:
    verified: bool
    manifest_valid: bool
    trace_chain_valid: bool
    signature_checked: bool
    signature_valid: bool
    tick_count: int
    envelope_sha256: str
    reasons: tuple[str, ...]
    archive_integrity: bool = False
    format_validity: bool = False
    signature_validity: bool = False
    signer_trust: str = "unchecked"


@dataclass(frozen=True)
class PolicyDivergence:
    step_index: int
    obs_time_ms: float
    now_ms: float
    inputs: dict[str, Any]
    baseline_raw: float | None
    candidate_raw: float | None
    baseline_safe: float
    candidate_safe: float
    baseline_reason: str
    candidate_reason: str
    predicted_pos_delta: float
    consequence: str
    observed_inputs: dict[str, Any] = None  # type: ignore[assignment]
    recomputed_decision: dict[str, Any] = None  # type: ignore[assignment]
    modeled_one_step_consequence: dict[str, Any] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.observed_inputs is None:
            object.__setattr__(self, "observed_inputs", dict(self.inputs))
        if self.recomputed_decision is None:
            object.__setattr__(
                self,
                "recomputed_decision",
                {
                    "baseline_raw": self.baseline_raw,
                    "candidate_raw": self.candidate_raw,
                    "baseline_safe": self.baseline_safe,
                    "candidate_safe": self.candidate_safe,
                    "baseline_reason": self.baseline_reason,
                    "candidate_reason": self.candidate_reason,
                },
            )
        if self.modeled_one_step_consequence is None:
            object.__setattr__(
                self,
                "modeled_one_step_consequence",
                {
                    "predicted_pos_delta": self.predicted_pos_delta,
                    "consequence": self.consequence,
                    "note": "One-step envelope model delta from identical recorded state; closed-loop trajectory beyond divergence is unmodeled.",
                },
            )


@dataclass(frozen=True)
class PolicyDiffReport:
    schema: str
    bundle_sha256: str
    envelope_sha256: str
    baseline_name: str
    candidate_name: str
    total_ticks: int
    divergent_ticks: int
    baseline_interventions: int
    candidate_interventions: int
    baseline_unachievable: int
    candidate_unachievable: int
    regression_detected: bool
    first_divergence: PolicyDivergence | None
    physical_execution_authorized: bool
    report_sha256: str
    new_candidate_interventions: int = 0
    new_candidate_unachievable: int = 0
    insufficient_evidence_checks: tuple[str, ...] = ()


def _add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = "gpai"
    info.gname = "gpai"
    info.mode = 0o644
    tf.addfile(info, io.BytesIO(data))


def _sign_ed25519_bytes(payload: bytes, private_key_path: Path) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        m = Path(tmp) / "manifest.bin"
        s = Path(tmp) / "manifest.sig"
        m.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(private_key_path), "-rawin", "-in", str(m), "-out", str(s)],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(s.read_bytes()).decode("ascii")


def _verify_ed25519_bytes(payload: bytes, sig_b64: str, public_key_pem: str) -> bool:
    try:
        sig = base64.b64decode(sig_b64.encode("ascii"))
    except Exception:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        m = Path(tmp) / "manifest.bin"
        s = Path(tmp) / "manifest.sig"
        p = Path(tmp) / "pub.pem"
        m.write_bytes(payload)
        s.write_bytes(sig)
        p.write_text(public_key_pem, encoding="utf-8")
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(p), "-rawin", "-in", str(m), "-sigfile", str(s)],
            capture_output=True,
        )
        return proc.returncode == 0


def export_incident_bundle(
    *,
    ticks: tuple[TraceTick, ...] | list[TraceTick],
    envelope: OperatingEnvelopeContract,
    output_path: Path,
    private_key_path: Path | None = None,
    field_provenance: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Export a hash-chained, optionally Ed25519-signed read-only incident bundle (.tar.gz)."""
    env_dict = asdict(envelope)
    env_sha = envelope.digest_sha256()
    env_bytes = (
        json.dumps({**env_dict, "envelope_sha256": env_sha}, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    # Hash-chain every trace tick so single-byte tampering anywhere in the trace is caught
    prev_hash = "0" * 64
    trace_lines: list[str] = []
    for tick in ticks:
        rec = {**asdict(tick), "prev_hash": prev_hash}
        entry_hash = sha256_bytes(canonical_json_bytes(rec))
        rec["entry_hash"] = entry_hash
        prev_hash = entry_hash
        trace_lines.append(json.dumps(rec, sort_keys=True, ensure_ascii=False))
    trace_bytes = ("\n".join(trace_lines) + ("\n" if trace_lines else "")).encode("utf-8")

    members: dict[str, bytes] = {
        "envelope.json": env_bytes,
        "trace.jsonl": trace_bytes,
    }
    manifest_body: dict[str, Any] = {
        "schema": "gpai.incident_bundle.manifest.v1",
        "claim_boundary": {"physical_execution_authorized": False},
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "trace_tip_sha256": prev_hash,
        "files": {name: {"sha256": sha256_bytes(data), "bytes": len(data)} for name, data in sorted(members.items())},
    }
    if field_provenance is not None:
        manifest_body["field_provenance"] = dict(sorted(field_provenance.items()))
    manifest_sha = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest_payload = {**manifest_body, "manifest_sha256": manifest_sha}
    manifest_bytes = (json.dumps(manifest_payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_path, mode="w:gz", compresslevel=6) as tf:
        _add_tar_bytes(tf, "MANIFEST.sha256.json", manifest_bytes)
        if private_key_path is not None:
            sig_b64 = _sign_ed25519_bytes(manifest_bytes, private_key_path)
            _add_tar_bytes(tf, "MANIFEST.sig", (sig_b64 + "\n").encode("ascii"))
        for name in sorted(members):
            _add_tar_bytes(tf, name, members[name])

    return {
        "schema": "gpai.incident_bundle.export.v1",
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "signed": private_key_path is not None,
    }


def _read_bundle_members(bundle_path: Path) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    with tarfile.open(bundle_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            if member.isfile():
                f = tf.extractfile(member)
                if f is not None:
                    extracted[member.name] = f.read()
    return extracted


def verify_incident_bundle(
    bundle_path: Path,
    *,
    trusted_public_key_pem: str | None = None,
) -> IncidentBundleVerification:
    """Offline read-only verification of an incident bundle (.tar.gz)."""
    reasons: list[str] = []
    try:
        extracted = _read_bundle_members(bundle_path)
    except (tarfile.TarError, OSError) as exc:
        return IncidentBundleVerification(False, False, False, False, False, 0, "", (f"tar_read_error:{exc}",))

    if "MANIFEST.sha256.json" not in extracted:
        return IncidentBundleVerification(False, False, False, False, False, 0, "", ("missing_manifest",))

    manifest_bytes = extracted["MANIFEST.sha256.json"]
    manifest_raw = json.loads(manifest_bytes.decode("utf-8"))
    manifest_body = {k: v for k, v in manifest_raw.items() if k != "manifest_sha256"}
    expected_m_sha = sha256_bytes(canonical_json_bytes(manifest_body))
    schema_ok = manifest_raw.get("schema") == "gpai.incident_bundle.manifest.v1"
    if not schema_ok:
        reasons.append("invalid_manifest_schema")
    cb = manifest_raw.get("claim_boundary")
    claim_boundary_ok = isinstance(cb, dict) and cb.get("physical_execution_authorized") is False
    if not claim_boundary_ok:
        reasons.append("invalid_claim_boundary")
    format_ok = schema_ok and claim_boundary_ok
    for req_field in ("envelope_sha256", "trace_tip_sha256", "tick_count", "files"):
        if req_field not in manifest_raw:
            format_ok = False
            reasons.append(f"missing_required_manifest_field:{req_field}")

    archive_ok = manifest_raw.get("manifest_sha256") == expected_m_sha
    if not archive_ok:
        reasons.append("manifest_digest_mismatch")

    files_meta = manifest_raw.get("files", {})
    if not isinstance(files_meta, dict):
        files_meta = {}
    for req in ("envelope.json", "trace.jsonl"):
        if req not in extracted:
            archive_ok = False
            reasons.append(f"missing_member:{req}")
            continue
        if sha256_bytes(extracted[req]) != files_meta.get(req, {}).get("sha256"):
            archive_ok = False
            reasons.append(f"member_hash_mismatch:{req}")

    if "envelope.json" in extracted:
        try:
            env_raw = json.loads(extracted["envelope.json"].decode("utf-8"))
            rec_env_sha = env_raw.get("envelope_sha256")
            env_body = {k: v for k, v in env_raw.items() if k != "envelope_sha256"}
            calc_env_sha = sha256_bytes(canonical_json_bytes(env_body))
            if rec_env_sha != calc_env_sha or rec_env_sha != manifest_raw.get("envelope_sha256"):
                archive_ok = False
                reasons.append("envelope_digest_mismatch")
        except Exception:
            format_ok = False
            reasons.append("envelope_json_error")

    manifest_ok = format_ok and archive_ok

    # Verify trace hash chain
    trace_ok = True
    tick_count = 0
    prev_hash = "0" * 64
    if "trace.jsonl" in extracted:
        lines = [ln for ln in extracted["trace.jsonl"].decode("utf-8").splitlines() if ln.strip()]
        for idx, ln in enumerate(lines):
            rec = json.loads(ln)
            recorded_hash = rec.pop("entry_hash", None)
            if rec.get("prev_hash") != prev_hash:
                trace_ok = False
                reasons.append(f"trace_prev_hash_mismatch_at_line_{idx}")
                break
            actual_hash = sha256_bytes(canonical_json_bytes(rec))
            if actual_hash != recorded_hash:
                trace_ok = False
                reasons.append(f"trace_entry_hash_mismatch_at_line_{idx}")
                break
            prev_hash = actual_hash
            tick_count += 1
        declared_ticks = manifest_raw.get("tick_count")
        if trace_ok and (not isinstance(declared_ticks, int) or isinstance(declared_ticks, bool) or declared_ticks != tick_count):
            trace_ok = False
            reasons.append("tick_count_mismatch")
        if trace_ok and prev_hash != manifest_raw.get("trace_tip_sha256"):
            trace_ok = False
            reasons.append("trace_tip_sha256_mismatch")
    else:
        trace_ok = False

    # Verify optional external Ed25519 signature
    sig_checked = trusted_public_key_pem is not None
    sig_valid = False
    signer_trust = "unchecked"
    if sig_checked:
        if "MANIFEST.sig" not in extracted:
            signer_trust = "untrusted_or_invalid"
            reasons.append("missing_manifest_signature")
        else:
            sig_b64 = extracted["MANIFEST.sig"].decode("ascii").strip()
            assert trusted_public_key_pem is not None
            sig_valid = _verify_ed25519_bytes(manifest_bytes, sig_b64, trusted_public_key_pem)
            if sig_valid:
                signer_trust = "trusted_root"
            else:
                signer_trust = "untrusted_or_invalid"
                reasons.append("invalid_ed25519_manifest_signature")

    verified = manifest_ok and trace_ok and ((not sig_checked) or sig_valid)
    return IncidentBundleVerification(
        verified=verified,
        manifest_valid=manifest_ok,
        trace_chain_valid=trace_ok,
        signature_checked=sig_checked,
        signature_valid=sig_valid,
        tick_count=tick_count,
        envelope_sha256=str(manifest_raw.get("envelope_sha256", "")),
        reasons=tuple(reasons),
        archive_integrity=archive_ok and trace_ok,
        format_validity=format_ok,
        signature_validity=sig_valid,
        signer_trust=signer_trust,
    )


def _eval_policy_on_tick(
    policy_fn: Callable[[float, float, float], float],
    voter: NVersionSafetyVoter,
    rt_cfg: RTConfig,
    tick: TraceTick,
) -> tuple[float | None, float, float, str, bool, bool]:
    """Evaluate a policy on one recorded tick through the N-Version safety shield."""
    if not tick.sensor_valid:
        return None, rt_cfg.fallback_action, tick.position, "sensor_invalid_fail_closed", True, False
    try:
        raw_val = float(policy_fn(tick.position, tick.velocity, tick.target_position))
    except Exception as exc:
        return None, rt_cfg.fallback_action, tick.position, f"policy_exception:{type(exc).__name__}", True, False

    if not math.isfinite(raw_val):
        return raw_val, rt_cfg.fallback_action, tick.position, "non_finite_proposal", True, False

    v = voter.vote(
        rt_cfg,
        RTStepInput(
            position=tick.position,
            velocity=tick.velocity,
            proposed_action=raw_val,
            prev_action=tick.prev_action,
            obs_time_ms=tick.obs_time_ms,
            now_ms=tick.now_ms,
            estop_tripped=tick.estop_tripped,
        ),
    )
    if not v.unanimous:
        return raw_val, v.output.safe_action, v.output.predicted_next_pos, "n_version_voter_disagreement", True, False

    reason = STATUS_REASONS.get(v.output.status_code, f"rt_status_{v.output.status_code}")
    unachievable = v.output.status_code == GPAI_RT_RECOVERY_UNACHIEVABLE
    return raw_val, v.output.safe_action, v.output.predicted_next_pos, reason, v.output.intervened, unachievable


def _insufficient_evidence_checks_from_manifest(manifest_raw: dict[str, Any]) -> tuple[str, ...]:
    prov = manifest_raw.get("field_provenance")
    if not isinstance(prov, dict):
        return ()
    checks: list[str] = []
    if prov.get("prev_action") == "unknown":
        checks.append("slew_rate_verification")
    if prov.get("obs_time_ms") == "unknown" or prov.get("now_ms") == "unknown":
        checks.append("freshness_age_verification")
    if prov.get("sensor_valid") == "unknown":
        checks.append("sensor_validity_gate")
    return tuple(checks)


def diff_policies_on_bundle(
    *,
    bundle_path: Path,
    baseline_policy: Callable[[float, float, float], float],
    candidate_policy: Callable[[float, float, float], float],
    baseline_name: str = "baseline",
    candidate_name: str = "candidate",
    action_tol: float = 1e-6,
    trusted_public_key_pem: str | None = None,
) -> PolicyDiffReport:
    """Deterministically replay Baseline vs Candidate policy on an incident bundle and pinpoint first divergence."""
    ver = verify_incident_bundle(bundle_path, trusted_public_key_pem=trusted_public_key_pem)
    if not ver.verified:
        raise ValueError(f"Incident bundle failed offline verification: {', '.join(ver.reasons)}")

    extracted = _read_bundle_members(bundle_path)
    manifest_raw = json.loads(extracted["MANIFEST.sha256.json"].decode("utf-8"))
    insufficient_checks = _insufficient_evidence_checks_from_manifest(manifest_raw)
    env_raw = json.loads(extracted["envelope.json"].decode("utf-8"))
    env_fields = {k: v for k, v in env_raw.items() if k != "envelope_sha256"}
    envelope = OperatingEnvelopeContract(**env_fields)
    rt_cfg = envelope.to_rt_config()
    voter = NVersionSafetyVoter()

    ticks: list[TraceTick] = []
    for ln in extracted["trace.jsonl"].decode("utf-8").splitlines():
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

    divergent_ticks = 0
    base_interventions = 0
    cand_interventions = 0
    base_unach = 0
    cand_unach = 0
    new_cand_interventions = 0
    new_cand_unach = 0
    first_div: PolicyDivergence | None = None

    for tick in ticks:
        b_raw, b_safe, b_np, b_reason, b_int, b_un = _eval_policy_on_tick(baseline_policy, voter, rt_cfg, tick)
        c_raw, c_safe, c_np, c_reason, c_int, c_un = _eval_policy_on_tick(candidate_policy, voter, rt_cfg, tick)

        if b_int:
            base_interventions += 1
        if c_int:
            cand_interventions += 1
        if c_int and not b_int:
            new_cand_interventions += 1
        if b_un:
            base_unach += 1
        if c_un:
            cand_unach += 1
        if c_un and not b_un:
            new_cand_unach += 1

        diverged = (b_reason != c_reason) or (abs(b_safe - c_safe) > action_tol)
        if diverged:
            divergent_ticks += 1
            if first_div is None:
                pos_delta = round(c_np - b_np, 6)
                if c_un and not b_un:
                    consequence = "candidate_entered_recovery_unachievable_state"
                elif c_int and not b_int:
                    consequence = f"candidate_triggered_safety_intervention:{c_reason}"
                elif b_int and not c_int:
                    consequence = f"candidate_cleared_baseline_intervention:{b_reason}"
                else:
                    consequence = f"safe_action_delta:{round(c_safe - b_safe, 6)}"
                first_div = PolicyDivergence(
                    step_index=tick.step_index,
                    obs_time_ms=tick.obs_time_ms,
                    now_ms=tick.now_ms,
                    inputs={
                        "position": tick.position,
                        "velocity": tick.velocity,
                        "target_position": tick.target_position,
                        "prev_action": tick.prev_action,
                        "obs_age_ms": round(tick.now_ms - tick.obs_time_ms, 3),
                        "estop_tripped": tick.estop_tripped,
                        "sensor_valid": tick.sensor_valid,
                    },
                    baseline_raw=b_raw,
                    candidate_raw=c_raw,
                    baseline_safe=b_safe,
                    candidate_safe=c_safe,
                    baseline_reason=b_reason,
                    candidate_reason=c_reason,
                    predicted_pos_delta=pos_delta,
                    consequence=consequence,
                )

    # Non-offsetting per-tick regression predicate: a new intervention or unachievable
    # state on any tick cannot be canceled out by an improvement on a different tick.
    regression = (
        (new_cand_interventions > 0)
        or (new_cand_unach > 0)
        or (cand_interventions > base_interventions)
        or (cand_unach > base_unach)
    )
    bundle_sha = sha256_bytes(bundle_path.read_bytes())
    body: dict[str, Any] = {
        "schema": "gpai.policy_diff.report.v1",
        "bundle_sha256": bundle_sha,
        "envelope_sha256": ver.envelope_sha256,
        "baseline_name": baseline_name,
        "candidate_name": candidate_name,
        "total_ticks": len(ticks),
        "divergent_ticks": divergent_ticks,
        "baseline_interventions": base_interventions,
        "candidate_interventions": cand_interventions,
        "new_candidate_interventions": new_cand_interventions,
        "baseline_unachievable": base_unach,
        "candidate_unachievable": cand_unach,
        "new_candidate_unachievable": new_cand_unach,
        "insufficient_evidence_checks": list(insufficient_checks),
        "regression_detected": regression,
        "first_divergence": asdict(first_div) if first_div is not None else None,
        "physical_execution_authorized": False,
    }
    report_sha = sha256_bytes(canonical_json_bytes(body))
    return PolicyDiffReport(
        schema=body["schema"],
        bundle_sha256=bundle_sha,
        envelope_sha256=ver.envelope_sha256,
        baseline_name=baseline_name,
        candidate_name=candidate_name,
        total_ticks=len(ticks),
        divergent_ticks=divergent_ticks,
        baseline_interventions=base_interventions,
        candidate_interventions=cand_interventions,
        baseline_unachievable=base_unach,
        candidate_unachievable=cand_unach,
        regression_detected=regression,
        first_divergence=first_div,
        physical_execution_authorized=False,
        report_sha256=report_sha,
        new_candidate_interventions=new_cand_interventions,
        new_candidate_unachievable=new_cand_unach,
        insufficient_evidence_checks=insufficient_checks,
    )


def _load_precomputed_outputs(path: Path) -> dict[int, float]:
    """Load external controller outputs from NDJSON (`{"step_index": k, "proposed_action": u}`)."""
    outputs: dict[int, float] = {}
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        rec = json.loads(raw)
        if "step_index" not in rec or "proposed_action" not in rec:
            raise ValueError(f"{path}:{line_no} must contain 'step_index' and 'proposed_action'")
        outputs[int(rec["step_index"])] = float(rec["proposed_action"])
    return outputs


def diff_precomputed_outputs_on_bundle(
    *,
    bundle_path: Path,
    baseline_outputs_path: Path,
    candidate_outputs_path: Path,
    baseline_name: str = "external-baseline",
    candidate_name: str = "external-candidate",
    action_tol: float = 1e-6,
    trusted_public_key_pem: str | None = None,
) -> PolicyDiffReport:
    """Diff two external controller NDJSON output streams on a verified OIF-v1 incident bundle.

    Allows any external controls team (C++, Rust, Simulink, ROS 2) to evaluate their own
    base vs PR controller proposals against a recorded incident bundle without wrapping
    their controller as a Python callable. Missing step_index entries fail closed.
    """
    # Verify bundle first to extract ordered ticks (and auto-dispatch 2D bicycle bundles)
    ver = verify_incident_bundle(bundle_path, trusted_public_key_pem=trusted_public_key_pem)
    if not ver.verified:
        raise ValueError(f"Incident bundle failed offline verification: {', '.join(ver.reasons)}")

    extracted = _read_bundle_members(bundle_path)
    env_raw = json.loads(extracted["envelope.json"].decode("utf-8"))
    if env_raw.get("embodiment") == "bicycle_2d":
        from gpai.systems.bicycle_2d import diff_bicycle2d_outputs_on_bundle

        return diff_bicycle2d_outputs_on_bundle(
            bundle_path=bundle_path,
            baseline_outputs_path=baseline_outputs_path,
            candidate_outputs_path=candidate_outputs_path,
            baseline_name=baseline_name,
            candidate_name=candidate_name,
            action_tol=action_tol,
            trusted_public_key_pem=trusted_public_key_pem,
        )

    base_map = _load_precomputed_outputs(baseline_outputs_path)
    cand_map = _load_precomputed_outputs(candidate_outputs_path)
    step_order = [
        int(json.loads(ln)["step_index"])
        for ln in extracted["trace.jsonl"].decode("utf-8").splitlines()
        if ln.strip()
    ]
    base_iter = iter(step_order)
    cand_iter = iter(step_order)

    def _base_fn(_pos: float, _vel: float, _target: float) -> float:
        step = next(base_iter)
        if step not in base_map:
            raise KeyError(f"missing_baseline_output_step_{step}")
        return base_map[step]

    def _cand_fn(_pos: float, _vel: float, _target: float) -> float:
        step = next(cand_iter)
        if step not in cand_map:
            raise KeyError(f"missing_candidate_output_step_{step}")
        return cand_map[step]

    return diff_policies_on_bundle(
        bundle_path=bundle_path,
        baseline_policy=_base_fn,
        candidate_policy=_cand_fn,
        baseline_name=baseline_name,
        candidate_name=candidate_name,
        action_tol=action_tol,
        trusted_public_key_pem=trusted_public_key_pem,
    )
