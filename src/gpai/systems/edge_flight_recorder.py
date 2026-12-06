"""Edge Flight-Recorder Runtime (gpai-rt-edge) Python Bridge & OIF-v1 Black-Box Packer.

Builds and invokes the standalone zero-heap C99 edge runtime (`native/gpai_rt_edge/gpai-rt-edge`),
enforces WCET latency bounds (`p99_9_us`), verifies PROFIsafe fault-triggered E-stop behavior,
and packs the automatically dumped JSONL fault ring buffer into an Ed25519-signed OIF-v1
`.tar.gz` incident bundle verified offline by `verify_incident_bundle`.

Claim boundary: `physical_execution_authorized` is always `False`.
"""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    export_incident_bundle,
    verify_incident_bundle,
)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def ensure_edge_binary(repo_root: Path | None = None) -> Path:
    """Build `native/gpai_rt_edge/gpai-rt-edge` if missing or stale, and return its path."""
    root = repo_root or _repo_root()
    edge_dir = root / "native" / "gpai_rt_edge"
    binary_path = edge_dir / "gpai-rt-edge"
    source_path = edge_dir / "gpai_rt_edge.c"
    if not source_path.is_file():
        raise FileNotFoundError(f"Edge runtime source not found: {source_path}")
    needs_build = (
        not binary_path.is_file()
        or source_path.stat().st_mtime > binary_path.stat().st_mtime
    )
    if needs_build:
        subprocess.run(
            ["make", "-C", str(edge_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
    if not binary_path.is_file():
        raise RuntimeError(f"Failed to build edge binary at {binary_path}")
    return binary_path


def _load_ring_dump_ticks(dump_path: Path) -> list[TraceTick]:
    ticks: list[TraceTick] = []
    raw_lines = [ln for ln in dump_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for ln in raw_lines:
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
                estop_tripped=bool(rec["estop_tripped"]),
                sensor_valid=bool(rec["sensor_valid"]),
            )
        )
    return ticks


def _run_benchmark_in_dir(
    *,
    binary_path: Path,
    work_dir: Path,
    steps: int,
    inject_fault_step: int | None,
    mode: str,
    fault_kind: str,
    wcet_p99_9_limit_us: float,
    workcell_id: str,
    persist_paths: bool,
) -> dict[str, Any]:
    dump_path = work_dir / "edge_fault_ring.jsonl"
    cmd = [
        str(binary_path),
        "--steps",
        str(int(steps)),
        "--mode",
        mode,
        "--fault-kind",
        fault_kind,
        "--dump-jsonl",
        str(dump_path),
    ]
    if inject_fault_step is not None and inject_fault_step >= 0:
        cmd.extend(["--inject-fault-step", str(int(inject_fault_step))])

    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    summary = json.loads(proc.stdout.strip())

    if summary.get("physical_execution_authorized") is not False:
        raise AssertionError("Claim boundary violation: physical_execution_authorized must be False")
    if summary.get("zero_heap_hot_loop") is not True:
        raise AssertionError("Edge runtime must execute with zero_heap_hot_loop=True")

    wcet = summary["wcet_us"]
    p99_us = float(wcet["p99_us"])
    p99_9_us = float(wcet["p99_9_us"])
    if p99_us >= wcet_p99_9_limit_us:
        raise AssertionError(
            f"Edge WCET p99 {p99_us:.3f} us exceeded limit {wcet_p99_9_limit_us:.3f} us"
        )

    bundle_export: dict[str, Any] | None = None
    bundle_verification: dict[str, Any] | None = None
    bundle_path_str: str | None = None
    pub_key_path_str: str | None = None

    if inject_fault_step is not None and inject_fault_step >= 0:
        if summary.get("estop_triggered") is not True:
            raise AssertionError("Expected fault-triggered E-stop, but estop_triggered was False")
        if int(summary.get("estop_step", -1)) != int(inject_fault_step):
            raise AssertionError(
                f"Expected estop_step={inject_fault_step}, got {summary.get('estop_step')}"
            )
        if not summary.get("fault_dump_written") or not dump_path.is_file():
            raise AssertionError("Expected automatic JSONL fault-ring dump on E-stop")

        ticks = _load_ring_dump_ticks(dump_path)
        if not ticks:
            raise AssertionError("Dumped JSONL fault ring buffer is empty")
        if ticks[-1].step_index != int(inject_fault_step) or not ticks[-1].estop_tripped:
            raise AssertionError("Final dumped ring entry must record the E-stop fault step")

        priv_path, pub_path = generate_ed25519_keypair(work_dir / "keys")
        bundle_path = work_dir / f"{workcell_id}_edge_blackbox_oif_v1.tar.gz"
        envelope = OperatingEnvelopeContract(
            workcell_id=workcell_id,
            embodiment="planar_2d" if mode == "2d" else "conveyor_1d",
        )
        bundle_export = export_incident_bundle(
            ticks=ticks,
            envelope=envelope,
            output_path=bundle_path,
            private_key_path=priv_path,
            field_provenance={
                "source_runtime": "gpai-rt-edge",
                "ring_dump_trigger": f"estop:{summary.get('fault_kind', fault_kind)}",
                "mode": mode,
            },
        )
        pub_pem = pub_path.read_text(encoding="utf-8")
        ver = verify_incident_bundle(bundle_path, trusted_public_key_pem=pub_pem)
        if not (
            ver.verified
            and ver.manifest_valid
            and ver.trace_chain_valid
            and ver.signature_checked
            and ver.signature_valid
            and ver.tick_count == len(ticks)
        ):
            raise AssertionError(
                f"Signed OIF-v1 black-box bundle verification failed: {ver.reasons}"
            )
        bundle_verification = asdict(ver)
        if persist_paths:
            bundle_path_str = str(bundle_path)
            pub_key_path_str = str(pub_path)

    return {
        "schema": "gpai.edge_flight_recorder.report.v1",
        "physical_execution_authorized": False,
        "binary_path": str(binary_path),
        "mode": summary["mode"],
        "zero_heap_hot_loop": bool(summary["zero_heap_hot_loop"]),
        "ring_capacity": int(summary["ring_capacity"]),
        "steps_requested": int(summary["steps_requested"]),
        "steps_executed": int(summary["steps_executed"]),
        "estop_triggered": bool(summary["estop_triggered"]),
        "estop_step": int(summary["estop_step"]),
        "fault_kind": str(summary["fault_kind"]),
        "crc_failures": int(summary["crc_failures"]),
        "watchdog_failures": int(summary["watchdog_failures"]),
        "seq_failures": int(summary["seq_failures"]),
        "interventions": int(summary["interventions"]),
        "ring_dumped_entries": int(summary["ring_dumped_entries"]),
        "wcet_us": {
            "p50_us": float(wcet["p50_us"]),
            "p99_us": float(wcet["p99_us"]),
            "p99_9_us": p99_9_us,
            "max_us": float(wcet["max_us"]),
            "mean_us": float(wcet["mean_us"]),
        },
        "wcet_p99_9_limit_us": float(wcet_p99_9_limit_us),
        "wcet_slo_passed": p99_9_us < wcet_p99_9_limit_us,
        "under_50us_target": p99_9_us < 50.0,
        "bundle_export": bundle_export,
        "bundle_verification": bundle_verification,
        "bundle_path": bundle_path_str,
        "public_key_path": pub_key_path_str,
    }


def run_edge_flight_recorder_benchmark(
    steps: int = 2000,
    inject_fault_step: int | None = 1500,
    *,
    mode: str = "1d",
    fault_kind: str = "watchdog",
    wcet_p99_9_limit_us: float = 250.0,
    output_dir: Path | None = None,
    workcell_id: str = "edge-rt-workcell-01",
) -> dict[str, Any]:
    """Build/run `gpai-rt-edge`, assert WCET & E-stop, and pack+verify signed OIF-v1 bundle."""
    if mode not in ("1d", "2d"):
        raise ValueError(f"Unsupported mode: {mode!r} (expected '1d' or '2d')")
    if fault_kind not in ("watchdog", "crc", "seq", "estop"):
        raise ValueError(f"Unsupported fault_kind: {fault_kind!r}")

    binary_path = ensure_edge_binary()
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        return _run_benchmark_in_dir(
            binary_path=binary_path,
            work_dir=output_dir,
            steps=steps,
            inject_fault_step=inject_fault_step,
            mode=mode,
            fault_kind=fault_kind,
            wcet_p99_9_limit_us=wcet_p99_9_limit_us,
            workcell_id=workcell_id,
            persist_paths=True,
        )

    with tempfile.TemporaryDirectory() as tmp:
        return _run_benchmark_in_dir(
            binary_path=binary_path,
            work_dir=Path(tmp),
            steps=steps,
            inject_fault_step=inject_fault_step,
            mode=mode,
            fault_kind=fault_kind,
            wcet_p99_9_limit_us=wcet_p99_9_limit_us,
            workcell_id=workcell_id,
            persist_paths=False,
        )
