"""Tests for GPAI v30.0.0 WS4: Edge Flight-Recorder Runtime (`gpai-rt-edge`)."""

from __future__ import annotations

from pathlib import Path
import subprocess

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.policy_diff import verify_incident_bundle
from gpai.systems.edge_flight_recorder import (
    ensure_edge_binary,
    run_edge_flight_recorder_benchmark,
)


def test_build_gpai_rt_edge_binary() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    edge_dir = repo_root / "native" / "gpai_rt_edge"
    subprocess.run(["make", "-C", str(edge_dir), "clean"], check=True)
    subprocess.run(["make", "-C", str(edge_dir)], check=True)
    binary = ensure_edge_binary(repo_root)
    assert binary.is_file()
    assert binary.name == "gpai-rt-edge"


def test_edge_watchdog_fault_and_signed_oif_v1_bundle(tmp_path: Path) -> None:
    rep = run_edge_flight_recorder_benchmark(
        steps=2000,
        inject_fault_step=1500,
        mode="1d",
        fault_kind="watchdog",
        wcet_p99_9_limit_us=250.0,
        output_dir=tmp_path,
        workcell_id="ws4-test-1d",
    )
    assert rep["schema"] == "gpai.edge_flight_recorder.report.v1"
    assert rep["physical_execution_authorized"] is False
    assert rep["zero_heap_hot_loop"] is True
    assert rep["estop_triggered"] is True
    assert rep["estop_step"] == 1500
    assert rep["fault_kind"] == "watchdog"
    assert rep["watchdog_failures"] == 1
    assert rep["ring_dumped_entries"] == 256

    wcet = rep["wcet_us"]
    assert 0.0 <= wcet["p50_us"] <= wcet["p99_us"] <= wcet["p99_9_us"] <= wcet["max_us"]
    assert wcet["p99_9_us"] < 250.0
    assert rep["wcet_slo_passed"] is True

    ver = rep["bundle_verification"]
    assert ver is not None
    assert ver["verified"] is True
    assert ver["manifest_valid"] is True
    assert ver["trace_chain_valid"] is True
    assert ver["signature_checked"] is True
    assert ver["signature_valid"] is True
    assert ver["tick_count"] == 256

    # Independent offline re-verification & wrong-key rejection
    bundle_path = Path(rep["bundle_path"])
    pub_pem = Path(rep["public_key_path"]).read_text(encoding="utf-8")
    recheck = verify_incident_bundle(bundle_path, trusted_public_key_pem=pub_pem)
    assert recheck.verified is True

    _, wrong_pub = generate_ed25519_keypair(tmp_path / "wrong_keys")
    bad_check = verify_incident_bundle(
        bundle_path, trusted_public_key_pem=wrong_pub.read_text(encoding="utf-8")
    )
    assert bad_check.verified is False
    assert bad_check.signature_valid is False


def test_edge_2d_crc16_fault_and_signed_bundle(tmp_path: Path) -> None:
    rep = run_edge_flight_recorder_benchmark(
        steps=1000,
        inject_fault_step=600,
        mode="2d",
        fault_kind="crc",
        wcet_p99_9_limit_us=250.0,
        output_dir=tmp_path,
        workcell_id="ws4-test-2d",
    )
    assert rep["physical_execution_authorized"] is False
    assert rep["mode"] == "2d"
    assert rep["estop_triggered"] is True
    assert rep["estop_step"] == 600
    assert rep["fault_kind"] == "crc"
    assert rep["crc_failures"] == 1
    assert rep["bundle_verification"]["verified"] is True
    assert rep["bundle_verification"]["signature_valid"] is True


def test_edge_nominal_no_fault_run() -> None:
    rep = run_edge_flight_recorder_benchmark(
        steps=500,
        inject_fault_step=None,
        mode="1d",
        wcet_p99_9_limit_us=250.0,
    )
    assert rep["physical_execution_authorized"] is False
    assert rep["steps_executed"] == 500
    assert rep["estop_triggered"] is False
    assert rep["estop_step"] == -1
    assert rep["ring_dumped_entries"] == 0
    assert rep["bundle_export"] is None
    assert rep["bundle_verification"] is None
    assert rep["wcet_slo_passed"] is True
