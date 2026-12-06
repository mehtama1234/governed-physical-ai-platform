"""Pytest suite for GPAI v40.0.0 WS4: Zero-Heap C99 HIL Safety Gateway & Signed OIF-v2 Export."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess

import pytest

from gpai.systems.hil_gateway import (
    CANFDFrame,
    EtherCATPDOFrame,
    GPAI_HIL_CANFD_FRAME_BYTES,
    GPAI_HIL_ECAT_FRAME_BYTES,
    GPAI_HIL_FLAG_ESTOP,
    GPAI_HIL_FLAG_SENSOR_VALID,
    GPAI_HIL_STATUS_FAULT_CRC,
    GPAI_HIL_STATUS_FAULT_ESTOP,
    GPAI_HIL_STATUS_FAULT_HEARTBEAT,
    GPAI_HIL_STATUS_FAULT_WATCHDOG,
    GPAI_HIL_STATUS_FAULT_WKC,
    HILGatewayLibraryError,
    HILGatewaySession,
    default_hil_library_path,
    run_hil_gateway_benchmark,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
HIL_SOURCE = REPO_ROOT / "native" / "gpai_rt_edge" / "gpai_rt_hil.c"
HIL_LIB = default_hil_library_path(REPO_ROOT)


def test_hil_library_zero_heap_static_symbols_and_source() -> None:
    """Confirm zero dynamic heap allocation in both source and compiled shared library."""
    assert HIL_SOURCE.is_file(), f"Missing C99 source: {HIL_SOURCE}"
    assert HIL_LIB.is_file(), f"Missing compiled shared library: {HIL_LIB}"

    src_text = HIL_SOURCE.read_text(encoding="utf-8")
    for forbidden in ("malloc", "calloc", "realloc", "free"):
        assert re.search(rf"\b{forbidden}\s*\(", src_text) is None, (
            f"Found forbidden heap call '{forbidden}(' in {HIL_SOURCE}"
        )

    proc = subprocess.run(
        ["nm", "-u", str(HIL_LIB)],
        check=True,
        capture_output=True,
        text=True,
    )
    undef_syms = proc.stdout
    for forbidden in ("malloc", "calloc", "realloc", "free"):
        assert re.search(rf"\b{forbidden}\b", undef_syms) is None, (
            f"Found forbidden undefined heap symbol '{forbidden}' in {HIL_LIB}:\n{undef_syms}"
        )


def test_missing_library_fails_closed(tmp_path: Path) -> None:
    """Loading a non-existent HIL shared library must fail closed with HILGatewayLibraryError."""
    with pytest.raises(HILGatewayLibraryError):
        HILGatewaySession(library_path=tmp_path / "nonexistent_libgpai_rt_hil.so")


def test_canfd_and_ethercat_wire_framing_roundtrip() -> None:
    """Verify deterministic packed 64-byte CAN-FD and 48-byte EtherCAT PDO framing & CRC-16."""
    session = HILGatewaySession(library_path=HIL_LIB)

    cf_in = CANFDFrame(
        seq=1,
        timestamp_us=1_000_000,
        embodiment_id=42,
        flags=GPAI_HIL_FLAG_SENSOR_VALID,
        pos=0.25,
        vel=0.5,
        lat_pos=-0.1,
        yaw_rad=0.05,
        cmd_accel=0.2,
        cmd_steer=-0.04,
        prev_accel=0.1,
        prev_steer=0.0,
        heartbeat_a=1,
        heartbeat_b=1,
        safety_margin_mm=320,
    )
    wire_can = session.encode_canfd(cf_in)
    assert len(wire_can) == GPAI_HIL_CANFD_FRAME_BYTES
    cf_out, crc_ok = session.decode_canfd(wire_can)
    assert crc_ok is True
    assert cf_out.seq == 1
    assert cf_out.embodiment_id == 42
    assert cf_out.heartbeat_a == 1 and cf_out.heartbeat_b == 1
    assert cf_out.pos == pytest.approx(0.25, abs=1e-5)

    # Flip a byte and confirm CRC-16 detects corruption
    bad_can = bytearray(wire_can)
    bad_can[22] ^= 0xFF
    _, bad_crc_ok = session.decode_canfd(bytes(bad_can))
    assert bad_crc_ok is False

    ef_in = EtherCATPDOFrame(
        seq=1,
        timestamp_us=2_000_000,
        wkc=2,
        estop_ch_a=GPAI_HIL_FLAG_SENSOR_VALID,
        estop_ch_b=GPAI_HIL_FLAG_SENSOR_VALID,
        heartbeat_a=1,
        heartbeat_b=1,
        pos=-0.3,
        vel=0.4,
        cmd_accel=0.15,
        safety_margin_m=0.45,
        embodiment_id=77,
    )
    wire_ecat = session.encode_ethercat(ef_in)
    assert len(wire_ecat) == GPAI_HIL_ECAT_FRAME_BYTES
    ef_out, ecat_crc_ok = session.decode_ethercat(wire_ecat)
    assert ecat_crc_ok is True
    assert ef_out.wkc == 2
    assert ef_out.embodiment_id == 77
    assert ef_out.safety_margin_m == pytest.approx(0.45, abs=1e-5)


@pytest.mark.parametrize("protocol", ["can_fd", "ethercat_pdo"])
def test_benchmark_crc_corruption_fail_closed_and_oif_v2(tmp_path: Path, protocol: str) -> None:
    """Benchmark both CAN-FD and EtherCAT PDO with CRC-16 bit-flip, WCET p99 < 50 us, and OIF-v2."""
    bundle_out = tmp_path / f"hil_{protocol}_crc_oif_v2.tar.gz"
    report = run_hil_gateway_benchmark(
        steps=2000,
        fault_step=1200,
        protocol=protocol,
        fault_kind="crc",
        output_bundle_path=bundle_out,
    )

    assert report["physical_execution_authorized"] is False
    assert report["zero_heap_hot_loop"] is True
    assert report["protocol"] == protocol
    assert report["fault_detected_cycle"] == 1200
    assert report["first_fault_status_code"] == GPAI_HIL_STATUS_FAULT_CRC
    assert report["first_fault_name"] == "crc"
    assert report["fail_open_ticks"] == 0
    assert report["estop_latched"] is True

    # Gate strictly on p99_us < 50.0 (never p99_9_us due to single-tick VM preemption)
    assert report["p99_us"] < 50.0
    assert report["under_50us_target"] is True
    assert report["p50_us"] <= report["p95_us"] <= report["p99_us"] <= report["p99_9_us"]

    # Signed OIF-v2 multi-sensor verification
    assert bundle_out.is_file()
    ver = report["bundle_verification"]
    assert ver["verified"] is True
    assert ver["oif_version"] == "v2"
    assert ver["manifest_valid"] is True
    assert ver["trace_chain_valid"] is True
    assert ver["agent_chains_valid"] is True
    assert ver["sensor_chains_valid"] is True
    assert ver["signature_checked"] is True
    assert ver["signature_valid"] is True
    assert ver["sensor_count"] == 2
    assert ver["tick_count"] == report["ring_count"]

    if report["go_verifier"]["checked"]:
        assert report["go_verifier"]["verified"] is True


@pytest.mark.parametrize("protocol", ["can_fd", "ethercat_pdo"])
def test_dual_channel_heartbeat_divergence_fail_closed(protocol: str) -> None:
    """Dual-channel heartbeat divergence (Channel A != Channel B) must immediately fail closed."""
    report = run_hil_gateway_benchmark(
        steps=600,
        fault_step=300,
        protocol=protocol,
        fault_kind="heartbeat",
    )
    assert report["physical_execution_authorized"] is False
    assert report["fault_detected_cycle"] == 300
    assert report["first_fault_status_code"] == GPAI_HIL_STATUS_FAULT_HEARTBEAT
    assert report["first_fault_name"] == "heartbeat"
    assert report["fail_open_ticks"] == 0
    assert report["estop_latched"] is True
    assert report["p99_us"] < 50.0
    assert report["bundle_verification"]["verified"] is True


@pytest.mark.parametrize("protocol", ["can_fd", "ethercat_pdo"])
def test_watchdog_silence_fail_closed(protocol: str) -> None:
    """Watchdog staleness (exceeding freshness timeout) must immediately fail closed."""
    report = run_hil_gateway_benchmark(
        steps=600,
        fault_step=350,
        protocol=protocol,
        fault_kind="watchdog",
    )
    assert report["physical_execution_authorized"] is False
    assert report["fault_detected_cycle"] == 350
    assert report["first_fault_status_code"] == GPAI_HIL_STATUS_FAULT_WATCHDOG
    assert report["first_fault_name"] == "watchdog"
    assert report["fail_open_ticks"] == 0
    assert report["estop_latched"] is True
    assert report["p99_us"] < 50.0
    assert report["bundle_verification"]["verified"] is True


def test_ethercat_wkc_drop_and_dual_channel_estop_fail_closed() -> None:
    """EtherCAT PDO WKC=0 drop and dual-channel E-Stop divergence must fail closed immediately."""
    wkc_report = run_hil_gateway_benchmark(
        steps=300,
        fault_step=120,
        protocol="ethercat_pdo",
        fault_kind="wkc",
    )
    assert wkc_report["fault_detected_cycle"] == 120
    assert wkc_report["first_fault_status_code"] == GPAI_HIL_STATUS_FAULT_WKC
    assert wkc_report["fail_open_ticks"] == 0

    estop_report = run_hil_gateway_benchmark(
        steps=300,
        fault_step=120,
        protocol="ethercat_pdo",
        fault_kind="estop",
    )
    assert estop_report["fault_detected_cycle"] == 120
    assert estop_report["first_fault_status_code"] == GPAI_HIL_STATUS_FAULT_ESTOP
    assert estop_report["fail_open_ticks"] == 0

    # Also verify direct single-step EtherCAT E-Stop channel divergence via HILGatewaySession
    session = HILGatewaySession(library_path=HIL_LIB)
    wire = session.encode_ethercat(
        EtherCATPDOFrame(
            seq=1,
            timestamp_us=1_000_000,
            wkc=1,
            estop_ch_a=GPAI_HIL_FLAG_SENSOR_VALID | GPAI_HIL_FLAG_ESTOP,
            estop_ch_b=GPAI_HIL_FLAG_SENSOR_VALID,
            heartbeat_a=1,
            heartbeat_b=1,
            cmd_accel=0.5,
            safety_margin_m=0.3,
        )
    )
    res = session.step("ethercat_pdo", wire, now_us=1_001_000)
    assert res.status_code == GPAI_HIL_STATUS_FAULT_ESTOP
    assert res.fail_closed is True
    assert res.estop_latched is True
    assert res.safe_cmd_accel == 0.0
    assert res.safe_cmd_steer == 0.0
