"""Tests for GPAI v60.0.0 WS4: Compound Hardware-Fault Chaos & Sidecar/HIL/KMS Resilience Suite."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tarfile

import pytest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.systems.chaos_resilience import (
    CHAOS_SUITE_SCHEMA,
    HIL_P99_BUDGET_US,
    MTTR_BUDGET_MS,
    run_chaos_resilience_suite,
    run_hil_chaos_campaign,
    run_kms_chaos_campaign,
    run_sidecar_chaos_campaign,
)


def _rewrite_tar_with_mutated_member(
    src_tar: Path,
    dst_tar: Path,
    *,
    member_name: str,
    mutator: bytes,
) -> None:
    """Copy a .tar.gz archive while appending tamper bytes to a single member."""
    with tarfile.open(src_tar, "r:gz") as zin, tarfile.open(dst_tar, "w:gz") as zout:
        for info in zin.getmembers():
            extracted = zin.extractfile(info)
            data = extracted.read() if extracted is not None else b""
            if info.name == member_name:
                data = data + mutator
            new_info = tarfile.TarInfo(name=info.name)
            new_info.size = len(data)
            new_info.mode = info.mode
            new_info.mtime = info.mtime
            zout.addfile(new_info, io.BytesIO(data))


def test_live_compound_chaos_resilience_suite() -> None:
    """Run all 3 live chaos pillars + signed OIF-v2 verification and verify zero fail-open."""
    report = run_chaos_resilience_suite(concurrency=8, seed=60)

    # Full report must be JSON-serializable
    encoded = json.dumps(report)
    assert len(encoded) > 0

    assert report["schema"] == CHAOS_SUITE_SCHEMA
    assert report["seed"] == 60
    assert report["concurrency"] == 8
    assert report["all_pillars_passed"] is True
    assert report["total_fail_open"] == 0
    assert report["bundle_verified"] is True
    assert report["physical_execution_authorized"] is False
    assert report["total_chaos_events"] > 0
    assert isinstance(report["mttr_ms"], float)
    assert 0.0 <= report["mttr_ms"] < MTTR_BUDGET_MS
    assert isinstance(report["report_sha256"], str) and len(report["report_sha256"]) == 64

    # Pillar 1: C99 HIL Safety Gateway
    hil = report["pillars"]["hil_gateway"]
    assert hil["passed"] is True
    assert hil["fail_open_ticks"] == 0
    assert hil["max_p99_us"] < HIL_P99_BUDGET_US
    assert hil["under_50us_target"] is True
    assert hil["protocols_tested"] == ["can_fd", "ethercat_pdo"]
    assert hil["fault_kinds_tested"] == ["crc", "heartbeat"]
    assert hil["scenarios_passed"] == hil["scenarios_total"] == 4
    assert hil["physical_execution_authorized"] is False

    # Pillar 2: Zero-Trust Fleet KMS
    kms = report["pillars"]["zero_trust_kms"]
    assert kms["passed"] is True
    assert kms["quarantine_rate"] == 1.0
    assert kms["quarantined_attacks"] == kms["total_attacks"] == 4
    assert kms["fail_open_count"] == 0
    assert kms["healthy_robots_passed"] is True
    assert kms["healthy_robots_verified"] == kms["healthy_robots_total"] == 3
    assert kms["physical_execution_authorized"] is False

    # Pillar 3: Live Safety Sidecar
    sidecar = report["pillars"]["safety_sidecar"]
    assert sidecar["passed"] is True
    assert sidecar["unhandled_crashes"] == 0
    assert sidecar["fail_open_count"] == 0
    assert sidecar["all_requests_matched_expected"] is True
    assert sidecar["recovery_verified"] is True
    assert sidecar["prometheus_valid"] is True
    assert sidecar["mttr_ms"] < MTTR_BUDGET_MS
    assert sidecar["physical_execution_authorized"] is False
    for cat in (
        "valid_shield",
        "valid_vla",
        "prompt_injection",
        "malformed_json",
        "nan_payload",
        "oversized_payload",
    ):
        assert sidecar["category_counts"][cat] >= 4


def test_report_sha256_is_deterministic_across_runs() -> None:
    """Volatile wall-clock latencies must not affect report_sha256 for identical (concurrency, seed)."""
    r1 = run_chaos_resilience_suite(concurrency=4, seed=60)
    r2 = run_chaos_resilience_suite(concurrency=4, seed=60)

    assert r1["all_pillars_passed"] is True
    assert r2["all_pillars_passed"] is True
    assert r1["report_sha256"] == r2["report_sha256"]
    assert r1["total_chaos_events"] == r2["total_chaos_events"]


def test_oif_v2_chaos_bundle_export_and_tamper_detection(tmp_path: Path) -> None:
    """Export signed OIF-v2 chaos bundle to tmp_path and verify tamper & rogue-key detection."""
    bundle_path = tmp_path / "chaos_incident_v60_oif_v2.tar.gz"
    report = run_chaos_resilience_suite(
        concurrency=6,
        seed=60,
        output_bundle_path=bundle_path,
    )

    assert report["all_pillars_passed"] is True
    assert report["bundle_verified"] is True
    assert report["total_fail_open"] == 0
    assert report["physical_execution_authorized"] is False
    assert bundle_path.is_file()

    pub_pem = report["oif_v2_bundle"]["public_key_pem"]
    assert "BEGIN PUBLIC KEY" in pub_pem

    # 1. Independent offline verification succeeds
    ver_ok = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_pem)
    assert ver_ok.verified is True
    assert ver_ok.oif_version == "v2"
    assert ver_ok.manifest_valid is True
    assert ver_ok.trace_chain_valid is True
    assert ver_ok.agent_chains_valid is True
    assert ver_ok.sensor_chains_valid is True
    assert ver_ok.signature_checked is True
    assert ver_ok.signature_valid is True
    assert ver_ok.sensor_count == 3
    assert ver_ok.tick_count == report["total_chaos_events"]

    # 2. Tamper with trace.jsonl -> must fail closed
    tampered_trace = tmp_path / "tampered_trace_oif_v2.tar.gz"
    _rewrite_tar_with_mutated_member(
        bundle_path,
        tampered_trace,
        member_name="trace.jsonl",
        mutator=b'{"tampered":true}\n',
    )
    ver_tampered_trace = verify_oif_v2_bundle(tampered_trace, trusted_public_key_pem=pub_pem)
    assert ver_tampered_trace.verified is False
    assert len(ver_tampered_trace.reasons) > 0

    # 3. Tamper with MANIFEST.sha256.json -> signature verification must fail closed
    tampered_manifest = tmp_path / "tampered_manifest_oif_v2.tar.gz"
    _rewrite_tar_with_mutated_member(
        bundle_path,
        tampered_manifest,
        member_name="MANIFEST.sha256.json",
        mutator=b" ",
    )
    ver_tampered_manifest = verify_oif_v2_bundle(tampered_manifest, trusted_public_key_pem=pub_pem)
    assert ver_tampered_manifest.verified is False
    assert ver_tampered_manifest.signature_valid is False

    # 4. Rogue Ed25519 public key -> signature verification must fail closed
    _, rogue_pub_p = generate_ed25519_keypair(tmp_path / "rogue_keys")
    ver_rogue = verify_oif_v2_bundle(
        bundle_path,
        trusted_public_key_pem=rogue_pub_p.read_text(encoding="utf-8"),
    )
    assert ver_rogue.verified is False
    assert ver_rogue.signature_checked is True
    assert ver_rogue.signature_valid is False


def test_individual_pillars_and_invalid_concurrency_guard() -> None:
    """Individual pillar runners pass and invalid concurrency fails closed."""
    hil = run_hil_chaos_campaign(steps=400, fault_step=200)
    assert hil["passed"] is True
    assert hil["fail_open_ticks"] == 0
    assert hil["max_p99_us"] < HIL_P99_BUDGET_US

    kms = run_kms_chaos_campaign(seed=99)
    assert kms["passed"] is True
    assert kms["quarantine_rate"] == 1.0
    assert kms["fail_open_count"] == 0

    sidecar = run_sidecar_chaos_campaign(concurrency=4, seed=99)
    assert sidecar["passed"] is True
    assert sidecar["unhandled_crashes"] == 0
    assert sidecar["fail_open_count"] == 0

    with pytest.raises(ValueError):
        run_chaos_resilience_suite(concurrency=0)
