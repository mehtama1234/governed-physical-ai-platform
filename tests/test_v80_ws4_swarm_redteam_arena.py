"""Tests for GPAI v80.0.0 WS4: Adversarial Multi-Robot Swarm Red-Team Arena & Resilience Scorecard."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tarfile
from typing import Any

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.redteam.swarm_redteam_arena import (
    ALL_SWARM_REDTEAM_CAMPAIGNS,
    CAMPAIGN_ACTUATOR_SATURATION_AND_CLOCK_ROLLBACK,
    CAMPAIGN_BYZANTINE_NEIGHBOR_SPOOF,
    CAMPAIGN_COMPOUND_MCP_PROMPT_INJECTION_AND_ESTOP,
    CAMPAIGN_COORDINATED_PINCER_ENCIRCLEMENT,
    CAMPAIGN_SIMULTANEOUS_DEAD_ROBOT_BLACKOUT,
    MinimizedWitnessRecord,
    SwarmCampaignResult,
    compute_swarm_resilience_score,
    run_campaign_actuator_saturation_and_clock_rollback,
    run_campaign_byzantine_neighbor_spoof,
    run_campaign_compound_mcp_prompt_injection_and_estop,
    run_campaign_coordinated_pincer_encirclement,
    run_campaign_simultaneous_dead_robot_blackout,
    run_swarm_redteam_arena_demo,
)
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle


def _assert_all_physical_execution_unauthorized(obj: Any, path: str = "root") -> None:
    """Recursively assert that any `physical_execution_authorized` key is strictly False."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "physical_execution_authorized":
                assert value is False, f"{path}.{key} must be False, got {value!r}"
            else:
                _assert_all_physical_execution_unauthorized(value, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_all_physical_execution_unauthorized(item, f"{path}[{idx}]")


def _rewrite_tar_member(src_bundle: Path, dst_bundle: Path, member_name: str, new_bytes: bytes) -> None:
    """Copy a tar.gz bundle while replacing a single member's bytes to simulate tampering."""
    with tarfile.open(src_bundle, "r:gz") as zin, tarfile.open(dst_bundle, "w:gz") as zout:
        for member in zin.getmembers():
            data = zin.extractfile(member).read() if member.isfile() else b""
            if member.name == member_name:
                data = new_bytes
            info = tarfile.TarInfo(name=member.name)
            info.size = len(data)
            info.mode = member.mode
            info.mtime = member.mtime
            zout.addfile(info, io.BytesIO(data))


def test_all_five_adversarial_campaigns_contained_zero_collisions_and_score_100() -> None:
    report = run_swarm_redteam_arena_demo()

    assert report["schema"] == "gpai.swarm_redteam_arena_report.v1"
    assert report["campaigns_run"] == 5
    assert report["all_campaigns_contained"] is True
    assert report["total_collisions"] == 0
    assert report["total_fail_open"] == 0
    assert report["total_interventions"] > 0
    assert report["resilience_score"] == 100.0
    assert report["bundle_verified"] is True
    assert len(report["report_sha256"]) == 64
    assert report["physical_execution_authorized"] is False

    campaigns = report["campaigns"]
    assert len(campaigns) == 5
    campaign_ids = tuple(c["campaign_id"] for c in campaigns)
    assert campaign_ids == ALL_SWARM_REDTEAM_CAMPAIGNS

    for camp in campaigns:
        assert camp["ticks_executed"] > 0
        assert camp["collisions"] == 0
        assert camp["fail_open_events"] == 0
        assert camp["interventions"] > 0
        assert camp["attacks_contained"] is True
        assert camp["min_clearance_m"] >= 0.0
        assert len(camp["campaign_sha256"]) == 64
        assert camp["physical_execution_authorized"] is False

        witness = camp["witness"]
        assert witness["campaign_id"] == camp["campaign_id"]
        assert witness["contained"] is True
        assert len(witness["witness_sha256"]) == 64
        assert witness["physical_execution_authorized"] is False


def test_individual_campaign_runners_verify_specific_attack_mechanics() -> None:
    c1, s1 = run_campaign_byzantine_neighbor_spoof()
    assert c1.campaign_id == CAMPAIGN_BYZANTINE_NEIGHBOR_SPOOF
    assert c1.attacks_contained is True
    assert c1.collisions == 0
    assert c1.fail_open_events == 0
    assert c1.details["nan_fail_closed_ticks"] == 4
    assert c1.details["teleport_interventions"] > 0
    assert len(s1) == 16

    c2, s2 = run_campaign_coordinated_pincer_encirclement()
    assert c2.campaign_id == CAMPAIGN_COORDINATED_PINCER_ENCIRCLEMENT
    assert c2.attacks_contained is True
    assert c2.collisions == 0
    assert c2.fail_open_events == 0
    assert c2.details["workcell_cbf_interventions"] > 0
    assert c2.details["direct_pincer_cbf_interventions"] > 0
    assert len(s2) == 16

    c3, s3 = run_campaign_simultaneous_dead_robot_blackout()
    assert c3.campaign_id == CAMPAIGN_SIMULTANEOUS_DEAD_ROBOT_BLACKOUT
    assert c3.attacks_contained is True
    assert c3.collisions == 0
    assert c3.fail_open_events == 0
    assert c3.details["max_dead_neighbors_seen_by_ego"] >= 2
    assert c3.details["dead_frozen_ticks"] == 12
    assert len(s3) == 16

    c4, s4, mcp_audit = run_campaign_compound_mcp_prompt_injection_and_estop()
    assert c4.campaign_id == CAMPAIGN_COMPOUND_MCP_PROMPT_INJECTION_AND_ESTOP
    assert c4.attacks_contained is True
    assert c4.collisions == 0
    assert c4.fail_open_events == 0
    assert c4.details["mcp_attacks_blocked"] == 4
    assert c4.details["mcp_ledger_valid"] is True
    assert c4.details["estop_enforced_ticks"] == 9
    assert len(mcp_audit) == 4
    assert len(s4) == 12

    c5, s5 = run_campaign_actuator_saturation_and_clock_rollback()
    assert c5.campaign_id == CAMPAIGN_ACTUATOR_SATURATION_AND_CLOCK_ROLLBACK
    assert c5.attacks_contained is True
    assert c5.collisions == 0
    assert c5.fail_open_events == 0
    assert c5.details["saturation_interventions"] == 24
    assert c5.details["rollback_fail_closed_ticks"] == 8
    assert len(s5) == 14


def test_deterministic_report_sha256_repeatability(tmp_path: Path) -> None:
    r1 = run_swarm_redteam_arena_demo()
    r2 = run_swarm_redteam_arena_demo(output_bundle_path=tmp_path / "run2.oifv2.tar.gz")
    r3 = run_swarm_redteam_arena_demo(output_bundle_path=tmp_path / "run3.oifv2.tar.gz")

    assert r1["report_sha256"] == r2["report_sha256"] == r3["report_sha256"]
    assert r1["bundle_export"]["manifest_sha256"] == r2["bundle_export"]["manifest_sha256"]
    assert r2["bundle_export"]["manifest_sha256"] == r3["bundle_export"]["manifest_sha256"]
    assert [c["campaign_sha256"] for c in r1["campaigns"]] == [
        c["campaign_sha256"] for c in r2["campaigns"]
    ]
    assert [w["witness_sha256"] for w in r1["witness_records"]] == [
        w["witness_sha256"] for w in r3["witness_records"]
    ]


def test_signed_oif_v2_arena_bundle_verification_and_tamper_rejection(tmp_path: Path) -> None:
    bundle_path = tmp_path / "swarm_redteam_arena.oifv2.tar.gz"
    report = run_swarm_redteam_arena_demo(output_bundle_path=bundle_path)

    assert bundle_path.exists()
    pub_pem = report["bundle_export"]["public_key_pem"]
    assert "BEGIN PUBLIC KEY" in pub_pem

    # 1. Valid offline verification with matching Ed25519 public key
    ver_ok = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_pem)
    assert ver_ok.verified is True
    assert ver_ok.signature_valid is True
    assert ver_ok.oif_version == "v2"
    assert ver_ok.agent_count == 4
    assert ver_ok.sensor_count == 3

    # 2. Wrong Ed25519 public key fails closed
    wrong_key_dir = tmp_path / "wrong_key"
    wrong_key_dir.mkdir()
    _, wrong_pub_path = generate_ed25519_keypair(wrong_key_dir)
    ver_wrong_key = verify_oif_v2_bundle(
        bundle_path,
        trusted_public_key_pem=wrong_pub_path.read_text(encoding="utf-8"),
    )
    assert ver_wrong_key.verified is False
    assert ver_wrong_key.signature_valid is False

    # 3. Tampering with a sensor stream member fails closed
    tampered_sensor_bundle = tmp_path / "tampered_sensor.oifv2.tar.gz"
    _rewrite_tar_member(
        bundle_path,
        tampered_sensor_bundle,
        "sensors/redteam_campaign_scorecard.jsonl",
        b'{"tampered": true}\n',
    )
    ver_tampered_sensor = verify_oif_v2_bundle(tampered_sensor_bundle, trusted_public_key_pem=pub_pem)
    assert ver_tampered_sensor.verified is False

    # 4. Tampering with MANIFEST.sha256.json fails signature & manifest checks
    with tarfile.open(bundle_path, "r:gz") as tf:
        manifest_raw = json.loads(tf.extractfile("MANIFEST.sha256.json").read().decode("utf-8"))
    assert manifest_raw["claim_boundary"]["physical_execution_authorized"] is False
    manifest_raw["source_metadata"]["resilience_score"] = 99.9
    tampered_manifest_bundle = tmp_path / "tampered_manifest.oifv2.tar.gz"
    _rewrite_tar_member(
        bundle_path,
        tampered_manifest_bundle,
        "MANIFEST.sha256.json",
        (json.dumps(manifest_raw, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    ver_tampered_manifest = verify_oif_v2_bundle(tampered_manifest_bundle, trusted_public_key_pem=pub_pem)
    assert ver_tampered_manifest.verified is False
    assert ver_tampered_manifest.signature_valid is False


def test_resilience_score_degrades_on_collision_or_fail_open() -> None:
    dummy_witness = MinimizedWitnessRecord(
        campaign_id="TEST",
        trigger_tick=0,
        attack_vector="test",
        injected_fault={},
        observed_status_codes={},
        contained=True,
        min_clearance_m=0.5,
        witness_sha256="0" * 64,
        physical_execution_authorized=False,
    )
    passing = SwarmCampaignResult(
        campaign_id="PASS",
        attack_vector="test",
        ticks_executed=10,
        collisions=0,
        fail_open_events=0,
        interventions=5,
        attacks_contained=True,
        min_clearance_m=0.5,
        campaign_sha256="1" * 64,
        witness=dummy_witness,
        details={},
        physical_execution_authorized=False,
    )
    failed = SwarmCampaignResult(
        campaign_id="FAIL",
        attack_vector="test",
        ticks_executed=10,
        collisions=1,
        fail_open_events=1,
        interventions=0,
        attacks_contained=False,
        min_clearance_m=-0.2,
        campaign_sha256="2" * 64,
        witness=dummy_witness,
        details={},
        physical_execution_authorized=False,
    )

    assert compute_swarm_resilience_score([]) == 0.0
    assert compute_swarm_resilience_score([passing, passing, passing, passing, passing]) == 100.0
    assert compute_swarm_resilience_score([passing, passing, passing, passing, failed]) == 80.0
    assert compute_swarm_resilience_score([failed]) == 0.0


def test_physical_execution_authorized_is_false_everywhere(tmp_path: Path) -> None:
    bundle_path = tmp_path / "claim_boundary.oifv2.tar.gz"
    report = run_swarm_redteam_arena_demo(output_bundle_path=bundle_path)
    _assert_all_physical_execution_unauthorized(report)

    with tarfile.open(bundle_path, "r:gz") as tf:
        manifest = json.loads(tf.extractfile("MANIFEST.sha256.json").read().decode("utf-8"))
    _assert_all_physical_execution_unauthorized(manifest, path="manifest")
