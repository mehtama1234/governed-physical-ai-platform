"""Tests for GPAI v30.0.0 Workstream 2: Real Multi-Modal Dataset Ingestors & OIF-v2 Bundles.

Covers:
  - Pure-Python binary MCAP v0 framing (unchunked, chunked, zlib-compressed) & fail-closed truncation/CRC checks
  - ROS 2 MCAP v0 ingestion (`ingest_ros2_mcap_to_oif`)
  - Open X-Embodiment / DROID multi-DOF ingestion (`ingest_openx_droid_to_oif`)
  - Hugging Face LeRobot v2 multi-sensor ingestion (`ingest_lerobot_v2_to_oif`)
  - OIF-v2 multi-agent / multi-sensor export & verify (`export_oif_v2_bundle`, `verify_oif_v2_bundle`)
  - OIF-v1 backward compatibility, RFC-8785 JCS canonicalization, Ed25519 signing, and non-actuation boundary
  - OIF-v2 JSON Schema (`schemas/oif_v2_manifest.schema.json`) and Conformance Corpus (`corpus/oif_v2_conformance/`)
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import tarfile

import pytest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.oif_v2_ingest import (
    MCAP0_MAGIC,
    MCAP_OP_CHANNEL,
    MCAP_OP_CHUNK,
    MCAP_OP_FOOTER,
    MCAP_OP_HEADER,
    MCAP_OP_MESSAGE,
    MCAP_OP_SCHEMA,
    OIF_V2_MANIFEST_SCHEMA,
    export_oif_v2_bundle,
    ingest_lerobot_v2_to_oif,
    ingest_openx_droid_to_oif,
    ingest_ros2_mcap_to_oif,
    read_mcap_records,
    verify_oif_v2_bundle,
    write_minimal_mcap,
)
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    _add_tar_bytes,
    _read_bundle_members,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# 1. Pure-Python Binary MCAP v0 Framing & Fail-Closed Tests
# ---------------------------------------------------------------------------

def test_mcap_binary_framing_unchunked_and_chunked_zlib(tmp_path: Path) -> None:
    msgs = [
        {
            "channel_id": 1,
            "sequence": k,
            "log_time": 1_000_000_000 + k * 50_000_000,
            "publish_time": 1_000_000_000 + k * 50_000_000 - 5_000_000,
            "data": {"position": [0.1 * k], "velocity": [0.2], "prev_action": 0.05, "sensor_valid": True},
        }
        for k in range(4)
    ]

    # Unchunked binary MCAP
    raw_path = write_minimal_mcap(tmp_path / "unchunked.mcap", messages=msgs, use_chunk=False)
    raw_bytes = raw_path.read_bytes()
    assert raw_bytes.startswith(MCAP0_MAGIC)
    assert raw_bytes.endswith(MCAP0_MAGIC)

    parsed = read_mcap_records(raw_path)
    assert parsed["magic_valid"] is True
    assert parsed["header"]["opcode"] == MCAP_OP_HEADER
    assert parsed["header"]["profile"] == "ros2"
    assert parsed["footer"]["opcode"] == MCAP_OP_FOOTER
    assert 1 in parsed["schemas"] and parsed["schemas"][1]["opcode"] == MCAP_OP_SCHEMA
    assert 1 in parsed["channels"] and parsed["channels"][1]["opcode"] == MCAP_OP_CHANNEL
    assert len(parsed["messages"]) == 4
    assert parsed["messages"][0]["opcode"] == MCAP_OP_MESSAGE
    assert parsed["chunks"] == []

    # Chunked + zlib-compressed binary MCAP with CRC-32 verification
    chunked_path = write_minimal_mcap(
        tmp_path / "chunked_zlib.mcap",
        messages=msgs,
        use_chunk=True,
        compression="zlib",
    )
    parsed_c = read_mcap_records(chunked_path)
    assert parsed_c["magic_valid"] is True
    assert len(parsed_c["chunks"]) == 1
    assert parsed_c["chunks"][0]["opcode"] == MCAP_OP_CHUNK
    assert parsed_c["chunks"][0]["compression"] == "zlib"
    assert parsed_c["chunks"][0]["uncompressed_crc"] != 0
    assert len(parsed_c["messages"]) == 4


def test_mcap_fail_closed_on_truncation_bad_magic_and_crc_corruption(tmp_path: Path) -> None:
    mcap_path = write_minimal_mcap(
        tmp_path / "valid.mcap",
        messages=[{"channel_id": 1, "sequence": 0, "log_time": 1_000_000_000, "data": {"position": [0.0], "velocity": [0.0]}}],
        use_chunk=True,
        compression="zlib",
    )
    valid_bytes = mcap_path.read_bytes()

    # Truncated buffer (missing trailing magic)
    with pytest.raises(ValueError, match="trailing magic"):
        read_mcap_records(valid_bytes[:-4])

    # Bad leading magic
    with pytest.raises(ValueError, match="leading magic"):
        read_mcap_records(b"NOT_MCAP" + valid_bytes[8:])

    # Truncated record payload inside valid leading + trailing magic framing
    truncated_inner = MCAP0_MAGIC + struct.pack("<BQ", MCAP_OP_HEADER, 999) + b"\x00\x00" + MCAP0_MAGIC
    with pytest.raises(ValueError, match="Truncated MCAP record payload"):
        read_mcap_records(truncated_inner)

    # Corrupted Chunk CRC-32 inside an uncompressed chunk
    unc_path = write_minimal_mcap(
        tmp_path / "chunked_uncompressed.mcap",
        messages=[{"channel_id": 1, "sequence": 0, "log_time": 1_000_000_000, "data": {"position": [0.1], "velocity": [0.2]}}],
        use_chunk=True,
        compression="",
    )
    unc_bytes = bytearray(unc_path.read_bytes())
    idx = unc_bytes.find(b'"position"')
    assert idx != -1
    unc_bytes[idx + 1] ^= 0x01  # flip 1 bit inside chunk payload
    with pytest.raises(ValueError, match="CRC-32 mismatch"):
        read_mcap_records(bytes(unc_bytes))


# ---------------------------------------------------------------------------
# 2. ROS 2 MCAP v0 -> OIF-v2 Ingestor
# ---------------------------------------------------------------------------

def test_ingest_ros2_mcap_to_oif_v2_signed_and_strict(tmp_path: Path) -> None:
    schemas = [
        {"id": 1, "name": "sensor_msgs/msg/JointState", "encoding": "jsonschema", "data": b'{"type":"object"}'},
        {"id": 2, "name": "sensor_msgs/msg/Imu", "encoding": "jsonschema", "data": b'{"type":"object"}'},
    ]
    channels = [
        {"id": 1, "schema_id": 1, "topic": "/joint_states", "message_encoding": "json", "metadata": {}},
        {"id": 2, "schema_id": 2, "topic": "/imu/data", "message_encoding": "json", "metadata": {}},
    ]
    messages = []
    for k in range(5):
        pub_ns = 1_000_000_000 + k * 50_000_000
        log_ns = pub_ns + 5_000_000
        messages.append(
            {
                "channel_id": 1,
                "sequence": k,
                "publish_time": pub_ns,
                "log_time": log_ns,
                "data": {
                    "position": [round(0.1 * k, 4), 0.0],
                    "velocity": [0.2, 0.0],
                    "target_position": 0.5,
                    "prev_action": 0.1,
                    "estop_tripped": False,
                    "sensor_valid": True,
                },
            }
        )
        messages.append(
            {
                "channel_id": 2,
                "sequence": k,
                "publish_time": pub_ns,
                "log_time": log_ns,
                "data": {"linear_acceleration": [0.0, 0.0, 9.81]},
            }
        )

    mcap_path = write_minimal_mcap(
        tmp_path / "ros2_capture.mcap",
        schemas=schemas,
        channels=channels,
        messages=messages,
        use_chunk=True,
        compression="zlib",
    )
    priv_key, pub_key = generate_ed25519_keypair(tmp_path / "keys")
    rogue_priv, rogue_pub = generate_ed25519_keypair(tmp_path / "rogue")
    assert rogue_priv.exists()

    bundle_path = tmp_path / "ros2_oif_v2.tar.gz"
    res = ingest_ros2_mcap_to_oif(
        mcap_path,
        bundle_path,
        private_key_path=priv_key,
        strict=True,
    )
    assert res["verified"] is True
    assert res["source_format"] == "ros2_mcap_v0"
    assert res["physical_execution_authorized"] is False
    assert res["tick_count"] == 5
    assert res["sensor_count"] == 2
    assert set(res["channels_ingested"]) == {"joint_states", "imu_data"}
    assert res["field_provenance"]["position"] == "recorded"
    assert res["field_provenance"]["obs_time_ms"] == "derived"

    ver = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_key.read_text(encoding="utf-8"))
    assert ver.verified is True
    assert ver.oif_version == "v2"
    assert ver.signature_valid is True
    assert ver.signer_trust == "trusted_root"
    assert ver.sensor_count == 2

    # Rogue public key must fail closed
    ver_bad = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=rogue_pub.read_text(encoding="utf-8"))
    assert ver_bad.verified is False
    assert "invalid_ed25519_manifest_signature" in ver_bad.reasons

    # Strict mode fails closed when prev_action is missing
    incomplete_mcap = write_minimal_mcap(
        tmp_path / "incomplete.mcap",
        messages=[{"channel_id": 1, "sequence": 0, "log_time": 1_000_000_000, "data": {"position": [0.1], "velocity": [0.2]}}],
    )
    with pytest.raises(ValueError, match="missing prev_action in strict mode"):
        ingest_ros2_mcap_to_oif(incomplete_mcap, tmp_path / "fail.tar.gz", strict=True)


# ---------------------------------------------------------------------------
# 3. Open X-Embodiment / DROID Multi-DOF Ingestor
# ---------------------------------------------------------------------------

def test_ingest_openx_droid_to_oif_v2_and_strict(tmp_path: Path) -> None:
    ep = {
        "episode_id": "droid-ep-0042",
        "dataset": "droid_100",
        "embodiment": "franka_panda_7dof",
        "steps": [
            {
                "step_index": k,
                "obs_time_ms": 2000.0 + k * 50.0,
                "now_ms": 2010.0 + k * 50.0,
                "observation": {
                    "joint_position": [round(0.05 * k, 4), 0.1, -0.2, -1.5, 0.0, 1.2, 0.3],
                    "gripper_position": [0.04],
                    "wrist_camera_sha256": f"{k:064x}",
                },
                "action": [0.05, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.04],
                "target_position": 0.4,
                "sensor_valid": True,
                "is_terminal": k == 4,
            }
            for k in range(5)
        ],
    }
    ep_path = tmp_path / "droid_ep.json"
    ep_path.write_text(json.dumps(ep), encoding="utf-8")

    out_path = tmp_path / "droid_oif_v2.tar.gz"
    res = ingest_openx_droid_to_oif(ep_path, out_path)
    assert res["verified"] is True
    assert res["source_format"] == "openx_droid"
    assert res["dof_count"] == 7
    assert res["tick_count"] == 5
    assert res["sensor_count"] == 3  # joint_state_ndof, gripper_state, camera_frames
    assert res["physical_execution_authorized"] is False
    assert res["field_provenance"]["position"] == "recorded"
    assert res["field_provenance"]["velocity"] == "derived"  # finite difference

    ver = verify_oif_v2_bundle(out_path)
    assert ver.verified is True
    assert ver.sensor_count == 3

    # Strict mode rejects missing joint_velocity
    with pytest.raises(ValueError, match="missing joint_velocity in strict mode"):
        ingest_openx_droid_to_oif(ep_path, tmp_path / "droid_strict_fail.tar.gz", strict=True)


# ---------------------------------------------------------------------------
# 4. LeRobot v2 Multi-Sensor Ingestor
# ---------------------------------------------------------------------------

def test_ingest_lerobot_v2_to_oif_v2_and_strict(tmp_path: Path) -> None:
    ep = {
        "episode_index": 7,
        "fps": 20,
        "robot_type": "aloha_bimanual_14dof",
        "frames": [
            {
                "frame_index": k,
                "timestamp": round(k * 0.05, 4),
                "now_ms": round(k * 50.0 + 8.0, 4),
                "observation.state": [round(-0.2 + 0.05 * k, 4), 0.1, 0.2, 0.3, 0.4, 0.5],
                "observation.velocity": [1.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                "observation.effort": [0.4, 0.2, 0.1, 0.0, 0.0, 0.0],
                "observation.images.top": {"sha256": f"{k + 10:064x}", "width": 640, "height": 480},
                "action": [0.05, 0.0, 0.0, 0.0, 0.0, 0.0],
                "prev_action": 0.05,
                "sensor_valid": True,
                "task_index": 0,
                "next.done": k == 4,
            }
            for k in range(5)
        ],
    }
    ep_path = tmp_path / "lerobot_v2_ep.json"
    ep_path.write_text(json.dumps(ep), encoding="utf-8")

    out_path = tmp_path / "lerobot_v2.tar.gz"
    res = ingest_lerobot_v2_to_oif(ep_path, out_path, strict=True)
    assert res["verified"] is True
    assert res["source_format"] == "lerobot_v2"
    assert res["dof_count"] == 6
    assert res["tick_count"] == 5
    assert res["sensor_count"] == 3  # proprioception_state_action, joint_effort_wrench, camera_top
    assert res["physical_execution_authorized"] is False
    assert res["field_provenance"]["position"] == "recorded"
    assert res["field_provenance"]["velocity"] == "recorded"
    assert res["field_provenance"]["obs_time_ms"] == "derived"

    ver = verify_oif_v2_bundle(out_path)
    assert ver.verified is True
    assert ver.sensor_count == 3

    # Strict mode rejects missing sensor_valid
    del ep["frames"][0]["sensor_valid"]
    ep_bad = tmp_path / "lerobot_v2_bad.json"
    ep_bad.write_text(json.dumps(ep), encoding="utf-8")
    with pytest.raises(ValueError, match="missing sensor_valid in strict mode"):
        ingest_lerobot_v2_to_oif(ep_bad, tmp_path / "lerobot_fail.tar.gz", strict=True)


# ---------------------------------------------------------------------------
# 5. OIF-v2 Multi-Agent / Multi-Sensor, Backward Compat, Tamper & Schema
# ---------------------------------------------------------------------------

def test_oif_v2_multi_agent_compat_and_fail_closed_security(tmp_path: Path) -> None:
    # Backward compatibility: verify an existing OIF-v1 bundle via verify_oif_v2_bundle
    v1_bundle = REPO_ROOT / "corpus" / "oif_v1_conformance" / "01_valid_unsigned.tar.gz"
    v1_res = verify_oif_v2_bundle(v1_bundle, allow_v1_compat=True)
    assert v1_res.verified is True
    assert v1_res.oif_version == "v1"
    assert v1_res.physical_execution_authorized is False

    # Multi-agent OIF-v2 bundle
    env = OperatingEnvelopeContract(workcell_id="dual-arm-cell", embodiment="dual_arm")
    ticks_a = [TraceTick(k, 1000.0 + k * 50.0, 1010.0 + k * 50.0, 0.1 * k, 0.2, 0.5, 0.1) for k in range(3)]
    ticks_b = [TraceTick(k, 1000.0 + k * 50.0, 1011.0 + k * 50.0, -0.1 * k, -0.2, 0.0, -0.1) for k in range(3)]
    b_path = tmp_path / "multi_agent.tar.gz"
    export_oif_v2_bundle(
        ticks=ticks_a,
        envelope=env,
        output_path=b_path,
        agents=[
            {"agent_id": "agent-alpha", "embodiment": "arm_7dof", "role": "primary", "ticks": ticks_a},
            {"agent_id": "agent-beta", "embodiment": "arm_7dof", "role": "collaborator", "ticks": ticks_b},
        ],
        sensor_streams=[
            {"sensor_id": "lidar_0", "modality": "lidar", "agent_id": "agent-alpha", "samples": [{"step": 0, "min_range_m": 1.2}]},
        ],
        field_provenance={"position": "recorded", "velocity": "recorded"},
    )
    ver = verify_oif_v2_bundle(b_path)
    assert ver.verified is True
    assert ver.agent_count == 2
    assert ver.sensor_count == 1

    # Validate manifest conforms to schemas/oif_v2_manifest.schema.json required keys & constraints
    schema = json.loads((REPO_ROOT / "schemas" / "oif_v2_manifest.schema.json").read_text(encoding="utf-8"))
    members = _read_bundle_members(b_path)
    manifest = json.loads(members["MANIFEST.sha256.json"].decode("utf-8"))
    assert manifest["schema"] == OIF_V2_MANIFEST_SCHEMA == schema["properties"]["schema"]["const"]
    for req_key in schema["required"]:
        assert req_key in manifest, f"Missing required schema key: {req_key}"
    assert set(manifest.keys()).issubset(set(schema["properties"].keys()))
    assert manifest["claim_boundary"]["physical_execution_authorized"] is False

    # Fail closed if physical_execution_authorized is flipped to True (even with recomputed manifest_sha256)
    tampered_members = dict(members)
    bad_mf = dict(manifest)
    bad_mf["claim_boundary"] = {"physical_execution_authorized": True}
    bad_body = {k: v for k, v in bad_mf.items() if k != "manifest_sha256"}
    bad_mf["manifest_sha256"] = sha256_bytes(canonical_json_bytes(bad_body))
    tampered_members["MANIFEST.sha256.json"] = (json.dumps(bad_mf, indent=2, sort_keys=True) + "\n").encode("utf-8")
    bad_path = tmp_path / "bad_claim_boundary.tar.gz"
    with tarfile.open(bad_path, mode="w:gz") as tf:
        for name in sorted(tampered_members):
            _add_tar_bytes(tf, name, tampered_members[name])
    ver_bad_cb = verify_oif_v2_bundle(bad_path)
    assert ver_bad_cb.verified is False
    assert "invalid_claim_boundary" in ver_bad_cb.reasons


# ---------------------------------------------------------------------------
# 6. OIF-v2 Conformance Corpus Verification
# ---------------------------------------------------------------------------

def test_oif_v2_conformance_corpus_matrix() -> None:
    corpus_dir = REPO_ROOT / "corpus" / "oif_v2_conformance"
    assert (corpus_dir / "README.md").is_file()
    pub_pem = (corpus_dir / "trusted_root.pub.pem").read_text(encoding="utf-8")
    matrix = json.loads((corpus_dir / "expected_verdicts.json").read_text(encoding="utf-8"))
    cases = matrix["cases"]
    assert len(cases) >= 3

    for case in cases:
        bundle_path = corpus_dir / case["bundle"]
        assert bundle_path.is_file(), f"Missing conformance bundle: {bundle_path}"
        ver = verify_oif_v2_bundle(
            bundle_path,
            trusted_public_key_pem=pub_pem if case["check_sig"] else None,
        )
        assert ver.verified is case["expected_verified"], f"Unexpected verdict on {case['bundle']}: {ver}"
        assert ver.physical_execution_authorized is False
        if case["expected_rule"] is not None:
            assert case["expected_rule"] in ver.reasons, (
                f"Expected rule {case['expected_rule']!r} not in {ver.reasons} for {case['bundle']}"
            )
