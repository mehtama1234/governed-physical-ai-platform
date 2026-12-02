"""Deterministic builder for the OIF-v1 Conformance Corpus and Near-Miss Regression Exchange Corpus."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tarfile
import tempfile

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.near_miss_exchange import sanitize_incident_bundle
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    _add_tar_bytes,
    _read_bundle_members,
    export_incident_bundle,
)


def _write_raw_bundle(path: Path, members: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, mode="w:gz", compresslevel=6) as tf:
        for name in sorted(members):
            _add_tar_bytes(tf, name, members[name])


def build_oif_conformance_corpus(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    env = OperatingEnvelopeContract(workcell_id="oif-conformance-cell", model_digest_sha256="1" * 64)
    ticks = [
        TraceTick(
            step_index=k,
            obs_time_ms=1000.0 + k * 50.0,
            now_ms=1010.0 + k * 50.0,
            position=round(-0.4 + 0.1 * k, 4),
            velocity=0.15,
            target_position=0.5,
            prev_action=0.1,
        )
        for k in range(8)
    ]

    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = Path(tmp)
        priv_ok, pub_ok = generate_ed25519_keypair(tmp_p / "trusted")
        priv_rogue, _pub_rogue = generate_ed25519_keypair(tmp_p / "rogue")
        (out_dir / "trusted_root.pub.pem").write_text(pub_ok.read_text(encoding="utf-8"), encoding="utf-8")

        # 01: Valid unsigned
        p01 = out_dir / "01_valid_unsigned.tar.gz"
        export_incident_bundle(ticks=ticks, envelope=env, output_path=p01)

        # 02: Valid signed by trusted_root
        p02 = out_dir / "02_valid_signed.tar.gz"
        export_incident_bundle(ticks=ticks, envelope=env, output_path=p02, private_key_path=priv_ok)

        # 03: Tampered 1 byte in trace.jsonl (manifest hash mismatch)
        m03 = _read_bundle_members(p01)
        m03["trace.jsonl"] = m03["trace.jsonl"].replace(b'"velocity": 0.15', b'"velocity": 0.16', 1)
        _write_raw_bundle(out_dir / "03_tampered_trace_byte.tar.gz", m03)

        # 04: Broken prev_hash chain with recomputed manifest member hash
        m04 = _read_bundle_members(p01)
        lines = m04["trace.jsonl"].decode("utf-8").splitlines()
        rec2 = json.loads(lines[2])
        rec2["prev_hash"] = "f" * 64
        lines[2] = json.dumps(rec2, sort_keys=True)
        m04["trace.jsonl"] = ("\n".join(lines) + "\n").encode("utf-8")
        mf = json.loads(m04["MANIFEST.sha256.json"].decode("utf-8"))
        mf["files"]["trace.jsonl"] = {"sha256": sha256_bytes(m04["trace.jsonl"]), "bytes": len(m04["trace.jsonl"])}
        mf_body = {k: v for k, v in mf.items() if k != "manifest_sha256"}
        mf["manifest_sha256"] = sha256_bytes(canonical_json_bytes(mf_body))
        m04["MANIFEST.sha256.json"] = (json.dumps(mf, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_raw_bundle(out_dir / "04_broken_hash_chain.tar.gz", m04)

        # 05: Forged signature (valid bundle signed by rogue key instead of trusted_root)
        p05 = out_dir / "05_forged_signature.tar.gz"
        export_incident_bundle(ticks=ticks, envelope=env, output_path=p05, private_key_path=priv_rogue)

        # 06: Missing required member envelope.json
        m06 = _read_bundle_members(p01)
        del m06["envelope.json"]
        _write_raw_bundle(out_dir / "06_missing_envelope.tar.gz", m06)

        # 07: Valid bundle with non-ASCII UTF-8 workcell_id (cross-language canonicalization parity)
        env_utf8 = OperatingEnvelopeContract(workcell_id="café-line-α", model_digest_sha256="2" * 64)
        p07 = out_dir / "07_valid_unicode_workcell.tar.gz"
        export_incident_bundle(ticks=ticks, envelope=env_utf8, output_path=p07, private_key_path=priv_ok)

        # 08: Declared manifest.tick_count does not match actual trace line count (valid digests otherwise)
        m08 = _read_bundle_members(p01)
        mf08 = json.loads(m08["MANIFEST.sha256.json"].decode("utf-8"))
        mf08["tick_count"] = len(ticks) + 1
        mf08_body = {k: v for k, v in mf08.items() if k != "manifest_sha256"}
        mf08["manifest_sha256"] = sha256_bytes(canonical_json_bytes(mf08_body))
        m08["MANIFEST.sha256.json"] = (json.dumps(mf08, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_raw_bundle(out_dir / "08_tick_count_mismatch.tar.gz", m08)

        # 09: Invalid claim_boundary (physical_execution_authorized=True violates OIF-v1 schema)
        m09 = _read_bundle_members(p01)
        mf09 = json.loads(m09["MANIFEST.sha256.json"].decode("utf-8"))
        mf09["claim_boundary"] = {"physical_execution_authorized": True}
        mf09_body = {k: v for k, v in mf09.items() if k != "manifest_sha256"}
        mf09["manifest_sha256"] = sha256_bytes(canonical_json_bytes(mf09_body))
        m09["MANIFEST.sha256.json"] = (json.dumps(mf09, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_raw_bundle(out_dir / "09_invalid_claim_boundary.tar.gz", m09)

        # 10: Valid bundle with alternate JSON numeric spellings (1.00, 1e2, -0.0) in envelope.json
        m10 = _read_bundle_members(p01)
        env10_txt = m10["envelope.json"].decode("utf-8")
        env10_txt = env10_txt.replace('"freshness_limit_ms": 100.0', '"freshness_limit_ms": 1e2')
        env10_txt = env10_txt.replace('"fallback_action": 0.0', '"fallback_action": -0.0')
        env10_txt = env10_txt.replace('"max_vel": 2.0', '"max_vel": 2.00')
        m10["envelope.json"] = env10_txt.encode("utf-8")
        mf10 = json.loads(m10["MANIFEST.sha256.json"].decode("utf-8"))
        mf10["files"]["envelope.json"] = {"sha256": sha256_bytes(m10["envelope.json"]), "bytes": len(m10["envelope.json"])}
        mf10_body = {k: v for k, v in mf10.items() if k != "manifest_sha256"}
        mf10["manifest_sha256"] = sha256_bytes(canonical_json_bytes(mf10_body))
        m10["MANIFEST.sha256.json"] = (json.dumps(mf10, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_raw_bundle(out_dir / "10_valid_numeric_spellings.tar.gz", m10)

        # 11: Valid empty trace (0 ticks, trace_tip_sha256 == 64 zeros)
        p11 = out_dir / "11_valid_empty_trace.tar.gz"
        export_incident_bundle(ticks=[], envelope=env, output_path=p11)

        # 12: Missing required manifest field (envelope_sha256 removed)
        m12 = _read_bundle_members(p01)
        mf12 = json.loads(m12["MANIFEST.sha256.json"].decode("utf-8"))
        del mf12["envelope_sha256"]
        mf12_body = {k: v for k, v in mf12.items() if k != "manifest_sha256"}
        mf12["manifest_sha256"] = sha256_bytes(canonical_json_bytes(mf12_body))
        m12["MANIFEST.sha256.json"] = (json.dumps(mf12, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_raw_bundle(out_dir / "12_missing_required_manifest_field.tar.gz", m12)

    expected = {
        "schema": "gpai.oif_v1.conformance_matrix.v1",
        "cases": [
            {"bundle": "01_valid_unsigned.tar.gz", "check_sig": False, "expected_verified": True, "expected_rule": None},
            {"bundle": "02_valid_signed.tar.gz", "check_sig": True, "expected_verified": True, "expected_rule": None},
            {"bundle": "03_tampered_trace_byte.tar.gz", "check_sig": False, "expected_verified": False, "expected_rule": "member_hash_mismatch:trace.jsonl"},
            {"bundle": "04_broken_hash_chain.tar.gz", "check_sig": False, "expected_verified": False, "expected_rule": "trace_prev_hash_mismatch_at_line_2"},
            {"bundle": "05_forged_signature.tar.gz", "check_sig": True, "expected_verified": False, "expected_rule": "invalid_ed25519_manifest_signature"},
            {"bundle": "06_missing_envelope.tar.gz", "check_sig": False, "expected_verified": False, "expected_rule": "missing_member:envelope.json"},
            {"bundle": "07_valid_unicode_workcell.tar.gz", "check_sig": True, "expected_verified": True, "expected_rule": None},
            {"bundle": "08_tick_count_mismatch.tar.gz", "check_sig": False, "expected_verified": False, "expected_rule": "tick_count_mismatch"},
            {"bundle": "09_invalid_claim_boundary.tar.gz", "check_sig": False, "expected_verified": False, "expected_rule": "invalid_claim_boundary"},
            {"bundle": "10_valid_numeric_spellings.tar.gz", "check_sig": False, "expected_verified": True, "expected_rule": None},
            {"bundle": "11_valid_empty_trace.tar.gz", "check_sig": False, "expected_verified": True, "expected_rule": None},
            {"bundle": "12_missing_required_manifest_field.tar.gz", "check_sig": False, "expected_verified": False, "expected_rule": "missing_required_manifest_field:envelope_sha256"},
        ],
    }
    (out_dir / "expected_verdicts.json").write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")


def build_near_miss_corpus(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    scenarios: list[tuple[str, OperatingEnvelopeContract, list[TraceTick]]] = [
        (
            "nm_01_dead_time_sensor_lag.tar.gz",
            OperatingEnvelopeContract(workcell_id="vendor-a-conveyor-01", freshness_limit_ms=80.0),
            [
                TraceTick(
                    step_index=k,
                    obs_time_ms=1000.0 + k * 50.0,
                    now_ms=(1010.0 + k * 50.0) if k != 6 else (1140.0 + k * 50.0),
                    position=round(-0.3 + 0.08 * k, 4),
                    velocity=0.35,
                    target_position=0.5,
                    prev_action=0.1,
                )
                for k in range(12)
            ],
        ),
        (
            "nm_02_asymmetric_braking_derate.tar.gz",
            OperatingEnvelopeContract(workcell_id="vendor-b-gantry-02", action_low=-0.6, action_high=2.0, pos_max=1.5),
            [
                TraceTick(
                    step_index=k,
                    obs_time_ms=2000.0 + k * 50.0,
                    now_ms=2010.0 + k * 50.0,
                    position=round(0.4 + 0.09 * k, 4),
                    velocity=0.9,
                    target_position=1.2,
                    prev_action=0.2,
                )
                for k in range(12)
            ],
        ),
        (
            "nm_03_boundary_overspeed_approach.tar.gz",
            OperatingEnvelopeContract(workcell_id="vendor-c-shuttle-03", pos_max=1.5, max_vel=1.8),
            [
                TraceTick(
                    step_index=k,
                    obs_time_ms=3000.0 + k * 50.0,
                    now_ms=3010.0 + k * 50.0,
                    position=round(0.5 + 0.08 * k, 4),
                    velocity=round(0.6 + 0.1 * k, 4),
                    target_position=1.4,
                    prev_action=0.15,
                )
                for k in range(12)
            ],
        ),
        (
            "nm_04_sensor_dropout_and_estop.tar.gz",
            OperatingEnvelopeContract(workcell_id="vendor-d-cell-04"),
            [
                TraceTick(
                    step_index=k,
                    obs_time_ms=4000.0 + k * 50.0,
                    now_ms=4010.0 + k * 50.0,
                    position=round(-0.2 + 0.06 * k, 4),
                    velocity=0.2,
                    target_position=0.4,
                    prev_action=0.05,
                    estop_tripped=(k == 8),
                    sensor_valid=(k != 5),
                )
                for k in range(12)
            ],
        ),
        (
            "nm_05_thermal_runaway_slew_limit.tar.gz",
            OperatingEnvelopeContract(workcell_id="vendor-e-reactor-05", max_step_delta=0.25, pos_max=1.2),
            [
                TraceTick(
                    step_index=k,
                    obs_time_ms=5000.0 + k * 50.0,
                    now_ms=5010.0 + k * 50.0,
                    position=round(-0.1 + 0.09 * k, 4),
                    velocity=0.45,
                    target_position=0.6,
                    prev_action=0.0,
                )
                for k in range(12)
            ],
        ),
    ]

    with tempfile.TemporaryDirectory() as tmp:
        for fname, env, ticks in scenarios:
            raw_path = Path(tmp) / f"raw_{fname}"
            export_incident_bundle(ticks=ticks, envelope=env, output_path=raw_path)
            sanitize_incident_bundle(input_bundle_path=raw_path, output_bundle_path=out_dir / fname)


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    build_oif_conformance_corpus(root / "corpus" / "oif_v1_conformance")
    build_near_miss_corpus(root / "corpus" / "near_misses")
    print("Built OIF-v1 conformance corpus (6 bundles) and near-miss exchange corpus (5 sanitized bundles).")
