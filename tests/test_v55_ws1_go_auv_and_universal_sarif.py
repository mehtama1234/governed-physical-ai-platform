"""v55.0.0 WS1 Tests: Native Go Subsea AUV 3D Policy-Diff & Universal SARIF/JUnit Multi-Embodiment Router."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

from gpai.robotics.auv_3d import (
    AUV3DConfig,
    AUV3DInput,
    eval_auv_3d_shield,
)
from gpai.systems.native_rt import (
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER_DIR = REPO_ROOT / "native" / "gpai_oif_verifier"


def _write_ndjson(path: Path, ticks: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for rec in ticks:
            f.write(json.dumps(rec) + "\n")


def _py_eval_auv_diff(
    baseline_ticks: list[dict[str, object]],
    candidate_ticks: list[dict[str, object]],
    max_delta_interventions: int = 0,
    max_seabed_drop_m: float = 0.05,
    max_tether_drop_m: float = 0.05,
) -> dict[str, object]:
    cfg = AUV3DConfig()
    base_int = 0
    cand_int = 0
    base_fc = 0
    cand_fc = 0
    new_cand_fc = 0
    base_unach = 0
    cand_unach = 0
    base_min_depth = float("inf")
    cand_min_depth = float("inf")
    base_min_seabed = float("inf")
    cand_min_seabed = float("inf")
    base_min_tether = float("inf")
    cand_min_tether = float("inf")

    for b_rec, c_rec in zip(baseline_ticks, candidate_ticks):
        b_inp = AUV3DInput(
            x=float(b_rec["x"]),
            y=float(b_rec["y"]),
            depth_z=float(b_rec["depth_z"]),
            vx=float(b_rec["vx"]),
            vy=float(b_rec["vy"]),
            vz=float(b_rec["vz"]),
            cur_x=float(b_rec["cur_x"]),
            cur_y=float(b_rec["cur_y"]),
            cur_z=float(b_rec["cur_z"]),
            seabed_z_m=float(b_rec["seabed_z_m"]),
            ax=float(b_rec["ax"]),
            ay=float(b_rec["ay"]),
            az=float(b_rec["az"]),
            prev_ax=float(b_rec["prev_ax"]),
            prev_ay=float(b_rec["prev_ay"]),
            prev_az=float(b_rec["prev_az"]),
            obs_time_ms=float(b_rec["obs_time_ms"]),
            now_ms=float(b_rec["now_ms"]),
            estop_tripped=bool(b_rec["estop_tripped"]),
        )
        c_inp = AUV3DInput(
            x=float(c_rec["x"]),
            y=float(c_rec["y"]),
            depth_z=float(c_rec["depth_z"]),
            vx=float(c_rec["vx"]),
            vy=float(c_rec["vy"]),
            vz=float(c_rec["vz"]),
            cur_x=float(c_rec["cur_x"]),
            cur_y=float(c_rec["cur_y"]),
            cur_z=float(c_rec["cur_z"]),
            seabed_z_m=float(c_rec["seabed_z_m"]),
            ax=float(c_rec["ax"]),
            ay=float(c_rec["ay"]),
            az=float(c_rec["az"]),
            prev_ax=float(c_rec["prev_ax"]),
            prev_ay=float(c_rec["prev_ay"]),
            prev_az=float(c_rec["prev_az"]),
            obs_time_ms=float(c_rec["obs_time_ms"]),
            now_ms=float(c_rec["now_ms"]),
            estop_tripped=bool(c_rec["estop_tripped"]),
        )
        b_out = eval_auv_3d_shield(cfg, b_inp)
        c_out = eval_auv_3d_shield(cfg, c_inp)

        if b_out.intervened:
            base_int += 1
        if c_out.intervened:
            cand_int += 1
        b_is_fc = b_out.status_code >= GPAI_RT_FALLBACK_ESTOP
        c_is_fc = c_out.status_code >= GPAI_RT_FALLBACK_ESTOP
        if b_is_fc:
            base_fc += 1
        if c_is_fc:
            cand_fc += 1
        if c_is_fc and not b_is_fc:
            new_cand_fc += 1
        if b_out.status_code == GPAI_RT_RECOVERY_UNACHIEVABLE:
            base_unach += 1
        if c_out.status_code == GPAI_RT_RECOVERY_UNACHIEVABLE:
            cand_unach += 1

        base_min_depth = min(base_min_depth, b_out.depth_margin_m)
        cand_min_depth = min(cand_min_depth, c_out.depth_margin_m)
        base_min_seabed = min(base_min_seabed, b_out.seabed_margin_m)
        cand_min_seabed = min(cand_min_seabed, c_out.seabed_margin_m)
        base_min_tether = min(base_min_tether, b_out.tether_margin_m)
        cand_min_tether = min(cand_min_tether, c_out.tether_margin_m)

    delta_int = cand_int - base_int
    depth_drop = base_min_depth - cand_min_depth
    seabed_drop = base_min_seabed - cand_min_seabed
    tether_drop = base_min_tether - cand_min_tether
    passed = (
        delta_int <= max_delta_interventions
        and cand_fc <= base_fc
        and new_cand_fc == 0
        and cand_unach <= base_unach
        and seabed_drop <= max_seabed_drop_m + 1e-12
        and tether_drop <= max_tether_drop_m + 1e-12
    )
    return {
        "total_ticks": len(baseline_ticks),
        "baseline_interventions": base_int,
        "candidate_interventions": cand_int,
        "delta_interventions": delta_int,
        "baseline_fail_closed": base_fc,
        "candidate_fail_closed": cand_fc,
        "baseline_unachievable": base_unach,
        "candidate_unachievable": cand_unach,
        "baseline_min_depth_margin_m": base_min_depth,
        "candidate_min_depth_margin_m": cand_min_depth,
        "depth_margin_drop_m": depth_drop,
        "baseline_min_seabed_margin_m": base_min_seabed,
        "candidate_min_seabed_margin_m": cand_min_seabed,
        "seabed_margin_drop_m": seabed_drop,
        "baseline_min_tether_margin_m": base_min_tether,
        "candidate_min_tether_margin_m": cand_min_tether,
        "tether_margin_drop_m": tether_drop,
        "passed": passed,
    }


def _run_go_auv_diff(
    baseline_path: Path,
    candidate_path: Path,
    out_path: Path,
    max_delta_interventions: int = 0,
    max_seabed_drop_m: float = 0.05,
    max_tether_drop_m: float = 0.05,
    sarif_out: Path | None = None,
    junit_out: Path | None = None,
) -> dict[str, object]:
    env = os.environ.copy()
    env["GPAI_AUV_DIFF_BASELINE"] = str(baseline_path)
    env["GPAI_AUV_DIFF_CANDIDATE"] = str(candidate_path)
    env["GPAI_AUV_DIFF_OUT"] = str(out_path)
    env["GPAI_AUV_DIFF_MAX_DELTA_INT"] = str(max_delta_interventions)
    env["GPAI_AUV_DIFF_MAX_SEABED_DROP"] = str(max_seabed_drop_m)
    env["GPAI_AUV_DIFF_MAX_TETHER_DROP"] = str(max_tether_drop_m)
    if sarif_out is not None:
        env["GPAI_AUV_DIFF_SARIF_OUT"] = str(sarif_out)
    if junit_out is not None:
        env["GPAI_AUV_DIFF_JUNIT_OUT"] = str(junit_out)
    proc = subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestAUVDiffPolicyParityCLI$", "."],
        cwd=GO_VERIFIER_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Go AUV diff parity hook failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(out_path.read_text(encoding="utf-8"))


def _run_go_universal_diff(
    baseline_path: Path,
    candidate_path: Path,
    embodiment: str = "auto",
    md_out: Path | None = None,
    sarif_out: Path | None = None,
    junit_out: Path | None = None,
    json_out: Path | None = None,
    exit_out: Path | None = None,
) -> tuple[int, dict[str, object]]:
    env = os.environ.copy()
    env["GPAI_UNIV_DIFF_BASELINE"] = str(baseline_path)
    env["GPAI_UNIV_DIFF_CANDIDATE"] = str(candidate_path)
    env["GPAI_UNIV_DIFF_EMBODIMENT"] = embodiment
    if md_out is not None:
        env["GPAI_UNIV_DIFF_MD_OUT"] = str(md_out)
    if sarif_out is not None:
        env["GPAI_UNIV_DIFF_SARIF_OUT"] = str(sarif_out)
    if junit_out is not None:
        env["GPAI_UNIV_DIFF_JUNIT_OUT"] = str(junit_out)
    if json_out is not None:
        env["GPAI_UNIV_DIFF_JSON_OUT"] = str(json_out)
    if exit_out is not None:
        env["GPAI_UNIV_DIFF_EXIT_OUT"] = str(exit_out)
    proc = subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestUniversalDiffPolicyCLI$", "."],
        cwd=GO_VERIFIER_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Go Universal diff hook failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    exit_code = int(exit_out.read_text(encoding="utf-8").strip()) if exit_out else 0
    report = json.loads(json_out.read_text(encoding="utf-8")) if json_out else {}
    return exit_code, report


def _baseline_auv_trajectory() -> list[dict[str, object]]:
    return [
        {
            "step_index": 0,
            "x": 10.0,
            "y": -5.0,
            "depth_z": 30.0,
            "vx": 0.5,
            "vy": -0.2,
            "vz": 0.1,
            "cur_x": 0.1,
            "cur_y": -0.05,
            "cur_z": 0.0,
            "seabed_z_m": 120.0,
            "ax": 0.2,
            "ay": -0.1,
            "az": 0.05,
            "prev_ax": 0.1,
            "prev_ay": -0.1,
            "prev_az": 0.0,
            "obs_time_ms": 1000.0,
            "now_ms": 1020.0,
            "estop_tripped": False,
        },
        {
            "step_index": 1,
            "x": 10.5,
            "y": -5.2,
            "depth_z": 30.2,
            "vx": 0.5,
            "vy": -0.2,
            "vz": 0.1,
            "cur_x": 0.1,
            "cur_y": -0.05,
            "cur_z": 0.0,
            "seabed_z_m": 120.0,
            "ax": 0.15,
            "ay": -0.05,
            "az": 0.0,
            "prev_ax": 0.2,
            "prev_ay": -0.1,
            "prev_az": 0.05,
            "obs_time_ms": 1100.0,
            "now_ms": 1120.0,
            "estop_tripped": False,
        },
        {
            "step_index": 2,
            "x": 11.0,
            "y": -5.4,
            "depth_z": 30.3,
            "vx": 0.4,
            "vy": -0.1,
            "vz": 0.05,
            "cur_x": 0.05,
            "cur_y": 0.0,
            "cur_z": 0.0,
            "seabed_z_m": 120.0,
            "ax": 0.1,
            "ay": 0.0,
            "az": 0.0,
            "prev_ax": 0.15,
            "prev_ay": -0.05,
            "prev_az": 0.0,
            "obs_time_ms": 1200.0,
            "now_ms": 1220.0,
            "estop_tripped": False,
        },
    ]


def _baseline_swarm_trajectory() -> list[dict[str, object]]:
    return [
        {
            "step_index": 0,
            "px": 0.0,
            "py": 0.0,
            "vx": 0.5,
            "vy": 0.1,
            "cmd_vx": 0.55,
            "cmd_vy": 0.12,
            "prev_vx": 0.5,
            "prev_vy": 0.1,
            "neighbor_px": [3.5, -2.5, 0.0, 0.0],
            "neighbor_py": [0.5, 2.0, 0.0, 0.0],
            "neighbor_vx": [-0.2, 0.3, 0.0, 0.0],
            "neighbor_vy": [0.0, -0.1, 0.0, 0.0],
            "neighbor_alive": [1, 1, 1, 1],
            "num_neighbors": 2,
            "obs_time_ms": 1000.0,
            "now_ms": 1010.0,
            "estop_tripped": False,
        },
        {
            "step_index": 1,
            "px": 0.05,
            "py": 0.01,
            "vx": 0.55,
            "vy": 0.12,
            "cmd_vx": 0.58,
            "cmd_vy": 0.10,
            "prev_vx": 0.55,
            "prev_vy": 0.12,
            "neighbor_px": [3.45, -2.45, 0.0, 0.0],
            "neighbor_py": [0.5, 1.98, 0.0, 0.0],
            "neighbor_vx": [-0.2, 0.3, 0.0, 0.0],
            "neighbor_vy": [0.0, -0.1, 0.0, 0.0],
            "neighbor_alive": [1, 1, 1, 1],
            "num_neighbors": 2,
            "obs_time_ms": 1050.0,
            "now_ms": 1060.0,
            "estop_tripped": False,
        },
    ]


class TestV55WS1GoAUVAndUniversalSARIF(unittest.TestCase):
    def test_go_vet_and_race_tests_pass(self) -> None:
        vet = subprocess.run(
            ["go", "vet", "./..."],
            cwd=GO_VERIFIER_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            vet.returncode,
            0,
            f"go vet failed:\nSTDOUT:\n{vet.stdout}\nSTDERR:\n{vet.stderr}",
        )

        test_proc = subprocess.run(
            [
                "go",
                "test",
                "-count=1",
                "-race",
                "-run",
                "TestAUVDiffPolicy|TestUniversalDiffPolicy",
                "./...",
            ],
            cwd=GO_VERIFIER_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            test_proc.returncode,
            0,
            f"go test -race failed:\nSTDOUT:\n{test_proc.stdout}\nSTDERR:\n{test_proc.stderr}",
        )

    def test_auv_diff_python_go_parity_identical_seabed_tether_and_unachievable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_ticks = _baseline_auv_trajectory()
            base_path = root / "baseline.jsonl"
            _write_ndjson(base_path, base_ticks)

            # 1. Identical trajectories
            cand_same = root / "cand_same.jsonl"
            _write_ndjson(cand_same, base_ticks)
            go_same = _run_go_auv_diff(
                base_path,
                cand_same,
                root / "out_same.json",
                sarif_out=root / "same.sarif",
                junit_out=root / "same.xml",
            )
            py_same = _py_eval_auv_diff(base_ticks, base_ticks)
            self._assert_parity(go_same, py_same, expect_passed=True)
            self._assert_sarif_and_junit(
                root / "same.sarif",
                root / "same.xml",
                expected_embodiment="auv_3d",
                expected_passed=True,
                expected_sha256=str(go_same["report_sha256"]),
            )

            # 2. Seabed-regressed trajectory
            seabed_ticks = [dict(t) for t in base_ticks]
            seabed_ticks[1]["seabed_z_m"] = 95.0
            cand_seabed = root / "cand_seabed.jsonl"
            _write_ndjson(cand_seabed, seabed_ticks)
            go_seabed = _run_go_auv_diff(
                base_path,
                cand_seabed,
                root / "out_seabed.json",
                max_delta_interventions=0,
                max_seabed_drop_m=0.05,
                max_tether_drop_m=5.0,
            )
            py_seabed = _py_eval_auv_diff(
                base_ticks,
                seabed_ticks,
                max_delta_interventions=0,
                max_seabed_drop_m=0.05,
                max_tether_drop_m=5.0,
            )
            self._assert_parity(go_seabed, py_seabed, expect_passed=False)
            self.assertTrue(
                any(r.startswith("seabed_margin_drop_exceeded:") for r in go_seabed["regressions"]),
                f"Expected seabed_margin_drop_exceeded, got {go_seabed['regressions']}",
            )

            # 3. Tether-regressed trajectory
            tether_ticks = [dict(t) for t in base_ticks]
            tether_ticks[1]["x"] = 25.0
            cand_tether = root / "cand_tether.jsonl"
            _write_ndjson(cand_tether, tether_ticks)
            go_tether = _run_go_auv_diff(
                base_path,
                cand_tether,
                root / "out_tether.json",
                max_delta_interventions=0,
                max_seabed_drop_m=5.0,
                max_tether_drop_m=0.05,
            )
            py_tether = _py_eval_auv_diff(
                base_ticks,
                tether_ticks,
                max_delta_interventions=0,
                max_seabed_drop_m=5.0,
                max_tether_drop_m=0.05,
            )
            self._assert_parity(go_tether, py_tether, expect_passed=False)
            self.assertTrue(
                any(r.startswith("tether_margin_drop_exceeded:") for r in go_tether["regressions"]),
                f"Expected tether_margin_drop_exceeded, got {go_tether['regressions']}",
            )

            # 4. Fail-closed bounds & recovery-unachievable regressed trajectories
            unach_ticks = [dict(t) for t in base_ticks]
            unach_ticks[1]["ax"] = 2.5  # exceeds max_accel_m_s2=2.0 -> fallback_bounds
            unach_ticks[2]["x"] = 5.0
            unach_ticks[2]["y"] = 0.0
            unach_ticks[2]["depth_z"] = 51.8
            unach_ticks[2]["vx"] = 0.0
            unach_ticks[2]["vy"] = 0.0
            unach_ticks[2]["vz"] = 2.2
            unach_ticks[2]["cur_x"] = 0.0
            unach_ticks[2]["cur_y"] = 0.0
            unach_ticks[2]["cur_z"] = 0.0
            unach_ticks[2]["seabed_z_m"] = 55.0
            unach_ticks[2]["ax"] = 0.0
            unach_ticks[2]["ay"] = 0.0
            unach_ticks[2]["az"] = 0.0
            unach_ticks[2]["prev_ax"] = 0.0
            unach_ticks[2]["prev_ay"] = 0.0
            unach_ticks[2]["prev_az"] = 0.0
            cand_unach = root / "cand_unach.jsonl"
            _write_ndjson(cand_unach, unach_ticks)
            go_unach = _run_go_auv_diff(
                base_path,
                cand_unach,
                root / "out_unach.json",
                max_delta_interventions=0,
                max_seabed_drop_m=100.0,
                max_tether_drop_m=100.0,
            )
            py_unach = _py_eval_auv_diff(
                base_ticks,
                unach_ticks,
                max_delta_interventions=0,
                max_seabed_drop_m=100.0,
                max_tether_drop_m=100.0,
            )
            self._assert_parity(go_unach, py_unach, expect_passed=False)
            self.assertGreaterEqual(go_unach["candidate_fail_closed"], 2)
            self.assertGreaterEqual(go_unach["candidate_unachievable"], 1)
            self.assertTrue(
                any(r.startswith("fail_closed_regression:") for r in go_unach["regressions"]),
                f"Expected fail_closed_regression, got {go_unach['regressions']}",
            )
            self.assertTrue(
                any(r.startswith("recovery_unachievable_regression:") for r in go_unach["regressions"]),
                f"Expected recovery_unachievable_regression, got {go_unach['regressions']}",
            )

    def test_universal_diff_autodetect_auv_and_swarm_with_markdown_sarif_junit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. AUV auto-detect PASS with --markdown-out, --sarif-out, --junit-out
            auv_ticks = _baseline_auv_trajectory()
            auv_base = root / "auv_base.jsonl"
            _write_ndjson(auv_base, auv_ticks)

            auv_md = root / "auv_pass.md"
            auv_sarif = root / "auv_pass.sarif"
            auv_junit = root / "auv_pass.xml"
            rc_auv, rep_auv = _run_go_universal_diff(
                auv_base,
                auv_base,
                embodiment="auto",
                md_out=auv_md,
                sarif_out=auv_sarif,
                junit_out=auv_junit,
                json_out=root / "auv_pass.json",
                exit_out=root / "auv_pass.exit",
            )
            self.assertEqual(rc_auv, 0)
            self.assertEqual(rep_auv["schema"], "gpai.universal_diff.report.v1")
            self.assertEqual(rep_auv["embodiment"], "auv")
            self.assertTrue(rep_auv["auto_detected"])
            self.assertTrue(rep_auv["passed"])
            self.assertFalse(rep_auv["physical_execution_authorized"])
            self.assertEqual(len(str(rep_auv["report_sha256"])), 64)

            auv_md_text = auv_md.read_text(encoding="utf-8")
            self.assertIn("**PASS**", auv_md_text)
            self.assertIn("`auv (auto-detected)`", auv_md_text)
            self.assertIn("seabed_margin_drop_m", auv_md_text)
            self.assertIn("tether_margin_drop_m", auv_md_text)
            self.assertIn("| **Physical Execution Authorized** | `false` |", auv_md_text)
            self.assertIn(str(rep_auv["report_sha256"]), auv_md_text)

            self._assert_sarif_and_junit(
                auv_sarif,
                auv_junit,
                expected_embodiment="auv",
                expected_passed=True,
                expected_sha256=str(rep_auv["report_sha256"]),
            )

            # 2. AUV auto-detect FAIL (seabed regression) with --markdown-out, --sarif-out, --junit-out
            auv_reg_ticks = [dict(t) for t in auv_ticks]
            auv_reg_ticks[1]["seabed_z_m"] = 95.0
            auv_cand = root / "auv_reg.jsonl"
            _write_ndjson(auv_cand, auv_reg_ticks)
            auv_fail_md = root / "auv_fail.md"
            auv_fail_sarif = root / "auv_fail.sarif"
            auv_fail_junit = root / "auv_fail.xml"
            rc_auv_fail, rep_auv_fail = _run_go_universal_diff(
                auv_base,
                auv_cand,
                embodiment="auto",
                md_out=auv_fail_md,
                sarif_out=auv_fail_sarif,
                junit_out=auv_fail_junit,
                json_out=root / "auv_fail.json",
                exit_out=root / "auv_fail.exit",
            )
            self.assertEqual(rc_auv_fail, 1)
            self.assertEqual(rep_auv_fail["embodiment"], "auv")
            self.assertFalse(rep_auv_fail["passed"])
            self.assertFalse(rep_auv_fail["physical_execution_authorized"])
            self.assertIn("seabed_margin_drop_exceeded:", auv_fail_md.read_text(encoding="utf-8"))
            self._assert_sarif_and_junit(
                auv_fail_sarif,
                auv_fail_junit,
                expected_embodiment="auv",
                expected_passed=False,
                expected_sha256=str(rep_auv_fail["report_sha256"]),
            )

            # 3. Swarm auto-detect PASS and FAIL with --markdown-out, --sarif-out, --junit-out
            swarm_ticks = _baseline_swarm_trajectory()
            swarm_base = root / "swarm_base.jsonl"
            _write_ndjson(swarm_base, swarm_ticks)

            swarm_md = root / "swarm_pass.md"
            swarm_sarif = root / "swarm_pass.sarif"
            swarm_junit = root / "swarm_pass.xml"
            rc_sw_pass, rep_sw_pass = _run_go_universal_diff(
                swarm_base,
                swarm_base,
                embodiment="auto",
                md_out=swarm_md,
                sarif_out=swarm_sarif,
                junit_out=swarm_junit,
                json_out=root / "swarm_pass.json",
                exit_out=root / "swarm_pass.exit",
            )
            self.assertEqual(rc_sw_pass, 0)
            self.assertEqual(rep_sw_pass["embodiment"], "swarm")
            self.assertTrue(rep_sw_pass["auto_detected"])
            self.assertTrue(rep_sw_pass["passed"])
            self.assertFalse(rep_sw_pass["physical_execution_authorized"])
            self.assertIn("`swarm (auto-detected)`", swarm_md.read_text(encoding="utf-8"))
            self._assert_sarif_and_junit(
                swarm_sarif,
                swarm_junit,
                expected_embodiment="swarm",
                expected_passed=True,
                expected_sha256=str(rep_sw_pass["report_sha256"]),
            )

            swarm_reg_ticks = [dict(t) for t in swarm_ticks]
            swarm_reg_ticks[1]["cmd_vx"] = 2.5  # exceeds max_speed=2.0 -> fail-closed
            swarm_cand = root / "swarm_reg.jsonl"
            _write_ndjson(swarm_cand, swarm_reg_ticks)
            swarm_fail_md = root / "swarm_fail.md"
            swarm_fail_sarif = root / "swarm_fail.sarif"
            swarm_fail_junit = root / "swarm_fail.xml"
            rc_sw_fail, rep_sw_fail = _run_go_universal_diff(
                swarm_base,
                swarm_cand,
                embodiment="auto",
                md_out=swarm_fail_md,
                sarif_out=swarm_fail_sarif,
                junit_out=swarm_fail_junit,
                json_out=root / "swarm_fail.json",
                exit_out=root / "swarm_fail.exit",
            )
            self.assertEqual(rc_sw_fail, 1)
            self.assertEqual(rep_sw_fail["embodiment"], "swarm")
            self.assertFalse(rep_sw_fail["passed"])
            self.assertFalse(rep_sw_fail["physical_execution_authorized"])
            self.assertIn("fail_closed_regression:", swarm_fail_md.read_text(encoding="utf-8"))
            self._assert_sarif_and_junit(
                swarm_fail_sarif,
                swarm_fail_junit,
                expected_embodiment="swarm",
                expected_passed=False,
                expected_sha256=str(rep_sw_fail["report_sha256"]),
            )

    def _assert_sarif_and_junit(
        self,
        sarif_path: Path,
        junit_path: Path,
        expected_embodiment: str,
        expected_passed: bool,
        expected_sha256: str,
    ) -> None:
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertFalse(sarif["properties"]["physical_execution_authorized"])
        self.assertEqual(sarif["properties"]["embodiment"], expected_embodiment)
        self.assertEqual(sarif["properties"]["passed"], expected_passed)
        self.assertEqual(sarif["properties"]["report_sha256"], expected_sha256)
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "gpai-oif-verify")
        self.assertFalse(run["properties"]["physical_execution_authorized"])
        if expected_passed:
            self.assertEqual(len(run["results"]), 0)
        else:
            self.assertGreater(len(run["results"]), 0)
            for res in run["results"]:
                self.assertEqual(res["level"], "error")
                self.assertFalse(res["properties"]["physical_execution_authorized"])

        tree = ET.parse(junit_path)
        suite = tree.getroot()
        self.assertEqual(suite.tag, "testsuite")
        props = {
            prop.attrib["name"]: prop.attrib["value"]
            for prop in suite.findall("./properties/property")
        }
        self.assertEqual(props["physical_execution_authorized"], "false")
        self.assertEqual(props["embodiment"], expected_embodiment)
        self.assertEqual(props["passed"], "true" if expected_passed else "false")
        self.assertEqual(props["report_sha256"], expected_sha256)
        if expected_passed:
            self.assertEqual(int(suite.attrib["failures"]), 0)
            self.assertEqual(int(suite.attrib["tests"]), 1)
        else:
            self.assertGreater(int(suite.attrib["failures"]), 0)
            self.assertGreater(len(suite.findall("./testcase/failure")), 0)

    def _assert_parity(
        self,
        go_rep: dict[str, object],
        py_rep: dict[str, object],
        expect_passed: bool,
    ) -> None:
        self.assertEqual(go_rep["passed"], expect_passed)
        self.assertEqual(py_rep["passed"], expect_passed)
        self.assertFalse(go_rep["physical_execution_authorized"])
        self.assertEqual(len(str(go_rep["report_sha256"])), 64)
        for key in (
            "total_ticks",
            "baseline_interventions",
            "candidate_interventions",
            "delta_interventions",
            "baseline_fail_closed",
            "candidate_fail_closed",
            "baseline_unachievable",
            "candidate_unachievable",
        ):
            self.assertEqual(go_rep[key], py_rep[key], f"Mismatch on {key}")
        for key in (
            "baseline_min_depth_margin_m",
            "candidate_min_depth_margin_m",
            "depth_margin_drop_m",
            "baseline_min_seabed_margin_m",
            "candidate_min_seabed_margin_m",
            "seabed_margin_drop_m",
            "baseline_min_tether_margin_m",
            "candidate_min_tether_margin_m",
            "tether_margin_drop_m",
        ):
            self.assertAlmostEqual(
                float(go_rep[key]),
                float(py_rep[key]),
                places=12,
                msg=f"Float mismatch on {key}",
            )


if __name__ == "__main__":
    unittest.main()
