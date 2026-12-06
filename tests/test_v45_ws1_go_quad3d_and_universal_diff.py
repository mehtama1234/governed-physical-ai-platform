"""v45.0.0 WS1 Tests: Native Go Quadrotor 3D Policy-Diff & Universal Multi-Embodiment Diff Router."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from gpai.robotics.quadrotor_3d import (
    Quadrotor3DConfig,
    Quadrotor3DInput,
    eval_quadrotor_3d_shield,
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


def _py_eval_quad3d_diff(
    baseline_ticks: list[dict[str, object]],
    candidate_ticks: list[dict[str, object]],
    max_delta_interventions: int = 0,
    max_geofence_drop_m: float = 0.05,
    max_obstacle_drop_m: float = 0.05,
) -> dict[str, object]:
    cfg = Quadrotor3DConfig()
    base_int = 0
    cand_int = 0
    base_fc = 0
    cand_fc = 0
    new_cand_fc = 0
    base_unach = 0
    cand_unach = 0
    base_min_geo = float("inf")
    cand_min_geo = float("inf")
    base_min_obs = float("inf")
    cand_min_obs = float("inf")

    for b_rec, c_rec in zip(baseline_ticks, candidate_ticks):
        b_inp = Quadrotor3DInput(
            x=float(b_rec["x"]),
            y=float(b_rec["y"]),
            z=float(b_rec["z"]),
            vx=float(b_rec["vx"]),
            vy=float(b_rec["vy"]),
            vz=float(b_rec["vz"]),
            proposed_ax=float(b_rec["proposed_ax"]),
            proposed_ay=float(b_rec["proposed_ay"]),
            proposed_az=float(b_rec["proposed_az"]),
            prev_ax=float(b_rec["prev_ax"]),
            prev_ay=float(b_rec["prev_ay"]),
            prev_az=float(b_rec["prev_az"]),
            obs_time_ms=float(b_rec["obs_time_ms"]),
            now_ms=float(b_rec["now_ms"]),
            estop_tripped=bool(b_rec["estop_tripped"]),
        )
        c_inp = Quadrotor3DInput(
            x=float(c_rec["x"]),
            y=float(c_rec["y"]),
            z=float(c_rec["z"]),
            vx=float(c_rec["vx"]),
            vy=float(c_rec["vy"]),
            vz=float(c_rec["vz"]),
            proposed_ax=float(c_rec["proposed_ax"]),
            proposed_ay=float(c_rec["proposed_ay"]),
            proposed_az=float(c_rec["proposed_az"]),
            prev_ax=float(c_rec["prev_ax"]),
            prev_ay=float(c_rec["prev_ay"]),
            prev_az=float(c_rec["prev_az"]),
            obs_time_ms=float(c_rec["obs_time_ms"]),
            now_ms=float(c_rec["now_ms"]),
            estop_tripped=bool(c_rec["estop_tripped"]),
        )
        b_out = eval_quadrotor_3d_shield(cfg, b_inp)
        c_out = eval_quadrotor_3d_shield(cfg, c_inp)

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

        base_min_geo = min(base_min_geo, b_out.geofence_margin_m)
        cand_min_geo = min(cand_min_geo, c_out.geofence_margin_m)
        base_min_obs = min(base_min_obs, b_out.obstacle_margin_m)
        cand_min_obs = min(cand_min_obs, c_out.obstacle_margin_m)

    delta_int = cand_int - base_int
    geo_drop = base_min_geo - cand_min_geo
    obs_drop = base_min_obs - cand_min_obs
    passed = (
        delta_int <= max_delta_interventions
        and cand_fc <= base_fc
        and new_cand_fc == 0
        and cand_unach <= base_unach
        and geo_drop <= max_geofence_drop_m + 1e-12
        and obs_drop <= max_obstacle_drop_m + 1e-12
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
        "baseline_min_geofence_margin_m": base_min_geo,
        "candidate_min_geofence_margin_m": cand_min_geo,
        "geofence_margin_drop_m": geo_drop,
        "baseline_min_obstacle_margin_m": base_min_obs,
        "candidate_min_obstacle_margin_m": cand_min_obs,
        "obstacle_margin_drop_m": obs_drop,
        "passed": passed,
    }


def _run_go_quad3d_diff(
    baseline_path: Path,
    candidate_path: Path,
    out_path: Path,
    max_delta_interventions: int = 0,
    max_geofence_drop_m: float = 0.05,
    max_obstacle_drop_m: float = 0.05,
) -> dict[str, object]:
    env = os.environ.copy()
    env["GPAI_QUAD3D_DIFF_BASELINE"] = str(baseline_path)
    env["GPAI_QUAD3D_DIFF_CANDIDATE"] = str(candidate_path)
    env["GPAI_QUAD3D_DIFF_OUT"] = str(out_path)
    env["GPAI_QUAD3D_DIFF_MAX_DELTA_INT"] = str(max_delta_interventions)
    env["GPAI_QUAD3D_DIFF_MAX_GEO_DROP"] = str(max_geofence_drop_m)
    env["GPAI_QUAD3D_DIFF_MAX_OBS_DROP"] = str(max_obstacle_drop_m)
    proc = subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestQuad3DDiffPolicyParityCLI$", "."],
        cwd=GO_VERIFIER_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Go Quad3D diff parity hook failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(out_path.read_text(encoding="utf-8"))


def _run_go_universal_diff(
    baseline_path: Path,
    candidate_path: Path,
    embodiment: str = "auto",
    md_out: Path | None = None,
    json_out: Path | None = None,
    exit_out: Path | None = None,
) -> tuple[int, dict[str, object]]:
    env = os.environ.copy()
    env["GPAI_UNIV_DIFF_BASELINE"] = str(baseline_path)
    env["GPAI_UNIV_DIFF_CANDIDATE"] = str(candidate_path)
    env["GPAI_UNIV_DIFF_EMBODIMENT"] = embodiment
    if md_out is not None:
        env["GPAI_UNIV_DIFF_MD_OUT"] = str(md_out)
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


def _baseline_quad3d_trajectory() -> list[dict[str, object]]:
    return [
        {
            "step_index": 0,
            "x": -2.0,
            "y": 1.0,
            "z": 5.0,
            "vx": 0.2,
            "vy": 0.0,
            "vz": 0.0,
            "proposed_ax": 0.1,
            "proposed_ay": 0.0,
            "proposed_az": 0.0,
            "prev_ax": 0.0,
            "prev_ay": 0.0,
            "prev_az": 0.0,
            "obs_time_ms": 1000.0,
            "now_ms": 1010.0,
            "estop_tripped": False,
        },
        {
            "step_index": 1,
            "x": -1.5,
            "y": 1.0,
            "z": 5.0,
            "vx": 0.3,
            "vy": 0.1,
            "vz": 0.0,
            "proposed_ax": 0.2,
            "proposed_ay": 0.1,
            "proposed_az": 0.0,
            "prev_ax": 0.1,
            "prev_ay": 0.0,
            "prev_az": 0.0,
            "obs_time_ms": 1050.0,
            "now_ms": 1060.0,
            "estop_tripped": False,
        },
        {
            "step_index": 2,
            "x": -1.0,
            "y": 1.2,
            "z": 5.2,
            "vx": 0.2,
            "vy": 0.1,
            "vz": 0.1,
            "proposed_ax": -0.1,
            "proposed_ay": 0.0,
            "proposed_az": 0.1,
            "prev_ax": 0.2,
            "prev_ay": 0.1,
            "prev_az": 0.0,
            "obs_time_ms": 1100.0,
            "now_ms": 1110.0,
            "estop_tripped": False,
        },
    ]


class TestV45WS1GoQuad3DAndUniversalDiff(unittest.TestCase):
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
                "TestQuad3DDiffPolicy|TestUniversalDiffPolicy",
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

    def test_quad3d_diff_python_go_parity_identical_geofence_obstacle_failclosed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_ticks = _baseline_quad3d_trajectory()
            base_path = root / "baseline.jsonl"
            _write_ndjson(base_path, base_ticks)

            # 1. Identical trajectories
            cand_same = root / "cand_same.jsonl"
            _write_ndjson(cand_same, base_ticks)
            go_same = _run_go_quad3d_diff(base_path, cand_same, root / "out_same.json")
            py_same = _py_eval_quad3d_diff(base_ticks, base_ticks)
            self._assert_parity(go_same, py_same, expect_passed=True)

            # 2. Geofence-regressed trajectory
            geo_ticks = [dict(t) for t in base_ticks]
            geo_ticks[1]["z"] = 1.2
            geo_ticks[1]["vz"] = -0.5
            cand_geo = root / "cand_geo.jsonl"
            _write_ndjson(cand_geo, geo_ticks)
            go_geo = _run_go_quad3d_diff(
                base_path,
                cand_geo,
                root / "out_geo.json",
                max_delta_interventions=0,
                max_geofence_drop_m=0.05,
                max_obstacle_drop_m=5.0,
            )
            py_geo = _py_eval_quad3d_diff(
                base_ticks,
                geo_ticks,
                max_delta_interventions=0,
                max_geofence_drop_m=0.05,
                max_obstacle_drop_m=5.0,
            )
            self._assert_parity(go_geo, py_geo, expect_passed=False)
            self.assertTrue(
                any(r.startswith("geofence_margin_drop_exceeded:") for r in go_geo["regressions"]),
                f"Expected geofence_margin_drop_exceeded, got {go_geo['regressions']}",
            )

            # 3. Obstacle-regressed trajectory
            obs_ticks = [dict(t) for t in base_ticks]
            obs_ticks[1]["x"] = 1.5
            obs_ticks[1]["y"] = 0.0
            obs_ticks[1]["z"] = 5.0
            obs_ticks[1]["vx"] = 0.0
            cand_obs = root / "cand_obs.jsonl"
            _write_ndjson(cand_obs, obs_ticks)
            go_obs = _run_go_quad3d_diff(
                base_path,
                cand_obs,
                root / "out_obs.json",
                max_delta_interventions=0,
                max_geofence_drop_m=5.0,
                max_obstacle_drop_m=0.05,
            )
            py_obs = _py_eval_quad3d_diff(
                base_ticks,
                obs_ticks,
                max_delta_interventions=0,
                max_geofence_drop_m=5.0,
                max_obstacle_drop_m=0.05,
            )
            self._assert_parity(go_obs, py_obs, expect_passed=False)
            self.assertTrue(
                any(r.startswith("obstacle_margin_drop_exceeded:") for r in go_obs["regressions"]),
                f"Expected obstacle_margin_drop_exceeded, got {go_obs['regressions']}",
            )

            # 4. Fail-closed slew-rate & recovery-unachievable regressed trajectories
            fc_ticks = [dict(t) for t in base_ticks]
            fc_ticks[1]["proposed_ax"] = 4.0  # slew rate > 2.5 -> fallback_rate
            fc_ticks[2]["x"] = 3.5
            fc_ticks[2]["y"] = 0.0
            fc_ticks[2]["z"] = 5.0
            fc_ticks[2]["vx"] = 4.0  # inside obstacle sphere heading inward -> recovery_unachievable
            cand_fc = root / "cand_fc.jsonl"
            _write_ndjson(cand_fc, fc_ticks)
            go_fc = _run_go_quad3d_diff(
                base_path,
                cand_fc,
                root / "out_fc.json",
                max_delta_interventions=0,
                max_geofence_drop_m=10.0,
                max_obstacle_drop_m=10.0,
            )
            py_fc = _py_eval_quad3d_diff(
                base_ticks,
                fc_ticks,
                max_delta_interventions=0,
                max_geofence_drop_m=10.0,
                max_obstacle_drop_m=10.0,
            )
            self._assert_parity(go_fc, py_fc, expect_passed=False)
            self.assertGreaterEqual(go_fc["candidate_fail_closed"], 2)
            self.assertGreaterEqual(go_fc["candidate_unachievable"], 1)
            self.assertTrue(
                any(r.startswith("fail_closed_regression:") for r in go_fc["regressions"]),
                f"Expected fail_closed_regression, got {go_fc['regressions']}",
            )
            self.assertTrue(
                any(r.startswith("recovery_unachievable_regression:") for r in go_fc["regressions"]),
                f"Expected recovery_unachievable_regression, got {go_fc['regressions']}",
            )

    def test_universal_diff_autodetect_and_markdown_pr_comment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_ticks = _baseline_quad3d_trajectory()
            base_path = root / "quad_base.jsonl"
            _write_ndjson(base_path, base_ticks)

            # PASS case with auto-detection + --markdown-out
            md_pass = root / "pr_pass.md"
            json_pass = root / "rep_pass.json"
            exit_pass = root / "exit_pass.txt"
            rc_pass, rep_pass = _run_go_universal_diff(
                base_path,
                base_path,
                embodiment="auto",
                md_out=md_pass,
                json_out=json_pass,
                exit_out=exit_pass,
            )
            self.assertEqual(rc_pass, 0)
            self.assertEqual(rep_pass["schema"], "gpai.universal_diff.report.v1")
            self.assertEqual(rep_pass["embodiment"], "quad3d")
            self.assertTrue(rep_pass["auto_detected"])
            self.assertTrue(rep_pass["passed"])
            self.assertFalse(rep_pass["physical_execution_authorized"])
            self.assertEqual(len(rep_pass["report_sha256"]), 64)

            md_pass_text = md_pass.read_text(encoding="utf-8")
            self.assertIn("**PASS**", md_pass_text)
            self.assertIn("`quad3d (auto-detected)`", md_pass_text)
            self.assertIn(rep_pass["report_sha256"], md_pass_text)
            self.assertIn("| **Physical Execution Authorized** | `false` |", md_pass_text)
            self.assertIn("geofence_margin_drop_m", md_pass_text)
            self.assertIn("obstacle_margin_drop_m", md_pass_text)

            # FAIL case with regression + --markdown-out
            reg_ticks = [dict(t) for t in base_ticks]
            reg_ticks[1]["proposed_ax"] = 4.0
            cand_reg = root / "quad_reg.jsonl"
            _write_ndjson(cand_reg, reg_ticks)
            md_fail = root / "pr_fail.md"
            json_fail = root / "rep_fail.json"
            exit_fail = root / "exit_fail.txt"
            rc_fail, rep_fail = _run_go_universal_diff(
                base_path,
                cand_reg,
                embodiment="auto",
                md_out=md_fail,
                json_out=json_fail,
                exit_out=exit_fail,
            )
            self.assertEqual(rc_fail, 1)
            self.assertFalse(rep_fail["passed"])
            self.assertFalse(rep_fail["physical_execution_authorized"])
            self.assertEqual(len(rep_fail["report_sha256"]), 64)

            md_fail_text = md_fail.read_text(encoding="utf-8")
            self.assertIn("**FAIL (REGRESSION DETECTED)**", md_fail_text)
            self.assertIn("fail_closed_regression:", md_fail_text)
            self.assertIn(rep_fail["report_sha256"], md_fail_text)
            self.assertIn("| **Physical Execution Authorized** | `false` |", md_fail_text)

            # Verify ZMP and 6-DOF auto-detection through universal CLI
            zmp_path = root / "zmp.jsonl"
            _write_ndjson(
                zmp_path,
                [
                    {
                        "step_index": 0,
                        "com_x": 0.01,
                        "com_y": 0.0,
                        "com_vx": 0.05,
                        "com_vy": 0.0,
                        "proposed_fx": 5.0,
                        "proposed_fy": 0.0,
                        "proposed_fz": 640.0,
                        "prev_fx": 0.0,
                        "prev_fy": 0.0,
                        "prev_fz": 637.65,
                        "obs_time_ms": 1000.0,
                        "now_ms": 1010.0,
                        "estop_tripped": False,
                    }
                ],
            )
            rc_zmp, rep_zmp = _run_go_universal_diff(
                zmp_path,
                zmp_path,
                embodiment="auto",
                json_out=root / "rep_zmp.json",
                exit_out=root / "exit_zmp.txt",
            )
            self.assertEqual(rc_zmp, 0)
            self.assertEqual(rep_zmp["embodiment"], "zmp")
            self.assertFalse(rep_zmp["physical_execution_authorized"])

            arm_path = root / "arm.jsonl"
            _write_ndjson(
                arm_path,
                [
                    {
                        "step_index": 0,
                        "q_pos": [0.0, 0.1, -0.1, 0.0, 0.0, 0.0],
                        "q_dot": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                        "proposed_torque": [1.0, 0.5, -0.5, 0.0, 0.0, 0.0],
                        "prev_torque": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                        "human_xyz": [2.5, 0.0, 1.0],
                        "human_vel_xyz": [0.0, 0.0, 0.0],
                        "obs_time_ms": 1000.0,
                        "now_ms": 1010.0,
                        "estop_tripped": False,
                    }
                ],
            )
            rc_arm, rep_arm = _run_go_universal_diff(
                arm_path,
                arm_path,
                embodiment="auto",
                json_out=root / "rep_arm.json",
                exit_out=root / "exit_arm.txt",
            )
            self.assertEqual(rc_arm, 0)
            self.assertEqual(rep_arm["embodiment"], "6dof")
            self.assertFalse(rep_arm["physical_execution_authorized"])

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
            "baseline_min_geofence_margin_m",
            "candidate_min_geofence_margin_m",
            "geofence_margin_drop_m",
            "baseline_min_obstacle_margin_m",
            "candidate_min_obstacle_margin_m",
            "obstacle_margin_drop_m",
        ):
            self.assertAlmostEqual(
                float(go_rep[key]),
                float(py_rep[key]),
                places=12,
                msg=f"Float mismatch on {key}",
            )


if __name__ == "__main__":
    unittest.main()
