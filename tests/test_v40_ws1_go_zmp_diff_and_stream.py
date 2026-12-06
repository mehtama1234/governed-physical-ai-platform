"""v40.0.0 WS1 Tests: Native Go Humanoid ZMP Policy-Diff & Bounded-Memory Streaming OIF-v2 Verifier."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from gpai.robotics.humanoid_zmp import (
    HumanoidZMPConfig,
    HumanoidZMPInput,
    py_humanoid_zmp_step,
)
from gpai.systems.native_rt import GPAI_RT_FALLBACK_ESTOP

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER_DIR = REPO_ROOT / "native" / "gpai_oif_verifier"


def _write_ndjson(path: Path, ticks: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for rec in ticks:
            f.write(json.dumps(rec) + "\n")


def _py_eval_zmp_diff(
    baseline_ticks: list[dict[str, object]],
    candidate_ticks: list[dict[str, object]],
    max_delta_interventions: int = 0,
    max_zmp_margin_drop_m: float = 0.005,
    max_fric_margin_drop_n: float = 5.0,
) -> dict[str, object]:
    cfg = HumanoidZMPConfig()
    base_int = 0
    cand_int = 0
    base_fc = 0
    cand_fc = 0
    new_cand_fc = 0
    base_min_zmp = float("inf")
    cand_min_zmp = float("inf")
    base_min_fric = float("inf")
    cand_min_fric = float("inf")

    for b_rec, c_rec in zip(baseline_ticks, candidate_ticks):
        b_inp = HumanoidZMPInput(
            com_x=float(b_rec["com_x"]),
            com_y=float(b_rec["com_y"]),
            com_vx=float(b_rec["com_vx"]),
            com_vy=float(b_rec["com_vy"]),
            proposed_fx=float(b_rec["proposed_fx"]),
            proposed_fy=float(b_rec["proposed_fy"]),
            proposed_fz=float(b_rec["proposed_fz"]),
            prev_fx=float(b_rec["prev_fx"]),
            prev_fy=float(b_rec["prev_fy"]),
            prev_fz=float(b_rec["prev_fz"]),
            obs_time_ms=float(b_rec["obs_time_ms"]),
            now_ms=float(b_rec["now_ms"]),
            estop_tripped=bool(b_rec["estop_tripped"]),
        )
        c_inp = HumanoidZMPInput(
            com_x=float(c_rec["com_x"]),
            com_y=float(c_rec["com_y"]),
            com_vx=float(c_rec["com_vx"]),
            com_vy=float(c_rec["com_vy"]),
            proposed_fx=float(c_rec["proposed_fx"]),
            proposed_fy=float(c_rec["proposed_fy"]),
            proposed_fz=float(c_rec["proposed_fz"]),
            prev_fx=float(c_rec["prev_fx"]),
            prev_fy=float(c_rec["prev_fy"]),
            prev_fz=float(c_rec["prev_fz"]),
            obs_time_ms=float(c_rec["obs_time_ms"]),
            now_ms=float(c_rec["now_ms"]),
            estop_tripped=bool(c_rec["estop_tripped"]),
        )
        b_out = py_humanoid_zmp_step(cfg, b_inp)
        c_out = py_humanoid_zmp_step(cfg, c_inp)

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

        base_min_zmp = min(base_min_zmp, b_out.zmp_margin_m)
        cand_min_zmp = min(cand_min_zmp, c_out.zmp_margin_m)
        base_min_fric = min(base_min_fric, b_out.friction_margin_n)
        cand_min_fric = min(cand_min_fric, c_out.friction_margin_n)

    delta_int = cand_int - base_int
    zmp_drop = base_min_zmp - cand_min_zmp
    fric_drop = base_min_fric - cand_min_fric
    passed = (
        delta_int <= max_delta_interventions
        and cand_fc <= base_fc
        and new_cand_fc == 0
        and zmp_drop <= max_zmp_margin_drop_m + 1e-12
        and fric_drop <= max_fric_margin_drop_n + 1e-12
    )
    return {
        "total_ticks": len(baseline_ticks),
        "baseline_interventions": base_int,
        "candidate_interventions": cand_int,
        "delta_interventions": delta_int,
        "baseline_fail_closed": base_fc,
        "candidate_fail_closed": cand_fc,
        "baseline_min_zmp_margin_m": base_min_zmp,
        "candidate_min_zmp_margin_m": cand_min_zmp,
        "zmp_margin_drop_m": zmp_drop,
        "baseline_min_friction_margin_n": base_min_fric,
        "candidate_min_friction_margin_n": cand_min_fric,
        "friction_margin_drop_n": fric_drop,
        "passed": passed,
    }


def _run_go_zmp_diff(
    baseline_path: Path,
    candidate_path: Path,
    out_path: Path,
    max_delta_interventions: int = 0,
    max_zmp_margin_drop_m: float = 0.005,
    max_fric_margin_drop_n: float = 5.0,
) -> dict[str, object]:
    env = os.environ.copy()
    env["GPAI_ZMP_DIFF_BASELINE"] = str(baseline_path)
    env["GPAI_ZMP_DIFF_CANDIDATE"] = str(candidate_path)
    env["GPAI_ZMP_DIFF_OUT"] = str(out_path)
    env["GPAI_ZMP_DIFF_MAX_DELTA_INT"] = str(max_delta_interventions)
    env["GPAI_ZMP_DIFF_MAX_ZMP_DROP"] = str(max_zmp_margin_drop_m)
    env["GPAI_ZMP_DIFF_MAX_FRIC_DROP"] = str(max_fric_margin_drop_n)
    proc = subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestZMPDiffPolicyParityCLI$", "."],
        cwd=GO_VERIFIER_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Go ZMP diff parity hook failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(out_path.read_text(encoding="utf-8"))


def _baseline_trajectory() -> list[dict[str, object]]:
    return [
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
        },
        {
            "step_index": 1,
            "com_x": 0.02,
            "com_y": -0.01,
            "com_vx": 0.10,
            "com_vy": -0.05,
            "proposed_fx": 10.0,
            "proposed_fy": -5.0,
            "proposed_fz": 640.0,
            "prev_fx": 5.0,
            "prev_fy": 0.0,
            "prev_fz": 640.0,
            "obs_time_ms": 1020.0,
            "now_ms": 1030.0,
            "estop_tripped": False,
        },
        {
            "step_index": 2,
            "com_x": 0.015,
            "com_y": 0.0,
            "com_vx": 0.05,
            "com_vy": 0.0,
            "proposed_fx": -10.0,
            "proposed_fy": 0.0,
            "proposed_fz": 640.0,
            "prev_fx": -5.0,
            "prev_fy": 0.0,
            "prev_fz": 637.65,
            "obs_time_ms": 1040.0,
            "now_ms": 1050.0,
            "estop_tripped": False,
        },
    ]


class TestV40WS1GoZMPDiffAndStream(unittest.TestCase):
    def test_go_vet_and_race_suite(self) -> None:
        vet_proc = subprocess.run(
            ["go", "vet", "./..."],
            cwd=GO_VERIFIER_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            vet_proc.returncode,
            0,
            msg=f"go vet failed:\n{vet_proc.stdout}\n{vet_proc.stderr}",
        )

        test_proc = subprocess.run(
            [
                "go",
                "test",
                "-count=1",
                "-race",
                "-run",
                "TestZMPDiffPolicy|TestOIFv2Stream",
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
            msg=f"go test -race failed:\n{test_proc.stdout}\n{test_proc.stderr}",
        )

    def test_go_vs_python_zmp_diff_parity_identical_and_regressed(self) -> None:
        base_ticks = _baseline_trajectory()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            base_path = tmp_dir / "baseline.jsonl"
            _write_ndjson(base_path, base_ticks)

            # 1. Identical trajectory -> passes in both Go and Python with exact metric parity.
            cand_same_path = tmp_dir / "candidate_same.jsonl"
            _write_ndjson(cand_same_path, base_ticks)
            out_same = tmp_dir / "report_same.json"
            go_same = _run_go_zmp_diff(base_path, cand_same_path, out_same)
            py_same = _py_eval_zmp_diff(base_ticks, base_ticks)

            self.assertTrue(go_same["passed"])
            self.assertEqual(go_same["passed"], py_same["passed"])
            self.assertFalse(go_same["physical_execution_authorized"])
            self.assertEqual(len(str(go_same["report_sha256"])), 64)
            self.assertEqual(go_same["total_ticks"], py_same["total_ticks"])
            self.assertEqual(go_same["baseline_interventions"], py_same["baseline_interventions"])
            self.assertEqual(go_same["candidate_interventions"], py_same["candidate_interventions"])
            self.assertEqual(go_same["baseline_fail_closed"], py_same["baseline_fail_closed"])
            self.assertEqual(go_same["candidate_fail_closed"], py_same["candidate_fail_closed"])
            self.assertAlmostEqual(
                float(go_same["baseline_min_zmp_margin_m"]),
                float(py_same["baseline_min_zmp_margin_m"]),
                places=12,
            )
            self.assertAlmostEqual(
                float(go_same["baseline_min_friction_margin_n"]),
                float(py_same["baseline_min_friction_margin_n"]),
                places=12,
            )

            # 2. Regressed ZMP margin trajectory -> fails in both Go and Python.
            cand_zmp = [dict(t) for t in base_ticks]
            cand_zmp[1]["proposed_fy"] = -55.0
            cand_zmp_path = tmp_dir / "candidate_zmp_reg.jsonl"
            _write_ndjson(cand_zmp_path, cand_zmp)
            out_zmp = tmp_dir / "report_zmp_reg.json"
            go_zmp = _run_go_zmp_diff(
                base_path,
                cand_zmp_path,
                out_zmp,
                max_delta_interventions=0,
                max_zmp_margin_drop_m=0.005,
                max_fric_margin_drop_n=50.0,
            )
            py_zmp = _py_eval_zmp_diff(
                base_ticks,
                cand_zmp,
                max_delta_interventions=0,
                max_zmp_margin_drop_m=0.005,
                max_fric_margin_drop_n=50.0,
            )
            self.assertFalse(go_zmp["passed"])
            self.assertEqual(go_zmp["passed"], py_zmp["passed"])
            self.assertFalse(go_zmp["physical_execution_authorized"])
            self.assertAlmostEqual(
                float(go_zmp["zmp_margin_drop_m"]),
                float(py_zmp["zmp_margin_drop_m"]),
                places=12,
            )
            self.assertTrue(
                any(str(r).startswith("zmp_margin_drop_exceeded:") for r in go_zmp["regressions"])
            )

            # 3. Regressed fail-closed & friction margin trajectory -> fails in both Go and Python.
            cand_fc = [dict(t) for t in base_ticks]
            cand_fc[1]["proposed_fx"] = 250.0  # exceeds max_force_delta_n -> rtFallbackRate
            cand_fc[2]["proposed_fz"] = 525.0  # reduces friction margin
            cand_fc_path = tmp_dir / "candidate_fc_reg.jsonl"
            _write_ndjson(cand_fc_path, cand_fc)
            out_fc = tmp_dir / "report_fc_reg.json"
            go_fc = _run_go_zmp_diff(base_path, cand_fc_path, out_fc)
            py_fc = _py_eval_zmp_diff(base_ticks, cand_fc)

            self.assertFalse(go_fc["passed"])
            self.assertEqual(go_fc["passed"], py_fc["passed"])
            self.assertFalse(go_fc["physical_execution_authorized"])
            self.assertEqual(go_fc["candidate_fail_closed"], py_fc["candidate_fail_closed"])
            self.assertEqual(go_fc["candidate_interventions"], py_fc["candidate_interventions"])
            self.assertAlmostEqual(
                float(go_fc["friction_margin_drop_n"]),
                float(py_fc["friction_margin_drop_n"]),
                places=12,
            )
            self.assertTrue(
                any(str(r).startswith("fail_closed_regression:") for r in go_fc["regressions"])
            )


if __name__ == "__main__":
    unittest.main()
