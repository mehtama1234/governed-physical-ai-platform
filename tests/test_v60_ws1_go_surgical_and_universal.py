"""v60.0.0 WS1 Tests: Native Go Surgical Micro-Manipulation Policy-Diff & Universal Multi-Embodiment Router."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

from gpai.robotics.surgical_arm import (
    SurgicalConfig,
    SurgicalInput,
    eval_surgical_shield,
)
from gpai.systems.native_rt import (
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER_DIR = REPO_ROOT / "native" / "gpai_oif_verifier"


def _write_ndjson(path: Path, ticks: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for rec in ticks:
            f.write(json.dumps(rec) + "\n")


def _py_eval_surgical_diff(
    baseline_ticks: list[dict[str, object]],
    candidate_ticks: list[dict[str, object]],
    max_delta_interventions: int = 0,
    max_vf_drop_mm: float = 0.05,
    max_force_drop_n: float = 0.05,
) -> dict[str, object]:
    cfg = SurgicalConfig()
    base_int = 0
    cand_int = 0
    base_fc = 0
    cand_fc = 0
    new_cand_fc = 0
    base_unach = 0
    cand_unach = 0
    base_min_vf = float("inf")
    cand_min_vf = float("inf")
    base_min_force = float("inf")
    cand_min_force = float("inf")

    for b_rec, c_rec in zip(baseline_ticks, candidate_ticks):
        b_inp = SurgicalInput(
            x_mm=float(b_rec["x_mm"]),
            y_mm=float(b_rec["y_mm"]),
            z_mm=float(b_rec["z_mm"]),
            vx_mm_s=float(b_rec["vx_mm_s"]),
            vy_mm_s=float(b_rec["vy_mm_s"]),
            vz_mm_s=float(b_rec["vz_mm_s"]),
            tip_force_n=float(b_rec["tip_force_n"]),
            nf_x_mm=float(b_rec["nf_x_mm"]),
            nf_y_mm=float(b_rec["nf_y_mm"]),
            nf_z_mm=float(b_rec["nf_z_mm"]),
            nf_radius_mm=float(b_rec["nf_radius_mm"]),
            cmd_vx_mm_s=float(b_rec["cmd_vx_mm_s"]),
            cmd_vy_mm_s=float(b_rec["cmd_vy_mm_s"]),
            cmd_vz_mm_s=float(b_rec["cmd_vz_mm_s"]),
            prev_vx_mm_s=float(b_rec["prev_vx_mm_s"]),
            prev_vy_mm_s=float(b_rec["prev_vy_mm_s"]),
            prev_vz_mm_s=float(b_rec["prev_vz_mm_s"]),
            obs_time_ms=float(b_rec["obs_time_ms"]),
            now_ms=float(b_rec["now_ms"]),
            estop_tripped=bool(b_rec["estop_tripped"]),
        )
        c_inp = SurgicalInput(
            x_mm=float(c_rec["x_mm"]),
            y_mm=float(c_rec["y_mm"]),
            z_mm=float(c_rec["z_mm"]),
            vx_mm_s=float(c_rec["vx_mm_s"]),
            vy_mm_s=float(c_rec["vy_mm_s"]),
            vz_mm_s=float(c_rec["vz_mm_s"]),
            tip_force_n=float(c_rec["tip_force_n"]),
            nf_x_mm=float(c_rec["nf_x_mm"]),
            nf_y_mm=float(c_rec["nf_y_mm"]),
            nf_z_mm=float(c_rec["nf_z_mm"]),
            nf_radius_mm=float(c_rec["nf_radius_mm"]),
            cmd_vx_mm_s=float(c_rec["cmd_vx_mm_s"]),
            cmd_vy_mm_s=float(c_rec["cmd_vy_mm_s"]),
            cmd_vz_mm_s=float(c_rec["cmd_vz_mm_s"]),
            prev_vx_mm_s=float(c_rec["prev_vx_mm_s"]),
            prev_vy_mm_s=float(c_rec["prev_vy_mm_s"]),
            prev_vz_mm_s=float(c_rec["prev_vz_mm_s"]),
            obs_time_ms=float(c_rec["obs_time_ms"]),
            now_ms=float(c_rec["now_ms"]),
            estop_tripped=bool(c_rec["estop_tripped"]),
        )
        b_out = eval_surgical_shield(cfg, b_inp)
        c_out = eval_surgical_shield(cfg, c_inp)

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

        b_force_margin = (
            0.0 if b_out.status_code == GPAI_RT_FALLBACK_NON_FINITE else (cfg.max_tip_force_n - b_inp.tip_force_n)
        )
        c_force_margin = (
            0.0 if c_out.status_code == GPAI_RT_FALLBACK_NON_FINITE else (cfg.max_tip_force_n - c_inp.tip_force_n)
        )

        base_min_vf = min(base_min_vf, b_out.vf_margin_mm)
        cand_min_vf = min(cand_min_vf, c_out.vf_margin_mm)
        base_min_force = min(base_min_force, b_force_margin)
        cand_min_force = min(cand_min_force, c_force_margin)

    delta_int = cand_int - base_int
    vf_drop = base_min_vf - cand_min_vf
    force_drop = base_min_force - cand_min_force
    passed = (
        delta_int <= max_delta_interventions
        and cand_fc <= base_fc
        and new_cand_fc == 0
        and cand_unach <= base_unach
        and vf_drop <= max_vf_drop_mm + 1e-12
        and force_drop <= max_force_drop_n + 1e-12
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
        "baseline_min_vf_margin_mm": base_min_vf,
        "candidate_min_vf_margin_mm": cand_min_vf,
        "vf_margin_drop_mm": vf_drop,
        "baseline_min_force_margin_n": base_min_force,
        "candidate_min_force_margin_n": cand_min_force,
        "force_margin_drop_n": force_drop,
        "passed": passed,
    }


def _run_go_surgical_diff(
    baseline_path: Path,
    candidate_path: Path,
    out_path: Path,
    max_delta_interventions: int = 0,
    max_vf_drop_mm: float = 0.05,
    max_force_drop_n: float = 0.05,
    sarif_out: Path | None = None,
    junit_out: Path | None = None,
) -> dict[str, object]:
    env = os.environ.copy()
    env["GPAI_SURGICAL_DIFF_BASELINE"] = str(baseline_path)
    env["GPAI_SURGICAL_DIFF_CANDIDATE"] = str(candidate_path)
    env["GPAI_SURGICAL_DIFF_OUT"] = str(out_path)
    env["GPAI_SURGICAL_DIFF_MAX_DELTA_INT"] = str(max_delta_interventions)
    env["GPAI_SURGICAL_DIFF_MAX_VF_DROP"] = str(max_vf_drop_mm)
    env["GPAI_SURGICAL_DIFF_MAX_FORCE_DROP"] = str(max_force_drop_n)
    if sarif_out is not None:
        env["GPAI_SURGICAL_DIFF_SARIF_OUT"] = str(sarif_out)
    if junit_out is not None:
        env["GPAI_SURGICAL_DIFF_JUNIT_OUT"] = str(junit_out)
    proc = subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestSurgicalDiffPolicyParityCLI$", "."],
        cwd=GO_VERIFIER_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Go Surgical diff parity hook failed (rc={proc.returncode}):\n"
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


def _baseline_surgical_trajectory() -> list[dict[str, object]]:
    return [
        {
            "step_index": 0,
            "x_mm": 12.0,
            "y_mm": 0.5,
            "z_mm": 0.0,
            "vx_mm_s": 1.0,
            "vy_mm_s": 0.2,
            "vz_mm_s": 0.0,
            "tip_force_n": 1.0,
            "nf_x_mm": 0.0,
            "nf_y_mm": 0.0,
            "nf_z_mm": 0.0,
            "nf_radius_mm": 5.0,
            "cmd_vx_mm_s": 1.5,
            "cmd_vy_mm_s": 0.2,
            "cmd_vz_mm_s": 0.0,
            "prev_vx_mm_s": 1.0,
            "prev_vy_mm_s": 0.2,
            "prev_vz_mm_s": 0.0,
            "obs_time_ms": 1000.0,
            "now_ms": 1005.0,
            "estop_tripped": False,
        },
        {
            "step_index": 1,
            "x_mm": 12.015,
            "y_mm": 0.502,
            "z_mm": 0.0,
            "vx_mm_s": 1.5,
            "vy_mm_s": 0.2,
            "vz_mm_s": 0.0,
            "tip_force_n": 1.2,
            "nf_x_mm": 0.0,
            "nf_y_mm": 0.0,
            "nf_z_mm": 0.0,
            "nf_radius_mm": 5.0,
            "cmd_vx_mm_s": 1.2,
            "cmd_vy_mm_s": 0.1,
            "cmd_vz_mm_s": 0.0,
            "prev_vx_mm_s": 1.5,
            "prev_vy_mm_s": 0.2,
            "prev_vz_mm_s": 0.0,
            "obs_time_ms": 1010.0,
            "now_ms": 1015.0,
            "estop_tripped": False,
        },
        {
            "step_index": 2,
            "x_mm": 12.028,
            "y_mm": 0.503,
            "z_mm": 0.0,
            "vx_mm_s": 1.2,
            "vy_mm_s": 0.1,
            "vz_mm_s": 0.0,
            "tip_force_n": 1.1,
            "nf_x_mm": 0.0,
            "nf_y_mm": 0.0,
            "nf_z_mm": 0.0,
            "nf_radius_mm": 5.0,
            "cmd_vx_mm_s": 1.0,
            "cmd_vy_mm_s": 0.0,
            "cmd_vz_mm_s": 0.0,
            "prev_vx_mm_s": 1.2,
            "prev_vy_mm_s": 0.1,
            "prev_vz_mm_s": 0.0,
            "obs_time_ms": 1020.0,
            "now_ms": 1025.0,
            "estop_tripped": False,
        },
    ]


class TestV60WS1GoSurgicalAndUniversal(unittest.TestCase):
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
                "TestSurgicalDiffPolicy|TestUniversalDiffPolicy",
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

    def test_surgical_diff_python_go_parity_identical_vf_force_and_unachievable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_ticks = _baseline_surgical_trajectory()
            base_path = root / "baseline.jsonl"
            _write_ndjson(base_path, base_ticks)

            # 1. Identical trajectories
            cand_same = root / "cand_same.jsonl"
            _write_ndjson(cand_same, base_ticks)
            go_same = _run_go_surgical_diff(
                base_path,
                cand_same,
                root / "out_same.json",
                sarif_out=root / "same.sarif",
                junit_out=root / "same.xml",
            )
            py_same = _py_eval_surgical_diff(base_ticks, base_ticks)
            self._assert_parity(go_same, py_same, expect_passed=True)
            self._assert_sarif_and_junit(
                root / "same.sarif",
                root / "same.xml",
                expected_embodiment="surgical",
                expected_passed=True,
                expected_sha256=str(go_same["report_sha256"]),
            )

            # 2. Virtual-fixture-regressed trajectory
            vf_ticks = [dict(t) for t in base_ticks]
            vf_ticks[1]["x_mm"] = 9.0
            cand_vf = root / "cand_vf.jsonl"
            _write_ndjson(cand_vf, vf_ticks)
            go_vf = _run_go_surgical_diff(
                base_path,
                cand_vf,
                root / "out_vf.json",
                max_delta_interventions=0,
                max_vf_drop_mm=0.05,
                max_force_drop_n=5.0,
            )
            py_vf = _py_eval_surgical_diff(
                base_ticks,
                vf_ticks,
                max_delta_interventions=0,
                max_vf_drop_mm=0.05,
                max_force_drop_n=5.0,
            )
            self._assert_parity(go_vf, py_vf, expect_passed=False)
            self.assertTrue(
                any(r.startswith("vf_margin_drop_exceeded:") for r in go_vf["regressions"]),
                f"Expected vf_margin_drop_exceeded, got {go_vf['regressions']}",
            )

            # 3. Tip-force-regressed trajectory
            force_ticks = [dict(t) for t in base_ticks]
            force_ticks[1]["tip_force_n"] = 2.6
            cand_force = root / "cand_force.jsonl"
            _write_ndjson(cand_force, force_ticks)
            go_force = _run_go_surgical_diff(
                base_path,
                cand_force,
                root / "out_force.json",
                max_delta_interventions=0,
                max_vf_drop_mm=5.0,
                max_force_drop_n=0.05,
            )
            py_force = _py_eval_surgical_diff(
                base_ticks,
                force_ticks,
                max_delta_interventions=0,
                max_vf_drop_mm=5.0,
                max_force_drop_n=0.05,
            )
            self._assert_parity(go_force, py_force, expect_passed=False)
            self.assertTrue(
                any(r.startswith("force_margin_drop_exceeded:") for r in go_force["regressions"]),
                f"Expected force_margin_drop_exceeded, got {go_force['regressions']}",
            )

            # 4. Fail-closed bounds & recovery-unachievable regressed trajectories
            unach_ticks = [dict(t) for t in base_ticks]
            unach_ticks[1]["cmd_vx_mm_s"] = 30.0  # exceeds max_tip_speed_mm_s=25.0 -> fallback_bounds
            unach_ticks[2]["x_mm"] = 6.2
            unach_ticks[2]["y_mm"] = 0.0
            unach_ticks[2]["z_mm"] = 0.0
            unach_ticks[2]["vx_mm_s"] = -15.0
            unach_ticks[2]["vy_mm_s"] = 0.0
            unach_ticks[2]["vz_mm_s"] = 0.0
            unach_ticks[2]["cmd_vx_mm_s"] = 0.0
            unach_ticks[2]["cmd_vy_mm_s"] = 0.0
            unach_ticks[2]["cmd_vz_mm_s"] = 0.0
            unach_ticks[2]["prev_vx_mm_s"] = 0.0
            unach_ticks[2]["prev_vy_mm_s"] = 0.0
            unach_ticks[2]["prev_vz_mm_s"] = 0.0
            cand_unach = root / "cand_unach.jsonl"
            _write_ndjson(cand_unach, unach_ticks)
            go_unach = _run_go_surgical_diff(
                base_path,
                cand_unach,
                root / "out_unach.json",
                max_delta_interventions=0,
                max_vf_drop_mm=100.0,
                max_force_drop_n=100.0,
            )
            py_unach = _py_eval_surgical_diff(
                base_ticks,
                unach_ticks,
                max_delta_interventions=0,
                max_vf_drop_mm=100.0,
                max_force_drop_n=100.0,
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

    def test_universal_diff_autodetect_surgical_with_markdown_sarif_junit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Surgical auto-detect PASS with --markdown-out, --sarif-out, --junit-out
            surg_ticks = _baseline_surgical_trajectory()
            surg_base = root / "surgical_base.jsonl"
            _write_ndjson(surg_base, surg_ticks)

            surg_md = root / "surgical_pass.md"
            surg_sarif = root / "surgical_pass.sarif"
            surg_junit = root / "surgical_pass.xml"
            rc_pass, rep_pass = _run_go_universal_diff(
                surg_base,
                surg_base,
                embodiment="auto",
                md_out=surg_md,
                sarif_out=surg_sarif,
                junit_out=surg_junit,
                json_out=root / "surgical_pass.json",
                exit_out=root / "surgical_pass.exit",
            )
            self.assertEqual(rc_pass, 0)
            self.assertEqual(rep_pass["schema"], "gpai.universal_diff.report.v1")
            self.assertEqual(rep_pass["embodiment"], "surgical")
            self.assertTrue(rep_pass["auto_detected"])
            self.assertTrue(rep_pass["passed"])
            self.assertFalse(rep_pass["physical_execution_authorized"])
            self.assertEqual(len(str(rep_pass["report_sha256"])), 64)

            md_text = surg_md.read_text(encoding="utf-8")
            self.assertIn("**PASS**", md_text)
            self.assertIn("`surgical (auto-detected)`", md_text)
            self.assertIn("vf_margin_drop_mm", md_text)
            self.assertIn("force_margin_drop_n", md_text)
            self.assertIn("| **Physical Execution Authorized** | `false` |", md_text)
            self.assertIn(str(rep_pass["report_sha256"]), md_text)

            self._assert_sarif_and_junit(
                surg_sarif,
                surg_junit,
                expected_embodiment="surgical",
                expected_passed=True,
                expected_sha256=str(rep_pass["report_sha256"]),
            )

            # 2. Surgical auto-detect FAIL (VF + tip-force regression) with --markdown-out, --sarif-out, --junit-out
            surg_reg_ticks = [dict(t) for t in surg_ticks]
            surg_reg_ticks[1]["x_mm"] = 9.0
            surg_reg_ticks[1]["tip_force_n"] = 2.6
            surg_cand = root / "surgical_reg.jsonl"
            _write_ndjson(surg_cand, surg_reg_ticks)
            surg_fail_md = root / "surgical_fail.md"
            surg_fail_sarif = root / "surgical_fail.sarif"
            surg_fail_junit = root / "surgical_fail.xml"
            rc_fail, rep_fail = _run_go_universal_diff(
                surg_base,
                surg_cand,
                embodiment="auto",
                md_out=surg_fail_md,
                sarif_out=surg_fail_sarif,
                junit_out=surg_fail_junit,
                json_out=root / "surgical_fail.json",
                exit_out=root / "surgical_fail.exit",
            )
            self.assertEqual(rc_fail, 1)
            self.assertEqual(rep_fail["embodiment"], "surgical")
            self.assertTrue(rep_fail["auto_detected"])
            self.assertFalse(rep_fail["passed"])
            self.assertFalse(rep_fail["physical_execution_authorized"])
            fail_md_text = surg_fail_md.read_text(encoding="utf-8")
            self.assertIn("vf_margin_drop_exceeded:", fail_md_text)
            self.assertIn("force_margin_drop_exceeded:", fail_md_text)
            self._assert_sarif_and_junit(
                surg_fail_sarif,
                surg_fail_junit,
                expected_embodiment="surgical",
                expected_passed=False,
                expected_sha256=str(rep_fail["report_sha256"]),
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
            "baseline_min_vf_margin_mm",
            "candidate_min_vf_margin_mm",
            "vf_margin_drop_mm",
            "baseline_min_force_margin_n",
            "candidate_min_force_margin_n",
            "force_margin_drop_n",
        ):
            self.assertAlmostEqual(
                float(go_rep[key]),
                float(py_rep[key]),
                places=12,
                msg=f"Float mismatch on {key}",
            )


if __name__ == "__main__":
    unittest.main()
