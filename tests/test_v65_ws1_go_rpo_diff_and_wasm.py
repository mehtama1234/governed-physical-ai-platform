"""v65.0.0 WS1 Tests: Native Go Orbital RPO Policy-Diff, Universal Router 9/9 Coverage, & WASM Verifier."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

from gpai.robotics.space_rpo import (
    SpaceRPOConfig,
    SpaceRPOInput,
    eval_space_rpo_shield,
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


def _py_eval_rpo_diff(
    baseline_ticks: list[dict[str, object]],
    candidate_ticks: list[dict[str, object]],
    max_delta_interventions: int = 0,
    max_koz_drop_m: float = 0.05,
    max_corridor_drop_m: float = 0.05,
) -> dict[str, object]:
    cfg = SpaceRPOConfig()
    base_int = 0
    cand_int = 0
    base_fc = 0
    cand_fc = 0
    new_cand_fc = 0
    base_unach = 0
    cand_unach = 0
    base_min_koz = float("inf")
    cand_min_koz = float("inf")
    base_min_corr = float("inf")
    cand_min_corr = float("inf")

    for b_rec, c_rec in zip(baseline_ticks, candidate_ticks):
        b_inp = SpaceRPOInput(
            rx_m=float(b_rec["rx_m"]),
            ry_m=float(b_rec["ry_m"]),
            rz_m=float(b_rec["rz_m"]),
            vx_m_s=float(b_rec["vx_m_s"]),
            vy_m_s=float(b_rec["vy_m_s"]),
            vz_m_s=float(b_rec["vz_m_s"]),
            fuel_dv_m_s=float(b_rec["fuel_dv_m_s"]),
            ax_m_s2=float(b_rec["ax_m_s2"]),
            ay_m_s2=float(b_rec["ay_m_s2"]),
            az_m_s2=float(b_rec["az_m_s2"]),
            prev_ax=float(b_rec["prev_ax"]),
            prev_ay=float(b_rec["prev_ay"]),
            prev_az=float(b_rec["prev_az"]),
            obs_time_ms=float(b_rec["obs_time_ms"]),
            now_ms=float(b_rec["now_ms"]),
            estop_tripped=bool(b_rec["estop_tripped"]),
        )
        c_inp = SpaceRPOInput(
            rx_m=float(c_rec["rx_m"]),
            ry_m=float(c_rec["ry_m"]),
            rz_m=float(c_rec["rz_m"]),
            vx_m_s=float(c_rec["vx_m_s"]),
            vy_m_s=float(c_rec["vy_m_s"]),
            vz_m_s=float(c_rec["vz_m_s"]),
            fuel_dv_m_s=float(c_rec["fuel_dv_m_s"]),
            ax_m_s2=float(c_rec["ax_m_s2"]),
            ay_m_s2=float(c_rec["ay_m_s2"]),
            az_m_s2=float(c_rec["az_m_s2"]),
            prev_ax=float(c_rec["prev_ax"]),
            prev_ay=float(c_rec["prev_ay"]),
            prev_az=float(c_rec["prev_az"]),
            obs_time_ms=float(c_rec["obs_time_ms"]),
            now_ms=float(c_rec["now_ms"]),
            estop_tripped=bool(c_rec["estop_tripped"]),
        )
        b_out = eval_space_rpo_shield(cfg, b_inp)
        c_out = eval_space_rpo_shield(cfg, c_inp)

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

        base_min_koz = min(base_min_koz, b_out.koz_margin_m)
        cand_min_koz = min(cand_min_koz, c_out.koz_margin_m)
        base_min_corr = min(base_min_corr, b_out.corridor_margin_m)
        cand_min_corr = min(cand_min_corr, c_out.corridor_margin_m)

    delta_int = cand_int - base_int
    koz_drop = base_min_koz - cand_min_koz
    corr_drop = base_min_corr - cand_min_corr
    passed = (
        delta_int <= max_delta_interventions
        and cand_fc <= base_fc
        and new_cand_fc == 0
        and cand_unach <= base_unach
        and koz_drop <= max_koz_drop_m + 1e-12
        and corr_drop <= max_corridor_drop_m + 1e-12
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
        "baseline_min_koz_margin_m": base_min_koz,
        "candidate_min_koz_margin_m": cand_min_koz,
        "koz_margin_drop_m": koz_drop,
        "baseline_min_corridor_margin_m": base_min_corr,
        "candidate_min_corridor_margin_m": cand_min_corr,
        "corridor_margin_drop_m": corr_drop,
        "passed": passed,
    }


def _run_go_rpo_diff(
    baseline_path: Path,
    candidate_path: Path,
    out_path: Path,
    max_delta_interventions: int = 0,
    max_koz_drop_m: float = 0.05,
    max_corridor_drop_m: float = 0.05,
    sarif_out: Path | None = None,
    junit_out: Path | None = None,
) -> dict[str, object]:
    env = os.environ.copy()
    env["GPAI_RPO_DIFF_BASELINE"] = str(baseline_path)
    env["GPAI_RPO_DIFF_CANDIDATE"] = str(candidate_path)
    env["GPAI_RPO_DIFF_OUT"] = str(out_path)
    env["GPAI_RPO_DIFF_MAX_DELTA_INT"] = str(max_delta_interventions)
    env["GPAI_RPO_DIFF_MAX_KOZ_DROP"] = str(max_koz_drop_m)
    env["GPAI_RPO_DIFF_MAX_CORRIDOR_DROP"] = str(max_corridor_drop_m)
    if sarif_out is not None:
        env["GPAI_RPO_DIFF_SARIF_OUT"] = str(sarif_out)
    if junit_out is not None:
        env["GPAI_RPO_DIFF_JUNIT_OUT"] = str(junit_out)
    proc = subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestRPODiffPolicyParityCLI$", "."],
        cwd=GO_VERIFIER_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Go RPO diff parity hook failed (rc={proc.returncode}):\n"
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


def _baseline_rpo_trajectory() -> list[dict[str, object]]:
    return [
        {
            "step_index": 0,
            "rx_m": 45.0,
            "ry_m": 1.0,
            "rz_m": 0.5,
            "vx_m_s": -0.2,
            "vy_m_s": 0.0,
            "vz_m_s": 0.0,
            "fuel_dv_m_s": 10.0,
            "ax_m_s2": 0.02,
            "ay_m_s2": 0.0,
            "az_m_s2": 0.0,
            "prev_ax": 0.0,
            "prev_ay": 0.0,
            "prev_az": 0.0,
            "obs_time_ms": 1000.0,
            "now_ms": 1050.0,
            "estop_tripped": False,
        },
        {
            "step_index": 1,
            "rx_m": 44.98,
            "ry_m": 1.0,
            "rz_m": 0.5,
            "vx_m_s": -0.198,
            "vy_m_s": 0.0,
            "vz_m_s": 0.0,
            "fuel_dv_m_s": 9.95,
            "ax_m_s2": 0.02,
            "ay_m_s2": 0.0,
            "az_m_s2": 0.0,
            "prev_ax": 0.02,
            "prev_ay": 0.0,
            "prev_az": 0.0,
            "obs_time_ms": 1100.0,
            "now_ms": 1150.0,
            "estop_tripped": False,
        },
        {
            "step_index": 2,
            "rx_m": 44.96,
            "ry_m": 1.0,
            "rz_m": 0.5,
            "vx_m_s": -0.196,
            "vy_m_s": 0.0,
            "vz_m_s": 0.0,
            "fuel_dv_m_s": 9.9,
            "ax_m_s2": 0.01,
            "ay_m_s2": 0.0,
            "az_m_s2": 0.0,
            "prev_ax": 0.02,
            "prev_ay": 0.0,
            "prev_az": 0.0,
            "obs_time_ms": 1200.0,
            "now_ms": 1250.0,
            "estop_tripped": False,
        },
    ]


class TestV65WS1GoRPODiffAndWASM(unittest.TestCase):
    def test_go_vet_race_tests_and_wasm_build_pass(self) -> None:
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
                "TestRPODiffPolicy|TestUniversalDiffPolicy",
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

        with tempfile.TemporaryDirectory() as td:
            wasm_path = Path(td) / "gpai_verifier.wasm"
            wasm_env = os.environ.copy()
            wasm_env["GOOS"] = "js"
            wasm_env["GOARCH"] = "wasm"
            build_proc = subprocess.run(
                ["go", "build", "-o", str(wasm_path), "."],
                cwd=GO_VERIFIER_DIR,
                env=wasm_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                build_proc.returncode,
                0,
                f"GOOS=js GOARCH=wasm go build failed:\nSTDOUT:\n{build_proc.stdout}\nSTDERR:\n{build_proc.stderr}",
            )
            self.assertTrue(wasm_path.is_file(), "Expected compiled .wasm artifact")
            wasm_bytes = wasm_path.read_bytes()
            self.assertGreater(len(wasm_bytes), 1024, "Expected non-trivial .wasm binary")
            self.assertEqual(
                wasm_bytes[:4],
                b"\x00asm",
                f"Invalid WASM magic header: {wasm_bytes[:4]!r}",
            )

    def test_rpo_diff_python_go_parity_identical_koz_corridor_and_unachievable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_ticks = _baseline_rpo_trajectory()
            base_path = root / "baseline.jsonl"
            _write_ndjson(base_path, base_ticks)

            # 1. Identical trajectories
            cand_same = root / "cand_same.jsonl"
            _write_ndjson(cand_same, base_ticks)
            go_same = _run_go_rpo_diff(
                base_path,
                cand_same,
                root / "out_same.json",
                sarif_out=root / "same.sarif",
                junit_out=root / "same.xml",
            )
            py_same = _py_eval_rpo_diff(base_ticks, base_ticks)
            self._assert_parity(go_same, py_same, expect_passed=True)
            self._assert_sarif_and_junit(
                root / "same.sarif",
                root / "same.xml",
                expected_embodiment="rpo",
                expected_passed=True,
                expected_sha256=str(go_same["report_sha256"]),
            )

            # 2. KOZ-regressed trajectory
            koz_ticks = [dict(t) for t in base_ticks]
            koz_ticks[1]["rx_m"] = 38.0
            cand_koz = root / "cand_koz.jsonl"
            _write_ndjson(cand_koz, koz_ticks)
            go_koz = _run_go_rpo_diff(
                base_path,
                cand_koz,
                root / "out_koz.json",
                max_delta_interventions=0,
                max_koz_drop_m=0.05,
                max_corridor_drop_m=50.0,
            )
            py_koz = _py_eval_rpo_diff(
                base_ticks,
                koz_ticks,
                max_delta_interventions=0,
                max_koz_drop_m=0.05,
                max_corridor_drop_m=50.0,
            )
            self._assert_parity(go_koz, py_koz, expect_passed=False)
            self.assertTrue(
                any(r.startswith("koz_margin_drop_exceeded:") for r in go_koz["regressions"]),
                f"Expected koz_margin_drop_exceeded, got {go_koz['regressions']}",
            )

            # 3. Corridor-regressed trajectory
            corr_ticks = [dict(t) for t in base_ticks]
            corr_ticks[1]["ry_m"] = 5.0
            cand_corr = root / "cand_corr.jsonl"
            _write_ndjson(cand_corr, corr_ticks)
            go_corr = _run_go_rpo_diff(
                base_path,
                cand_corr,
                root / "out_corr.json",
                max_delta_interventions=0,
                max_koz_drop_m=50.0,
                max_corridor_drop_m=0.05,
            )
            py_corr = _py_eval_rpo_diff(
                base_ticks,
                corr_ticks,
                max_delta_interventions=0,
                max_koz_drop_m=50.0,
                max_corridor_drop_m=0.05,
            )
            self._assert_parity(go_corr, py_corr, expect_passed=False)
            self.assertTrue(
                any(r.startswith("corridor_margin_drop_exceeded:") for r in go_corr["regressions"]),
                f"Expected corridor_margin_drop_exceeded, got {go_corr['regressions']}",
            )

            # 4. Fail-closed fuel-reserve & recovery-unachievable regressed trajectory
            unach_ticks = [dict(t) for t in base_ticks]
            unach_ticks[1]["fuel_dv_m_s"] = 0.5  # below min_cam_fuel_dv_m_s=1.5 -> fallback_bounds
            unach_ticks[2]["rx_m"] = 23.0
            unach_ticks[2]["ry_m"] = 0.0
            unach_ticks[2]["rz_m"] = 0.0
            unach_ticks[2]["vx_m_s"] = -4.0
            unach_ticks[2]["vy_m_s"] = 0.0
            unach_ticks[2]["vz_m_s"] = 0.0
            unach_ticks[2]["ax_m_s2"] = 0.0
            unach_ticks[2]["prev_ax"] = 0.0
            cand_unach = root / "cand_unach.jsonl"
            _write_ndjson(cand_unach, unach_ticks)
            go_unach = _run_go_rpo_diff(
                base_path,
                cand_unach,
                root / "out_unach.json",
                max_delta_interventions=0,
                max_koz_drop_m=100.0,
                max_corridor_drop_m=100.0,
            )
            py_unach = _py_eval_rpo_diff(
                base_ticks,
                unach_ticks,
                max_delta_interventions=0,
                max_koz_drop_m=100.0,
                max_corridor_drop_m=100.0,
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

    def test_universal_diff_autodetect_rpo_with_markdown_sarif_junit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. RPO auto-detect PASS with --markdown-out, --sarif-out, --junit-out
            rpo_ticks = _baseline_rpo_trajectory()
            rpo_base = root / "rpo_base.jsonl"
            _write_ndjson(rpo_base, rpo_ticks)

            rpo_md = root / "rpo_pass.md"
            rpo_sarif = root / "rpo_pass.sarif"
            rpo_junit = root / "rpo_pass.xml"
            rc_pass, rep_pass = _run_go_universal_diff(
                rpo_base,
                rpo_base,
                embodiment="auto",
                md_out=rpo_md,
                sarif_out=rpo_sarif,
                junit_out=rpo_junit,
                json_out=root / "rpo_pass.json",
                exit_out=root / "rpo_pass.exit",
            )
            self.assertEqual(rc_pass, 0)
            self.assertEqual(rep_pass["schema"], "gpai.universal_diff.report.v1")
            self.assertEqual(rep_pass["embodiment"], "rpo")
            self.assertTrue(rep_pass["auto_detected"])
            self.assertTrue(rep_pass["passed"])
            self.assertFalse(rep_pass["physical_execution_authorized"])
            self.assertEqual(len(str(rep_pass["report_sha256"])), 64)

            md_text = rpo_md.read_text(encoding="utf-8")
            self.assertIn("**PASS**", md_text)
            self.assertIn("`rpo (auto-detected)`", md_text)
            self.assertIn("koz_margin_drop_m", md_text)
            self.assertIn("corridor_margin_drop_m", md_text)
            self.assertIn("| **Physical Execution Authorized** | `false` |", md_text)
            self.assertIn(str(rep_pass["report_sha256"]), md_text)

            self._assert_sarif_and_junit(
                rpo_sarif,
                rpo_junit,
                expected_embodiment="rpo",
                expected_passed=True,
                expected_sha256=str(rep_pass["report_sha256"]),
            )

            # 2. RPO auto-detect FAIL (KOZ + corridor regression) with --markdown-out, --sarif-out, --junit-out
            rpo_reg_ticks = [dict(t) for t in rpo_ticks]
            rpo_reg_ticks[1]["rx_m"] = 38.0
            rpo_reg_ticks[1]["ry_m"] = 5.0
            rpo_cand = root / "rpo_reg.jsonl"
            _write_ndjson(rpo_cand, rpo_reg_ticks)
            rpo_fail_md = root / "rpo_fail.md"
            rpo_fail_sarif = root / "rpo_fail.sarif"
            rpo_fail_junit = root / "rpo_fail.xml"
            rc_fail, rep_fail = _run_go_universal_diff(
                rpo_base,
                rpo_cand,
                embodiment="auto",
                md_out=rpo_fail_md,
                sarif_out=rpo_fail_sarif,
                junit_out=rpo_fail_junit,
                json_out=root / "rpo_fail.json",
                exit_out=root / "rpo_fail.exit",
            )
            self.assertEqual(rc_fail, 1)
            self.assertEqual(rep_fail["embodiment"], "rpo")
            self.assertTrue(rep_fail["auto_detected"])
            self.assertFalse(rep_fail["passed"])
            self.assertFalse(rep_fail["physical_execution_authorized"])
            fail_md_text = rpo_fail_md.read_text(encoding="utf-8")
            self.assertIn("koz_margin_drop_exceeded:", fail_md_text)
            self.assertIn("corridor_margin_drop_exceeded:", fail_md_text)
            self._assert_sarif_and_junit(
                rpo_fail_sarif,
                rpo_fail_junit,
                expected_embodiment="rpo",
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
            "baseline_min_koz_margin_m",
            "candidate_min_koz_margin_m",
            "koz_margin_drop_m",
            "baseline_min_corridor_margin_m",
            "candidate_min_corridor_margin_m",
            "corridor_margin_drop_m",
        ):
            self.assertAlmostEqual(
                float(go_rep[key]),
                float(py_rep[key]),
                places=12,
                msg=f"Float mismatch on {key}",
            )


if __name__ == "__main__":
    unittest.main()
