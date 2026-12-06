"""v50.0.0 WS1 Tests: Native Go Swarm CBF Policy-Diff & SARIF v2.1.0 / JUnit XML Reporters."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

from gpai.robotics.swarm_cbf import (
    SwarmConfig,
    SwarmInput,
    eval_swarm_shield,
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


def _sample_nominal_swarm_ticks() -> list[dict[str, object]]:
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
        {
            "step_index": 2,
            "px": 0.10,
            "py": 0.02,
            "vx": 0.58,
            "vy": 0.10,
            "cmd_vx": 0.56,
            "cmd_vy": 0.08,
            "prev_vx": 0.58,
            "prev_vy": 0.10,
            "neighbor_px": [3.40, -2.40, 0.0, 0.0],
            "neighbor_py": [0.5, 1.96, 0.0, 0.0],
            "neighbor_vx": [-0.2, 0.3, 0.0, 0.0],
            "neighbor_vy": [0.0, -0.1, 0.0, 0.0],
            "neighbor_alive": [1, 1, 1, 1],
            "num_neighbors": 2,
            "obs_time_ms": 1100.0,
            "now_ms": 1110.0,
            "estop_tripped": False,
        },
    ]


def _to_swarm_input(rec: dict[str, object]) -> SwarmInput:
    npx = tuple(float(v) for v in rec["neighbor_px"])  # type: ignore[union-attr]
    npy = tuple(float(v) for v in rec["neighbor_py"])  # type: ignore[union-attr]
    nvx = tuple(float(v) for v in rec["neighbor_vx"])  # type: ignore[union-attr]
    nvy = tuple(float(v) for v in rec["neighbor_vy"])  # type: ignore[union-attr]
    nalive = tuple(int(v) for v in rec["neighbor_alive"])  # type: ignore[union-attr]
    return SwarmInput(
        px=float(rec["px"]),
        py=float(rec["py"]),
        vx=float(rec["vx"]),
        vy=float(rec["vy"]),
        cmd_vx=float(rec["cmd_vx"]),
        cmd_vy=float(rec["cmd_vy"]),
        prev_vx=float(rec["prev_vx"]),
        prev_vy=float(rec["prev_vy"]),
        neighbor_px=npx,  # type: ignore[arg-type]
        neighbor_py=npy,  # type: ignore[arg-type]
        neighbor_vx=nvx,  # type: ignore[arg-type]
        neighbor_vy=nvy,  # type: ignore[arg-type]
        neighbor_alive=nalive,  # type: ignore[arg-type]
        num_neighbors=int(rec["num_neighbors"]),
        obs_time_ms=float(rec["obs_time_ms"]),
        now_ms=float(rec["now_ms"]),
        estop_tripped=bool(rec["estop_tripped"]),
    )


def _py_eval_swarm_diff(
    baseline_ticks: list[dict[str, object]],
    candidate_ticks: list[dict[str, object]],
    max_delta_interventions: int = 0,
    max_min_sep_drop_m: float = 0.05,
    max_braking_margin_drop_m: float = 0.05,
) -> dict[str, object]:
    cfg = SwarmConfig()
    base_int = 0
    cand_int = 0
    base_fc = 0
    cand_fc = 0
    new_cand_fc = 0
    base_unach = 0
    cand_unach = 0
    base_min_sep = float("inf")
    cand_min_sep = float("inf")
    base_min_brake = float("inf")
    cand_min_brake = float("inf")

    for b_rec, c_rec in zip(baseline_ticks, candidate_ticks):
        b_out = eval_swarm_shield(cfg, _to_swarm_input(b_rec))
        c_out = eval_swarm_shield(cfg, _to_swarm_input(c_rec))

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

        base_min_sep = min(base_min_sep, b_out.min_clearance_m)
        cand_min_sep = min(cand_min_sep, c_out.min_clearance_m)
        base_min_brake = min(base_min_brake, b_out.min_braking_margin_m)
        cand_min_brake = min(cand_min_brake, c_out.min_braking_margin_m)

    delta_int = cand_int - base_int
    sep_drop = base_min_sep - cand_min_sep
    brake_drop = base_min_brake - cand_min_brake
    passed = (
        delta_int <= max_delta_interventions
        and cand_fc <= base_fc
        and new_cand_fc == 0
        and cand_unach <= base_unach
        and sep_drop <= max_min_sep_drop_m + 1e-12
        and brake_drop <= max_braking_margin_drop_m + 1e-12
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
        "baseline_min_sep_margin_m": base_min_sep,
        "candidate_min_sep_margin_m": cand_min_sep,
        "min_sep_margin_drop_m": sep_drop,
        "baseline_min_braking_margin_m": base_min_brake,
        "candidate_min_braking_margin_m": cand_min_brake,
        "braking_margin_drop_m": brake_drop,
        "passed": passed,
    }


def _run_go_swarm_diff(
    baseline_path: Path,
    candidate_path: Path,
    out_path: Path,
    max_delta_interventions: int = 0,
    max_min_sep_drop_m: float = 0.05,
    max_braking_margin_drop_m: float = 0.05,
    sarif_out: Path | None = None,
    junit_out: Path | None = None,
) -> dict[str, object]:
    env = os.environ.copy()
    env["GPAI_SWARM_DIFF_BASELINE"] = str(baseline_path)
    env["GPAI_SWARM_DIFF_CANDIDATE"] = str(candidate_path)
    env["GPAI_SWARM_DIFF_OUT"] = str(out_path)
    env["GPAI_SWARM_DIFF_MAX_DELTA_INT"] = str(max_delta_interventions)
    env["GPAI_SWARM_DIFF_MAX_SEP_DROP"] = str(max_min_sep_drop_m)
    env["GPAI_SWARM_DIFF_MAX_BRAKE_DROP"] = str(max_braking_margin_drop_m)
    if sarif_out is not None:
        env["GPAI_SWARM_DIFF_SARIF_OUT"] = str(sarif_out)
    if junit_out is not None:
        env["GPAI_SWARM_DIFF_JUNIT_OUT"] = str(junit_out)
    proc = subprocess.run(
        ["go", "test", "-count=1", "-run", "^TestSwarmDiffPolicyParityCLI$", "."],
        cwd=GO_VERIFIER_DIR,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Go Swarm diff parity hook failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(out_path.read_text(encoding="utf-8"))


class TestV50WS1GoSwarmDiffAndSARIF(unittest.TestCase):
    def test_go_vet_and_race_suite(self) -> None:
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
        test = subprocess.run(
            [
                "go",
                "test",
                "-count=1",
                "-race",
                "-run",
                "TestSwarmDiffPolicy|TestSARIF|TestJUnit",
                "./...",
            ],
            cwd=GO_VERIFIER_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            test.returncode,
            0,
            f"go test -race failed:\nSTDOUT:\n{test.stdout}\nSTDERR:\n{test.stderr}",
        )

    def test_parity_identical_trajectory_and_ci_reports(self) -> None:
        ticks = _sample_nominal_swarm_ticks()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            base_path = tmp_dir / "base.jsonl"
            cand_path = tmp_dir / "cand.jsonl"
            out_path = tmp_dir / "report.json"
            sarif_path = tmp_dir / "report.sarif"
            junit_path = tmp_dir / "report.xml"
            _write_ndjson(base_path, ticks)
            _write_ndjson(cand_path, ticks)

            py_rep = _py_eval_swarm_diff(ticks, ticks)
            go_rep = _run_go_swarm_diff(
                base_path,
                cand_path,
                out_path,
                sarif_out=sarif_path,
                junit_out=junit_path,
            )

            self.assertEqual(go_rep["passed"], py_rep["passed"])
            self.assertTrue(go_rep["passed"])
            self.assertFalse(go_rep["physical_execution_authorized"])
            self.assertEqual(len(str(go_rep["report_sha256"])), 64)
            self.assertEqual(go_rep["total_ticks"], py_rep["total_ticks"])
            self.assertEqual(go_rep["baseline_interventions"], py_rep["baseline_interventions"])
            self.assertEqual(go_rep["candidate_interventions"], py_rep["candidate_interventions"])
            self.assertEqual(go_rep["baseline_fail_closed"], py_rep["baseline_fail_closed"])
            self.assertEqual(go_rep["candidate_fail_closed"], py_rep["candidate_fail_closed"])
            self.assertAlmostEqual(
                float(go_rep["baseline_min_sep_margin_m"]),
                float(py_rep["baseline_min_sep_margin_m"]),
                places=12,
            )
            self.assertAlmostEqual(
                float(go_rep["candidate_min_braking_margin_m"]),
                float(py_rep["candidate_min_braking_margin_m"]),
                places=12,
            )

            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertFalse(sarif["properties"]["physical_execution_authorized"])
            self.assertEqual(sarif["properties"]["report_sha256"], go_rep["report_sha256"])
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "gpai-oif-verify")
            self.assertEqual(sarif["runs"][0]["results"], [])

            root = ET.fromstring(junit_path.read_text(encoding="utf-8"))
            self.assertEqual(root.tag, "testsuite")
            self.assertEqual(root.attrib["failures"], "0")
            self.assertEqual(root.attrib["tests"], "1")
            props = {p.attrib["name"]: p.attrib["value"] for p in root.findall("./properties/property")}
            self.assertEqual(props["physical_execution_authorized"], "false")
            self.assertEqual(props["report_sha256"], go_rep["report_sha256"])

    def test_parity_separation_regressed_trajectory_and_ci_reports(self) -> None:
        base_ticks = _sample_nominal_swarm_ticks()
        cand_ticks = _sample_nominal_swarm_ticks()
        cand_ticks[1]["neighbor_px"] = [2.1, -2.45, 0.0, 0.0]
        cand_ticks[1]["neighbor_py"] = [0.0, 1.98, 0.0, 0.0]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            base_path = tmp_dir / "base.jsonl"
            cand_path = tmp_dir / "cand.jsonl"
            out_path = tmp_dir / "report.json"
            sarif_path = tmp_dir / "regressed.sarif"
            junit_path = tmp_dir / "regressed.xml"
            _write_ndjson(base_path, base_ticks)
            _write_ndjson(cand_path, cand_ticks)

            py_rep = _py_eval_swarm_diff(base_ticks, cand_ticks)
            go_rep = _run_go_swarm_diff(
                base_path,
                cand_path,
                out_path,
                sarif_out=sarif_path,
                junit_out=junit_path,
            )

            self.assertEqual(go_rep["passed"], py_rep["passed"])
            self.assertFalse(go_rep["passed"])
            self.assertFalse(go_rep["physical_execution_authorized"])
            self.assertAlmostEqual(
                float(go_rep["min_sep_margin_drop_m"]),
                float(py_rep["min_sep_margin_drop_m"]),
                places=12,
            )
            self.assertAlmostEqual(
                float(go_rep["braking_margin_drop_m"]),
                float(py_rep["braking_margin_drop_m"]),
                places=12,
            )

            regressions = list(go_rep["regressions"])
            self.assertGreaterEqual(len(regressions), 2)

            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            results = sarif["runs"][0]["results"]
            self.assertEqual(len(results), len(regressions))
            for res in results:
                self.assertEqual(res["level"], "error")
                self.assertFalse(res["properties"]["physical_execution_authorized"])

            root = ET.fromstring(junit_path.read_text(encoding="utf-8"))
            self.assertEqual(int(root.attrib["failures"]), len(regressions))
            failures = root.findall("./testcase/failure")
            self.assertEqual(len(failures), len(regressions))

    def test_parity_fail_closed_and_recovery_unachievable(self) -> None:
        base_ticks = _sample_nominal_swarm_ticks()

        # Case A: Fail-closed speed-bounds violation.
        fc_ticks = _sample_nominal_swarm_ticks()
        fc_ticks[1]["cmd_vx"] = 2.5

        # Case B: Recovery-unachievable closing velocity.
        unach_ticks = _sample_nominal_swarm_ticks()
        unach_ticks[1]["px"] = 0.0
        unach_ticks[1]["py"] = 0.0
        unach_ticks[1]["vx"] = 1.6
        unach_ticks[1]["vy"] = 0.0
        unach_ticks[1]["cmd_vx"] = 1.6
        unach_ticks[1]["cmd_vy"] = 0.0
        unach_ticks[1]["prev_vx"] = 1.6
        unach_ticks[1]["prev_vy"] = 0.0
        unach_ticks[1]["neighbor_px"] = [1.15, -2.45, 0.0, 0.0]
        unach_ticks[1]["neighbor_py"] = [0.0, 1.98, 0.0, 0.0]
        unach_ticks[1]["neighbor_vx"] = [-1.0, 0.3, 0.0, 0.0]
        unach_ticks[1]["neighbor_vy"] = [0.0, -0.1, 0.0, 0.0]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            base_path = tmp_dir / "base.jsonl"
            _write_ndjson(base_path, base_ticks)

            for name, cand_ticks in [("fail_closed", fc_ticks), ("recovery_unachievable", unach_ticks)]:
                with self.subTest(case=name):
                    cand_path = tmp_dir / f"{name}.jsonl"
                    out_path = tmp_dir / f"{name}_report.json"
                    _write_ndjson(cand_path, cand_ticks)

                    py_rep = _py_eval_swarm_diff(
                        base_ticks,
                        cand_ticks,
                        max_delta_interventions=0,
                        max_min_sep_drop_m=10.0,
                        max_braking_margin_drop_m=10.0,
                    )
                    go_rep = _run_go_swarm_diff(
                        base_path,
                        cand_path,
                        out_path,
                        max_delta_interventions=0,
                        max_min_sep_drop_m=10.0,
                        max_braking_margin_drop_m=10.0,
                    )

                    self.assertEqual(go_rep["passed"], py_rep["passed"])
                    self.assertFalse(go_rep["passed"])
                    self.assertFalse(go_rep["physical_execution_authorized"])
                    self.assertEqual(go_rep["candidate_fail_closed"], py_rep["candidate_fail_closed"])
                    self.assertEqual(go_rep["candidate_unachievable"], py_rep["candidate_unachievable"])
                    self.assertEqual(go_rep["candidate_interventions"], py_rep["candidate_interventions"])
                    self.assertAlmostEqual(
                        float(go_rep["candidate_min_sep_margin_m"]),
                        float(py_rep["candidate_min_sep_margin_m"]),
                        places=12,
                    )
                    self.assertAlmostEqual(
                        float(go_rep["candidate_min_braking_margin_m"]),
                        float(py_rep["candidate_min_braking_margin_m"]),
                        places=12,
                    )


if __name__ == "__main__":
    unittest.main()
