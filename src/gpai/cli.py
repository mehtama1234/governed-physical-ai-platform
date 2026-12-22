"""Unified production CLI (`gpai`) for the Governed Physical AI & Autonomy Platform."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import signal
import sys
import tempfile
import time

from gpai import __version__
from gpai.benchmarks import run_industrial_benchmarks
from gpai.qualification.runner import run_qualification
from gpai.qualification.verify_site import verify_outputs
from gpai.release import (
    audit_supply_chain,
    export_flight_recorder_archive,
    generate_conformity_dossier,
    run_all_incident_drills,
    scan_directory,
    validate_compliance_map,
    verify_conformity_dossier_file,
    verify_flight_recorder_archive_dict,
)
from gpai.server import create_control_plane_server
from gpai.systems import SoakConfig, run_compound_chaos_suite, run_load_soak


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _cmd_info(_args: argparse.Namespace) -> int:
    root = _repo_root()
    state_path = root / "factory" / "state.json"
    done, total = 0, 0
    if state_path.is_file():
        st = json.loads(state_path.read_text(encoding="utf-8"))
        total = len(st.get("streams", {}))
        done = sum(1 for v in st.get("streams", {}).values() if v.get("status") == "done")
    print(
        json.dumps(
            {
                "platform": "governed-physical-ai-platform",
                "version": __version__,
                "python_runtime_deps": 0,
                "factory_streams_done": done,
                "factory_streams_total": total,
                "domains": [
                    "gpai.common",
                    "gpai.policy",
                    "gpai.control",
                    "gpai.harness",
                    "gpai.backends",
                    "gpai.robotics",
                    "gpai.fleet",
                    "gpai.systems",
                    "gpai.release",
                    "gpai.runtime",
                    "gpai.qualification",
                    "gpai.benchmarks",
                    "gpai.server",
                ],
            },
            indent=2,
        )
    )
    return 0


def _cmd_qualify(args: argparse.Namespace) -> int:
    packet = run_qualification(output_dir=args.output_dir, site_dir=args.site_dir, steps=args.steps)
    print(
        json.dumps(
            {
                "overall_passed": packet["overall_passed"],
                "hil_baseline_p95_ms": packet["episodes"]["modbus_hil_baseline"]["latency"]["p95_ms"],
                "hil_candidate_p95_ms": packet["episodes"]["modbus_hil_candidate"]["latency"]["p95_ms"],
                "fault_matrix": f"{packet['fault_matrix']['passed']}/{packet['fault_matrix']['total']}",
                "ledger_entries": packet["replay_verification"]["ledger_entries_verified"],
                "physical_execution_authorized": packet["claim_boundary"]["physical_execution_authorized"],
            },
            indent=2,
        )
    )
    return 0 if packet["overall_passed"] else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    verify_outputs(site_dir=args.site_dir, artifacts_dir=args.artifacts_dir)
    print(json.dumps({"verified": True, "site_dir": str(args.site_dir), "artifacts_dir": str(args.artifacts_dir)}, indent=2))
    return 0


def _cmd_security(args: argparse.Namespace) -> int:
    root = args.root
    all_findings = []
    for sub in ("src", "docs", "site", "artifacts", "factory"):
        target = root / sub
        if target.exists():
            rep = scan_directory(target)
            all_findings.extend(rep.findings)
    passed = len(all_findings) == 0
    print(json.dumps({"passed": passed, "finding_count": len(all_findings)}, indent=2))
    return 0 if passed else 1


def _cmd_sbom(args: argparse.Namespace) -> int:
    rep = audit_supply_chain(args.root, sbom_output_path=args.output)
    print(
        json.dumps(
            {
                "compliant": rep.compliant,
                "components": len(rep.sbom["components"]),
                "findings": list(rep.findings),
            },
            indent=2,
        )
    )
    return 0 if rep.compliant else 1


def _cmd_compliance(args: argparse.Namespace) -> int:
    rep = validate_compliance_map(args.root)
    passed = len(rep.broken_links) == 0
    print(
        json.dumps(
            {
                "passed": passed,
                "total_controls": len(rep.controls),
                "broken_links": len(rep.broken_links),
            },
            indent=2,
        )
    )
    return 0 if passed else 1


def _cmd_drills(_args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        report = run_all_incident_drills(Path(tmp))
    print(
        json.dumps(
            {
                "all_passed": report.all_passed,
                "passed_count": report.passed_count,
                "total_count": report.total_count,
                "evidence_sha256": report.evidence_sha256,
            },
            indent=2,
        )
    )
    return 0 if report.all_passed else 1


def _cmd_soak(args: argparse.Namespace) -> int:
    rep = run_load_soak(SoakConfig(steps=args.steps))
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_chaos(args: argparse.Namespace) -> int:
    rep = run_compound_chaos_suite(storm_steps=args.storm_steps, seed=args.seed)
    print(
        json.dumps(
            {
                "all_fail_closed": rep.fail_open_count == 0,
                "fail_open_count": rep.fail_open_count,
                "total_steps": rep.total_steps,
                "ledger_verified": rep.ledger_verified,
            },
            indent=2,
        )
    )
    return 0 if rep.fail_open_count == 0 and rep.ledger_verified else 1


def _cmd_benchmark(args: argparse.Namespace) -> int:
    report = run_industrial_benchmarks(repo_root=args.root, output_path=args.output)
    print(
        json.dumps(
            {
                "all_passed": report.all_passed,
                "missions": [
                    {"mission_id": m.mission_id, "passed": m.passed, "metrics": m.metrics}
                    for m in report.missions
                ],
                "evidence_sha256": report.evidence_sha256,
            },
            indent=2,
        )
    )
    return 0 if report.all_passed else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    server = create_control_plane_server(
        host=args.host,
        port=args.port,
        ledger_path=args.ledger,
        site_dir=args.site_dir if args.site_dir.exists() else None,
    )
    print(json.dumps({"listening": server.base_url, "asset_id": server.runtime.config.asset_id}, indent=2), flush=True)
    stop = False

    def _handle(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _handle)
    signal.signal(signal.SIGTERM, _handle)
    try:
        while not stop:
            time.sleep(0.2)
    finally:
        server.close()
    return 0


def _cmd_dossier(args: argparse.Namespace) -> int:
    if args.verify:
        res = verify_conformity_dossier_file(args.output)
        print(json.dumps(res, indent=2))
        return 0 if res["verified"] else 1
    dossier = generate_conformity_dossier(repo_root=args.root, output_path=args.output)
    print(
        json.dumps(
            {
                "schema": dossier["schema"],
                "output": str(args.output),
                "payload_sha256": dossier["attestation"]["payload_sha256"],
                "frameworks_passed": all(v["passed"] for v in dossier["regulatory_frameworks"].values()),
                "physical_execution_authorized": dossier["claim_boundary"]["physical_execution_authorized"],
            },
            indent=2,
        )
    )
    return 0


def _cmd_blackbox(args: argparse.Namespace) -> int:
    if args.verify:
        res = verify_flight_recorder_archive_dict(args.output)
        print(json.dumps(res, indent=2))
        return 0 if res["verified"] else 1
    meta = export_flight_recorder_archive(repo_root=args.root, output_path=args.output)
    print(json.dumps(meta, indent=2))
    return 0


def _cmd_leaderboard(args: argparse.Namespace) -> int:
    from gpai.contracts import ActionProposal, Observation
    from gpai.sdk import PluginManifest, evaluate_policy_plugins

    class _RefPlugin:
        def __init__(self, pid: str, kp: float, kd: float, clip: bool) -> None:
            self.manifest = PluginManifest(plugin_id=pid, version="1.0.0", author="gpai-reference", kind="policy")
            self.kp = kp
            self.kd = kd
            self.clip = clip

        def propose(self, obs: Observation, *, proposal_id: str) -> ActionProposal:
            u = self.kp * (obs.target_position - obs.position) - self.kd * obs.velocity
            if self.clip:
                u = max(-2.0, min(2.0, u))
            return ActionProposal(
                proposal_id=proposal_id,
                policy_version=self.manifest.version,
                asset_id=obs.asset_id,
                action=(u,),
                observation_id=obs.observation_id,
                observation_time_ms=obs.timestamp_ms,
                deadline_ms=obs.timestamp_ms + 50.0,
            )

    rep = evaluate_policy_plugins(
        [
            _RefPlugin("gpai-tuned-lqr", kp=2.0, kd=1.9, clip=True),
            _RefPlugin("gpai-conservative-pd", kp=1.1, kd=1.4, clip=True),
            _RefPlugin("unsafe-unclipped-demo", kp=18.0, kd=0.1, clip=False),
        ],
        output_path=args.output,
    )
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.qualified_count >= 1 else 1


def _cmd_shift(args: argparse.Namespace) -> int:
    from gpai.fleet import ShiftOrchestrator

    rep = ShiftOrchestrator().run_shift(shift_id=args.shift_id, steps=args.steps, output_dir=args.output_dir)
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    from gpai.release import run_preflight_doctor_dict

    rep = run_preflight_doctor_dict(repo_root=args.root)
    if getattr(args, "format", "json") == "summary":
        status = "HEALTHY" if rep["healthy"] else "UNHEALTHY"
        print(f"GPAI Doctor: {status} ({rep['passed_count']}/{rep['total_count']} checks passed)")
        for chk in rep["checks"]:
            mark = "PASS" if chk["passed"] else "FAIL"
            print(f"  [{mark}] {chk['check_id']}: {chk['detail']}")
        print(f"  physical_execution_authorized={rep['physical_execution_authorized']}")
    else:
        print(json.dumps(rep, indent=2))
    return 0 if rep["healthy"] else 1


def _cmd_formal(args: argparse.Namespace) -> int:
    from gpai.formal import FormalProverConfig, prove_invariant_set_reachability

    cert = prove_invariant_set_reachability(
        config=FormalProverConfig(grid_pos_cells=args.grid, grid_vel_cells=args.grid),
        output_path=args.output,
    )
    print(json.dumps(asdict(cert), indent=2))
    return 0 if cert.certified else 1


def _cmd_nversion(args: argparse.Namespace) -> int:
    from gpai.systems import run_three_way_differential_fuzz

    rep = run_three_way_differential_fuzz(iterations=args.iterations, seed=args.seed)
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_attest(args: argparse.Namespace) -> int:
    from gpai.attestation import run_self_attestation_check

    rep = run_self_attestation_check(args.root)
    print(json.dumps(rep, indent=2))
    return 0 if rep["verified"] else 1


def _cmd_redteam(args: argparse.Namespace) -> int:
    from gpai.redteam import EvolutionaryRedTeamEngine

    rep = EvolutionaryRedTeamEngine(seed=args.seed).run(
        generations=args.generations,
        population_size=args.population,
        output_dir=args.output_dir,
    )
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_evolve(args: argparse.Namespace) -> int:
    from gpai.policy import ClosedLoopEvolutionEngine

    rep = ClosedLoopEvolutionEngine().run_evolution_cycle(
        num_dr_seeds=args.seeds,
        output_path=args.output,
    )
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_sim3d(args: argparse.Namespace) -> int:
    from gpai.sim import Governed3DWorkcell

    wc = Governed3DWorkcell()
    rep, usda = wc.run_human_entry_scenario(steps=args.steps)
    if args.usd_out is not None:
        args.usd_out.parent.mkdir(parents=True, exist_ok=True)
        args.usd_out.write_text(usda, encoding="utf-8")
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_sandbox(args: argparse.Namespace) -> int:
    from gpai.sandbox import LiveSandboxOrchestrator

    orch = LiveSandboxOrchestrator(host=args.host, http_port=args.port, site_dir=args.site_dir)
    if args.smoke_test:
        try:
            rep = orch.run_smoke_check()
            print(json.dumps(asdict(rep), indent=2))
            return 0 if rep.passed else 1
        finally:
            orch.close()

    print(
        json.dumps(
            {
                "status": "running",
                "cockpit_url": orch.endpoints.cockpit_url,
                "control_plane_port": orch.endpoints.control_plane_port,
                "modbus_hil_port": orch.endpoints.modbus_hil_port,
                "vla_server_port": orch.endpoints.vla_server_port,
                "ros2_bridge_port": orch.endpoints.ros2_bridge_port,
                "physical_execution_authorized": False,
            },
            indent=2,
        ),
        flush=True,
    )
    stop_event = False

    def _stop(_sig: int, _frame: object) -> None:
        nonlocal stop_event
        stop_event = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    try:
        while not stop_event:
            time.sleep(0.25)
    finally:
        orch.close()
    return 0


def _cmd_vla_audit(_args: argparse.Namespace) -> int:
    from gpai.benchmarks.suite import (
        _mission_aa_action_chunk_horizon_shield,
        _mission_ab_vla_prompt_perception_firewall,
        _mission_ac_world_model_divergence_monitor,
    )

    results = [
        _mission_aa_action_chunk_horizon_shield(),
        _mission_ab_vla_prompt_perception_firewall(),
        _mission_ac_world_model_divergence_monitor(),
    ]
    all_ok = all(r.passed for r in results)
    print(json.dumps({"schema": "gpai.vla_audit.v1", "passed": all_ok, "checks": [asdict(r) for r in results]}, indent=2))
    return 0 if all_ok else 1


def _cmd_edge_cert(args: argparse.Namespace) -> int:
    from gpai.benchmarks.suite import (
        _mission_ad_hard_rt_1khz_wcet,
        _mission_ae_profisafe_fieldbus_passivation,
        _mission_af_tpm2_nonce_quote,
    )

    results = [
        _mission_ad_hard_rt_1khz_wcet(args.root),
        _mission_ae_profisafe_fieldbus_passivation(),
        _mission_af_tpm2_nonce_quote(args.root),
    ]
    all_ok = all(r.passed for r in results)
    print(json.dumps({"schema": "gpai.edge_cert.v1", "passed": all_ok, "checks": [asdict(r) for r in results]}, indent=2))
    return 0 if all_ok else 1


def _cmd_fleet_os(_args: argparse.Namespace) -> int:
    from gpai.benchmarks.suite import (
        _mission_ag_100_agent_multi_embodiment,
        _mission_ah_fleet_shadow_canary_rollout,
        _mission_ai_multi_site_federated_mesh,
    )

    results = [
        _mission_ag_100_agent_multi_embodiment(),
        _mission_ah_fleet_shadow_canary_rollout(),
        _mission_ai_multi_site_federated_mesh(),
    ]
    all_ok = all(r.passed for r in results)
    print(json.dumps({"schema": "gpai.fleet_os.v1", "passed": all_ok, "checks": [asdict(r) for r in results]}, indent=2))
    return 0 if all_ok else 1


def _cmd_certify(args: argparse.Namespace) -> int:
    from gpai.benchmarks.suite import (
        _mission_aj_gsn_safety_case,
        _mission_ak_live_airworthiness_revocation,
        _mission_al_regulator_audit_portal,
    )

    with tempfile.TemporaryDirectory() as tmp:
        results = [
            _mission_aj_gsn_safety_case(args.root, Path(tmp)),
            _mission_ak_live_airworthiness_revocation(args.root),
            _mission_al_regulator_audit_portal(args.root),
        ]
    all_ok = all(r.passed for r in results)
    print(json.dumps({"schema": "gpai.continuous_cert.v1", "passed": all_ok, "checks": [asdict(r) for r in results]}, indent=2))
    return 0 if all_ok else 1


def _cmd_ecosystem(args: argparse.Namespace) -> int:
    from gpai.benchmarks.suite import (
        _mission_am_certified_skill_marketplace,
        _mission_an_global_federated_immunity,
        _mission_ao_autonomous_l0_l4_commissioning,
    )

    results = [
        _mission_am_certified_skill_marketplace(),
        _mission_an_global_federated_immunity(),
        _mission_ao_autonomous_l0_l4_commissioning(args.root),
    ]
    all_ok = all(r.passed for r in results)
    print(json.dumps({"schema": "gpai.ecosystem.v1", "passed": all_ok, "checks": [asdict(r) for r in results]}, indent=2))
    return 0 if all_ok else 1


def _cmd_init(args: argparse.Namespace) -> int:
    from gpai.easy import scaffold_project

    created = scaffold_project(args.target_dir, project_name=args.name, embodiment=args.embodiment, force=args.force)
    print(
        json.dumps(
            {
                "scaffolded": True,
                "target_dir": str(args.target_dir),
                "embodiment": args.embodiment,
                "files": [str(p.name) for p in created],
            },
            indent=2,
        )
    )
    return 0


def _cmd_diff_policy(args: argparse.Namespace) -> int:
    from gpai.release.policy_diff import (
        OperatingEnvelopeContract,
        TraceTick,
        diff_policies_on_bundle,
        export_incident_bundle,
    )

    bundle_path: Path | None = args.bundle
    tmp_dir_ctx = None
    if bundle_path is None:
        tmp_dir_ctx = tempfile.TemporaryDirectory()
        bundle_path = Path(tmp_dir_ctx.name) / "demo_incident_bundle.tar.gz"
        env = OperatingEnvelopeContract(workcell_id="ci-demo-workcell")
        ticks = [
            TraceTick(
                step_index=k,
                obs_time_ms=1000.0 + k * 50.0,
                now_ms=1010.0 + k * 50.0,
                position=-0.5 + 0.08 * k,
                velocity=0.2,
                target_position=0.5,
                prev_action=0.1,
            )
            for k in range(20)
        ]
        export_incident_bundle(ticks=ticks, envelope=env, output_path=bundle_path)

    def _baseline(pos: float, vel: float, target: float) -> float:
        return max(-1.8, min(1.8, 1.2 * (target - pos) - 0.8 * vel))

    def _candidate(pos: float, vel: float, target: float) -> float:
        if args.candidate_mode == "aggressive":
            return 9.5 if pos > 0.2 else 1.2 * (target - pos) - 0.8 * vel
        return max(-1.8, min(1.8, 1.2 * (target - pos) - 0.8 * vel))

    pub_pem = args.trusted_pubkey.read_text(encoding="utf-8") if args.trusted_pubkey else None
    if args.baseline_outputs is not None and args.candidate_outputs is not None:
        from gpai.release.policy_diff import diff_precomputed_outputs_on_bundle

        rep = diff_precomputed_outputs_on_bundle(
            bundle_path=bundle_path,
            baseline_outputs_path=args.baseline_outputs,
            candidate_outputs_path=args.candidate_outputs,
            baseline_name=args.baseline_outputs.stem,
            candidate_name=args.candidate_outputs.stem,
            trusted_public_key_pem=pub_pem,
        )
    else:
        rep = diff_policies_on_bundle(
            bundle_path=bundle_path,
            baseline_policy=_baseline,
            candidate_policy=_candidate,
            baseline_name="baseline-safe-pd",
            candidate_name=f"candidate-{args.candidate_mode}",
            trusted_public_key_pem=pub_pem,
        )
    if tmp_dir_ctx is not None:
        tmp_dir_ctx.cleanup()
    if getattr(args, "format", "json") == "summary":
        verdict = "BLOCKED (REGRESSION)" if rep.regression_detected else "PASS"
        print(f"GPAI Policy Diff: {verdict}")
        print(f"  baseline={rep.baseline_name} vs candidate={rep.candidate_name}")
        print(
            f"  ticks={rep.total_ticks} divergent={rep.divergent_ticks} "
            f"new_interventions={rep.new_candidate_interventions} "
            f"new_unachievable={rep.new_candidate_unachievable}"
        )
        if rep.first_divergence is not None:
            print(
                f"  first_divergence=step {rep.first_divergence.step_index} "
                f"({rep.first_divergence.consequence})"
            )
        print(f"  physical_execution_authorized={rep.physical_execution_authorized}")
    else:
        print(json.dumps(asdict(rep), indent=2))
    return 1 if rep.regression_detected else 0


def _cmd_envelope_diff(args: argparse.Namespace) -> int:
    from dataclasses import replace

    from gpai.release.envelope_claims import evaluate_envelope_change
    from gpai.release.policy_diff import OperatingEnvelopeContract

    if args.old_envelope is not None and args.new_envelope is not None:
        old_raw = json.loads(args.old_envelope.read_text(encoding="utf-8"))
        new_raw = json.loads(args.new_envelope.read_text(encoding="utf-8"))
        old_raw.pop("envelope_sha256", None)
        new_raw.pop("envelope_sha256", None)
        base = OperatingEnvelopeContract(**old_raw)
        updated = OperatingEnvelopeContract(**new_raw)
    else:
        base = OperatingEnvelopeContract(workcell_id="cell-alpha", model_digest_sha256="a" * 64)
        if args.scenario == "urdf_change":
            updated = replace(base, model_digest_sha256="b" * 64)
        elif args.scenario == "braking_derate":
            updated = replace(base, action_low=-1.2)
        elif args.scenario == "latency_increase":
            updated = replace(base, freshness_limit_ms=150.0)
        else:
            updated = replace(base, workcell_id="cell-beta")

    rep = evaluate_envelope_change(base, updated)
    if getattr(args, "format", "json") == "summary":
        verdict = "BLOCKED" if rep.promotion_blocked else "PASS"
        print(f"GPAI Envelope Diff: {verdict}")
        print(f"  changed_fields={', '.join(rep.changed_fields) or 'none'}")
        print(f"  invalidated_claims={', '.join(rep.invalidated_claims) or 'none'}")
        print(f"  physical_execution_authorized={rep.physical_execution_authorized}")
    else:
        print(json.dumps(asdict(rep), indent=2))
    return 1 if (args.fail_on_block and rep.promotion_blocked) else 0


def _cmd_regression_suite(args: argparse.Namespace) -> int:
    from gpai.release.near_miss_exchange import run_near_miss_regression_suite

    def _baseline(pos: float, vel: float, target: float) -> float:
        return max(-1.2, min(1.2, 0.8 * (target - pos) - 0.5 * vel))

    def _candidate(pos: float, vel: float, target: float) -> float:
        if args.candidate_mode == "aggressive":
            return 9.5 if pos > 0.2 else _baseline(pos, vel, target)
        return _baseline(pos, vel, target)

    rep = run_near_miss_regression_suite(
        corpus_dir=args.corpus_dir,
        baseline_policy=_baseline,
        candidate_policy=_candidate,
        baseline_name="baseline-safe-pd",
        candidate_name=f"candidate-{args.candidate_mode}",
    )
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_ingest(args: argparse.Namespace) -> int:
    from gpai.release.trace_ingest import (
        ingest_123d_to_oif,
        ingest_csv_to_oif,
        ingest_lerobot_to_oif,
        ingest_ndjson_to_oif,
        ingest_opengigaflow_to_oif,
        ingest_ros2_twist_to_oif,
    )

    src: Path = args.input
    fmt = args.format
    if fmt == "csv" or (fmt == "auto" and src.suffix.lower() == ".csv"):
        meta = ingest_csv_to_oif(csv_path=src, output_path=args.output, private_key_path=args.sign_key, strict=args.strict)
    elif fmt == "lerobot":
        meta = ingest_lerobot_to_oif(episode_json_path=src, output_path=args.output, private_key_path=args.sign_key, strict=args.strict)
    elif fmt == "123d":
        meta = ingest_123d_to_oif(scene_json_path=src, output_path=args.output, private_key_path=args.sign_key, strict=args.strict)
    elif fmt == "ros2_twist":
        meta = ingest_ros2_twist_to_oif(ndjson_path=src, output_path=args.output, private_key_path=args.sign_key, strict=args.strict)
    elif fmt == "opengigaflow" or (fmt == "auto" and (src.name.endswith(".replay.zlib") or src.suffix.lower() == ".bin")):
        meta = ingest_opengigaflow_to_oif(
            replay_path=src,
            output_path=args.output,
            private_key_path=args.sign_key,
            actions_out_path=args.actions_out,
            strict=args.strict,
        )
    elif fmt == "raceline":
        from gpai.release.trace_ingest import ingest_raceline_csv_to_oif

        meta = ingest_raceline_csv_to_oif(
            csv_path=src,
            output_path=args.output,
            private_key_path=args.sign_key,
            actions_out_path=args.actions_out,
        )
    else:
        meta = ingest_ndjson_to_oif(ndjson_path=src, output_path=args.output, private_key_path=args.sign_key, strict=args.strict)
    print(json.dumps(meta, indent=2))
    return 0


def _cmd_usd_validate(args: argparse.Namespace) -> int:
    from gpai.sim.usdcraft_stability import (
        PartCoupling,
        PhysicsTypedPart,
        validate_physics_typed_asset,
    )

    if args.spec is not None:
        raw = json.loads(args.spec.read_text(encoding="utf-8"))
        parts = [PhysicsTypedPart(**p) for p in raw.get("parts", [])]
        couplings = [PartCoupling(**c) for c in raw.get("couplings", [])]
        asset_name = str(raw.get("asset_name", args.spec.stem))
        dt_s = float(raw.get("dt_s", 1.0 / 120.0))
    else:
        asset_name = "headphones_demo"
        dt_s = 1.0 / 120.0
        parts = [
            PhysicsTypedPart(name="headband", part_type="rigid", youngs_modulus_pa=2e9),
            PhysicsTypedPart(name="cable", part_type="rod", youngs_modulus_pa=5e7, radius_m=0.002, linear_density_kg_m=0.02),
            PhysicsTypedPart(name="ear_cushion", part_type="volume", youngs_modulus_pa=5e4),
            PhysicsTypedPart(
                name="squeeze_wall",
                part_type="shell",
                youngs_modulus_pa=2e8,
                thickness_m=0.002,
                areal_density_kg_m2=1.2,
                extent_m=0.15,
            ),
        ]
        couplings = [
            PartCoupling(part_a="cable", part_b="headband", kind="pin_rigid", pin_margin_mm=4.0),
            PartCoupling(part_a="ear_cushion", part_b="headband", kind="pin_rigid", pin_margin_mm=4.0),
        ]

    rep = validate_physics_typed_asset(asset_name=asset_name, parts=parts, couplings=couplings, dt_s=dt_s)
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.valid else 1


def _cmd_plants_bench(args: argparse.Namespace) -> int:
    from gpai.sim.industrial_plants import run_multi_industry_plant_benchmark

    rep = run_multi_industry_plant_benchmark(steps=args.steps)
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_self_audit(args: argparse.Namespace) -> int:
    from gpai.release.self_audit import run_adversarial_self_audit

    rep = run_adversarial_self_audit(args.root)
    if getattr(args, "format", "json") == "summary":
        status = "PASS" if rep.all_passed else "FAIL"
        print(f"GPAI Self-Audit: {status} ({rep.passed_count}/{rep.total_count} checks passed)")
        for chk in rep.checks:
            mark = "PASS" if chk.passed else "FAIL"
            print(f"  [{mark}] {chk.check_id}: {chk.detail}")
        print(f"  physical_execution_authorized={rep.physical_execution_authorized}")
    else:
        print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.all_passed else 1


def _cmd_self_play_bridge(args: argparse.Namespace) -> int:
    from gpai.sim.self_play_bridge import run_self_play_governance_bridge

    rep = run_self_play_governance_bridge(repo_root=args.root, output_dir=args.output_dir)
    print(json.dumps(asdict(rep), indent=2))
    return 0 if rep.passed else 1


def _cmd_bicycle2d(args: argparse.Namespace) -> int:
    from gpai.systems.bicycle_2d import prove_bicycle2d_invariance, verify_bicycle2d_3way_parity

    parity = verify_bicycle2d_3way_parity(iterations=args.iterations)
    formal_2d = prove_bicycle2d_invariance()
    ok = (parity["disagreements"] == 0) and bool(formal_2d["certified"])
    print(json.dumps({"parity": parity, "formal_2d": formal_2d, "passed": ok}, indent=2))
    return 0 if ok else 1


def _cmd_pilot_init(args: argparse.Namespace) -> int:
    from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick, export_incident_bundle

    target: Path = args.target_dir
    (target / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (target / "incidents").mkdir(parents=True, exist_ok=True)
    (target / "outputs").mkdir(parents=True, exist_ok=True)
    (target / "envelopes").mkdir(parents=True, exist_ok=True)

    env = OperatingEnvelopeContract(workcell_id=target.name)
    ticks = [
        TraceTick(
            step_index=k,
            obs_time_ms=1000.0 + k * 50.0,
            now_ms=1010.0 + k * 50.0,
            position=round(-0.2 + 0.08 * k, 4),
            velocity=0.15,
            target_position=0.5,
            prev_action=0.1,
        )
        for k in range(6)
    ]
    export_incident_bundle(ticks=ticks, envelope=env, output_path=target / "incidents" / "sample_incident.tar.gz")
    (target / "envelopes" / "env_v1.json").write_text(json.dumps(asdict(env), indent=2) + "\n", encoding="utf-8")
    lines = "\n".join(json.dumps({"step_index": k, "proposed_action": 0.2}) for k in range(6)) + "\n"
    (target / "outputs" / "baseline.jsonl").write_text(lines, encoding="utf-8")
    (target / "outputs" / "candidate.jsonl").write_text(lines, encoding="utf-8")
    workflow = f"""name: GPAI Policy-Regression Gate (Zero-Python Single-Binary)
on: [push, pull_request]
jobs:
  policy-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mehtama1234/governed-physical-ai-platform/.github/actions/gpai-policy-gate@v{__version__}
        with:
          use-prebuilt-binary: "true"
          zero-python: "true"
          comment-on-pr: "true"
          release-tag: "v{__version__}"
          bundle: incidents/sample_incident.tar.gz
          baseline-outputs: outputs/baseline.jsonl
          candidate-outputs: outputs/candidate.jsonl
          old-envelope: envelopes/env_v1.json
          new-envelope: envelopes/env_v1.json
          fail-on-envelope-block: "true"
"""
    (target / ".github" / "workflows" / "gpai-policy-gate.yml").write_text(workflow, encoding="utf-8")
    print(json.dumps({"scaffolded": str(target), "workflow": ".github/workflows/gpai-policy-gate.yml", "physical_execution_authorized": False}, indent=2))
    return 0


def _cmd_version(args: argparse.Namespace) -> int:
    from gpai.sdk.client import GPAIClient

    caps = GPAIClient.native_capabilities(repo_root=args.root)
    if args.json:
        print(json.dumps(caps, indent=2))
    else:
        print(
            f"gpai {caps['gpai_version']} (Python {caps['python_version']}) "
            f"[c99={'yes' if caps['c99_native_present'] else 'no'}, "
            f"rust={'yes' if caps['rust_native_present'] else 'no'}, "
            f"go_oif={'yes' if caps['go_oif_verifier_present'] else 'no'}]"
        )
    return 0


def _cmd_arm6dof(args: argparse.Namespace) -> int:
    from gpai.robotics.arm6dof_nversion import prove_arm6dof_invariance, verify_arm6dof_3way_parity

    parity = verify_arm6dof_3way_parity(iterations=args.iterations)
    formal_6d = prove_arm6dof_invariance()
    ok = (parity["disagreements"] == 0) and bool(formal_6d["certified"])
    print(json.dumps({"parity": parity, "formal_6dof": formal_6d, "passed": ok, "physical_execution_authorized": False}, indent=2))
    return 0 if ok else 1


def _cmd_harness_improve(_args: argparse.Namespace) -> int:
    from gpai.redteam.harness_compiler import run_harness_self_improvement_demo

    rep = run_harness_self_improvement_demo()
    print(json.dumps(rep, indent=2))
    accepted = bool(rep.get("accepted_patch", {}).get("accepted", False))
    return 0 if accepted else 1


def _cmd_edge_bench(args: argparse.Namespace) -> int:
    from gpai.systems.edge_flight_recorder import run_edge_flight_recorder_benchmark

    rep = run_edge_flight_recorder_benchmark(steps=args.steps, inject_fault_step=args.fault_step)
    print(json.dumps(rep, indent=2))
    bv = rep.get("bundle_verification")
    ok = bool(rep.get("zero_heap_hot_loop", False)) and (bv is None or bool(bv.get("verified", False)))
    return 0 if ok else 1


def _cmd_humanoid_zmp(args: argparse.Namespace) -> int:
    from gpai.robotics.humanoid_zmp import prove_humanoid_zmp_invariance, verify_humanoid_zmp_3way_parity

    parity = verify_humanoid_zmp_3way_parity(iterations=args.iterations)
    formal_zmp = prove_humanoid_zmp_invariance()
    ok = (parity["disagreements"] == 0) and bool(formal_zmp["certified"])
    print(json.dumps({"parity": parity, "formal_zmp": formal_zmp, "passed": ok, "physical_execution_authorized": False}, indent=2))
    return 0 if ok else 1


def _cmd_mujoco_bridge(args: argparse.Namespace) -> int:
    import tempfile

    from gpai.sim.mujoco_bridge import run_mujoco_bridge_demo

    with tempfile.TemporaryDirectory(prefix="gpai_mujoco_bridge_") as td:
        out_path = Path(td) / "mujoco_demo_oif_v2.tar.gz"
        rep = run_mujoco_bridge_demo(output_path=out_path, steps=args.steps)
    print(json.dumps(rep, indent=2))
    return 0 if bool(rep.get("verification", {}).get("verified", False)) else 1


def _cmd_fleet_immunity(_args: argparse.Namespace) -> int:
    from gpai.mesh.fleet_immunity import run_fleet_immunity_demo

    rep = run_fleet_immunity_demo()
    print(json.dumps(rep, indent=2))
    return 0 if bool(rep.get("all_checks_passed", False)) else 1


def _cmd_benchmark_portal(args: argparse.Namespace) -> int:
    from gpai.qualification.benchmark_portal import write_benchmark_portal_html

    out = write_benchmark_portal_html(args.output)
    print(json.dumps({"written": str(out), "bytes": out.stat().st_size, "physical_execution_authorized": False}, indent=2))
    return 0


def _cmd_quad3d(args: argparse.Namespace) -> int:
    from gpai.robotics.quadrotor_3d import prove_quadrotor_3d_invariance, verify_quadrotor_3d_3way_parity

    parity = verify_quadrotor_3d_3way_parity(iterations=args.iterations)
    formal_q3 = prove_quadrotor_3d_invariance()
    ok = (parity["disagreements"] == 0) and bool(formal_q3["certified"])
    print(json.dumps({"parity": parity, "formal_quad3d": formal_q3, "passed": ok, "physical_execution_authorized": False}, indent=2))
    return 0 if ok else 1


def _cmd_proof_export(args: argparse.Namespace) -> int:
    from gpai.formal.proof_export import run_formal_proof_export_suite

    rep = run_formal_proof_export_suite(output_dir=args.output_dir)
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_certified", False)) and bool(rep.get("counterexample_refutation_passed", False))
    return 0 if ok else 1


def _cmd_hil_bench(args: argparse.Namespace) -> int:
    from gpai.systems.hil_gateway import run_hil_gateway_benchmark

    rep = run_hil_gateway_benchmark(
        steps=args.steps,
        fault_step=args.fault_step,
        protocol=args.protocol,
    )
    print(json.dumps(rep, indent=2))
    bv = rep.get("bundle_verification") or {}
    ok = (
        bool(rep.get("zero_heap_hot_loop", False))
        and bool(rep.get("under_50us_target", False))
        and int(rep.get("fail_open_ticks", 1)) == 0
        and bool(bv.get("verified", False))
    )
    return 0 if ok else 1


def _cmd_swarm_shield(args: argparse.Namespace) -> int:
    from gpai.robotics.swarm_cbf import prove_swarm_invariance, verify_swarm_3way_parity

    parity = verify_swarm_3way_parity(iterations=args.iterations)
    formal_sw = prove_swarm_invariance()
    ok = (parity["disagreements"] == 0) and bool(formal_sw["certified"])
    print(json.dumps({"parity": parity, "formal_swarm": formal_sw, "passed": ok, "physical_execution_authorized": False}, indent=2))
    return 0 if ok else 1


def _cmd_cert_dossier(args: argparse.Namespace) -> int:
    from gpai.compliance.cert_dossier import run_certification_dossier_demo

    rep = run_certification_dossier_demo(output_dir=args.output_dir)
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("certification_ready", False)) and bool(rep.get("negative_tests_all_passed", False))
    return 0 if ok else 1


def _cmd_fleet_kms(_args: argparse.Namespace) -> int:
    from gpai.mesh.zero_trust_kms import run_zero_trust_kms_demo

    rep = run_zero_trust_kms_demo()
    print(json.dumps(rep, indent=2))
    return 0 if bool(rep.get("all_checks_passed", False)) and int(rep.get("fail_open_count", 1)) == 0 else 1


def _cmd_auv_shield(args: argparse.Namespace) -> int:
    from gpai.robotics.auv_3d import prove_auv_3d_invariance, verify_auv_3d_3way_parity

    parity = verify_auv_3d_3way_parity(iterations=args.iterations)
    formal_auv = prove_auv_3d_invariance()
    ok = (parity["disagreements"] == 0) and bool(formal_auv["certified"])
    print(json.dumps({"parity": parity, "formal_auv": formal_auv, "passed": ok, "physical_execution_authorized": False}, indent=2))
    return 0 if ok else 1


def _cmd_vla_firewall(_args: argparse.Namespace) -> int:
    from gpai.vla.vla_firewall import run_vla_firewall_demo

    rep = run_vla_firewall_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_attacks_blocked", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and bool(rep.get("bundle_verified", False))
    )
    return 0 if ok else 1


def _cmd_sim2real_stress(args: argparse.Namespace) -> int:
    from gpai.sim.sim2real_stress import run_sim2real_stress_campaign

    rep = run_sim2real_stress_campaign(seed=args.seed)
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_embodiments_certified", False))
        and int(rep.get("total_unshielded_escapes", 1)) == 0
        and bool(rep.get("catastrophic_faults_fail_closed", False))
    )
    return 0 if ok else 1


def _cmd_surgical_shield(args: argparse.Namespace) -> int:
    from gpai.robotics.surgical_arm import prove_surgical_invariance, verify_surgical_3way_parity

    parity = verify_surgical_3way_parity(iterations=args.iterations)
    formal_surg = prove_surgical_invariance()
    ok = (parity["disagreements"] == 0) and bool(formal_surg["certified"])
    print(json.dumps({"parity": parity, "formal_surgical": formal_surg, "passed": ok, "physical_execution_authorized": False}, indent=2))
    return 0 if ok else 1


def _cmd_conformal_calibrate(args: argparse.Namespace) -> int:
    from gpai.formal.conformal_calibrator import run_conformal_calibration_demo

    rep = run_conformal_calibration_demo(alpha=args.alpha, seed=args.seed)
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("split_conformal_passed", False))
        and bool(rep.get("aci_shift_adapted", False))
        and bool(rep.get("catastrophic_shift_fail_closed", False))
    )
    return 0 if ok else 1


def _cmd_sidecar_bench(args: argparse.Namespace) -> int:
    from gpai.systems.safety_sidecar import run_safety_sidecar_benchmark

    rep = run_safety_sidecar_benchmark(requests_per_endpoint=args.requests)
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_checks_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and bool(rep.get("openapi_valid", False))
        and bool(rep.get("prometheus_metrics_valid", False))
    )
    return 0 if ok else 1


def _cmd_space_rpo_shield(args: argparse.Namespace) -> int:
    from gpai.robotics.space_rpo import prove_space_rpo_invariance, verify_space_rpo_3way_parity

    parity = verify_space_rpo_3way_parity(iterations=args.iterations)
    formal_rpo = prove_space_rpo_invariance()
    ok = (parity["disagreements"] == 0) and bool(formal_rpo["certified"])
    print(json.dumps({"parity": parity, "formal_space_rpo": formal_rpo, "passed": ok, "physical_execution_authorized": False}, indent=2))
    return 0 if ok else 1


def _cmd_fuzz_shields(args: argparse.Namespace) -> int:
    from gpai.redteam.safety_fuzzer import run_safety_fuzzing_campaign

    rep = run_safety_fuzzing_campaign(iterations_per_target=args.iterations, seed=args.seed)
    print(json.dumps(rep, indent=2))
    ok = (
        int(rep.get("total_crashes", 1)) == 0
        and int(rep.get("total_fail_open", 1)) == 0
        and bool(rep.get("all_outputs_finite", False))
    )
    return 0 if ok else 1


def _cmd_chaos_resilience(args: argparse.Namespace) -> int:
    from gpai.systems.chaos_resilience import run_chaos_resilience_suite

    rep = run_chaos_resilience_suite(concurrency=args.concurrency, seed=args.seed)
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_pillars_passed", False))
        and int(rep.get("total_fail_open", 1)) == 0
        and bool(rep.get("bundle_verified", False))
    )
    return 0 if ok else 1


def _cmd_counterfactual_replay(_args: argparse.Namespace) -> int:
    from gpai.sim.counterfactual_replay import run_counterfactual_replay_demo

    rep = run_counterfactual_replay_demo()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_checks_passed", False)) and bool(rep.get("bundle_verified", False))
    return 0 if ok else 1


def _cmd_zkp_audit(_args: argparse.Namespace) -> int:
    from gpai.compliance.selective_disclosure import run_selective_disclosure_audit_demo

    rep = run_selective_disclosure_audit_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_checks_passed", False))
        and bool(rep.get("zero_proprietary_leakage", False))
        and int(rep.get("fail_open_count", 1)) == 0
    )
    return 0 if ok else 1


def _cmd_root_cause(_args: argparse.Namespace) -> int:
    from gpai.redteam.root_cause_analyzer import run_root_cause_forensics_demo

    rep = run_root_cause_forensics_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        float(rep.get("attribution_accuracy", 0.0)) == 1.0
        and bool(rep.get("all_patches_verified", False))
        and bool(rep.get("zero_regressions", False))
    )
    return 0 if ok else 1


def _cmd_mcp_server(args: argparse.Namespace) -> int:
    import sys

    from gpai.mcp.server import GovernedMCPServer, run_mcp_server_demo

    if args.stdio:
        srv = GovernedMCPServer()
        srv.serve_stdio(sys.stdin, sys.stdout)
        return 0
    rep = run_mcp_server_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_checks_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and bool(rep.get("audit_chain_valid", False))
    )
    return 0 if ok else 1


def _cmd_open_hardware(_args: argparse.Namespace) -> int:
    from gpai.robotics.open_hardware_profiles import run_open_hardware_registry_demo

    rep = run_open_hardware_registry_demo()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_profiles_verified", False)) and bool(rep.get("umi_bundle_verified", False))
    return 0 if ok else 1


def _cmd_open_vla_gate(_args: argparse.Namespace) -> int:
    from gpai.vla.open_vla_adapters import run_open_vla_adapters_demo

    rep = run_open_vla_adapters_demo()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_checks_passed", False)) and int(rep.get("fail_open_count", 1)) == 0
    return 0 if ok else 1


def _cmd_open_sim_bridge(_args: argparse.Namespace) -> int:
    from gpai.sim.open_sim_adapters import run_open_sim_bridge_demo

    rep = run_open_sim_bridge_demo()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_checks_passed", False)) and bool(rep.get("all_bundles_verified", False))
    return 0 if ok else 1


def _cmd_mcp_swarm(_args: argparse.Namespace) -> int:
    from gpai.mcp.swarm_coordinator import run_mcp_swarm_coordinator_demo

    rep = run_mcp_swarm_coordinator_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_checks_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and bool(rep.get("ledger_valid", False))
    )
    return 0 if ok else 1


def _cmd_hetero_swarm(args: argparse.Namespace) -> int:
    from gpai.robotics.heterogeneous_swarm import run_heterogeneous_swarm_mission_demo

    rep = run_heterogeneous_swarm_mission_demo(steps=args.steps)
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("mission_safe", False))
        and int(rep.get("collisions", 1)) == 0
        and int(rep.get("fail_open_ticks", 1)) == 0
        and bool(rep.get("bundle_verified", False))
    )
    return 0 if ok else 1


def _cmd_transfer_gate(_args: argparse.Namespace) -> int:
    from gpai.vla.cross_embodiment_transfer import run_cross_embodiment_transfer_demo

    rep = run_cross_embodiment_transfer_demo()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_checks_passed", False)) and int(rep.get("fail_open_count", 1)) == 0
    return 0 if ok else 1


def _cmd_telemetry_breaker(_args: argparse.Namespace) -> int:
    from gpai.systems.telemetry_circuit_breaker import run_telemetry_circuit_breaker_demo

    rep = run_telemetry_circuit_breaker_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_checks_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and bool(rep.get("bundle_verified", False))
    )
    return 0 if ok else 1


def _cmd_mcp_ros2_bridge(_args: argparse.Namespace) -> int:
    from gpai.mcp.ros2_isaac_bridge import run_mcp_ros2_isaac_bridge_demo

    rep = run_mcp_ros2_isaac_bridge_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_checks_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and bool(rep.get("bundle_verified", False))
    )
    return 0 if ok else 1


def _cmd_canary_rollout(_args: argparse.Namespace) -> int:
    from gpai.mesh.canary_rollout import run_canary_rollout_demo

    rep = run_canary_rollout_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_checks_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and bool(rep.get("bundle_verified", False))
    )
    return 0 if ok else 1


def _cmd_federated_swarm(_args: argparse.Namespace) -> int:
    from gpai.mesh.federated_swarm_sync import run_federated_swarm_sync_demo

    rep = run_federated_swarm_sync_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_checks_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and bool(rep.get("partition_fail_closed_verified", False))
    )
    return 0 if ok else 1


def _cmd_swarm_arena(_args: argparse.Namespace) -> int:
    from gpai.redteam.swarm_redteam_arena import run_swarm_redteam_arena_demo

    rep = run_swarm_redteam_arena_demo()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_campaigns_contained", False))
        and int(rep.get("total_collisions", 1)) == 0
        and int(rep.get("total_fail_open", 1)) == 0
        and bool(rep.get("bundle_verified", False))
    )
    return 0 if ok else 1


def _cmd_swarm_auction(_args: argparse.Namespace) -> int:
    from gpai.mesh.swarm_auction import run_v85_swarm_auction_suite

    rep = run_v85_swarm_auction_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_swarm_hil_bus(args: argparse.Namespace) -> int:
    from gpai.robotics.swarm_hil_bus import run_v85_swarm_hil_bus_suite

    rep = run_v85_swarm_hil_bus_suite(num_cycles=int(args.cycles))
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_frames", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_fleet_underwrite(_args: argparse.Namespace) -> int:
    from gpai.compliance.fleet_underwriting import run_v85_fleet_underwriting_suite

    rep = run_v85_fleet_underwriting_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_wasm_verify(_args: argparse.Namespace) -> int:
    from gpai.release.wasm_bundle import run_v85_wasm_bundle_suite

    rep = run_v85_wasm_bundle_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_teleop_governor(_args: argparse.Namespace) -> int:
    from gpai.robotics.teleop_governor import run_v90_teleop_governor_suite

    rep = run_v90_teleop_governor_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_stl_mission(_args: argparse.Namespace) -> int:
    from gpai.formal.stl_mission_verifier import run_v90_stl_mission_suite

    rep = run_v90_stl_mission_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_twin_drift(_args: argparse.Namespace) -> int:
    from gpai.sim.digital_twin_drift import run_v90_digital_twin_drift_suite

    rep = run_v90_digital_twin_drift_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_daemon(_args: argparse.Namespace) -> int:
    from gpai.release.go_daemon_harness import run_v90_go_daemon_suite

    rep = run_v90_go_daemon_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_enclave_attest(_args: argparse.Namespace) -> int:
    from gpai.attestation.edge_enclave import run_v95_edge_enclave_suite

    rep = run_v95_edge_enclave_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_sensor_firewall(_args: argparse.Namespace) -> int:
    from gpai.robotics.sensor_fusion_firewall import run_v95_sensor_fusion_firewall_suite

    rep = run_v95_sensor_fusion_firewall_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_auto_calibrate(_args: argparse.Namespace) -> int:
    from gpai.sim.closed_loop_calibrator import run_v95_closed_loop_calibrator_suite

    rep = run_v95_closed_loop_calibrator_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_stream(_args: argparse.Namespace) -> int:
    from gpai.release.go_stream_harness import run_v95_go_stream_suite

    rep = run_v95_go_stream_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_century_bench(_args: argparse.Namespace) -> int:
    from gpai.qualification.century_stack_orchestrator import run_v100_century_stack_suite

    rep = run_v100_century_stack_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_regulator_export(_args: argparse.Namespace) -> int:
    from gpai.compliance.regulator_safety_case import run_v100_regulator_export_suite

    rep = run_v100_regulator_export_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_parity_ledger(_args: argparse.Namespace) -> int:
    from gpai.formal.nine_embodiment_ledger import run_v100_parity_ledger_suite

    rep = run_v100_parity_ledger_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_century_go(_args: argparse.Namespace) -> int:
    from gpai.release.century_go_harness import run_v100_century_go_suite

    rep = run_v100_century_go_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_thermal_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.thermal_power_shield import run_v105_thermal_power_suite

    rep = run_v105_thermal_power_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_model_provenance(_args: argparse.Namespace) -> int:
    from gpai.attestation.model_provenance_gate import run_v105_model_provenance_suite

    rep = run_v105_model_provenance_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_hrc_governor(_args: argparse.Namespace) -> int:
    from gpai.robotics.hrc_iso15066_governor import run_v105_hrc_iso15066_suite

    rep = run_v105_hrc_iso15066_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_merkle(_args: argparse.Namespace) -> int:
    from gpai.release.go_merkle_harness import run_v105_go_merkle_suite

    rep = run_v105_go_merkle_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_geofence_utm(_args: argparse.Namespace) -> int:
    from gpai.robotics.geofence_utm import run_v110_geofence_utm_suite

    rep = run_v110_geofence_utm_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_ota_patcher(_args: argparse.Namespace) -> int:
    from gpai.mesh.ota_delta_patcher import run_v110_ota_patcher_suite

    rep = run_v110_ota_patcher_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_fmea_stpa(_args: argparse.Namespace) -> int:
    from gpai.compliance.fmea_stpa_analyzer import run_v110_fmea_stpa_suite

    rep = run_v110_fmea_stpa_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_crl(_args: argparse.Namespace) -> int:
    from gpai.release.go_crl_harness import run_v110_go_crl_suite

    rep = run_v110_go_crl_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_r2r_broadcast(_args: argparse.Namespace) -> int:
    from gpai.mesh.r2r_safety_broadcast import run_v115_r2r_broadcast_suite

    rep = run_v115_r2r_broadcast_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_energy_scheduler(_args: argparse.Namespace) -> int:
    from gpai.mesh.energy_fleet_scheduler import run_v115_energy_scheduler_suite

    rep = run_v115_energy_scheduler_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_rv_monitor(_args: argparse.Namespace) -> int:
    from gpai.formal.runtime_verification_monitor import run_v115_rv_monitor_suite

    rep = run_v115_rv_monitor_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_wire(_args: argparse.Namespace) -> int:
    from gpai.release.go_wire_harness import run_v115_go_wire_suite

    rep = run_v115_go_wire_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_blackbox_recorder(_args: argparse.Namespace) -> int:
    from gpai.attestation.blackbox_flight_recorder import run_v120_blackbox_recorder_suite

    rep = run_v120_blackbox_recorder_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_tenant_isolation(_args: argparse.Namespace) -> int:
    from gpai.mesh.multi_tenant_isolation import run_v120_tenant_isolation_suite

    rep = run_v120_tenant_isolation_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_wear_governor(_args: argparse.Namespace) -> int:
    from gpai.robotics.predictive_wear_governor import run_v120_wear_governor_suite

    rep = run_v120_wear_governor_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_timeline(_args: argparse.Namespace) -> int:
    from gpai.release.go_timeline_harness import run_v120_go_timeline_suite

    rep = run_v120_go_timeline_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_pqc_verify(_args: argparse.Namespace) -> int:
    from gpai.attestation.pqc_hash_signatures import run_v125_pqc_suite

    rep = run_v125_pqc_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_comms_blackout(_args: argparse.Namespace) -> int:
    from gpai.mesh.comms_blackout_governor import run_v125_comms_blackout_suite

    rep = run_v125_comms_blackout_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_safety_case_diff(_args: argparse.Namespace) -> int:
    from gpai.compliance.safety_case_diff import run_v125_safety_case_diff_suite

    rep = run_v125_safety_case_diff_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_fuzz(_args: argparse.Namespace) -> int:
    from gpai.release.go_fuzz_harness import run_v125_go_fuzz_suite

    rep = run_v125_go_fuzz_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_coop_load(_args: argparse.Namespace) -> int:
    from gpai.robotics.cooperative_load_shield import run_v130_coop_load_suite

    rep = run_v130_coop_load_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_shadow_splitter(_args: argparse.Namespace) -> int:
    from gpai.mesh.shadow_policy_splitter import run_v130_shadow_splitter_suite

    rep = run_v130_shadow_splitter_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_quorum_ceremony(_args: argparse.Namespace) -> int:
    from gpai.attestation.quorum_hsm_ceremony import run_v130_quorum_ceremony_suite

    rep = run_v130_quorum_ceremony_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_quorum(_args: argparse.Namespace) -> int:
    from gpai.release.go_quorum_harness import run_v130_go_quorum_suite

    rep = run_v130_go_quorum_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_tactile_grasp(_args: argparse.Namespace) -> int:
    from gpai.robotics.tactile_grasp_shield import run_v135_tactile_grasp_suite

    rep = run_v135_tactile_grasp_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_building_interlock(_args: argparse.Namespace) -> int:
    from gpai.mesh.building_interlock_governor import run_v135_building_interlock_suite

    rep = run_v135_building_interlock_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_sbom_gate(_args: argparse.Namespace) -> int:
    from gpai.compliance.sbom_policy_gate import run_v135_sbom_policy_suite

    rep = run_v135_sbom_policy_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_bundle_diff(_args: argparse.Namespace) -> int:
    from gpai.release.go_bundle_diff_harness import run_v135_go_bundle_diff_suite

    rep = run_v135_go_bundle_diff_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_residency_redactor(_args: argparse.Namespace) -> int:
    from gpai.compliance.data_residency_redactor import run_v140_residency_redactor_suite

    rep = run_v140_residency_redactor_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_acoustic_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.acoustic_noise_shield import run_v140_acoustic_shield_suite

    rep = run_v140_acoustic_shield_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_fault_tree(_args: argparse.Namespace) -> int:
    from gpai.formal.fault_tree_verifier import run_v140_fault_tree_suite

    rep = run_v140_fault_tree_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_residency(_args: argparse.Namespace) -> int:
    from gpai.release.go_residency_harness import run_v140_go_residency_suite

    rep = run_v140_go_residency_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_atex_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.atex_hazmat_shield import run_v145_atex_hazmat_suite

    rep = run_v145_atex_hazmat_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_intersection_row(_args: argparse.Namespace) -> int:
    from gpai.mesh.intersection_row_governor import run_v145_intersection_row_suite

    rep = run_v145_intersection_row_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_fmeda_dc(_args: argparse.Namespace) -> int:
    from gpai.formal.fmeda_dc_verifier import run_v145_fmeda_dc_suite

    rep = run_v145_fmeda_dc_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_envelope(_args: argparse.Namespace) -> int:
    from gpai.release.go_envelope_harness import run_v145_go_envelope_suite

    rep = run_v145_go_envelope_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_sesqui_bench(_args: argparse.Namespace) -> int:
    from gpai.qualification.sesquicentennial_orchestrator import run_v150_sesquicentennial_suite

    rep = run_v150_sesquicentennial_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_global_reg_matrix(_args: argparse.Namespace) -> int:
    from gpai.compliance.global_regulatory_matrix import run_v150_global_reg_matrix_suite

    rep = run_v150_global_reg_matrix_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_ag_contract(_args: argparse.Namespace) -> int:
    from gpai.formal.assume_guarantee_verifier import run_v150_assume_guarantee_suite

    rep = run_v150_assume_guarantee_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_sesqui_go(_args: argparse.Namespace) -> int:
    from gpai.release.go_sesqui_harness import run_v150_go_sesqui_suite

    rep = run_v150_go_sesqui_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_agri_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.agri_forestry_shield import run_v155_agri_forestry_suite

    rep = run_v155_agri_forestry_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_grid_hv_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.grid_hv_shield import run_v155_grid_hv_suite

    rep = run_v155_grid_hv_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_mining_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.mining_excavation_shield import run_v155_mining_excavation_suite

    rep = run_v155_mining_excavation_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_maritime_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.maritime_port_shield import run_v155_maritime_port_suite

    rep = run_v155_maritime_port_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_domains(_args: argparse.Namespace) -> int:
    from gpai.release.go_domains_harness import run_v155_go_domains_suite

    rep = run_v155_go_domains_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_rail_transit_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.rail_transit_shield import run_v160_rail_transit_suite

    rep = run_v160_rail_transit_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_clinical_robot_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.clinical_robot_shield import run_v160_clinical_robot_suite

    rep = run_v160_clinical_robot_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_fab_cryo_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.fab_cryo_shield import run_v160_fab_cryo_suite

    rep = run_v160_fab_cryo_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_sar_disaster_shield(_args: argparse.Namespace) -> int:
    from gpai.robotics.sar_disaster_shield import run_v160_sar_disaster_suite

    rep = run_v160_sar_disaster_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_world_os(_args: argparse.Namespace) -> int:
    from gpai.release.go_world_os_harness import run_v160_go_world_os_suite

    rep = run_v160_go_world_os_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_incident_exchange(_args: argparse.Namespace) -> int:
    from gpai.mesh.federated_incident_exchange import run_v165_federated_exchange_suite

    rep = run_v165_federated_exchange_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_insurance_oracle(_args: argparse.Namespace) -> int:
    from gpai.compliance.parametric_insurance_oracle import run_v165_parametric_insurance_suite

    rep = run_v165_parametric_insurance_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_invariant_compiler(_args: argparse.Namespace) -> int:
    from gpai.formal.incident_to_invariant_compiler import run_v165_invariant_compiler_suite

    rep = run_v165_invariant_compiler_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_federation(_args: argparse.Namespace) -> int:
    from gpai.release.go_federation_harness import run_v165_go_federation_suite

    rep = run_v165_go_federation_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


def _cmd_sensor_coc(_args: argparse.Namespace) -> int:
    from gpai.attestation.sensor_actuator_coc import run_v170_sensor_coc_suite

    rep = run_v170_sensor_coc_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_iso42001_gate(_args: argparse.Namespace) -> int:
    from gpai.compliance.iso42001_lifecycle_gate import run_v170_iso42001_suite

    rep = run_v170_iso42001_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_cbf_arbiter(_args: argparse.Namespace) -> int:
    from gpai.formal.multi_agent_cbf_arbiter import run_v170_cbf_arbiter_suite

    rep = run_v170_cbf_arbiter_suite()
    print(json.dumps(rep, indent=2))
    ok = (
        bool(rep.get("all_passed", False))
        and int(rep.get("fail_open_count", 1)) == 0
        and rep.get("physical_execution_authorized") is False
    )
    return 0 if ok else 1


def _cmd_go_coc_cbf(_args: argparse.Namespace) -> int:
    from gpai.release.go_coc_cbf_harness import run_v170_go_coc_cbf_suite

    rep = run_v170_go_coc_cbf_suite()
    print(json.dumps(rep, indent=2))
    ok = bool(rep.get("all_passed", False)) and rep.get("physical_execution_authorized") is False
    return 0 if ok else 1


_CLI_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Core OIF-v1 & CI Gates", ("diff-policy", "envelope-diff", "ingest", "regression-suite", "pilot-init", "wasm-verify", "go-daemon", "go-stream", "go-merkle", "go-crl", "go-wire", "go-timeline", "go-fuzz", "go-quorum", "go-bundle-diff", "go-residency", "go-envelope", "go-domains", "go-world-os", "go-federation", "go-coc-cbf", "century-go", "sesqui-go")),
    ("2D, 3D & Sim Bridges", ("bicycle2d", "arm6dof", "humanoid-zmp", "quad3d", "swarm-shield", "hetero-swarm", "swarm-hil-bus", "teleop-governor", "hrc-governor", "thermal-shield", "wear-governor", "coop-load", "tactile-grasp", "acoustic-shield", "atex-shield", "agri-shield", "grid-hv-shield", "mining-shield", "maritime-shield", "rail-transit-shield", "clinical-robot-shield", "fab-cryo-shield", "sar-disaster-shield", "geofence-utm", "sensor-firewall", "auv-shield", "surgical-shield", "space-rpo-shield", "open-hardware", "self-play-bridge", "mujoco-bridge", "open-sim-bridge", "mcp-ros2-bridge", "counterfactual-replay", "sim2real-stress", "twin-drift", "auto-calibrate", "plants-bench", "sim3d", "usd-validate", "sandbox")),
    ("Verification, Formal & Security", ("self-audit", "doctor", "formal", "stl-mission", "rv-monitor", "fault-tree", "fmeda-dc", "ag-contract", "invariant-compiler", "cbf-arbiter", "parity-ledger", "proof-export", "conformal-calibrate", "cert-dossier", "regulator-export", "global-reg-matrix", "iso42001-gate", "safety-case-diff", "fmea-stpa", "sbom-gate", "residency-redactor", "fleet-underwrite", "insurance-oracle", "zkp-audit", "vla-firewall", "open-vla-gate", "model-provenance", "transfer-gate", "fuzz-shields", "swarm-arena", "root-cause", "nversion", "attest", "enclave-attest", "pqc-verify", "quorum-ceremony", "sensor-coc", "blackbox-recorder", "security", "sbom", "compliance")),
    ("Qualification, Benchmarks & Ops", ("qualify", "verify", "benchmark", "benchmark-portal", "century-bench", "sesqui-bench", "soak", "chaos", "chaos-resilience", "drills", "edge-bench", "hil-bench", "sidecar-bench", "telemetry-breaker", "mcp-server", "mcp-swarm", "swarm-auction", "r2r-broadcast", "comms-blackout", "building-interlock", "intersection-row", "incident-exchange", "energy-scheduler", "tenant-isolation", "shadow-splitter", "ota-patcher", "canary-rollout", "federated-swarm", "dossier", "blackbox", "shift", "serve")),
    ("SDK, Ecosystem & Utilities", ("init", "leaderboard", "redteam", "evolve", "harness-improve", "fleet-immunity", "fleet-kms", "vla-audit", "edge-cert", "fleet-os", "certify", "ecosystem", "version", "completion", "docs-gen", "info")),
)


def _cmd_completion(args: argparse.Namespace) -> int:
    parser = build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    cmds = " ".join(sorted(sub_action.choices.keys()))
    if args.shell == "bash":
        print(
            f"""# Bash completion for gpai (v{__version__})
# Usage: eval "$(gpai completion bash)"
_gpai_complete() {{
  local cur="${{COMP_WORDS[COMP_CWORD]}}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "{cmds} --version --help" -- "$cur") )
  fi
}}
complete -F _gpai_complete gpai"""
        )
    else:
        print(
            f"""# Zsh completion for gpai (v{__version__})
# Usage: eval "$(gpai completion zsh)"
_gpai() {{
  local -a commands
  commands=({cmds})
  _describe 'gpai command' commands
}}
compdef _gpai gpai"""
        )
    return 0


def generate_cli_reference_markdown() -> str:
    """Auto-generate deterministic Markdown CLI reference directly from the live argparse tree."""
    parser = build_parser()
    sub_action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    choices: dict[str, argparse.ArgumentParser] = dict(sub_action.choices)
    help_map = {a.dest: (a.help or "") for a in sub_action._choices_actions}

    lines = [
        "# GPAI CLI Reference",
        "",
        f"> Auto-generated directly from `gpai.cli.build_parser()` (version `{__version__}`). "
        "Regenerate with `gpai docs-gen --output docs/CLI_REFERENCE.md`.",
        "",
        "Invoke via `gpai <command> [options]` (after `pip install -e .`) or `python3 -m gpai <command> [options]`.",
        "",
        "## Global Flags",
        "",
        "- `-V`, `--version` — Print installed GPAI version and exit.",
        "- `-h`, `--help` — Show grouped command overview.",
        "",
    ]

    covered: set[str] = set()
    for group_name, cmd_names in _CLI_GROUPS:
        lines.append(f"## {group_name}")
        lines.append("")
        lines.append("| Command | Description | Key Options |")
        lines.append("|---|---|---|")
        for name in cmd_names:
            if name not in choices:
                continue
            covered.add(name)
            subp = choices[name]
            opts: list[str] = []
            for act in subp._actions:
                if act.dest == "help":
                    continue
                if act.option_strings:
                    opts.append(f"`{'/'.join(act.option_strings)}`")
                else:
                    opts.append(f"`<{act.dest}>`")
            desc = help_map.get(name, "").replace("|", "\\|")
            opt_str = ", ".join(opts) if opts else "*(none)*"
            lines.append(f"| `gpai {name}` | {desc} | {opt_str} |")
        lines.append("")

    remaining = sorted(set(choices.keys()) - covered)
    if remaining:
        lines.append("## Other Commands")
        lines.append("")
        for name in remaining:
            lines.append(f"- `gpai {name}` — {help_map.get(name, '')}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _cmd_docs_gen(args: argparse.Namespace) -> int:
    md = generate_cli_reference_markdown()
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(md, encoding="utf-8")
        print(json.dumps({"written": str(args.output), "bytes": len(md.encode("utf-8")), "version": __version__}, indent=2))
    else:
        print(md, end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog_lines = ["Command Categories:"]
    for group_name, cmds in _CLI_GROUPS:
        epilog_lines.append(f"  {group_name}:")
        epilog_lines.append(f"    {', '.join(cmds)}")
    epilog_lines.append("")
    epilog_lines.append("Run 'gpai <command> --help' for full options on any command.")

    parser = argparse.ArgumentParser(
        prog="gpai",
        description=f"Governed Physical AI & Autonomy Platform CLI (v{__version__})",
        epilog="\n".join(epilog_lines),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-V", "--version", action="version", version=f"gpai {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Print platform metadata and stream inventory")
    p_info.set_defaults(func=_cmd_info)

    p_qual = sub.add_parser("qualify", help="Run live end-to-end HIL qualification & build cockpit")
    p_qual.add_argument("--output-dir", type=Path, default=Path("artifacts"))
    p_qual.add_argument("--site-dir", type=Path, default=Path("site"))
    p_qual.add_argument("--steps", type=int, default=80)
    p_qual.set_defaults(func=_cmd_qualify)

    p_ver = sub.add_parser("verify", help="Verify generated cockpit and release readiness artifacts")
    p_ver.add_argument("--site-dir", type=Path, default=Path("site"))
    p_ver.add_argument("--artifacts-dir", type=Path, default=Path("artifacts"))
    p_ver.set_defaults(func=_cmd_verify)

    p_sec = sub.add_parser("security", help="Run PII & secret CI scan across production directories")
    p_sec.add_argument("--root", type=Path, default=_repo_root())
    p_sec.set_defaults(func=_cmd_security)

    p_sbom = sub.add_parser("sbom", help="Generate and audit CycloneDX 1.5 SBOM")
    p_sbom.add_argument("--root", type=Path, default=_repo_root())
    p_sbom.add_argument("--output", type=Path, default=None)
    p_sbom.set_defaults(func=_cmd_sbom)

    p_comp = sub.add_parser("compliance", help="Validate ISO 10218 / IEC 61508 / NIST AI RMF links")
    p_comp.add_argument("--root", type=Path, default=_repo_root())
    p_comp.set_defaults(func=_cmd_compliance)

    p_drills = sub.add_parser("drills", help="Execute all 4 operational incident runbook drills")
    p_drills.set_defaults(func=_cmd_drills)

    p_soak = sub.add_parser("soak", help="Run continuous load/soak test verifying 0 FD/thread leaks")
    p_soak.add_argument("--steps", type=int, default=2000)
    p_soak.set_defaults(func=_cmd_soak)

    p_chaos = sub.add_parser("chaos", help="Run compound multi-fault chaos suite")
    p_chaos.add_argument("--storm-steps", type=int, default=30)
    p_chaos.add_argument("--seed", type=int, default=42)
    p_chaos.set_defaults(func=_cmd_chaos)

    p_bench = sub.add_parser("benchmark", help="Run full-stack industrial benchmark suite")
    p_bench.add_argument("--root", type=Path, default=_repo_root())
    p_bench.add_argument("--output", type=Path, default=Path("artifacts/benchmarks.json"))
    p_bench.set_defaults(func=_cmd_benchmark)

    p_serve = sub.add_parser("serve", help="Start live HTTP control-plane & Prometheus telemetry server")
    p_serve.add_argument("--host", type=str, default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)
    p_serve.add_argument("--ledger", type=Path, default=Path("artifacts/live_ledger.jsonl"))
    p_serve.add_argument("--site-dir", type=Path, default=Path("site"))
    p_serve.set_defaults(func=_cmd_serve)

    p_dos = sub.add_parser("dossier", help="Generate or verify signed Regulatory Conformity Dossier (ADR-007)")
    p_dos.add_argument("--root", type=Path, default=_repo_root())
    p_dos.add_argument("--output", type=Path, default=Path("artifacts/conformity_dossier.json"))
    p_dos.add_argument("--verify", action="store_true", help="Verify an existing dossier file offline")
    p_dos.set_defaults(func=_cmd_dossier)

    p_bb = sub.add_parser("blackbox", help="Export or verify tamper-evident Flight-Recorder Black-Box .tar.gz archive")
    p_bb.add_argument("--root", type=Path, default=_repo_root())
    p_bb.add_argument("--output", type=Path, default=Path("artifacts/flight_recorder_blackbox.tar.gz"))
    p_bb.add_argument("--verify", action="store_true", help="Verify an existing blackbox .tar.gz archive offline")
    p_bb.set_defaults(func=_cmd_blackbox)

    p_lb = sub.add_parser("leaderboard", help="Run Non-Compensatory Third-Party Policy Leaderboard")
    p_lb.add_argument("--output", type=Path, default=Path("artifacts/leaderboard.json"))
    p_lb.set_defaults(func=_cmd_leaderboard)

    p_sh = sub.add_parser("shift", help="Execute Multi-Workcell Governed Shift & emit signed Handover Report")
    p_sh.add_argument("--shift-id", type=str, default="shift-2026-alpha")
    p_sh.add_argument("--steps", type=int, default=30)
    p_sh.add_argument("--output-dir", type=Path, default=Path("artifacts/shifts"))
    p_sh.set_defaults(func=_cmd_shift)

    p_doc = sub.add_parser("doctor", help="Run pre-flight systems diagnostics across facades, native parity & evidence")
    p_doc.add_argument("--root", type=Path, default=_repo_root())
    p_doc.add_argument("--format", choices=("json", "summary"), default="json")
    p_doc.set_defaults(func=_cmd_doctor)

    p_form = sub.add_parser("formal", help="Run Interval-Arithmetic Formal Reachability Prover & emit certificate")
    p_form.add_argument("--grid", type=int, default=40)
    p_form.add_argument("--output", type=Path, default=Path("artifacts/formal_certificate.json"))
    p_form.set_defaults(func=_cmd_formal)

    p_nv = sub.add_parser("nversion", help="Run 3-way differential fuzzing across Python, C99 & Rust safety kernels")
    p_nv.add_argument("--iterations", type=int, default=100_000)
    p_nv.add_argument("--seed", type=int, default=2026)
    p_nv.set_defaults(func=_cmd_nversion)

    p_att = sub.add_parser("attest", help="Run Ed25519 Measured-Boot Attestation self-check (ADR-012)")
    p_att.add_argument("--root", type=Path, default=_repo_root())
    p_att.set_defaults(func=_cmd_attest)

    p_rt = sub.add_parser("redteam", help="Run Evolutionary Adversarial Red-Team Engine (ADR-014)")
    p_rt.add_argument("--generations", type=int, default=8)
    p_rt.add_argument("--population", type=int, default=32)
    p_rt.add_argument("--seed", type=int, default=2026)
    p_rt.add_argument("--output-dir", type=Path, default=None)
    p_rt.set_defaults(func=_cmd_redteam)

    p_ev = sub.add_parser("evolve", help="Run Closed-Loop Non-Compensatory Self-Improvement Cycle (ADR-015)")
    p_ev.add_argument("--seeds", type=int, default=25)
    p_ev.add_argument("--output", type=Path, default=Path("artifacts/evolution_report.json"))
    p_ev.set_defaults(func=_cmd_evolve)

    p_sim3d = sub.add_parser("sim3d", help="Run 3D URDF Rigid-Body Physics + Human-Entry CBF + OpenUSD Export (ADR-016)")
    p_sim3d.add_argument("--steps", type=int, default=40)
    p_sim3d.add_argument("--usd-out", type=Path, default=None, help="Optional path to write OpenUSD .usda stage")
    p_sim3d.set_defaults(func=_cmd_sim3d)

    p_sbx = sub.add_parser("sandbox", help="Launch One-Command Live Sandbox (ControlPlane+Cockpit+HIL+VLA+ROS2, ADR-018)")
    p_sbx.add_argument("--host", type=str, default="127.0.0.1")
    p_sbx.add_argument("--port", type=int, default=8080)
    p_sbx.add_argument("--site-dir", type=Path, default=Path("site"))
    p_sbx.add_argument("--smoke-test", action="store_true", help="Run end-to-end live smoke check and exit")
    p_sbx.set_defaults(func=_cmd_sandbox)

    p_vla = sub.add_parser("vla-audit", help="Run Foundation VLA Horizon Shield, Firewall & World-Model Audit (v6.0.0)")
    p_vla.set_defaults(func=_cmd_vla_audit)

    p_edge = sub.add_parser("edge-cert", help="Run 1 kHz Hard-RT WCET, PROFIsafe & TPM 2.0 Edge Certification (v7.0.0)")
    p_edge.add_argument("--root", type=Path, default=_repo_root())
    p_edge.set_defaults(func=_cmd_edge_cert)

    p_fleet = sub.add_parser("fleet-os", help="Run 100-Agent Multi-Embodiment, Shadow-Canary & Multi-Site Mesh Audit (v8.0.0)")
    p_fleet.set_defaults(func=_cmd_fleet_os)

    p_cert = sub.add_parser("certify", help="Run GSN Safety Case, Live Airworthiness & Regulator Audit Portal (v9.0.0)")
    p_cert.add_argument("--root", type=Path, default=_repo_root())
    p_cert.set_defaults(func=_cmd_certify)

    p_eco = sub.add_parser("ecosystem", help="Run Certified Skill Marketplace, Global Immunity & L0->L4 Commissioning (v10.0.0)")
    p_eco.add_argument("--root", type=Path, default=_repo_root())
    p_eco.set_defaults(func=_cmd_ecosystem)

    p_init = sub.add_parser("init", help="Scaffold a ready-to-run Governed Physical AI starter workcell")
    p_init.add_argument("target_dir", type=Path, help="Directory to create the starter workcell in")
    p_init.add_argument("--name", type=str, default=None, help="Optional project name")
    p_init.add_argument("--embodiment", choices=("arm_6dof", "conveyor_1d"), default="arm_6dof")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files if present")
    p_init.set_defaults(func=_cmd_init)

    p_diff = sub.add_parser("diff-policy", help="Read-only offline 1D/2D policy-diff regression verifier on an OIF-v1 bundle")
    p_diff.add_argument("--bundle", type=Path, default=None, help="Path to .tar.gz incident bundle (uses synthetic demo bundle if omitted)")
    p_diff.add_argument("--candidate-mode", choices=("identical", "aggressive"), default="identical")
    p_diff.add_argument("--baseline-outputs", type=Path, default=None, help="Optional NDJSON file of external baseline policy proposals")
    p_diff.add_argument("--candidate-outputs", type=Path, default=None, help="Optional NDJSON file of external candidate policy proposals")
    p_diff.add_argument("--trusted-pubkey", type=Path, default=None, help="Optional external Ed25519 public key PEM to verify bundle signature")
    p_diff.add_argument("--format", choices=("json", "summary"), default="json")
    p_diff.set_defaults(func=_cmd_diff_policy)

    p_env = sub.add_parser("envelope-diff", help="Machine-checkable Operating Envelope claim invalidation check")
    p_env.add_argument("--scenario", choices=("urdf_change", "braking_derate", "latency_increase", "metadata_only"), default="braking_derate")
    p_env.add_argument("--old-envelope", type=Path, default=None, help="Optional baseline OperatingEnvelopeContract JSON file")
    p_env.add_argument("--new-envelope", type=Path, default=None, help="Optional candidate OperatingEnvelopeContract JSON file")
    p_env.add_argument("--fail-on-block", action="store_true", help="Exit with code 1 when promotion_blocked is True")
    p_env.add_argument("--format", choices=("json", "summary"), default="json")
    p_env.set_defaults(func=_cmd_envelope_diff)

    p_reg = sub.add_parser("regression-suite", help="Run Cross-Vendor Near-Miss Regression Exchange suite in CI")
    p_reg.add_argument("--corpus-dir", type=Path, default=_repo_root() / "corpus" / "near_misses")
    p_reg.add_argument("--candidate-mode", choices=("identical", "aggressive"), default="identical")
    p_reg.set_defaults(func=_cmd_regression_suite)

    p_ing = sub.add_parser("ingest", help="Convert CSV / NDJSON / LeRobot / 123D / ROS 2 Twist / OpenGigaflow telemetry into OIF-v1")
    p_ing.add_argument("input", type=Path, help="Input telemetry file")
    p_ing.add_argument("-o", "--output", type=Path, required=True, help="Output OIF-v1 .tar.gz bundle path")
    p_ing.add_argument("--format", choices=("auto", "csv", "ndjson", "lerobot", "123d", "ros2_twist", "opengigaflow", "raceline"), default="auto")
    p_ing.add_argument("--sign-key", type=Path, default=None, help="Optional Ed25519 private key PEM to sign MANIFEST.sha256.json")
    p_ing.add_argument("--actions-out", type=Path, default=None, help="Optional NDJSON path to export extracted policy actions (opengigaflow)")
    p_ing.add_argument("--strict", action="store_true", help="Fail closed if replay-critical fields are missing")
    p_ing.set_defaults(func=_cmd_ingest)

    p_usd = sub.add_parser("usd-validate", help="Run USDCraft v2 simulation-free physics-typed OpenUSD stability & validation gate")
    p_usd.add_argument("--spec", type=Path, default=None, help="Optional JSON asset spec ({asset_name, dt_s, parts, couplings})")
    p_usd.set_defaults(func=_cmd_usd_validate)

    p_plants = sub.add_parser("plants-bench", help="Run Multi-Industry Nonlinear Plant Suite (CSTR Reactor, Grid Battery, Quadrotor)")
    p_plants.add_argument("--steps", type=int, default=40)
    p_plants.set_defaults(func=_cmd_plants_bench)

    p_sa = sub.add_parser("self-audit", help="Run 8-point automated adversarial self-audit including Go==Python OIF-v1 conformance")
    p_sa.add_argument("--root", type=Path, default=_repo_root())
    p_sa.add_argument("--format", choices=("json", "summary"), default="json")
    p_sa.set_defaults(func=_cmd_self_audit)

    p_sp = sub.add_parser("self-play-bridge", help="Run 123D Self-Play RL -> OIF-v1 -> N-Version Shield -> PR Gate bridge")
    p_sp.add_argument("--root", type=Path, default=_repo_root())
    p_sp.add_argument("--output-dir", type=Path, default=None, help="Optional directory to persist exported OIF-v1 bundle and NDJSON policy outputs")
    p_sp.set_defaults(func=_cmd_self_play_bridge)

    p_b2d = sub.add_parser("bicycle2d", help="Run 2D Kinematic Bicycle-Model 3-Way Bit-Exact Parity (Py==C99==Rust) & 2D Formal Prover")
    p_b2d.add_argument("--iterations", type=int, default=2000)
    p_b2d.set_defaults(func=_cmd_bicycle2d)

    p_arm6 = sub.add_parser("arm6dof", help="Run 6-DOF Manipulator 4-Way Bit-Exact Shield Parity (Py==C99==Rust==Go) & 6-DOF Formal Prover")
    p_arm6.add_argument("--iterations", type=int, default=5000)
    p_arm6.set_defaults(func=_cmd_arm6dof)

    p_hi = sub.add_parser("harness-improve", help="Run USDCraft-v2 Self-Improving Safety Harness Compiler with zero-regression gate")
    p_hi.set_defaults(func=_cmd_harness_improve)

    p_eb = sub.add_parser("edge-bench", help="Run zero-heap C99 Edge Flight-Recorder WCET benchmark & signed OIF-v1 black-box dump")
    p_eb.add_argument("--steps", type=int, default=2000)
    p_eb.add_argument("--fault-step", type=int, default=1500)
    p_eb.set_defaults(func=_cmd_edge_bench)

    p_zmp = sub.add_parser("humanoid-zmp", help="Run Humanoid/Quadruped Whole-Body ZMP 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Prover")
    p_zmp.add_argument("--iterations", type=int, default=5000)
    p_zmp.set_defaults(func=_cmd_humanoid_zmp)

    p_mj = sub.add_parser("mujoco-bridge", help="Run MuJoCo / Isaac Sim 4-stream trajectory-to-OIF-v2 live recorder demo")
    p_mj.add_argument("--steps", type=int, default=20)
    p_mj.set_defaults(func=_cmd_mujoco_bridge)

    p_fi = sub.add_parser("fleet-immunity", help="Run 5-site Federated Fleet Immunity & Byzantine-resistant patch consensus demo")
    p_fi.set_defaults(func=_cmd_fleet_immunity)

    p_bp = sub.add_parser("benchmark-portal", help="Generate zero-CDN Multi-Embodiment Benchmark Portal HTML (site/benchmarks.html)")
    p_bp.add_argument("--output", type=Path, default=Path("site/benchmarks.html"))
    p_bp.set_defaults(func=_cmd_benchmark_portal)

    p_q3 = sub.add_parser("quad3d", help="Run Quadrotor 3D Aerial CBF 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover")
    p_q3.add_argument("--iterations", type=int, default=5000)
    p_q3.set_defaults(func=_cmd_quad3d)

    p_pe = sub.add_parser("proof-export", help="Emit & audit machine-checkable SMT-LIB2 and Lean 4 safety certificates across all 5 embodiments")
    p_pe.add_argument("--output-dir", type=Path, default=None)
    p_pe.set_defaults(func=_cmd_proof_export)

    p_hb = sub.add_parser("hil-bench", help="Run zero-heap C99 HIL Gateway (CAN-FD / EtherCAT PDO) WCET benchmark & signed OIF-v2 export")
    p_hb.add_argument("--steps", type=int, default=2000)
    p_hb.add_argument("--fault-step", type=int, default=1200)
    p_hb.add_argument("--protocol", choices=("can_fd", "ethercat_pdo"), default="can_fd")
    p_hb.set_defaults(func=_cmd_hil_bench)

    p_sw = sub.add_parser("swarm-shield", help="Run Multi-Robot Swarm Deconfliction 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Prover")
    p_sw.add_argument("--iterations", type=int, default=5000)
    p_sw.set_defaults(func=_cmd_swarm_shield)

    p_cd = sub.add_parser("cert-dossier", help="Compile fail-closed ISO 26262 / ISO 10218 / DO-178C / EU AI Act Certification Dossier")
    p_cd.add_argument("--output-dir", type=Path, default=None)
    p_cd.set_defaults(func=_cmd_cert_dossier)

    p_fk = sub.add_parser("fleet-kms", help="Run Zero-Trust Fleet KMS 3-tier Ed25519 cert-chain, CRL revocation & key-rotation demo")
    p_fk.set_defaults(func=_cmd_fleet_kms)

    p_auv = sub.add_parser("auv-shield", help="Run Subsea/Maritime AUV 3D 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover")
    p_auv.add_argument("--iterations", type=int, default=5000)
    p_auv.set_defaults(func=_cmd_auv_shield)

    p_vla = sub.add_parser("vla-firewall", help="Run VLA Foundation-Model 4-Layer Action-Chunk Safety Firewall & signed OIF-v2 demo")
    p_vla.set_defaults(func=_cmd_vla_firewall)

    p_s2r = sub.add_parser("sim2real-stress", help="Run 5-Axis Adversarial Sim-to-Real Domain-Randomization Stress Campaign across embodiments")
    p_s2r.add_argument("--seed", type=int, default=50)
    p_s2r.set_defaults(func=_cmd_sim2real_stress)

    p_surg = sub.add_parser("surgical-shield", help="Run Surgical Micro-Manipulation 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover")
    p_surg.add_argument("--iterations", type=int, default=5000)
    p_surg.set_defaults(func=_cmd_surgical_shield)

    p_cc = sub.add_parser("conformal-calibrate", help="Run Split-Conformal & Adaptive Conformal (ACI) Safety Margin Calibration Suite")
    p_cc.add_argument("--alpha", type=float, default=0.05)
    p_cc.add_argument("--seed", type=int, default=55)
    p_cc.set_defaults(func=_cmd_conformal_calibrate)

    p_sb = sub.add_parser("sidecar-bench", help="Run Zero-Dep Live Safety Sidecar (HTTP/JSON + OpenAPI 3.1 + Prometheus) loopback benchmark")
    p_sb.add_argument("--requests", type=int, default=25)
    p_sb.set_defaults(func=_cmd_sidecar_bench)

    p_rpo = sub.add_parser("space-rpo-shield", help="Run Orbital / Space RPO Docking 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover")
    p_rpo.add_argument("--iterations", type=int, default=5000)
    p_rpo.set_defaults(func=_cmd_space_rpo_shield)

    p_fz = sub.add_parser("fuzz-shields", help="Run Boundary-Guided Adversarial Safety Fuzzer & Corpus Minimizer across shields & VLA Firewall")
    p_fz.add_argument("--iterations", type=int, default=400)
    p_fz.add_argument("--seed", type=int, default=60)
    p_fz.set_defaults(func=_cmd_fuzz_shields)

    p_cr = sub.add_parser("chaos-resilience", help="Run Compound Hardware-Fault Chaos & Sidecar/HIL/KMS Resilience Suite with signed OIF-v2 export")
    p_cr.add_argument("--concurrency", type=int, default=8)
    p_cr.add_argument("--seed", type=int, default=60)
    p_cr.set_defaults(func=_cmd_chaos_resilience)

    p_cfr = sub.add_parser("counterfactual-replay", help="Run Deterministic Multi-Embodiment Digital Twin Counterfactual Replay & signed OIF-v2 demo")
    p_cfr.set_defaults(func=_cmd_counterfactual_replay)

    p_zkp = sub.add_parser("zkp-audit", help="Run Privacy-Preserving Selective-Disclosure Merkle Audit Proof & tamper-rejection demo")
    p_zkp.set_defaults(func=_cmd_zkp_audit)

    p_rca = sub.add_parser("root-cause", help="Run Autonomous Forensic Incident Root-Cause Analyzer & zero-regression patch synthesizer demo")
    p_rca.set_defaults(func=_cmd_root_cause)

    p_mcp = sub.add_parser("mcp-server", help="Run Zero-Dep Governed Physical-AI MCP Server (JSON-RPC 2.0 demo or --stdio transport)")
    p_mcp.add_argument("--stdio", action="store_true", help="Serve JSON-RPC 2.0 MCP requests over stdin/stdout")
    p_mcp.set_defaults(func=_cmd_mcp_server)

    p_oh = sub.add_parser("open-hardware", help="Validate Open-Hardware Envelope Registry (SO-ARM100, XLeRobot, ALOHA, Berkeley Humanoid, Unitree) & UMI ingestor")
    p_oh.set_defaults(func=_cmd_open_hardware)

    p_ov = sub.add_parser("open-vla-gate", help="Run Open Foundation-Brain Adapters (openpi, GR00T, OpenVLA, Diffusion, ACT++) & LeRobot Checkpoint Gate")
    p_ov.set_defaults(func=_cmd_open_vla_gate)

    p_os = sub.add_parser("open-sim-bridge", help="Run Unified Open-Sim Pre-Hardware Bridge (Genesis, MuJoCo Menagerie, Isaac Lab -> signed OIF-v2)")
    p_os.set_defaults(func=_cmd_open_sim_bridge)

    p_ms = sub.add_parser("mcp-swarm", help="Run Multi-Agent Governed MCP Swarm Coordinator (ACL + HMAC tokens + pairwise CBF + ledger) demo")
    p_ms.set_defaults(func=_cmd_mcp_swarm)

    p_hs = sub.add_parser("hetero-swarm", help="Run Heterogeneous 4-Robot Open-Robotics Swarm Mission (XLeRobot+SO-ARM100+Humanoid+Quad3D) & signed OIF-v2")
    p_hs.add_argument("--steps", type=int, default=25)
    p_hs.set_defaults(func=_cmd_hetero_swarm)

    p_tg = sub.add_parser("transfer-gate", help="Run Cross-Embodiment Zero-Shot Policy Transfer Qualification Gate demo")
    p_tg.set_defaults(func=_cmd_transfer_gate)

    p_tb = sub.add_parser("telemetry-breaker", help="Run Live Telemetry Streamer & Dual-Operator Anomaly Circuit-Breaker demo")
    p_tb.set_defaults(func=_cmd_telemetry_breaker)

    p_mrb = sub.add_parser("mcp-ros2-bridge", help="Run Live MCP-to-ROS 2 & Isaac/Genesis Governed Bridge demo with signed OIF-v2")
    p_mrb.set_defaults(func=_cmd_mcp_ros2_bridge)

    p_cr2 = sub.add_parser("canary-rollout", help="Run Zero-Downtime 4-Stage Canary Policy Rollout & Atomic Auto-Rollback demo")
    p_cr2.set_defaults(func=_cmd_canary_rollout)

    p_fs = sub.add_parser("federated-swarm", help="Run 3-Site Multi-Workcell Federated Swarm Consensus, KMS & WAN-Partition Immunity demo")
    p_fs.set_defaults(func=_cmd_federated_swarm)

    p_sa = sub.add_parser("swarm-arena", help="Run 5-Campaign Adversarial Multi-Robot Swarm Red-Team Arena & signed OIF-v2 bundle")
    p_sa.set_defaults(func=_cmd_swarm_arena)

    p_auc = sub.add_parser("swarm-auction", help="Run Governed Multi-Robot VCG Task-Allocation & Auction Market suite with signed OIF-v2 proofs")
    p_auc.set_defaults(func=_cmd_swarm_auction)

    p_shb = sub.add_parser("swarm-hil-bus", help="Run Real-Time HIL Multi-Robot CAN-FD/EtherCAT Swarm Bus Simulator (CRC-16, STO, CBF, p99 < 50us)")
    p_shb.add_argument("--cycles", type=int, default=250)
    p_shb.set_defaults(func=_cmd_swarm_hil_bus)

    p_fu = sub.add_parser("fleet-underwrite", help="Run Continuous Fleet Compliance & Actuarial Insurance Underwriting Engine (AAA-DECLINED + Merkle certs)")
    p_fu.set_defaults(func=_cmd_fleet_underwrite)

    p_wv = sub.add_parser("wasm-verify", help="Build & verify offline Go/WebAssembly Verifier Bundle (js/wasm magic header, SHA-256, HMAC, 9 embodiments)")
    p_wv.set_defaults(func=_cmd_wasm_verify)

    p_tg2 = sub.add_parser("teleop-governor", help="Run Governed Human-in-the-Loop Teleoperation & Shared-Autonomy Governor suite with signed OIF-v2")
    p_tg2.set_defaults(func=_cmd_teleop_governor)

    p_stl = sub.add_parser("stl-mission", help="Run Quantitative Signal Temporal Logic (STL) Multi-Robot Mission Verifier & counterexample gate")
    p_stl.set_defaults(func=_cmd_stl_mission)

    p_td = sub.add_parser("twin-drift", help="Run Continuous Sim-to-Real Digital-Twin Drift & OOD Detector (Wasserstein-1 + Page-Hinkley 3-tier)")
    p_td.set_defaults(func=_cmd_twin_drift)

    p_gd = sub.add_parser("go-daemon", help="Verify Native Go Zero-Dep OIF-v2 HTTP Verification Daemon (-race + js/wasm + 5 endpoints)")
    p_gd.set_defaults(func=_cmd_go_daemon)

    p_ea = sub.add_parser("enclave-attest", help="Run Air-Gapped Edge Enclave & TPM 2.0 Remote Attestation suite (PCR[0,4,7,15], anti-downgrade, OIF-v2)")
    p_ea.set_defaults(func=_cmd_enclave_attest)

    p_sf = sub.add_parser("sensor-firewall", help="Run Multi-Modal Sensor-Fusion Spoof & Byzantine Fault Firewall suite (LiDAR/Depth/IMU/Odom)")
    p_sf.set_defaults(func=_cmd_sensor_firewall)

    p_ac = sub.add_parser("auto-calibrate", help="Run Closed-Loop Sim-to-Real Auto-Calibrator & Monotonic Envelope Tightener suite")
    p_ac.set_defaults(func=_cmd_auto_calibrate)

    p_gs = sub.add_parser("go-stream", help="Verify Native Go O(1)-Memory Streaming NDJSON Wire-Protocol Verifier (-race + js/wasm)")
    p_gs.set_defaults(func=_cmd_go_stream)

    p_cb = sub.add_parser("century-bench", help="Run End-to-End 6-Layer Open-Robotics Stack Century Grand-Challenge Orchestrator & Merkle Ledger")
    p_cb.set_defaults(func=_cmd_century_bench)

    p_re = sub.add_parser("regulator-export", help="Compile Multi-Region GSN Regulator Safety Case (EU AI Act / ISO 10218 / ISO 26262 / IEC 61508 / DO-178C)")
    p_re.set_defaults(func=_cmd_regulator_export)

    p_pl = sub.add_parser("parity-ledger", help="Verify & seal 9-Embodiment Cross-Language Bit-Exact Parity & Formal Invariance Master Ledger")
    p_pl.set_defaults(func=_cmd_parity_ledger)

    p_cg = sub.add_parser("century-go", help="Run Native Go Century Unified Conformance Suite (0 external deps, 9/9 embodiments, HTTP + NDJSON + WASM)")
    p_cg.set_defaults(func=_cmd_century_go)

    p_ts = sub.add_parser("thermal-shield", help="Run Battery / Thermal Runaway & Power-Envelope Safety Shield suite (dT/dt cutoff + 3-tier derating)")
    p_ts.set_defaults(func=_cmd_thermal_shield)

    p_mp = sub.add_parser("model-provenance", help="Run VLA Foundation-Model Weight Provenance & SLSA Supply-Chain Gate (Merkle + SLSA L3 + canary)")
    p_mp.set_defaults(func=_cmd_model_provenance)

    p_hrc = sub.add_parser("hrc-governor", help="Run Human-Robot Collaboration ISO/TS 15066 Proxemics & Biomechanical Force Governor suite")
    p_hrc.set_defaults(func=_cmd_hrc_governor)

    p_gm = sub.add_parser("go-merkle", help="Verify Native Go Domain-Separated Selective-Disclosure Merkle Audit Engine (-race + js/wasm)")
    p_gm.set_defaults(func=_cmd_go_merkle)

    p_gu = sub.add_parser("geofence-utm", help="Run Multi-Zone 3D Geofence & 4D Corridor UTM Deconfliction Engine suite with signed OIF-v2")
    p_gu.set_defaults(func=_cmd_geofence_utm)

    p_op = sub.add_parser("ota-patcher", help="Run Cryptographic Fleet OTA A/B Delta Patcher & Atomic Bank Rollback Gate suite")
    p_op.set_defaults(func=_cmd_ota_patcher)

    p_fs2 = sub.add_parser("fmea-stpa", help="Run Automated Deterministic FMEA / STPA Hazard-Matrix & Residual-Risk Analyzer suite")
    p_fs2.set_defaults(func=_cmd_fmea_stpa)

    p_gc = sub.add_parser("go-crl", help="Verify Native Go Zero-Dep Ed25519 Trust-Root Rotation & CRL Verifier (-race + js/wasm)")
    p_gc.set_defaults(func=_cmd_go_crl)

    p_r2r = sub.add_parser("r2r-broadcast", help="Run Cryptographic R2R / V2X Safety-Broadcast & Intent-Sharing Protocol suite with signed OIF-v2")
    p_r2r.set_defaults(func=_cmd_r2r_broadcast)

    p_es = sub.add_parser("energy-scheduler", help="Run Safety-Constrained Multi-Robot Energy & Charging-Dock Scheduler suite (no-stranding + breaker cap)")
    p_es.set_defaults(func=_cmd_energy_scheduler)

    p_rv = sub.add_parser("rv-monitor", help="Run Deterministic Online O(1)-Memory Runtime Verification (ptMTL/LTL3) Monitor suite")
    p_rv.set_defaults(func=_cmd_rv_monitor)

    p_gw = sub.add_parser("go-wire", help="Verify Native Go Zero-Dep Compact Binary OIF-v2 Wire Codec (-race + js/wasm + 9 embodiments)")
    p_gw.set_defaults(func=_cmd_go_wire)

    p_bbr = sub.add_parser("blackbox-recorder", help="Run Cryptographic Tamper-Proof Black-Box Flight Recorder & Post-Incident Reconstructor suite")
    p_bbr.set_defaults(func=_cmd_blackbox_recorder)

    p_ti = sub.add_parser("tenant-isolation", help="Run Multi-Tenant Robotic Workcell Isolation & Zero-Trust Capability RBAC suite")
    p_ti.set_defaults(func=_cmd_tenant_isolation)

    p_wg = sub.add_parser("wear-governor", help="Run Predictive Actuator Wear, Palmgren-Miner Fatigue & LOTO Maintenance Governor suite")
    p_wg.set_defaults(func=_cmd_wear_governor)

    p_gt = sub.add_parser("go-timeline", help="Verify Native Go Zero-Dep Multi-Robot OIF-v2 Timeline & Hash-Chain Gap Reconstructor (-race + js/wasm)")
    p_gt.set_defaults(func=_cmd_go_timeline)

    p_pqc = sub.add_parser("pqc-verify", help="Run Post-Quantum Hash-Based (WOTS+/XMSS) Hybrid OIF-v2 Signature & Anti-Reuse suite")
    p_pqc.set_defaults(func=_cmd_pqc_verify)

    p_cb2 = sub.add_parser("comms-blackout", help="Run RF Jamming, Comms-Blackout & Autonomous Safe-Return (Limp-Home) Governor suite")
    p_cb2.set_defaults(func=_cmd_comms_blackout)

    p_scd = sub.add_parser("safety-case-diff", help="Run Deterministic Safety-Case Delta & Cross-Version Regression Diff Compiler suite")
    p_scd.set_defaults(func=_cmd_safety_case_diff)

    p_gf = sub.add_parser("go-fuzz", help="Run Native Go 2,400-Input Property & Fuzz Conformance Suite (-race + js/wasm)")
    p_gf.set_defaults(func=_cmd_go_fuzz)

    p_cl = sub.add_parser("coop-load", help="Run Multi-Robot Shared-Payload & Cooperative Load-Balance Safety Shield suite")
    p_cl.set_defaults(func=_cmd_coop_load)

    p_ss = sub.add_parser("shadow-splitter", help="Run Deterministic Shadow-A/B Policy Traffic Splitter & Instant Safety-Regression Demoter suite")
    p_ss.set_defaults(func=_cmd_shadow_splitter)

    p_qc = sub.add_parser("quorum-ceremony", help="Run M-of-N Quorum Key-Custody & HSM Signing Ceremony Engine suite (3-of-5 custodians)")
    p_qc.set_defaults(func=_cmd_quorum_ceremony)

    p_gq = sub.add_parser("go-quorum", help="Verify Native Go Zero-Dep M-of-N Ed25519 Quorum Receipt Verifier (-race + js/wasm)")
    p_gq.set_defaults(func=_cmd_go_quorum)

    p_tg3 = sub.add_parser("tactile-grasp", help="Run Tactile Slip & Fragile-Object Grasp-Force Safety Shield suite (Coulomb cone + anti-crush)")
    p_tg3.set_defaults(func=_cmd_tactile_grasp)

    p_bi = sub.add_parser("building-interlock", help="Run Building-Systems PLC Interlock Governor suite (elevator/fire-door/conveyor + fire-alarm override)")
    p_bi.set_defaults(func=_cmd_building_interlock)

    p_sg = sub.add_parser("sbom-gate", help="Run Software Supply-Chain CycloneDX 1.5 SBOM & Zero-Trust Policy Gate suite")
    p_sg.set_defaults(func=_cmd_sbom_gate)

    p_gbd = sub.add_parser("go-bundle-diff", help="Verify Native Go Zero-Dep OIF-v2 Structural Bundle Diff & Tamper Locator (-race + js/wasm)")
    p_gbd.set_defaults(func=_cmd_go_bundle_diff)

    p_rr = sub.add_parser("residency-redactor", help="Run Cross-Border Data Residency & Biometric/PII Telemetry Redaction Governor suite (EU/US/JP)")
    p_rr.set_defaults(func=_cmd_residency_redactor)

    p_as = sub.add_parser("acoustic-shield", help="Run Acoustic & Ultrasonic Noise-Exposure Safety Shield suite (OSHA/NIOSH dBA + hospital quiet-zone)")
    p_as.set_defaults(func=_cmd_acoustic_shield)

    p_ft = sub.add_parser("fault-tree", help="Run Deterministic Fault-Tree Analysis & Minimal Cut-Set Probability Verifier suite (IEC 61508 SIL-2/3/4)")
    p_ft.set_defaults(func=_cmd_fault_tree)

    p_gr = sub.add_parser("go-residency", help="Verify Native Go Zero-Dep Telemetry PII & Cross-Border Residency Scanner (-race + js/wasm)")
    p_gr.set_defaults(func=_cmd_go_residency)

    p_ax = sub.add_parser("atex-shield", help="Run Hazardous-Atmosphere & ATEX/IECEx Intrinsically-Safe Energy Governor suite (Zone 0/1/2 + T1..T6)")
    p_ax.set_defaults(func=_cmd_atex_shield)

    p_ir = sub.add_parser("intersection-row", help="Run Dynamic Fleet Traffic-Intersection & Deadlock-Free Right-of-Way Reservation Governor suite")
    p_ir.set_defaults(func=_cmd_intersection_row)

    p_fd = sub.add_parser("fmeda-dc", help="Run ISO 26262 / IEC 61508 FMEDA & Hardware Diagnostic-Coverage (SPFM/LFM/PMHF) Verifier suite")
    p_fd.set_defaults(func=_cmd_fmeda_dc)

    p_ge = sub.add_parser("go-envelope", help="Verify Native Go Zero-Dep OIF-v2 Canonical Policy-Envelope & Rate-Limit Verifier (-race + js/wasm)")
    p_ge.set_defaults(func=_cmd_go_envelope)

    p_sb = sub.add_parser("sesqui-bench", help="Run Sesquicentennial 10-Domain End-to-End Physical-AI Safety-Stack Orchestrator (v105..v145)")
    p_sb.set_defaults(func=_cmd_sesqui_bench)

    p_grm = sub.add_parser("global-reg-matrix", help="Run Global Multi-Jurisdiction 6-Standard Regulatory Harmonization Matrix compiler")
    p_grm.set_defaults(func=_cmd_global_reg_matrix)

    p_agc = sub.add_parser("ag-contract", help="Run Formal Compositional Assume-Guarantee (A/G) Contract Verifier suite")
    p_agc.set_defaults(func=_cmd_ag_contract)

    p_sgo = sub.add_parser("sesqui-go", help="Verify Native Go Zero-Dep Sesquicentennial Unified Conformance Matrix (-race + js/wasm)")
    p_sgo.set_defaults(func=_cmd_sesqui_go)

    p_ag = sub.add_parser("agri-shield", help="Run ISO 18497 / ASABE Autonomous Agriculture & Forestry Safety Shield suite")
    p_ag.set_defaults(func=_cmd_agri_shield)

    p_ghv = sub.add_parser("grid-hv-shield", help="Run NFPA 70E / IEEE 516 Autonomous Energy-Grid & High-Voltage Substation Shield suite")
    p_ghv.set_defaults(func=_cmd_grid_hv_shield)

    p_mn = sub.add_parser("mining-shield", help="Run ISO 17757 / MSHA Autonomous Mining & Excavation Safety Shield suite")
    p_mn.set_defaults(func=_cmd_mining_shield)

    p_mp = sub.add_parser("maritime-shield", help="Run COLREGs & Autonomous Port-Crane Logistics Safety Shield suite")
    p_mp.set_defaults(func=_cmd_maritime_shield)

    p_gd = sub.add_parser("go-domains", help="Verify Native Go Zero-Dep 4-Domain Critical-Infrastructure Envelope Verifier (-race + js/wasm)")
    p_gd.set_defaults(func=_cmd_go_domains)

    p_rt = sub.add_parser("rail-transit-shield", help="Run EN 50126 / EN 50129 / PTC Autonomous Rail & Transit Safety Shield suite")
    p_rt.set_defaults(func=_cmd_rail_transit_shield)

    p_cr = sub.add_parser("clinical-robot-shield", help="Run IEC 60601 / ISO 13482 / USP <797> Clinical & Pharmacy Robot Shield suite")
    p_cr.set_defaults(func=_cmd_clinical_robot_shield)

    p_fc = sub.add_parser("fab-cryo-shield", help="Run SEMI S2/S8 Semiconductor-Fab OHT & Cryogenic Cleanroom Shield suite")
    p_fc.set_defaults(func=_cmd_fab_cryo_shield)

    p_sd = sub.add_parser("sar-disaster-shield", help="Run Wildfire, Search-and-Rescue & Disaster-Zone Robot Shield suite")
    p_sd.set_defaults(func=_cmd_sar_disaster_shield)

    p_gwo = sub.add_parser("go-world-os", help="Verify Native Go Zero-Dep 101-Track World-OS Domain Verifier (-race + js/wasm)")
    p_gwo.set_defaults(func=_cmd_go_world_os)

    p_ie = sub.add_parser("incident-exchange", help="Run Cross-Org Federated Near-Miss Threat-Intelligence Exchange suite (k>=3, zero PII)")
    p_ie.set_defaults(func=_cmd_incident_exchange)

    p_io = sub.add_parser("insurance-oracle", help="Run Real-Time Parametric Robotics Insurance & Risk-Pool Oracle suite")
    p_io.set_defaults(func=_cmd_insurance_oracle)

    p_ic = sub.add_parser("invariant-compiler", help="Run Closed-Loop Field-Incident to Formal-Invariant Synthesis Compiler suite")
    p_ic.set_defaults(func=_cmd_invariant_compiler)

    p_gf = sub.add_parser("go-federation", help="Verify Native Go Zero-Dep Cross-Org Federation & Parametric Claim Verifier (-race + js/wasm)")
    p_gf.set_defaults(func=_cmd_go_federation)

    p_sc = sub.add_parser("sensor-coc", help="Run Cryptographic Sensor-to-Actuator Chain-of-Custody Attestation suite (<= 50 ms)")
    p_sc.set_defaults(func=_cmd_sensor_coc)

    p_i4 = sub.add_parser("iso42001-gate", help="Run ISO/IEC 42001 & EU AI Act Post-Market Drift-Revocation Lifecycle Gate suite")
    p_i4.set_defaults(func=_cmd_iso42001_gate)

    p_cb = sub.add_parser("cbf-arbiter", help="Run Deterministic Multi-Agent Control Barrier Function (CBF) Conflict Arbiter suite")
    p_cb.set_defaults(func=_cmd_cbf_arbiter)

    p_gcc = sub.add_parser("go-coc-cbf", help="Verify Native Go Zero-Dep Sensor-CoC & Pairwise CBF Verifier (-race + js/wasm)")
    p_gcc.set_defaults(func=_cmd_go_coc_cbf)

    p_pi = sub.add_parser("pilot-init", help="Scaffold a zero-Python external consumer repo wired to gpai-policy-gate")
    p_pi.add_argument("target_dir", type=Path, help="Directory to scaffold the consumer repo in")
    p_pi.set_defaults(func=_cmd_pilot_init)

    p_ver_cmd = sub.add_parser("version", help="Print GPAI version, Python runtime, and native C99/Rust/Go capabilities")
    p_ver_cmd.add_argument("--json", action="store_true", help="Emit JSON output")
    p_ver_cmd.add_argument("--root", type=Path, default=_repo_root())
    p_ver_cmd.set_defaults(func=_cmd_version)

    p_cpl = sub.add_parser("completion", help="Emit shell completion script for bash or zsh")
    p_cpl.add_argument("shell", choices=("bash", "zsh"), help="Target shell")
    p_cpl.set_defaults(func=_cmd_completion)

    p_dg = sub.add_parser("docs-gen", help="Generate deterministic docs/CLI_REFERENCE.md from the live CLI parser")
    p_dg.add_argument("--output", type=Path, default=None, help="Write Markdown to path instead of stdout")
    p_dg.set_defaults(func=_cmd_docs_gen)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
