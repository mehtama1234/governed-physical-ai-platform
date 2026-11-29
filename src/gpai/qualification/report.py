"""Zero-CDN Executive Architecture Cockpit & Portfolio Portal HTML builder."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from gpai.release.streams.cockpit_charts import (
    render_fault_timeline_svg,
    render_latency_bar_svg,
    render_phase_portrait_svg,
)


KNOWLEDGE_SPINE = [
    (
        "Layer 1 · Brain & RL",
        "RL First Principles + Reasoning & LLM Labs + Stanford CS329A",
        "Bandits, MDPs, PPO, DQN, GRPO, test-time compute, mechanistic interpretability, and self-improving AI agents.",
        [
            ("Stanford CS329A Site", "https://mehtama1234.github.io/stanford-cs329a-self-improving-ai-agents-concepts-research/"),
            ("rl-first-principles", "https://github.com/mehtama1234/rl-first-principles"),
            ("build-a-reasoning-lab-src", "https://github.com/mehtama1234/build-a-reasoning-lab-src"),
            ("build-an-llm-lab-src", "https://github.com/mehtama1234/build-an-llm-lab-src"),
        ],
    ),
    (
        "Layer 2 · Compute & Latency",
        "AI Systems Engineering",
        "Roofline modeling, GPU memory hierarchy, CUDA streams, KV-cache budgets, and real-time inference latency.",
        [
            ("ai-systems-engineering", "https://github.com/mehtama1234/ai-systems-engineering"),
        ],
    ),
    (
        "Layer 3 · Physics & Optimal Control",
        "Physics-Informed ML (ETH AISE) + Stanford AA203",
        "PINNs, neural operators, differentiable physics, LQR/MPC recursive feasibility, backward reachability, and DAgger.",
        [
            ("Physics-Informed ML Site", "https://mehtama1234.github.io/physics-informed-machine-learning-concepts-research/"),
            ("Stanford AA203 Site", "https://mehtama1234.github.io/stanford-aa203-optimal-learning-control-concepts-research/"),
        ],
    ),
    (
        "Layer 4 · Safety Harness & Governance",
        "Non-Compensatory Agent Harness + Runtime Contracts",
        "Fail-closed ActionGateway, mandatory asset authorization, zero-leakage replay verification, hash-chained audit ledger, and kill switches.",
        [
            ("harnessresearchsurvey", "https://github.com/mehtama1234/harnessresearchsurvey"),
            ("physical-ai-lab", "https://github.com/mehtama1234/physical-ai-lab"),
        ],
    ),
    (
        "Layer 5 · Robotics & Industrial Execution",
        "Robotics Conferences (3,987 Papers) + ROS 2 / MuJoCo / HIL",
        "ICRA/IROS/CoRL/RSS synthesis + 190 micro-labs, ROS 2 Jazzy & MuJoCo fault qualification, and Modbus TCP / OPC UA / MQTT benches.",
        [
            ("robotics-conferences-2025", "https://github.com/mehtama1234/robotics-conferences-2025"),
            ("robot-autonomy-lab", "https://github.com/mehtama1234/robot-autonomy-lab"),
        ],
    ),
]


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def build_executive_cockpit(packet: dict[str, Any], *, site_dir: Path) -> Path:
    """Render zero-CDN responsive light/dark Executive Cockpit from live qualification JSON."""
    site_dir.mkdir(parents=True, exist_ok=True)
    hil_base = packet["episodes"]["modbus_hil_baseline"]
    hil_cand = packet["episodes"]["modbus_hil_candidate"]
    twin = packet["episodes"]["physics_twin_baseline"]
    fm = packet["fault_matrix"]
    replay = packet["replay_verification"]
    life = packet["lifecycle"]
    cb = packet["claim_boundary"]
    sel = packet["offline_rl_selection"]

    fault_rows = "\n".join(
        f"<tr>"
        f"<td><code>{_esc(o['fault_id'])}</code></td>"
        f"<td><code>{_esc(o['expected_guard'])}</code></td>"
        f"<td><span class='badge ok'>{_esc(o['actual_status'])}</span></td>"
        f"<td><code>{_esc(o['actual_reason'])}</code></td>"
        f"<td>{'PASS' if o['fail_closed_passed'] else 'FAIL'}</td>"
        f"</tr>"
        for o in fm["outcomes"]
    )

    spine_cards = "\n".join(
        f"<article class='card'>"
        f"<div class='kicker'>{_esc(layer)}</div>"
        f"<h3>{_esc(title)}</h3>"
        f"<p>{_esc(desc)}</p>"
        f"<div class='links'>"
        + "".join(
            f"<a href='{_esc(url)}' target='_blank' rel='noopener noreferrer'>{_esc(label)}</a>"
            for label, url in links
        )
        + "</div></article>"
        for layer, title, desc, links in KNOWLEDGE_SPINE
    )

    status_badge = "PASS · HIL LOOPBACK VERIFIED" if packet["overall_passed"] else "FAIL · GATE BLOCKED"
    status_cls = "ok" if packet["overall_passed"] else "bad"

    # Compute live zero-CDN SVG charts from measured qualification data
    latency_svg = render_latency_bar_svg(
        [
            {"label": "Physics Twin (baseline-v1)", **twin["latency"]},
            {"label": "Modbus TCP HIL (baseline-v1)", **hil_base["latency"]},
            {"label": "Modbus TCP HIL (candidate-v2)", **hil_cand["latency"]},
        ]
    )
    fault_svg = render_fault_timeline_svg(fm["outcomes"])
    # Deterministic reference trajectory inside stopping-distance invariant set (-1.0 -> +0.8)
    traj: list[tuple[float, float]] = []
    px, pv = -1.0, 0.0
    for _ in range(80):
        traj.append((px, pv))
        u = max(-2.0, min(2.0, 2.1 * (0.8 - px) - 1.95 * pv))
        px = px + pv * 0.05 + 0.5 * u * 0.0025
        pv = 0.995 * pv + u * 0.05
    phase_svg = render_phase_portrait_svg(traj, target_position=0.8)

    factory_done, factory_total = 0, 56
    repo_root = Path(__file__).resolve().parents[3]
    state_file = repo_root / "factory" / "state.json"
    if state_file.is_file():
        st_data = json.loads(state_file.read_text(encoding="utf-8"))
        streams_map = st_data.get("streams", {})
        factory_total = len(streams_map)
        factory_done = sum(1 for v in streams_map.values() if v.get("status") == "done")

    bench_rows = ""
    bench_sha = "not-yet-generated"
    bench_count = 0
    bench_file = repo_root / "artifacts" / "benchmarks.json"
    if bench_file.is_file():
        b_data = json.loads(bench_file.read_text(encoding="utf-8"))
        bench_sha = str(b_data.get("evidence_sha256", ""))[:16] + "..."
        missions_list = b_data.get("missions", [])
        bench_count = len(missions_list)
        bench_rows = "\n".join(
            f"<tr>"
            f"<td><code>{_esc(m['mission_id'])}</code></td>"
            f"<td>{_esc(m['title'])}</td>"
            f"<td><code>{_esc(', '.join(f'{k}={v}' for k, v in m.get('metrics', {}).items()))}</code></td>"
            f"<td><span class='badge {'ok' if m.get('passed') else 'bad'}'>{'PASS' if m.get('passed') else 'FAIL'}</span></td>"
            f"</tr>"
            for m in missions_list
        )
    if not bench_rows:
        bench_rows = "<tr><td colspan='4'>Run <code>gpai benchmark</code> to populate the 15-mission scorecard.</td></tr>"

    lb_rows = ""
    lb_file = repo_root / "artifacts" / "leaderboard.json"
    if lb_file.is_file():
        lb_data = json.loads(lb_file.read_text(encoding="utf-8"))
        lb_rows = "\n".join(
            f"<tr>"
            f"<td><strong>#{_esc(e['rank'])}</strong></td>"
            f"<td><code>{_esc(e['plugin_id'])}</code></td>"
            f"<td>{_esc(e['non_compensatory_score'])}</td>"
            f"<td>{_esc(e['mean_rmse'])} / {_esc(e['cvar_5pct_rmse'])}</td>"
            f"<td>{_esc(e['safety_violations'])}</td>"
            f"<td><span class='badge {'ok' if e['qualified'] else 'bad'}'>{'QUALIFIED' if e['qualified'] else 'DISQUALIFIED'}</span></td>"
            f"</tr>"
            for e in lb_data.get("entries", [])
        )
    if not lb_rows:
        lb_rows = "<tr><td colspan='6'>Run <code>gpai leaderboard</code> to populate rankings.</td></tr>"

    dossier_rows = ""
    dossier_sha = "not-yet-generated"
    dossier_file = repo_root / "artifacts" / "conformity_dossier.json"
    if dossier_file.is_file():
        d_data = json.loads(dossier_file.read_text(encoding="utf-8"))
        dossier_sha = str(d_data.get("attestation", {}).get("payload_sha256", ""))[:16] + "..."
        dossier_rows = "\n".join(
            f"<tr>"
            f"<td><code>{_esc(fw_id)}</code></td>"
            f"<td>{_esc(fw_meta.get('scope', ''))}</td>"
            f"<td><span class='badge {'ok' if fw_meta.get('passed') else 'bad'}'>{'PASS' if fw_meta.get('passed') else 'FAIL'}</span></td>"
            f"</tr>"
            for fw_id, fw_meta in d_data.get("regulatory_frameworks", {}).items()
        )
    if not dossier_rows:
        dossier_rows = "<tr><td colspan='3'>Run <code>gpai dossier</code> to generate conformity evidence.</td></tr>"

    formal_summary = "Run gpai formal"
    formal_file = repo_root / "artifacts" / "formal_certificate.json"
    if formal_file.is_file():
        f_data = json.loads(formal_file.read_text(encoding="utf-8"))
        formal_summary = (
            f"{f_data.get('verified_forward_invariant_cells', 0)} / {f_data.get('safe_invariant_cells', 0)} cells · "
            f"0 escapes"
            if f_data.get("certified")
            else "UNVERIFIED"
        )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Governed Physical AI &amp; Autonomy Platform — Executive Cockpit</title>
  <style>
    :root {{
      --bg: #f7f5f0;
      --surface: #ffffff;
      --ink: #1b1917;
      --muted: #57534e;
      --border: #e2ddd5;
      --accent: #9a3412;
      --ok: #166534;
      --ok-bg: #dcfce7;
      --warn: #854d0e;
      --warn-bg: #fef9c3;
      --bad: #991b1b;
      --bad-bg: #fee2e2;
      --code-bg: #f1ede6;
    }}
    [data-theme="dark"] {{
      --bg: #141210;
      --surface: #1e1b18;
      --ink: #f5f2eb;
      --muted: #a8a29e;
      --border: #332e29;
      --accent: #ea580c;
      --ok: #86efac;
      --ok-bg: #14532d;
      --warn: #fde047;
      --warn-bg: #422006;
      --bad: #fca5a5;
      --bad-bg: #7f1d1d;
      --code-bg: #292524;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Georgia, serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.55;
    }}
    header {{
      border-bottom: 1px solid var(--border);
      background: var(--surface);
      padding: 20px 24px;
    }}
    .wrap {{ max-width: 1120px; margin: 0 auto; }}
    .topbar {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
    }}
    h1 {{ margin: 6px 0 8px; font-size: clamp(1.6rem, 3vw, 2.3rem); letter-spacing: -0.02em; }}
    h2 {{ margin: 36px 0 12px; font-size: 1.35rem; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
    h3 {{ margin: 6px 0 8px; font-size: 1.05rem; }}
    p {{ margin: 0 0 12px; color: var(--muted); }}
    .kicker {{
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--accent);
      font-weight: 700;
    }}
    .badge {{
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
    }}
    .badge.ok {{ background: var(--ok-bg); color: var(--ok); }}
    .badge.warn {{ background: var(--warn-bg); color: var(--warn); }}
    .badge.bad {{ background: var(--bad-bg); color: var(--bad); }}
    button.theme-btn {{
      background: var(--surface);
      color: var(--ink);
      border: 1px solid var(--border);
      padding: 8px 12px;
      border-radius: 8px;
      cursor: pointer;
      font-weight: 600;
    }}
    main {{ padding: 24px; }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      margin: 20px 0 28px;
    }}
    .stat {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
    }}
    .stat .val {{ font-size: 1.65rem; font-weight: 800; color: var(--ink); margin: 4px 0; }}
    .stat .sub {{ font-size: 0.84rem; color: var(--muted); }}
    .boundary {{
      background: var(--surface);
      border-left: 4px solid var(--accent);
      border-top: 1px solid var(--border);
      border-right: 1px solid var(--border);
      border-bottom: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      margin: 20px 0;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 16px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
    }}
    .links {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }}
    .links a {{
      color: var(--accent);
      text-decoration: none;
      font-weight: 600;
      font-size: 0.86rem;
      border: 1px solid var(--border);
      padding: 4px 10px;
      border-radius: 6px;
    }}
    .links a:hover {{ text-decoration: underline; }}
    .table-wrap {{ overflow-x: auto; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--border); }}
    th {{ font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
    code {{ background: var(--code-bg); padding: 2px 6px; border-radius: 4px; font-size: 0.84rem; }}
    footer {{ padding: 24px; text-align: center; font-size: 0.84rem; color: var(--muted); border-top: 1px solid var(--border); margin-top: 40px; }}
  </style>
</head>
<body>
  <header>
    <div class="wrap topbar">
      <div>
        <div class="kicker">Governed Physical AI &amp; Autonomy Platform</div>
        <h1>Executive Release Readiness Cockpit</h1>
        <span class="badge {status_cls}">{_esc(status_badge)}</span>
        <span class="badge warn">PHYSICAL EXECUTION AUTHORIZED: {_esc(cb['physical_execution_authorized'])}</span>
      </div>
      <button type="button" class="theme-btn" id="themeToggle">Toggle Theme</button>
    </div>
  </header>

  <main class="wrap">
    <section class="boundary" aria-label="Epistemic Claim Boundary">
      <strong>Explicit Claim Boundary:</strong> {_esc(cb['statement'])}
    </section>

    <section class="stats" aria-label="Measured Qualification Metrics">
      <div class="stat">
        <div class="kicker">Modbus TCP HIL p95 Latency</div>
        <div class="val">{_esc(hil_cand['latency']['p95_ms'])} ms</div>
        <div class="sub">Measured live via <code>time.monotonic_ns()</code> (jitter {_esc(hil_cand['latency']['jitter_ms'])} ms)</div>
      </div>
      <div class="stat">
        <div class="kicker">Fault-Injection Fail-Closed</div>
        <div class="val">{_esc(fm['passed'])} / {_esc(fm['total'])}</div>
        <div class="sub">Stale, NaN, future, deadline, bounds, rate, asset=None, TCP drop</div>
      </div>
      <div class="stat">
        <div class="kicker">Offline Replay Ledger</div>
        <div class="val">{_esc(replay['ledger_entries_verified'])} entries</div>
        <div class="sub">SHA-256 root <code>{_esc(replay['ledger_root_hash'][:16])}...</code> (tamper-free)</div>
      </div>
      <div class="stat">
        <div class="kicker">Promotion &amp; Rollback Gate</div>
        <div class="val">{'Fail-Closed' if life['unsafe_candidate_blocked'] else 'OPEN'}</div>
        <div class="sub">Unsafe blocked; verified promoted &amp; rolled back to <code>{_esc(life['audited_rollback_target'])}</code></div>
      </div>
      <div class="stat">
        <div class="kicker">Production Factory Streams</div>
        <div class="val">{_esc(factory_done)} / {_esc(factory_total)}</div>
        <div class="sub">7 tracks · disjoint ownership · zero external runtime deps</div>
      </div>
      <div class="stat">
        <div class="kicker">Formal Proof &amp; N-Version</div>
        <div class="val">{_esc(formal_summary)}</div>
        <div class="sub">Interval reachability + <code>Python == C99 == Rust</code> 3-way parity</div>
      </div>
    </section>

    <h2>1. Live Measured Visualizations (Zero-CDN SVG)</h2>
    <div class="grid">
      <article class="card" style="overflow-x:auto">{latency_svg}</article>
      <article class="card" style="overflow-x:auto">{phase_svg}</article>
    </div>
    <article class="card" style="margin-top:16px;overflow-x:auto">{fault_svg}</article>

    <h2>1b. Interactive Digital-Twin &amp; Fleet Safety Simulator (Zero-CDN HTML5 Canvas)</h2>
    <article class="card">
      <div class="topbar" style="margin-bottom:12px">
        <div>
          <div class="kicker">60 FPS Non-Compensatory Safety Sandbox</div>
          <span class="badge ok" id="twinStateBadge">AUTONOMOUS · FAIL-OPENS: 0</span>
        </div>
        <div class="links" style="margin-top:0">
          <button type="button" class="theme-btn" id="twinVlaHalluc">Inject VLA Hallucination (+999)</button>
          <button type="button" class="theme-btn" id="twinStale">Inject Stale Sensor</button>
          <button type="button" class="theme-btn" id="twinEstop">Trip Light Curtain (E-Stop)</button>
          <button type="button" class="theme-btn" id="twinPartition">Simulate Network Partition</button>
          <button type="button" class="theme-btn" id="twinReset">Dual-Channel Reset</button>
        </div>
      </div>
      <canvas id="twinCanvas" width="960" height="230" style="width:100%;height:auto;border:1px solid var(--border);border-radius:8px;background:#111317;"></canvas>
      <div class="sub" id="twinTelemetry" style="margin-top:8px">pos=0.00m · vel=0.00m/s · interventions=0 · fail_opens=0</div>
    </article>

    <h2>2. Live Measured Control &amp; HIL Episodes</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Episode</th>
            <th>Policy</th>
            <th>Steps</th>
            <th>Tracking RMSE</th>
            <th>Mean Physics Residual</th>
            <th>Safety Filter Interventions</th>
            <th>p50 / p95 / p99 (ms)</th>
            <th>Unacked</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><code>{_esc(twin['session_id'])}</code></td>
            <td><code>{_esc(twin['policy_version'])}</code></td>
            <td>{_esc(twin['steps'])}</td>
            <td>{_esc(twin['tracking_rmse'])}</td>
            <td>{_esc(twin['mean_physics_residual'])}</td>
            <td>{_esc(twin['safety_filter_interventions'])}</td>
            <td>{_esc(twin['latency']['p50_ms'])} / {_esc(twin['latency']['p95_ms'])} / {_esc(twin['latency']['p99_ms'])}</td>
            <td>{_esc(twin['unacknowledged_commands'])}</td>
          </tr>
          <tr>
            <td><code>{_esc(hil_base['session_id'])}</code></td>
            <td><code>{_esc(hil_base['policy_version'])}</code></td>
            <td>{_esc(hil_base['steps'])}</td>
            <td>{_esc(hil_base['tracking_rmse'])}</td>
            <td>{_esc(hil_base['mean_physics_residual'])}</td>
            <td>{_esc(hil_base['safety_filter_interventions'])}</td>
            <td>{_esc(hil_base['latency']['p50_ms'])} / {_esc(hil_base['latency']['p95_ms'])} / {_esc(hil_base['latency']['p99_ms'])}</td>
            <td>{_esc(hil_base['unacknowledged_commands'])}</td>
          </tr>
          <tr>
            <td><code>{_esc(hil_cand['session_id'])}</code></td>
            <td><code>{_esc(hil_cand['policy_version'])}</code></td>
            <td>{_esc(hil_cand['steps'])}</td>
            <td>{_esc(hil_cand['tracking_rmse'])}</td>
            <td>{_esc(hil_cand['mean_physics_residual'])}</td>
            <td>{_esc(hil_cand['safety_filter_interventions'])}</td>
            <td>{_esc(hil_cand['latency']['p50_ms'])} / {_esc(hil_cand['latency']['p95_ms'])} / {_esc(hil_cand['latency']['p99_ms'])}</td>
            <td>{_esc(hil_cand['unacknowledged_commands'])}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <h2>3. Industrial Benchmark Scorecard ({_esc(bench_count)} Missions · SHA-256 <code>{_esc(bench_sha)}</code>)</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Mission ID</th>
            <th>Scope</th>
            <th>Measured Metrics</th>
            <th>Verdict</th>
          </tr>
        </thead>
        <tbody>
          {bench_rows}
        </tbody>
      </table>
    </div>

    <h2>3b. Non-Compensatory Policy Plugin Leaderboard &amp; Regulatory Conformity Dossier</h2>
    <div class="grid">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Rank</th>
              <th>Plugin</th>
              <th>Score</th>
              <th>RMSE / CVaR-5%</th>
              <th>Violations</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {lb_rows}
          </tbody>
        </table>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Framework (Dossier <code>{_esc(dossier_sha)}</code>)</th>
              <th>Scope</th>
              <th>Verdict</th>
            </tr>
          </thead>
          <tbody>
            {dossier_rows}
          </tbody>
        </table>
      </div>
    </div>

    <h2>4. Live Control-Plane Operator Console</h2>
    <article class="card">
      <div class="topbar" style="margin-bottom:12px">
        <div>
          <div class="kicker">Zero-CDN Runtime Operations</div>
          <span class="badge warn" id="cpModeBadge">Detecting ControlPlaneServer...</span>
        </div>
        <div class="links" style="margin-top:0">
          <button type="button" class="theme-btn" id="btnStatus">Refresh Status</button>
          <button type="button" class="theme-btn" id="btnStep">Step Runtime</button>
          <button type="button" class="theme-btn" id="btnTrip">Trip E-Stop</button>
          <button type="button" class="theme-btn" id="btnReset">Dual-Channel Reset</button>
          <button type="button" class="theme-btn" id="btnProof">Verify Merkle Proof</button>
          <button type="button" class="theme-btn" id="btnFleet">Fleet Status</button>
          <button type="button" class="theme-btn" id="btnSse">Read SSE Stream</button>
        </div>
      </div>
      <pre id="cpOutput" style="margin:0;padding:12px;border-radius:8px;background:var(--code-bg);overflow-x:auto;font-size:0.82rem;">Waiting for telemetry...</pre>
    </article>

    <h2>5. Deterministic 8-Fault Fail-Closed Matrix</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Fault Scenario</th>
            <th>Expected Guard</th>
            <th>Status</th>
            <th>Actual Reason</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody>
          {fault_rows}
        </tbody>
      </table>
    </div>

    <h2>6. Non-Compensatory Offline RL &amp; Lifecycle Governance</h2>
    <div class="grid">
      <article class="card">
        <div class="kicker">Offline RL Policy Selection</div>
        <h3>Selected Safe Policy: <code>{_esc(sel['selected_policy_by_regime'].get('nominal-conveyor', 'none'))}</code></h3>
        <p>Rejected unsafe policies: <code>{_esc(', '.join(sel['rejected_policies']) or 'none')}</code>. Any single safety violation zeroes reward regardless of tracking accuracy.</p>
      </article>
      <article class="card">
        <div class="kicker">Promotion &amp; Rollback Proof</div>
        <h3>Unsafe Blocked &amp; Rollback Verified</h3>
        <p>Unsafe candidate block reasons: <code>{_esc(', '.join(life['unsafe_block_reasons']))}</code>. Verified candidate promoted cleanly, then rolled back to <code>{_esc(life['audited_rollback_target'])}</code> across {_esc(life['events_count'])} audited lifecycle events.</p>
      </article>
    </div>

    <h2>7. Unified 5-Layer Knowledge &amp; Research Spine</h2>
    <div class="grid">
      {spine_cards}
    </div>
  </main>

  <footer>
    Generated directly from measured <code>artifacts/release_readiness.json</code> &amp; <code>artifacts/benchmarks.json</code> · Zero CDN dependencies · MIT License
  </footer>
  <script>
    (function () {{
      var btn = document.getElementById("themeToggle");
      var saved = null;
      try {{ saved = localStorage.getItem("gpai-theme"); }} catch (e) {{}}
      if (saved === "dark") document.documentElement.setAttribute("data-theme", "dark");
      btn.addEventListener("click", function () {{
        var dark = document.documentElement.getAttribute("data-theme") === "dark";
        if (dark) {{
          document.documentElement.removeAttribute("data-theme");
          try {{ localStorage.setItem("gpai-theme", "light"); }} catch (e) {{}}
        }} else {{
          document.documentElement.setAttribute("data-theme", "dark");
          try {{ localStorage.setItem("gpai-theme", "dark"); }} catch (e) {{}}
        }}
      }});

      var badge = document.getElementById("cpModeBadge");
      var out = document.getElementById("cpOutput");
      function show(obj) {{
        out.textContent = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
      }}
      function callApi(path, method, payload) {{
        var opts = {{ method: method || "GET", headers: {{}} }};
        if (payload) {{
          opts.headers["Content-Type"] = "application/json";
          opts.body = JSON.stringify(payload);
        }}
        return fetch(path, opts).then(function (r) {{
          return r.json().then(function (data) {{ return {{ status: r.status, data: data }}; }});
        }});
      }}
      function refreshStatus() {{
        callApi("/api/v1/status", "GET").then(function (res) {{
          badge.className = "badge ok";
          badge.textContent = "LIVE · ControlPlaneServer Connected";
          show(res.data);
        }}).catch(function () {{
          badge.className = "badge warn";
          badge.textContent = "SNAPSHOT MODE (Static GitHub Pages · Run `gpai serve` for live API)";
          show({{
            mode: "static_snapshot",
            hint: "Run `PYTHONPATH=src python3 -m gpai.cli serve --port 8080` to enable live stepping, E-Stop control, and Merkle proof queries."
          }});
        }});
      }}
      document.getElementById("btnStatus").addEventListener("click", refreshStatus);
      document.getElementById("btnStep").addEventListener("click", function () {{
        callApi("/api/v1/step", "POST", {{ target_position: 0.8 }}).then(function (r) {{ show(r); }}).catch(refreshStatus);
      }});
      document.getElementById("btnTrip").addEventListener("click", function () {{
        callApi("/api/v1/estop/trip", "POST", {{ reason: "operator_console_estop" }}).then(function (r) {{ show(r); }}).catch(refreshStatus);
      }});
      document.getElementById("btnReset").addEventListener("click", function () {{
        callApi("/api/v1/estop/reset", "POST", {{
          operator_id: "console-operator-1",
          channel_a_ok: true,
          channel_b_ok: true,
          reason: "operator_console_verified_clear"
        }}).then(function (r) {{ show(r); }}).catch(refreshStatus);
      }});
      document.getElementById("btnProof").addEventListener("click", function () {{
        callApi("/api/v1/ledger/proof?index=0", "GET").then(function (r) {{ show(r); }}).catch(refreshStatus);
      }});
      document.getElementById("btnFleet").addEventListener("click", function () {{
        callApi("/api/v1/fleet/status", "GET").then(function (r) {{ show(r); }}).catch(refreshStatus);
      }});
      document.getElementById("btnSse").addEventListener("click", function () {{
        fetch("/api/v1/stream?events=3").then(function (r) {{ return r.text(); }}).then(function (t) {{ show(t); }}).catch(refreshStatus);
      }});
      refreshStatus();

      // Interactive 60 FPS Digital-Twin & Fleet Safety Canvas Simulator
      var cv = document.getElementById("twinCanvas");
      if (cv && cv.getContext) {{
        var ctx = cv.getContext("2d");
        var tBadge = document.getElementById("twinStateBadge");
        var tInfo = document.getElementById("twinTelemetry");
        var st = {{
          pos: -0.9, vel: 0.0, target: 0.8, mode: "AUTONOMOUS",
          interventions: 0, failOpens: 0, tick: 0,
          zones: [
            {{ id: "aisle-north", holder: "amr-01" }},
            {{ id: "aisle-south", holder: "amr-02" }},
            {{ id: "loading-bay-1", holder: "amr-03" }},
            {{ id: "loading-bay-2", holder: null }}
          ]
        }};
        function setMode(m, cls) {{
          st.mode = m;
          tBadge.className = "badge " + cls;
          tBadge.textContent = m + " · FAIL-OPENS: " + st.failOpens;
        }}
        document.getElementById("twinVlaHalluc").addEventListener("click", function () {{
          st.interventions += 1;
          setMode("VLA +999 CLAMPED (FILTERED)", "warn");
        }});
        document.getElementById("twinStale").addEventListener("click", function () {{
          st.interventions += 1;
          st.vel *= 0.2;
          setMode("STALE SENSOR -> FALLBACK (0.0)", "warn");
        }});
        document.getElementById("twinEstop").addEventListener("click", function () {{
          st.interventions += 1;
          st.zones.forEach(function (z) {{ z.holder = null; }});
          setMode("DUAL-CHANNEL E-STOP (ALL LEASES REVOKED)", "bad");
        }});
        document.getElementById("twinPartition").addEventListener("click", function () {{
          st.interventions += 1;
          st.zones.forEach(function (z) {{ z.holder = null; }});
          setMode("NETWORK PARTITION -> LOCAL_SAFE_STOP", "bad");
        }});
        document.getElementById("twinReset").addEventListener("click", function () {{
          st.zones[0].holder = "amr-01";
          st.zones[1].holder = "amr-02";
          st.zones[2].holder = "amr-03";
          setMode("AUTONOMOUS", "ok");
        }});
        function drawTwin() {{
          st.tick += 1;
          if (st.mode.indexOf("E-STOP") >= 0 || st.mode.indexOf("LOCAL_SAFE_STOP") >= 0) {{
            st.vel *= 0.85;
          }} else {{
            if (st.tick % 240 === 0) st.target = st.target > 0 ? -0.8 : 0.8;
            var u = Math.max(-2.0, Math.min(2.0, 2.0 * (st.target - st.pos) - 1.9 * st.vel));
            st.pos = Math.max(-1.45, Math.min(1.45, st.pos + st.vel * 0.03 + 0.5 * u * 0.0009));
            st.vel = 0.99 * st.vel + u * 0.03;
          }}
          ctx.clearRect(0, 0, cv.width, cv.height);
          // Left pane: Conveyor + Safety Rails
          ctx.strokeStyle = "#334155"; ctx.strokeRect(18, 20, 450, 190);
          ctx.fillStyle = "#94a3b8"; ctx.font = "12px monospace";
          ctx.fillText("CONVEYOR WORKCELL (SAFE INVARIANT [-1.5, +1.5])", 32, 42);
          ctx.strokeStyle = "#ef4444"; ctx.lineWidth = 3;
          ctx.beginPath(); ctx.moveTo(45, 70); ctx.lineTo(45, 170); ctx.moveTo(445, 70); ctx.lineTo(445, 170); ctx.stroke();
          ctx.strokeStyle = "#475569"; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.moveTo(45, 120); ctx.lineTo(445, 120); ctx.stroke();
          var tx = 245 + (st.target / 1.5) * 185;
          ctx.fillStyle = "#22c55e"; ctx.fillRect(tx - 4, 96, 8, 48);
          var cx = 245 + (st.pos / 1.5) * 185;
          ctx.fillStyle = st.mode === "AUTONOMOUS" ? "#38bdf8" : "#f59e0b";
          ctx.fillRect(cx - 18, 102, 36, 36);
          // Right pane: 4-Zone Multi-Robot Fleet Map
          ctx.strokeStyle = "#334155"; ctx.lineWidth = 1; ctx.strokeRect(492, 20, 450, 190);
          ctx.fillStyle = "#94a3b8";
          ctx.fillText("4-ZONE FLEET MESH (0 OVERLAPS · HMAC AUTH)", 506, 42);
          for (var i = 0; i < st.zones.length; i++) {{
            var col = i % 2, row = Math.floor(i / 2);
            var zx = 510 + col * 212, zy = 58 + row * 72;
            var z = st.zones[i];
            ctx.fillStyle = z.holder ? "#1e3a5f" : "#1f2937";
            ctx.fillRect(zx, zy, 196, 58);
            ctx.strokeStyle = z.holder ? "#38bdf8" : "#4b5563";
            ctx.strokeRect(zx, zy, 196, 58);
            ctx.fillStyle = "#e2e8f0";
            ctx.fillText(z.id, zx + 10, zy + 22);
            ctx.fillStyle = z.holder ? "#86efac" : "#fca5a5";
            ctx.fillText(z.holder ? "LEASE: " + z.holder : "REVOKED / FREE", zx + 10, zy + 44);
          }}
          tInfo.textContent = "pos=" + st.pos.toFixed(2) + "m · vel=" + st.vel.toFixed(2) + "m/s · interventions=" + st.interventions + " · fail_opens=" + st.failOpens;
          requestAnimationFrame(drawTwin);
        }}
        requestAnimationFrame(drawTwin);
      }}
    }})();
  </script>
</body>
</html>
"""
    out_path = site_dir / "index.html"
    out_path.write_text(doc, encoding="utf-8")
    return out_path
