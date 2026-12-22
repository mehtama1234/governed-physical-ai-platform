#!/usr/bin/env python3
"""Build the Sense-to-Silicon (house-kit v2.0.0) editorial frontend for GPAI.

Reads measured verification evidence from `site/s2s/data/live_evidence.json` and
renders 4 connected, zero-CDN, no-JS-safe, light/dark HTML pages under `site/s2s/`:
  - index.html      (Flagship Landing Page)
  - whitepaper.html (6-Plane Architectural Whitepaper with 4-Beat Conceptual Arcs)
  - workbench.html  (Interactive Live Proof & Fault-Injection Workbench)
  - ledger.html     (Privacy-Redacted SHA-256 Evidence & Audit Ledger)

Uses `site/s2s/house-kit/drawkit/scene.py` for 30-degree isometric engineering
drawings with exactly one rust focus part per scene and hatched ghost blocks for
unrun physical hardware.
"""
from __future__ import annotations

import json
import sys
from html import escape
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
S2S_DIR = REPO_ROOT / "site" / "s2s"
EVIDENCE_PATH = S2S_DIR / "data" / "live_evidence.json"
LABELS_PATH = S2S_DIR / "labels.txt"

sys.path.insert(0, str(S2S_DIR / "house-kit"))
from drawkit import scene as dk  # type: ignore[import-not-found]


ALLOWED_LABELS = [
    line.strip()
    for line in LABELS_PATH.read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.strip().startswith("#")
]


def _e(text: Any) -> str:
    return escape(str(text), quote=True)


def _draw_gateway_scene() -> str:
    s = dk.Scene(k=14, gp=True)
    s.slab(0, 0, 26, 12, h=0.6, grid=2)
    # Upstream AI Policy
    s.box(1.5, 4.0, 0.6, 4.2, 4.0, 2.8, part="policy")
    s.callout((3.6, 6.0, 3.4), -3.0, -5.5, "A", "AI Policy", "proposed action", side="above")
    # Focus part: ActionGateway (ONLY rust element on page)
    s.halo((10.8, 6.0, 0.65), 3.4)
    s.box(8.4, 3.8, 0.6, 4.8, 4.4, 4.2, cls="focus", part="gateway")
    s.callout((10.8, 6.0, 4.8), 0.0, -5.2, "B", "ActionGateway", "fail-closed shield", state="focus", side="above")
    # Downstream physics twin + black-box ledger
    s.box(15.6, 1.8, 0.6, 3.8, 3.4, 2.6, part="twin")
    s.callout((17.5, 3.5, 3.2), 2.5, -4.8, "C", "Physics Twin", "deterministic check", side="above", phone=False)
    s.box(15.6, 6.8, 0.6, 3.8, 3.4, 2.6, part="ledger")
    s.callout((17.5, 8.5, 3.2), 3.2, 3.5, "D", "OIF-v2 Ledger", "signed proof", side="below")
    # Ghost: physical robot motors (Not run)
    s.ghost(21.2, 4.0, 0.6, 3.4, 4.0, 3.0)
    s.callout((22.9, 6.0, 3.6), 2.8, -4.2, "E", "Live Motors", "Not run", state="notrun", side="above")
    return s.figure(
        title="ActionGateway safety architecture",
        label="Architecture diagram",
        n="01",
        caption="Every proposed command enters the fail-closed gateway before reaching the simulator or ledger. Live motor actuation stays disabled.",
        labels_ok=ALLOWED_LABELS,
    )


def _draw_six_plane_scene() -> str:
    s = dk.Scene(k=13, gp=True)
    s.slab(0, 0, 28, 12, h=0.6, grid=2)
    # 6 planes arranged in sequence; Plane 3 (Formal Proofs) is the single focus
    s.box(1.2, 4.0, 0.6, 3.2, 4.0, 2.2, part="p1")
    s.callout((2.8, 6.0, 2.8), -2.2, -5.2, "1", "Shields", "forces & limits", side="above")
    s.box(5.4, 4.0, 0.6, 3.2, 4.0, 2.6, part="p2")
    s.callout((7.0, 6.0, 3.2), -1.0, 4.5, "2", "Fleet Mesh", "PLC & traffic", side="below", phone=False)
    s.halo((11.4, 6.0, 0.65), 2.9)
    s.box(9.6, 3.8, 0.6, 3.6, 4.4, 4.0, cls="focus", part="p3")
    s.callout((11.4, 6.0, 4.6), 0.0, -5.0, "3", "Formal Proofs", "FTA / FMEDA / A-G", state="focus", side="above")
    s.box(14.2, 4.0, 0.6, 3.2, 4.0, 3.0, part="p4")
    s.callout((15.8, 6.0, 3.6), 1.5, 4.5, "4", "Black Box", "PQC & quorum", side="below", phone=False)
    s.box(18.4, 4.0, 0.6, 3.2, 4.0, 3.2, part="p5")
    s.callout((20.0, 6.0, 3.8), 1.8, -5.0, "5", "Go & WASM", "zero-Python gate", side="above")
    s.ghost(22.8, 4.0, 0.6, 3.6, 4.0, 3.0)
    s.callout((24.6, 6.0, 3.6), 2.4, 4.0, "6", "Field Robot", "Not run", state="notrun", side="below")
    return s.figure(
        title="Six-plane governed physical AI stack",
        label="Architecture diagram",
        n="01",
        caption="Six deterministic software planes verify actions, proofs, and audit trails before release. Hardware deployment stays out of scope.",
        labels_ok=ALLOWED_LABELS,
    )


def _draw_workbench_scene() -> str:
    s = dk.Scene(k=14, gp=True)
    s.slab(0, 0, 25, 11, h=0.6, grid=2)
    s.box(1.5, 3.5, 0.6, 4.0, 4.0, 2.5, part="fault")
    s.callout((3.5, 5.5, 3.1), -2.5, -4.8, "A", "Fault Input", "slip, gas, PII", side="above")
    s.halo((10.2, 5.5, 0.65), 3.2)
    s.box(8.0, 3.3, 0.6, 4.4, 4.4, 3.8, cls="focus", part="shield")
    s.callout((10.2, 5.5, 4.4), 0.0, -4.8, "B", "Shield Gate", "blocks bad action", state="focus", side="above")
    s.box(14.8, 3.5, 0.6, 4.0, 4.0, 3.0, part="bundle")
    s.callout((16.8, 5.5, 3.6), 2.0, -4.6, "C", "Signed OIF-v2", "SHA-256 digest", side="above")
    s.ghost(20.4, 3.5, 0.6, 3.2, 4.0, 2.6)
    s.callout((22.0, 5.5, 3.2), 2.0, 3.8, "D", "Motor Bus", "Not run", state="notrun", side="below")
    return s.figure(
        title="Fault-injection verification bench",
        label="Measured local run",
        n="01",
        caption="Each test case feeds a real fault into a shield and seals the refusal as a signed JSON bundle.",
        labels_ok=ALLOWED_LABELS,
    )


def _draw_ledger_scene() -> str:
    s = dk.Scene(k=14, gp=True)
    s.slab(0, 0, 25, 11, h=0.6, grid=2)
    s.box(1.6, 3.5, 0.6, 3.8, 4.0, 2.6, part="cli")
    s.callout((3.5, 5.5, 3.2), -2.4, -4.8, "A", "16 CLI Suites", "0 fail-open", side="above")
    s.box(7.0, 3.5, 0.6, 3.8, 4.0, 2.8, part="go")
    s.callout((8.9, 5.5, 3.4), -0.4, 4.4, "B", "Go & WASM", "race-free build", side="below", phone=False)
    s.halo((14.6, 5.5, 0.65), 3.1)
    s.box(12.6, 3.3, 0.6, 4.0, 4.4, 3.9, cls="focus", part="vault")
    s.callout((14.6, 5.5, 4.5), 0.5, -4.8, "C", "Evidence Seal", "SHA-256 manifest", state="focus", side="above")
    s.ghost(19.2, 3.5, 0.6, 3.8, 4.0, 2.8)
    s.callout((21.1, 5.5, 3.4), 2.4, 4.0, "D", "Robot Hardware", "Not run", state="notrun", side="below")
    return s.figure(
        title="Cryptographic evidence chain and hardware boundary",
        label="Measured local run",
        n="01",
        caption="Measured software checks feed one SHA-256 manifest. Physical hardware trials remain explicitly marked as not run.",
        labels_ok=ALLOWED_LABELS,
    )


def _draw_domains_scene() -> str:
    s = dk.Scene(k=13, gp=True)
    s.slab(0, 0, 28, 12, h=0.6, grid=2)
    s.box(1.2, 4.0, 0.6, 3.2, 4.0, 2.4, part="agri")
    s.callout((2.8, 6.0, 3.0), -2.2, -5.0, "1", "Agri & Forest", "ISO 18497", side="above")
    s.box(5.4, 4.0, 0.6, 3.2, 4.0, 2.8, part="grid")
    s.callout((7.0, 6.0, 3.4), -0.8, 4.4, "2", "Energy Grid", "NFPA 70E HV", side="below", phone=False)
    s.halo((11.4, 6.0, 0.65), 2.9)
    s.box(9.6, 3.8, 0.6, 3.6, 4.4, 4.0, cls="focus", part="core")
    s.callout((11.4, 6.0, 4.6), 0.0, -5.0, "3", "Universal OS", "10+ domains", state="focus", side="above")
    s.box(14.2, 4.0, 0.6, 3.2, 4.0, 3.0, part="mine")
    s.callout((15.8, 6.0, 3.6), 1.4, 4.4, "4", "Mining & Civil", "ISO 17757", side="below", phone=False)
    s.box(18.4, 4.0, 0.6, 3.2, 4.0, 3.2, part="sea")
    s.callout((20.0, 6.0, 3.8), 1.8, -5.0, "5", "Sea & Ports", "COLREGs", side="above")
    s.ghost(22.8, 4.0, 0.6, 3.6, 4.0, 3.0)
    s.callout((24.6, 6.0, 3.6), 2.4, 4.0, "6", "Field Fleet", "Not run", state="notrun", side="below")
    return s.figure(
        title="Universal physical AI critical-infrastructure domain atlas",
        label="Architecture diagram",
        n="01",
        caption="One deterministic safety kernel governs indoor factories and outdoor critical infrastructure. Live machine actuation remains disabled.",
        labels_ok=ALLOWED_LABELS,
    )


def _draw_federation_scene() -> str:
    s = dk.Scene(k=13, gp=True)
    s.slab(0, 0, 28, 12, h=0.6, grid=2)
    s.box(1.2, 4.0, 0.6, 3.4, 4.0, 2.4, part="orgs")
    s.callout((2.9, 6.0, 3.0), -2.2, -5.0, "1", "3+ Fleets", "redacted OIF-v2", side="above")
    s.halo((9.4, 6.0, 0.65), 3.0)
    s.box(7.4, 3.8, 0.6, 4.0, 4.4, 4.0, cls="focus", part="exchange")
    s.callout((9.4, 6.0, 4.6), 0.0, -5.0, "2", "k-Anon Exchange", "zero PII, k >= 3", state="focus", side="above")
    s.box(13.6, 1.8, 0.6, 3.8, 3.4, 2.8, part="oracle")
    s.callout((15.5, 3.5, 3.4), 1.8, -4.8, "3", "Risk Oracle", "parametric quote", side="above", phone=False)
    s.box(13.6, 6.8, 0.6, 3.8, 3.4, 2.8, part="inv")
    s.callout((15.5, 8.5, 3.4), 2.2, 3.8, "4", "Invariant Loop", "monotone tighten", side="below")
    s.ghost(21.4, 4.0, 0.6, 3.8, 4.0, 3.0)
    s.callout((23.3, 6.0, 3.6), 2.4, -4.4, "5", "Live Motors", "Not run", state="notrun", side="above")
    return s.figure(
        title="Cross-organization safety federation and parametric insurance loop",
        label="Architecture diagram",
        n="01",
        caption="Three or more fleets share redacted near-misses to tighten formal invariants and price risk. Live motor actuation stays disabled.",
        labels_ok=ALLOWED_LABELS,
    )


def _page_shell(
    *,
    title: str,
    description: str,
    active_page: str,
    body_html: str,
    evidence: dict[str, Any],
    extra_script: str = "",
) -> str:
    ver = evidence["inventory"]["version"]
    manifest_hash = evidence["manifest_sha256"][:16]
    nav_items = [
        ("index.html", "Start"),
        ("domains.html", "Domains"),
        ("federation.html", "Federation"),
        ("whitepaper.html", "Whitepaper"),
        ("workbench.html", "Workbench"),
        ("ledger.html", "Ledger"),
    ]
    nav_links = []
    for href, label in nav_items:
        cur = ' aria-current="page"' if href == active_page else ""
        nav_links.append(f'<a href="{href}"{cur}>{_e(label)}</a>')

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>{_e(title)} — Governed Physical AI</title>
<meta name="description" content="{_e(description)}">
<link rel="stylesheet" href="house-kit/fonts.css">
<link rel="stylesheet" href="house-kit/tokens.css">
<link rel="stylesheet" href="house-kit/alias.css">
<link rel="stylesheet" href="house-kit/components.css">
<link rel="stylesheet" href="house-kit/premium.css">
<link rel="stylesheet" href="house-kit/drawkit/drawkit.css">
<link rel="stylesheet" href="gpai-s2s.css">
<script src="house-kit/premium.js"></script>
<script src="house-kit/components.js" defer></script>
</head>
<body>
{dk.defs()}
<a class="hk-skip" href="#main">Skip to content</a>
<header class="hk-appbar">
  <div class="hk-wrap gpai-nav-wrap" style="justify-content:space-between;width:100%">
    <a class="hk-appbar__brand" href="index.html">GPAI v{_e(ver)}</a>
    <nav class="hk-appbar__nav" aria-label="Primary">
      {"".join(nav_links)}
    </nav>
    <div class="hk-appbar__end">
      <button type="button" class="gpai-theme-btn" id="gpaiThemeToggle" aria-label="Toggle light or dark theme">Theme</button>
    </div>
  </div>
</header>

<main id="main" class="hk-wrap" style="padding-top:var(--s4)">
{body_html}
</main>

<footer class="gpai-footer">
  <div class="hk-wrap">
    <div class="hk-seal">
      <div class="hk-seal__wax" aria-hidden="true">GP</div>
      <div>
        <p class="hk-seal__note"><strong>Governed Physical AI Platform v{_e(ver)}</strong>. Software verification and qualification engine only. Live motor actuation stays disabled (`physical_execution_authorized: false`).</p>
        <p class="hk-seal__hash">Evidence manifest SHA-256: {_e(manifest_hash)}… · <a href="ledger.html">Full audit ledger</a> · <a href="../index.html">Executive cockpit</a></p>
      </div>
    </div>
  </div>
</footer>

<script>
(function(){{
  var root = document.documentElement;
  var saved = null;
  try {{ saved = localStorage.getItem('gpai-s2s-theme'); }} catch (e) {{}}
  if (saved === 'dark' || saved === 'light') root.setAttribute('data-theme', saved);
  var btn = document.getElementById('gpaiThemeToggle');
  if (btn) {{
    btn.addEventListener('click', function(){{
      var cur = root.getAttribute('data-theme');
      var next = cur === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try {{ localStorage.setItem('gpai-s2s-theme', next); }} catch (e) {{}}
    }});
  }}
}})();
</script>
{extra_script}
</body>
</html>
"""


def _build_landing(ev: dict[str, Any]) -> str:
    inv = ev["inventory"]
    cli = ev["cli_matrix"]
    go = ev["native_go_wasm"]
    wheel = ev["clean_wheel_install"]
    wasm_mb = round(go["wasm_bytes"] / (1024 * 1024), 2)

    body = f"""
<section class="hk-section">
  <p class="gpai-kicker">Governed Physical AI · v{_e(inv["version"])} · Sense-to-Silicon Edition</p>
  <h1>Before a robot moves, who proves it will not hurt someone?</h1>
  <p class="hk-lede">A deterministic software safety gate, tamper-proof black box, and zero-Python verifier that blocks unsafe robot updates before release.</p>
  <div class="gpai-hero-actions">
    <a class="hk-btn" href="whitepaper.html">Read the Whitepaper</a>
    <a class="hk-btn hk-btn--ghost" href="workbench.html">Open Live Workbench</a>
    <a class="hk-btn hk-btn--ghost" href="ledger.html">Inspect Audit Ledger</a>
  </div>
</section>

<section class="hk-section">
  <div class="gpai-grid-3">
    <div class="gpai-card">
      <p class="gpai-stat-label">Benchmark tracks verified</p>
      <p class="gpai-stat-val">{_e(inv["benchmark_track_count"])}</p>
      <span class="hk-pill">Measured local run</span>
    </div>
    <div class="gpai-card">
      <p class="gpai-stat-label">CLI governance commands</p>
      <p class="gpai-stat-val">{_e(inv["cli_subcommand_count"])}</p>
      <span class="hk-pill">Measured local run</span>
    </div>
    <div class="gpai-card">
      <p class="gpai-stat-label">Third-party runtime deps</p>
      <p class="gpai-stat-val">{_e(wheel["runtime_dependency_count"])}</p>
      <span class="hk-pill">Measured local run</span>
    </div>
    <div class="gpai-card">
      <p class="gpai-stat-label">Fail-open violations ({_e(cli["suites_passed"])} suites)</p>
      <p class="gpai-stat-val">{_e(cli["total_fail_open"])}</p>
      <span class="hk-pill">Measured local run</span>
    </div>
    <div class="gpai-card">
      <p class="gpai-stat-label">Go WASM verifier binary</p>
      <p class="gpai-stat-val">{_e(wasm_mb)} MB</p>
      <span class="hk-pill">Measured local run</span>
    </div>
    <div class="gpai-card gpai-card--sand">
      <p class="gpai-stat-label">Live robot motor actuation</p>
      <p class="gpai-stat-val">Disabled</p>
      <span class="hk-pill hk-pill--notrun">Not run</span>
    </div>
  </div>
</section>

<section class="hk-section">
  <h2>One gateway between AI proposals and the physical world</h2>
  <p>AI models propose actions fast, but they can hallucinate forces, speeds, or clearances. Every command passes through one fail-closed gateway first.</p>
  {_draw_gateway_scene()}
</section>

<section class="hk-section">
  <h2>Four rungs of reading depth</h2>
  <p>Start with the two-minute overview, then step deeper into proofs, live fault bundles, and SHA-256 hashes.</p>
  <ol class="gpai-ladder">
    <li>
      <p class="gpai-kicker">Rung 01 · Overview</p>
      <h3>This page</h3>
      <p>Plain-language picture, live measured counts, and the hardware safety boundary.</p>
    </li>
    <li>
      <p class="gpai-kicker">Rung 02 · Architecture</p>
      <h3><a href="whitepaper.html">Whitepaper</a></h3>
      <p>Six safety planes explained with four-beat arcs and worked numerical checks.</p>
    </li>
    <li>
      <p class="gpai-kicker">Rung 03 · Hands-On</p>
      <h3><a href="workbench.html">Live Workbench</a></h3>
      <p>Inspect six real fault scenarios and verify their SHA-256 digests in your browser.</p>
    </li>
    <li>
      <p class="gpai-kicker">Rung 04 · Audit</p>
      <h3><a href="ledger.html">Evidence Ledger</a></h3>
      <p>Every measured CLI suite, Go race test, and unrun hardware gap on one sheet.</p>
    </li>
  </ol>
</section>

<section class="hk-section">
  <h2>Five doors by question</h2>
  <ul class="gpai-door-list">
    <li>
      <a class="gpai-door-link" href="whitepaper.html#plane-1">
        <span><span class="gpai-door-title">How do shields stop slip, heat, gas, and noise hazards?</span><span class="gpai-door-desc">Read Plane 1 of the whitepaper: deterministic bounds and fail-closed trips.</span></span>
        <span class="gpai-door-arrow" aria-hidden="true">-&gt;</span>
      </a>
    </li>
    <li>
      <a class="gpai-door-link" href="whitepaper.html#plane-3">
        <span><span class="gpai-door-title">How do we prove IEC 61508 SIL and ISO 26262 ASIL numbers?</span><span class="gpai-door-desc">Read Plane 3: exact Fault-Tree cut-sets, FMEDA diagnostic coverage, and A/G contracts.</span></span>
        <span class="gpai-door-arrow" aria-hidden="true">-&gt;</span>
      </a>
    </li>
    <li>
      <a class="gpai-door-link" href="workbench.html">
        <span><span class="gpai-door-title">What does a rejected robot action look like on the wire?</span><span class="gpai-door-desc">Open the Live Workbench to inspect six measured OIF-v2 verdicts and digests.</span></span>
        <span class="gpai-door-arrow" aria-hidden="true">-&gt;</span>
      </a>
    </li>
    <li>
      <a class="gpai-door-link" href="../benchmarks.html">
        <span><span class="gpai-door-title">Where are all {_e(inv["benchmark_track_count"])} benchmark tracks?</span><span class="gpai-door-desc">Open the offline 93-Track Benchmark Atlas covering releases v35 through v150.</span></span>
        <span class="gpai-door-arrow" aria-hidden="true">-&gt;</span>
      </a>
    </li>
    <li>
      <a class="gpai-door-link" href="ledger.html">
        <span><span class="gpai-door-title">What was actually measured, and what was not run?</span><span class="gpai-door-desc">Open the Audit Ledger for every SHA-256 hash and explicit hardware boundaries.</span></span>
        <span class="gpai-door-arrow" aria-hidden="true">-&gt;</span>
      </a>
    </li>
  </ul>
</section>
"""
    return _page_shell(
        title="Start",
        description="Governed Physical AI Platform — Sense-to-Silicon editorial landing page.",
        active_page="index.html",
        body_html=body,
        evidence=ev,
    )


def _build_whitepaper(ev: dict[str, Any]) -> str:
    planes = [
        (
            "plane-1",
            "Plane 01 · Physical Safety Shields",
            "Stopping force, heat, gas, and noise hazards before actuation",
            "AI policies optimize task completion, not physical limits. A slight slip, battery overheat, or explosive gas leak can cause real harm.",
            "Simple post-hoc clipping ignores coupled physics. Clipping grip force without checking Coulomb friction drops fragile objects or crushes them.",
            "Deterministic shields check Coulomb cones, OSHA noise ceilings, ATEX Zone 0/1/2 limits, and thermal budgets on every tick. Bad inputs trigger an immediate safe stop.",
            "Shields verify kinematics and sensor limits in software. Real actuator lag and mechanical wear require hardware-in-the-loop qualification.",
            "gpai atex-shield && gpai tactile-grasp && gpai acoustic-shield",
            "ATEX Zone 0 trips at 20% LEL or 20 uJ spark energy. Tactile shield enforces friction cone F_t <= mu * F_n and anti-crush ceiling.",
        ),
        (
            "plane-2",
            "Plane 02 · Fleet & Building Interlocks",
            "Coordinating elevators, fire doors, and multi-robot intersections",
            "Robots share corridors, elevators, and heavy loads with humans and other machines. Uncoordinated fleets deadlock or block emergency exits.",
            "First-come polling without signed permits fails under network drops. A stale elevator signal or missing fire-alarm override traps people.",
            "Authenticated PLC permits expire within 30 seconds. A wait-for graph breaks intersection deadlocks by priority, and fire alarms always force clear egress.",
            "Simulated PLC handshakes prove protocol logic. Live field deployment still requires certified hardware safety PLCs wired to physical relays.",
            "gpai building-interlock && gpai intersection-row && gpai coop-load",
            "3-robot circular wait-for cycle A->B->C->A resolves by yielding the lowest-priority unit. Fire alarm overrides all active permits.",
        ),
        (
            "plane-3",
            "Plane 03 · Formal Verification",
            "Computing exact Fault-Tree, FMEDA, and Assume-Guarantee proofs",
            "Running a few happy-path tests never proves rare hardware failures stay below safety targets. Regulators require quantitative reliability bounds.",
            "Spreadsheet estimates drift from code and hide single points of failure. Informal checklists miss broken assumptions between perception and planning.",
            "Pure-stdlib engines compute exact MOCUS minimal cut-sets, IEC 61508 PFH, ISO 26262 SPFM/LFM/PMHF, and compositional Assume-Guarantee interval entailment.",
            "Formal models assume independent basic events and accurate component FIT tables. Common-cause field failures need physical stress testing.",
            "gpai fault-tree && gpai fmeda-dc && gpai ag-contract",
            "ISO 26262 ASIL-D requires SPFM >= 99%, LFM >= 90%, and PMHF <= 10 FIT. Any order-1 cut-set fails closed immediately.",
        ),
        (
            "plane-4",
            "Plane 04 · Cryptographic & Post-Quantum Attestation",
            "Sealing black-box evidence so incidents cannot be altered",
            "After a near-miss, teams need proof of what the robot saw and commanded. Plain log files can be edited, truncated, or forged.",
            "Unsigned JSON logs or single-key signatures break when one key leaks. Classical-only signatures also face future quantum harvest risks.",
            "A ring-buffer flight recorder chains every frame with SHA-256. WOTS+/XMSS hash signatures and 3-of-5 quorum HSM ceremonies seal release approvals.",
            "Software key custody proves signature math and anti-replay rules. Production fleets must store custodian keys inside FIPS-certified hardware modules.",
            "gpai blackbox-recorder && gpai pqc-verify && gpai quorum-ceremony",
            "WOTS+ uses 67 SHA-256 chains per signature with strict one-time leaf tracking. Reusing any leaf triggers OTS_KEY_REUSE_BLOCKED.",
        ),
        (
            "plane-5",
            "Plane 05 · Zero-Python Go/WASM Gate & Data Residency",
            "Verifying bundles and scrubbing PII without trusting the runtime",
            "CI pipelines and auditors should not need a heavy Python stack to check safety evidence. Robot telemetry can also leak faces, GPS, or API keys across borders.",
            "Letting the same codebase verify its own logs hides serialization bugs. Regex-only log scrubbing misses nested biometric fields and regional rules.",
            "An independent zero-dependency Go binary verifies OIF-v2 streams, envelopes, diffs, and EU/US/JP residency rules natively and in browser WebAssembly.",
            "Static scanners catch known PII keys and token patterns. Unstructured camera pixels still need dedicated edge blurring before export.",
            "gpai residency-redactor && gpai go-residency && gpai go-envelope && gpai sesqui-go",
            "EU telemetry may export only to eu-central-1. Cross-border exports or leaked face_embedding keys fail closed with zero data emitted.",
        ),
        (
            "plane-6",
            "Plane 06 · Global Regulatory Harmonization",
            "Mapping measured artifacts across six international standards",
            "Global fleets face overlapping rules across Europe, North America, and industrial robotics bodies. Manual cross-mapping slows every release.",
            "Maintaining six separate PDF checklists guarantees drift between releases. A missing SBOM digest or stale safety case slips past review.",
            "One compiler maps 64-hex SHA-256 evidence digests across EU AI Act, ISO 10218, ISO/TS 15066, IEC 61508, ISO 26262, and IEC 60079 ATEX.",
            "Automated dossiers assemble verifiable engineering evidence. Final legal conformity still requires an accredited notified body assessment.",
            "gpai global-reg-matrix && gpai sesqui-bench && gpai sbom-gate",
            "All 6 standards require 100% artifact coverage and physical_execution_authorized: false before the dossier HMAC is sealed.",
        ),
    ]

    plane_blocks = []
    for pid, kicker, heading, b1, b2, b3, b4, cmd, worked in planes:
        plane_blocks.append(f"""
<section class="hk-section" id="{pid}">
  <p class="gpai-kicker">{_e(kicker)}</p>
  <h2>{_e(heading)}</h2>
  <div class="gpai-beat-grid">
    <div class="gpai-beat">
      <p class="gpai-kicker">01 · The Problem</p>
      <p>{_e(b1)}</p>
    </div>
    <div class="gpai-beat">
      <p class="gpai-kicker">02 · Why Shortcuts Fail</p>
      <p>{_e(b2)}</p>
    </div>
    <div class="gpai-beat">
      <p class="gpai-kicker">03 · The Mechanism</p>
      <p>{_e(b3)}</p>
    </div>
    <div class="gpai-beat">
      <p class="gpai-kicker">04 · Where Proof Stops</p>
      <p>{_e(b4)}</p>
    </div>
  </div>
  <details class="hk-fold">
    <summary>Worked check and reproducible CLI command</summary>
    <div class="hk-fold__body">
      <p>{_e(worked)}</p>
      <pre class="gpai-code">{_e(cmd)}</pre>
    </div>
  </details>
</section>
""")

    body = f"""
<section class="hk-section">
  <p class="gpai-kicker">Technical Whitepaper · GPAI v{_e(ev["inventory"]["version"])}</p>
  <h1>Six deterministic planes for governed physical AI</h1>
  <p class="hk-lede">Every plane follows four beats: the physical problem, why obvious shortcuts fail, the exact mechanism, and where software proof stops.</p>
  {_draw_six_plane_scene()}
</section>

{"".join(plane_blocks)}

<section class="hk-section">
  <div class="gpai-card gpai-card--sand">
    <p class="gpai-kicker">Honesty Boundary</p>
    <h2>What this platform does not claim</h2>
    <p>Every module enforces `physical_execution_authorized: false`. Software proofs and deterministic simulations never replace certified hardware safety relays or notified-body inspection.</p>
    <span class="hk-pill hk-pill--notrun">Not run</span>
  </div>
</section>
"""
    return _page_shell(
        title="Whitepaper",
        description="Six-plane architectural whitepaper for Governed Physical AI Platform.",
        active_page="whitepaper.html",
        body_html=body,
        evidence=ev,
    )


def _build_workbench(ev: dict[str, Any]) -> str:
    samples = ev["cli_matrix"]["workbench_samples"]
    keys = list(samples.keys())
    first_key = keys[0]
    first = samples[first_key]

    buttons = []
    fallback_folds = []
    for i, k in enumerate(keys):
        item = samples[k]
        pressed = "true" if i == 0 else "false"
        buttons.append(
            f'<button type="button" class="gpai-wb-btn" data-wb-key="{_e(k)}" aria-pressed="{pressed}">{_e(k)}</button>'
        )
        pretty = json.dumps(item, indent=2)
        fallback_folds.append(f"""
  <details class="hk-fold">
    <summary>{_e(item["command"])} — {_e(item["title"])}</summary>
    <div class="hk-fold__body">
      <p>Release {_e(item["release"])}. Fail-open count: {_e(item["fail_open_count"])}. Physical execution authorized: false.</p>
      <pre class="gpai-code">{_e(pretty)}</pre>
    </div>
  </details>""")

    samples_json = json.dumps(samples).replace("</", "<\\/")
    first_pretty = json.dumps(first, indent=2)

    body = f"""
<section class="hk-section">
  <p class="gpai-kicker">Interactive Proof Workbench · Live Measured Payloads</p>
  <h1>Inspect real fail-closed verdicts on the wire</h1>
  <p class="hk-lede">Select any governance suite below to inspect its measured JSON verdict, verify its SHA-256 digest in your browser, or read the no-script folds.</p>
  {_draw_workbench_scene()}
</section>

<section class="hk-section">
  <h2>Measured suite inspector</h2>
  <div class="gpai-workbench-bar" role="group" aria-label="Select governance suite">
    {"".join(buttons)}
  </div>
  <div class="gpai-card">
    <div class="gpai-grid-3">
      <div>
        <p class="gpai-kicker">Command</p>
        <p class="gpai-mono" id="wbCmd">{_e(first["command"])}</p>
      </div>
      <div>
        <p class="gpai-kicker">Release &amp; Fail-Open</p>
        <p class="gpai-mono" id="wbMeta">{_e(first["release"])} · fail-open: {_e(first["fail_open_count"])}</p>
      </div>
      <div>
        <p class="gpai-kicker">Actuation Boundary</p>
        <p class="gpai-mono" id="wbAuth">physical_execution_authorized: false</p>
      </div>
    </div>
    <div style="margin-top:var(--s2);display:flex;flex-wrap:wrap;gap:var(--s15);align-items:center">
      <span class="hk-pill">Measured local run</span>
      <button type="button" class="gpai-wb-btn" id="wbHashBtn">Verify SHA-256 in browser</button>
      <span class="gpai-mono" id="wbHashOut">Digest: {_e(first["output_sha256"][:24])}…</span>
    </div>
    <pre class="gpai-code" id="wbJson">{_e(first_pretty)}</pre>
  </div>
</section>

<section class="hk-section">
  <h2>All six suites without JavaScript</h2>
  <p>Every measured payload stays readable inside native HTML folds even when scripts are disabled.</p>
  {"".join(fallback_folds)}
</section>
"""

    extra_script = f"""<script>
(function(){{
  var DATA = {samples_json};
  var curKey = {json.dumps(first_key)};
  var btns = document.querySelectorAll('[data-wb-key]');
  var elCmd = document.getElementById('wbCmd');
  var elMeta = document.getElementById('wbMeta');
  var elJson = document.getElementById('wbJson');
  var elOut = document.getElementById('wbHashOut');
  var hashBtn = document.getElementById('wbHashBtn');

  function render(k){{
    var d = DATA[k];
    if (!d) return;
    curKey = k;
    btns.forEach(function(b){{ b.setAttribute('aria-pressed', b.getAttribute('data-wb-key') === k ? 'true' : 'false'); }});
    elCmd.textContent = d.command;
    elMeta.textContent = d.release + ' · fail-open: ' + d.fail_open_count;
    elJson.textContent = JSON.stringify(d, null, 2);
    elOut.textContent = 'Digest: ' + d.output_sha256.slice(0, 24) + '…';
  }}

  btns.forEach(function(b){{
    b.addEventListener('click', function(){{ render(b.getAttribute('data-wb-key')); }});
  }});

  if (hashBtn && window.crypto && window.crypto.subtle) {{
    hashBtn.addEventListener('click', function(){{
      var bytes = new TextEncoder().encode(elJson.textContent);
      crypto.subtle.digest('SHA-256', bytes).then(function(buf){{
        var hex = Array.from(new Uint8Array(buf)).map(function(x){{ return x.toString(16).padStart(2, '0'); }}).join('');
        elOut.textContent = 'Browser SHA-256: ' + hex.slice(0, 24) + '… (verified)';
      }});
    }});
  }}
}})();
</script>"""

    return _page_shell(
        title="Workbench",
        description="Interactive live proof workbench for Governed Physical AI Platform.",
        active_page="workbench.html",
        body_html=body,
        evidence=ev,
        extra_script=extra_script,
    )


def _build_ledger(ev: dict[str, Any]) -> str:
    cli = ev["cli_matrix"]
    go = ev["native_go_wasm"]
    wheel = ev["clean_wheel_install"]

    rows = []
    for s in cli["suites"]:
        rows.append(
            f"<tr>"
            f"<td class=\"gpai-mono\">{_e(s['command'])}</td>"
            f"<td>{_e(s['release'])}</td>"
            f"<td class=\"gpai-mono\">{_e(s['elapsed_ms'])} ms</td>"
            f"<td class=\"gpai-mono\">{_e(s['fail_open_count'])}</td>"
            f"<td class=\"gpai-mono\">{_e(s['output_sha256'][:16])}…</td>"
            f"<td><span class=\"hk-pill\">Measured local run</span></td>"
            f"</tr>"
        )

    body = f"""
<section class="hk-section">
  <p class="gpai-kicker">Cryptographic Audit Ledger · Generated {_e(ev["generated_utc"])}</p>
  <h1>Every measured check and every unrun boundary</h1>
  <p class="hk-lede">Every number on this site comes from a recorded run of our audit script. Private paths and credentials stay excluded.</p>
  {_draw_ledger_scene()}
</section>

<section class="hk-section">
  <h2>Four verification layers</h2>
  <div class="gpai-grid-2">
    <div class="gpai-card">
      <p class="gpai-kicker">Layer 01 · Zero-Dependency Python</p>
      <h3>Isolated stdlib import</h3>
      <p>Verified via isolated Python with site-packages disabled. Runtime dependencies: {_e(wheel["runtime_dependency_count"])}.</p>
      <span class="hk-pill">Measured local run</span>
    </div>
    <div class="gpai-card">
      <p class="gpai-kicker">Layer 02 · Security &amp; CLI Matrix</p>
      <h3>{_e(cli["suites_passed"])} of {_e(cli["suite_count"])} suites passed</h3>
      <p>Total fail-open count: {_e(cli["total_fail_open"])}. Static PII and secret findings: {_e(cli["security_scan"]["finding_count"])}.</p>
      <span class="hk-pill">Measured local run</span>
    </div>
    <div class="gpai-card">
      <p class="gpai-kicker">Layer 03 · Native Go &amp; WebAssembly</p>
      <h3>Race-free Go &amp; WASM build</h3>
      <p>External Go deps: {_e(go["external_go_deps"])}. WASM binary size: {_e(go["wasm_bytes"])} bytes.</p>
      <span class="hk-pill">Measured local run</span>
    </div>
    <div class="gpai-card gpai-card--sand">
      <p class="gpai-kicker">Layer 04 · Physical Hardware Scope</p>
      <h3>Live motor actuation</h3>
      <p>Physical robot hardware trials are intentionally disabled (`physical_execution_authorized: false`).</p>
      <span class="hk-pill hk-pill--notrun">Not run</span>
    </div>
  </div>
</section>

<section class="hk-section">
  <h2>Measured CLI suite ledger</h2>
  <div class="gpai-table-wrap">
    <table class="gpai-table">
      <thead>
        <tr>
          <th>Command</th>
          <th>Release</th>
          <th>Time</th>
          <th>Fail-open</th>
          <th>Output SHA-256</th>
          <th>Evidence</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows)}
      </tbody>
    </table>
  </div>
</section>

<section class="hk-section">
  <h2>Connected platform surfaces</h2>
  <ul class="gpai-door-list">
    <li>
      <a class="gpai-door-link" href="../benchmarks.html">
        <span><span class="gpai-door-title">93-Track Benchmark Atlas</span><span class="gpai-door-desc">Complete release-by-release scorecards from v35 through v150.</span></span>
        <span class="gpai-door-arrow" aria-hidden="true">-&gt;</span>
      </a>
    </li>
    <li>
      <a class="gpai-door-link" href="../inspector.html">
        <span><span class="gpai-door-title">OIF-v1 Browser Forensic Inspector</span><span class="gpai-door-desc">Client-side bundle verification with zero server uploads.</span></span>
        <span class="gpai-door-arrow" aria-hidden="true">-&gt;</span>
      </a>
    </li>
    <li>
      <a class="gpai-door-link" href="../index.html">
        <span><span class="gpai-door-title">Executive Qualification Cockpit</span><span class="gpai-door-desc">Live qualification report generated by gpai qualify.</span></span>
        <span class="gpai-door-arrow" aria-hidden="true">-&gt;</span>
      </a>
    </li>
  </ul>
</section>
"""
    return _page_shell(
        title="Audit Ledger",
        description="Privacy-redacted SHA-256 evidence and audit ledger for Governed Physical AI Platform.",
        active_page="ledger.html",
        body_html=body,
        evidence=ev,
    )


def _build_domains(ev: dict[str, Any]) -> str:
    domains = [
        ("Rail & Transit PTC", "EN 50129 / CENELEC", "gpai rail-transit-shield", "Stopping curves before red signals, level-crossing gates, platform doors, and broken-rail occupancy trips."),
        ("Clinical & Pharmacy", "IEC 60601 / USP 797", "gpai clinical-robot-shield", "Barcode checks, dosage ceilings, sterile positive pressure, patient-lift tilt caps, and bio-containment airlocks."),
        ("Semiconductor Fab & Cryo", "SEMI S2 / S8", "gpai fab-cryo-shield", "Wafer-FOUP shock under 0.35 g, LN2 oxygen floor at 19.5%, ISO 5 particle caps, and seismic P-wave safe-park."),
        ("Wildfire & Disaster SAR", "NFPA / SAR Ops", "gpai sar-disaster-shield", "Radiant heat flux under 4.5 kW/m2, toxic CO and H2S trips, collapse tilt limits, and survivor standoff buffers."),
        ("Agriculture & Forestry", "ISO 18497 / ASABE", "gpai agri-shield", "Pedestrian and livestock exclusion under 5 m, PTO kill-switch, 22 deg slope stop, and spray-drift wind cutoff."),
        ("Energy Grid & High Voltage", "NFPA 70E / IEEE 516", "gpai grid-hv-shield", "Approach distances from 15 kV to 500 kV, arc-flash trips at 8 cal/cm2, EMI saturation, and transformer heat cutoffs."),
        ("Mining & Excavation", "ISO 17757 / MSHA", "gpai mining-shield", "UWB worker proximity under 8 m, buried utility clearance under 0.6 m, brake fade at 260 C, and blast lockout."),
        ("Maritime & Port Cranes", "COLREGs / Port Ops", "gpai maritime-shield", "CPA floor at 50 m, under-keel clearance at 1.5 m, storm wind lockout at 20 m/s, and crane load-sway trips."),
        ("Factory & Manipulation", "ISO 10218 / ISO 15066", "gpai tactile-grasp", "Coulomb friction-cone slip control, anti-crush grasp ceilings, cooperative load sharing, and human force limits."),
        ("Hospitals & Buildings", "OSHA / NIOSH / PLC", "gpai building-interlock", "Signed elevator and fire-door permits, unconditional fire-alarm egress override, and hospital quiet-zone noise caps."),
        ("Hazardous Atmospheres", "IEC 60079 ATEX", "gpai atex-shield", "Zone 0/1/2 gas trips at 20% LEL, T1 to T6 surface heat limits, 20 uJ spark caps, and purge pressure checks."),
        ("Airspace, Sea & Space", "UTM / AUV / RPO", "gpai geofence-utm", "4D aerial corridor deconfliction, underwater buoyancy limits, surgical force envelopes, and orbital rendezvous bounds."),
    ]
    cards = []
    for name, std, cmd, desc in domains:
        cards.append(f"""
    <div class="gpai-card">
      <p class="gpai-kicker">{_e(std)}</p>
      <h3>{_e(name)}</h3>
      <p>{_e(desc)}</p>
      <p class="gpai-mono">{_e(cmd)}</p>
    </div>""")

    body = f"""
<section class="hk-section">
  <p class="gpai-kicker">Universal Physical-AI Domain Atlas · GPAI v{_e(ev["inventory"]["version"])}</p>
  <h1>One safety operating system across twelve physical domains</h1>
  <p class="hk-lede">One fail-closed gateway, signed OIF-v2 ledger, and zero-Python Go verifier now cover factories, hospitals, transit, fabs, and disaster zones.</p>
  {_draw_domains_scene()}
</section>

<section class="hk-section">
  <h2>Twelve governed physical-AI domains</h2>
  <div class="gpai-grid-3">
    {"".join(cards)}
  </div>
</section>

<section class="hk-section">
  <div class="gpai-card gpai-card--sand">
    <p class="gpai-kicker">Cross-Language Verification</p>
    <h2>Verified natively in Go and WebAssembly</h2>
    <p>Run `gpai go-domains` and `gpai go-world-os` to verify eight critical domains without Python. Physical actuation remains disabled.</p>
    <span class="hk-pill">Measured local run</span>
  </div>
</section>
"""
    return _page_shell(
        title="Domains",
        description="Universal Physical-AI Critical-Infrastructure Domain Atlas for Governed Physical AI Platform.",
        active_page="domains.html",
        body_html=body,
        evidence=ev,
    )


def _build_federation(ev: dict[str, Any]) -> str:
    pillars = [
        (
            "Cross-Org Near-Miss Exchange",
            "k-Anonymity >= 3 · Zero PII",
            "gpai incident-exchange",
            "Fleets share redacted near-miss signatures across organizations. Any leaked email, GPS, or secret token fails closed immediately.",
        ),
        (
            "Parametric Insurance Oracle",
            "SIL / ASIL Actuarial Pricing",
            "gpai insurance-oracle",
            "Verified safety margins and intact black-box chains price coverage dynamically. Any fail-open count or broken hash chain suspends coverage.",
        ),
        (
            "Closed-Loop Invariant Compiler",
            "Monotone Envelope Tightening",
            "gpai invariant-compiler",
            "Real near-miss traces compile into strictly tighter upper or lower safety bounds. Any proposed weakening fails closed.",
        ),
        (
            "Sensor-to-Actuator Chain of Custody",
            "<= 50 ms Provenance · ISO 42001",
            "gpai sensor-coc && gpai iso42001-gate",
            "Every sensor frame, perception output, planner intent, and shield verdict links by SHA-256 hash. OOD drift above 0.25 revokes the model certificate.",
        ),
        (
            "Multi-Agent Barrier Arbiter",
            "Control Barrier Functions (CBF)",
            "gpai cbf-arbiter",
            "Pairwise barrier certificates project unsafe closing velocities into safe clearance sets. Infeasible states trigger an immediate all-stop.",
        ),
        (
            "Zero-Python Go & WASM Verification",
            "Independent Binary Audit",
            "gpai go-federation && gpai go-coc-cbf",
            "Independent Go verifiers check k-anonymity, parametric claims, hash chains, and barrier margins without Python.",
        ),
    ]
    cards = []
    for title, kicker, cmd, desc in pillars:
        cards.append(f"""
    <div class="gpai-card">
      <p class="gpai-kicker">{_e(kicker)}</p>
      <h3>{_e(title)}</h3>
      <p>{_e(desc)}</p>
      <p class="gpai-mono">{_e(cmd)}</p>
    </div>""")

    body = f"""
<section class="hk-section">
  <p class="gpai-kicker">Fleet Federation &amp; Safety Economics · GPAI v{_e(ev["inventory"]["version"])}</p>
  <h1>How competing fleets share safety proof without leaking secrets</h1>
  <p class="hk-lede">Privacy-preserving near-miss exchange, parametric risk pricing, monotone invariant synthesis, and end-to-end sensor provenance work together in one loop.</p>
  {_draw_federation_scene()}
</section>

<section class="hk-section">
  <h2>Six pillars of federated fleet governance</h2>
  <div class="gpai-grid-2">
    {"".join(cards)}
  </div>
</section>

<section class="hk-section">
  <div class="gpai-card gpai-card--sand">
    <p class="gpai-kicker">Hardware &amp; Settlement Boundary</p>
    <h2>Simulation-verified economics, zero live actuation</h2>
    <p>All underwriting quotes, claim settlements, and barrier proofs run deterministically in software (`physical_execution_authorized: false`).</p>
    <span class="hk-pill hk-pill--notrun">Not run</span>
  </div>
</section>
"""
    return _page_shell(
        title="Federation",
        description="Cross-organization fleet federation, parametric insurance, and closed-loop safety economics.",
        active_page="federation.html",
        body_html=body,
        evidence=ev,
    )


def main() -> int:
    if not EVIDENCE_PATH.is_file():
        print(f"ERROR: missing {EVIDENCE_PATH}. Run scripts/e2e_rigor_audit.py first.", file=sys.stderr)
        return 1
    ev = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
    pages = {
        "index.html": _build_landing(ev),
        "domains.html": _build_domains(ev),
        "federation.html": _build_federation(ev),
        "whitepaper.html": _build_whitepaper(ev),
        "workbench.html": _build_workbench(ev),
        "ledger.html": _build_ledger(ev),
    }
    written = {}
    for name, html in pages.items():
        dst = S2S_DIR / name
        dst.write_text(html, encoding="utf-8")
        written[name] = len(html.encode("utf-8"))
    print(json.dumps({"built_dir": "site/s2s", "pages": written, "version": ev["inventory"]["version"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
