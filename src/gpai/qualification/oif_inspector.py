"""Zero-Install, Zero-CDN Client-Side Browser OIF-v1 Multi-Embodiment Forensic Web Studio (v45.0.0).

Emits `site/inspector.html` alongside the Executive Cockpit & Benchmark Portal so any safety auditor,
regulator, or controls engineer can drag-and-drop an OIF-v1 `.tar.gz` bundle directly
in their browser (using WebCrypto SHA-256 + Ed25519 + browser DecompressionStream('gzip') +
pure-JS POSIX tar unpacker + RFC-8785 canonicalizer) without installing Python or Go.

Supports:
  - 1D Cart/Actuator trajectory plots
  - 2D Planar Bicycle top-down trajectory plots
  - 3D Isometric 6-DOF Manipulator kinematic arm + human proximity sphere + ISO/TS 15066 safety-distance bar
  - 3D Isometric Quadrotor Aerial Geofence & Spherical Obstacle CBF trajectory visualization
  - Multi-Robot Swarm Deconfliction top-down X-Y safety-bubble canvas mode
  - Interactive Tick Scrubber Slider with per-tick pose, velocity, and hash-chain inspection
  - 1-Click built-in Ed25519-signed 2D Bicycle, 6-DOF Manipulator & Quadrotor 3D OIF-v1 samples (100% offline, zero CDN)
"""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import tarfile


INSPECTOR_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GPAI OIF-v1 Multi-Embodiment Forensic Web Studio (v65.0.0 · Zero-Install WebCrypto)</title>
<style>
  :root { --bg:#0b1220; --card:#111c33; --border:#233554; --fg:#e2e8f0; --muted:#94a3b8; --ok:#10b981; --bad:#ef4444; --warn:#f59e0b; --acc:#38bdf8; --purple:#a78bfa; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }
  header { padding:20px 28px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:14px; background:#09101d; }
  .brand h1 { margin:0; font-size:1.28rem; letter-spacing:-0.01em; }
  .brand .sub { font-size:0.84rem; color:var(--muted); margin-top:3px; }
  a { color:var(--acc); text-decoration:none; }
  a:hover { text-decoration:underline; }
  .nav-links { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
  .nav-btn { display:inline-block; padding:7px 13px; border-radius:8px; border:1px solid var(--border); background:var(--card); color:var(--fg); font-size:0.84rem; font-weight:600; }
  .nav-btn:hover { border-color:var(--acc); text-decoration:none; }
  .nav-btn.active { border-color:var(--acc); background:rgba(56,189,248,0.16); color:#e0f2fe; }
  main { max-width:1120px; margin:22px auto; padding:0 20px 48px; }
  .safety-banner { background:linear-gradient(90deg, rgba(245,158,11,0.14), rgba(239,68,68,0.10)); border:1px solid var(--warn); border-left:5px solid var(--warn); border-radius:10px; padding:12px 16px; margin-bottom:18px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; }
  .safety-banner .flag { font-family:monospace; font-size:0.88rem; font-weight:700; background:#1e1406; color:#fcd34d; padding:4px 10px; border-radius:6px; border:1px solid rgba(245,158,11,0.5); }
  .safety-banner .note { font-size:0.84rem; color:#fde68a; }
  .dropzone { border:2px dashed var(--acc); border-radius:12px; padding:32px 20px; text-align:center; background:var(--card); cursor:pointer; transition:border-color 0.2s; }
  .dropzone.over { border-color:var(--ok); background:#13263e; }
  .sample-bar { margin-top:12px; display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  .btn { border:none; border-radius:8px; padding:10px 15px; font-weight:700; cursor:pointer; font-size:0.86rem; }
  .btn-2d { background:#0ea5e9; color:#08101c; }
  .btn-6dof { background:#10b981; color:#051510; }
  .btn-quad3d { background:#a78bfa; color:#0e0720; }
  .btn-sm { background:#1e293b; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:5px 10px; font-size:0.82rem; font-weight:600; cursor:pointer; }
  .btn-sm:hover { border-color:var(--acc); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; margin-top:18px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }
  .kpi .lbl { font-size:0.78rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }
  .kpi .val { font-size:1.05rem; font-weight:700; margin-top:4px; font-family:monospace; }
  .ok { color:var(--ok); }
  .bad { color:var(--bad); }
  .warn { color:var(--warn); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-top:18px; }
  pre { background:#070d18; padding:12px; border-radius:8px; overflow:auto; font-size:0.82rem; max-height:320px; }
  canvas { width:100%; height:340px; background:#070d18; border-radius:8px; display:block; }
  .scrubber-bar { margin-top:12px; display:flex; align-items:center; gap:10px; flex-wrap:wrap; background:#070d18; border:1px solid var(--border); border-radius:8px; padding:10px 12px; }
  .scrubber-bar input[type="range"] { flex:1; min-width:180px; accent-color:var(--acc); cursor:pointer; }
  .tick-meta { margin-top:10px; display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:8px; font-family:monospace; font-size:0.8rem; }
  .tick-box { background:#070d18; border:1px solid var(--border); border-radius:8px; padding:8px 10px; word-break:break-all; }
  .tick-box .tlbl { color:var(--muted); font-size:0.72rem; text-transform:uppercase; margin-bottom:2px; font-family:system-ui,-apple-system,sans-serif; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>GPAI OIF-v1 Multi-Embodiment Forensic Web Studio</h1>
    <div class="sub">v65.0.0 · 100% Client-Side · Zero CDN · WebCrypto SHA-256 &amp; Ed25519 · RFC-8785 · 1D / 2D / 3D 6-DOF / Quadrotor 3D / Swarm</div>
  </div>
  <nav class="nav-links" aria-label="Portal Navigation">
    <a class="nav-btn" href="./index.html">Executive Cockpit</a>
    <a class="nav-btn active" href="./inspector.html" aria-current="page">Forensic Studio</a>
    <a class="nav-btn" href="./benchmarks.html">Multi-Embodiment Benchmark Portal</a>
  </nav>
</header>
<main>
  <section class="safety-banner" id="safetyBoundaryBanner" role="region" aria-label="Safety Claim Boundary">
    <div>
      <span class="flag">"physical_execution_authorized": false</span>
      <span class="note" style="margin-left:10px"><strong>Claim Boundary:</strong> Offline client-side cryptographic verification &amp; multi-embodiment replay only. No physical actuator execution is authorized.</span>
    </div>
  </section>

  <div id="dropzone" class="dropzone">
    <p style="margin:0 0 8px;font-size:1.05rem;font-weight:600">Drop any OIF-v1 <code>.tar.gz</code> incident bundle here (or click to select)</p>
    <p style="margin:0;font-size:0.85rem;color:var(--muted)">Verifies MANIFEST.sha256.json, envelope digest, member hashes, claim_boundary, tick_count, trace hash chain, and optional Ed25519 MANIFEST.sig entirely offline.</p>
    <input id="fileInput" type="file" accept=".gz,.tar.gz" style="display:none">
  </div>

  <div class="sample-bar">
    <button id="loadSampleBtn" type="button" class="btn btn-2d">Load Built-In Signed 2D Sample (1-Click WebCrypto Ed25519 Verify)</button>
    <button id="loadArm6DOFSampleBtn" type="button" class="btn btn-6dof">Load Built-In Signed 6-DOF Arm Sample (3D Isometric ISO/TS 15066)</button>
    <button id="loadQuad3DSampleBtn" type="button" class="btn btn-quad3d">Load Built-In Signed Quadrotor 3D Sample (3D Aerial Geofence &amp; Obstacle CBF)</button>
    <span style="font-size:0.82rem;color:var(--muted)">No file needed — all three embedded Ed25519-signed OIF-v1 bundles verify 100% offline.</span>
  </div>

  <div class="card">
    <label for="pemInput" style="font-size:0.85rem;font-weight:600;display:block;margin-bottom:6px">Optional External Ed25519 Trust Root (<code>trusted_root.pub.pem</code>) for Signature &amp; Signer-Trust Verification:</label>
    <textarea id="pemInput" rows="3" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----" style="width:100%;background:#070d18;color:#e2e8f0;border:1px solid #233554;border-radius:8px;padding:8px;font-family:monospace;font-size:0.8rem"></textarea>
  </div>

  <div class="grid" id="kpis" style="display:none">
    <div class="kpi"><div class="lbl">Overall Verdict</div><div class="val" id="kVerified">-</div></div>
    <div class="kpi"><div class="lbl">Archive Integrity</div><div class="val" id="kArchive">-</div></div>
    <div class="kpi"><div class="lbl">Format Validity</div><div class="val" id="kFormat">-</div></div>
    <div class="kpi"><div class="lbl">Signer Trust</div><div class="val" id="kTrust">-</div></div>
    <div class="kpi"><div class="lbl">Tick Count</div><div class="val" id="kTicks">-</div></div>
  </div>

  <div class="card" id="plotCard" style="display:none">
    <h3 id="plotTitle" style="margin:0 0 10px">Recorded Trajectory</h3>
    <canvas id="traceCanvas" width="960" height="340"></canvas>
    <div class="scrubber-bar">
      <button id="prevTickBtn" type="button" class="btn-sm" aria-label="Previous Tick">&larr;</button>
      <button id="playPauseBtn" type="button" class="btn-sm">Play</button>
      <button id="nextTickBtn" type="button" class="btn-sm" aria-label="Next Tick">&rarr;</button>
      <input type="range" id="tickScrubber" min="0" max="0" value="0" step="1" aria-label="Interactive Tick Scrubber">
      <span id="tickLabel" style="font-family:monospace;font-size:0.84rem;min-width:96px;text-align:right">Tick 0 / 0</span>
    </div>
    <div class="tick-meta" id="tickTelemetry">
      <div class="tick-box"><div class="tlbl">Active Pose</div><div id="tPose">-</div></div>
      <div class="tick-box"><div class="tlbl">Velocity &amp; Safety</div><div id="tVel">-</div></div>
      <div class="tick-box"><div class="tlbl">Hash-Chain Entry</div><div id="tHash">-</div></div>
    </div>
  </div>

  <div class="card" id="detailCard" style="display:none">
    <h3 style="margin:0 0 10px">Cryptographic Verification Report &amp; Field Provenance</h3>
    <pre id="reportOut"></pre>
  </div>
</main>
<script>
(function () {
  var currentTicks = [];
  var currentEnvelope = null;
  var activeTickIndex = 0;
  var playTimer = null;

  function canonicalNumber(n) {
    if (!Number.isFinite(n)) throw new Error("Non-finite number");
    if (Object.is(n, -0) || n === 0) return "0";
    var af = Math.abs(n);
    if (af < 1e15 && Math.trunc(n) === n) return String(Math.trunc(n));
    if (af >= 1e-6 && af < 1e15) {
      var s = String(n);
      if (s.indexOf("e") === -1 && s.indexOf("E") === -1) return s;
      return n.toFixed(12).replace(/0+$/, "").replace(/\\.$/, "");
    }
    return n.toExponential().replace(/e([+-])(\\d)$/, "e$10$2");
  }
  function canonicalJson(v) {
    if (v === null) return "null";
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number") return canonicalNumber(v);
    if (typeof v === "string") return JSON.stringify(v);
    if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
    var keys = Object.keys(v).sort();
    return "{" + keys.map(function (k) { return JSON.stringify(k) + ":" + canonicalJson(v[k]); }).join(",") + "}";
  }
  async function sha256Hex(bytes) {
    var buf = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }
  function b64ToBytes(b64) {
    var bin = atob(b64.replace(/\\s+/g, ""));
    var u8 = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
  }
  async function verifyEd25519WebCrypto(manifestBytes, sigB64, pemText) {
    var cleanPem = pemText.replace(/-----BEGIN PUBLIC KEY-----/g, "").replace(/-----END PUBLIC KEY-----/g, "").replace(/\\s+/g, "");
    var spki = b64ToBytes(cleanPem);
    var sig = b64ToBytes(sigB64);
    var key = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sig, manifestBytes);
  }
  async function gunzip(arrayBuffer) {
    var ds = new DecompressionStream("gzip");
    var stream = new Response(arrayBuffer).body.pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  function parseTar(u8) {
    var dec = new TextDecoder("utf-8");
    var members = {};
    var off = 0;
    while (off + 512 <= u8.length) {
      var header = u8.subarray(off, off + 512);
      var allZero = true;
      for (var i = 0; i < 512; i++) { if (header[i] !== 0) { allZero = false; break; } }
      if (allZero) break;
      var name = dec.decode(header.subarray(0, 100)).replace(/\\0.*$/, "").trim();
      var sizeStr = dec.decode(header.subarray(124, 136)).replace(/\\0.*$/, "").trim();
      var size = parseInt(sizeStr || "0", 8);
      off += 512;
      if (name) members[name] = u8.subarray(off, off + size);
      off += Math.ceil(size / 512) * 512;
    }
    return members;
  }

  // Exact standard DH forward kinematics matching gpai.robotics.spatial_6dof_arm
  var ARM6_DH = [
    { a: 0.0,  alpha: Math.PI / 2,  d: 0.35 },
    { a: 0.45, alpha: 0.0,          d: 0.0  },
    { a: 0.40, alpha: 0.0,          d: 0.0  },
    { a: 0.0,  alpha: Math.PI / 2,  d: 0.15 },
    { a: 0.0,  alpha: -Math.PI / 2, d: 0.0  },
    { a: 0.0,  alpha: 0.0,          d: 0.10 }
  ];
  function matMul4(A, B) {
    var out = [[0,0,0,0],[0,0,0,0],[0,0,0,0],[0,0,0,0]];
    for (var i = 0; i < 4; i++) {
      for (var j = 0; j < 4; j++) {
        var s = 0;
        for (var k = 0; k < 4; k++) s += A[i][k] * B[k][j];
        out[i][j] = s;
      }
    }
    return out;
  }
  function fk6DOF(q) {
    var T = [[1,0,0,0],[0,1,0,0],[0,0,1,0],[0,0,0,1]];
    var pts = [[0, 0, 0]];
    for (var i = 0; i < 6; i++) {
      var j = ARM6_DH[i];
      var th = (typeof q[i] === "number") ? q[i] : 0;
      var ct = Math.cos(th), st = Math.sin(th);
      var ca = Math.cos(j.alpha), sa = Math.sin(j.alpha);
      var A = [
        [ct, -st * ca,  st * sa, j.a * ct],
        [st,  ct * ca, -ct * sa, j.a * st],
        [0,   sa,       ca,      j.d],
        [0,   0,        0,       1]
      ];
      T = matMul4(T, A);
      pts.push([T[0][3], T[1][3], T[2][3]]);
    }
    return pts;
  }
  function is6DOFTick(t) {
    return t && Array.isArray(t.q) && t.q.length === 6;
  }
  function isSwarmTick(t) {
    return t && Array.isArray(t.agents) && t.agents.length >= 2;
  }
  function isQuad3DTick(t) {
    return t && typeof t.x === "number" && typeof t.y === "number" && typeof t.z === "number" && !Array.isArray(t.q) && !Array.isArray(t.agents);
  }

  function drawArm6DOFIsometric(ctx, w, h, ticks, activeIdx) {
    var titleEl = document.getElementById("plotTitle");
    if (titleEl) titleEl.textContent = "3D Isometric 6-DOF Manipulator & ISO/TS 15066 Safety Separation";
    var cx = w * 0.42;
    var cy = h * 0.72;
    var scale = 175;
    var cos30 = 0.8660254;
    var sin30 = 0.5;
    function proj(p) {
      return [
        cx + (p[0] - p[1]) * cos30 * scale,
        cy + (p[0] + p[1]) * sin30 * scale - p[2] * scale
      ];
    }

    // Subtle isometric floor grid (z = 0)
    ctx.strokeStyle = "#16243d";
    ctx.lineWidth = 1;
    for (var g = -0.8; g <= 0.801; g += 0.2) {
      var a1 = proj([g, -0.8, 0]), b1 = proj([g, 0.8, 0]);
      ctx.beginPath(); ctx.moveTo(a1[0], a1[1]); ctx.lineTo(b1[0], b1[1]); ctx.stroke();
      var a2 = proj([-0.8, g, 0]), b2 = proj([0.8, g, 0]);
      ctx.beginPath(); ctx.moveTo(a2[0], a2[1]); ctx.lineTo(b2[0], b2[1]); ctx.stroke();
    }

    // Coordinate axes
    var o0 = proj([0, 0, 0]);
    var axX = proj([0.35, 0, 0]), axY = proj([0, 0.35, 0]), axZ = proj([0, 0, 0.35]);
    ctx.lineWidth = 1.5;
    ctx.strokeStyle = "#ef4444"; ctx.beginPath(); ctx.moveTo(o0[0], o0[1]); ctx.lineTo(axX[0], axX[1]); ctx.stroke();
    ctx.strokeStyle = "#10b981"; ctx.beginPath(); ctx.moveTo(o0[0], o0[1]); ctx.lineTo(axY[0], axY[1]); ctx.stroke();
    ctx.strokeStyle = "#38bdf8"; ctx.beginPath(); ctx.moveTo(o0[0], o0[1]); ctx.lineTo(axZ[0], axZ[1]); ctx.stroke();
    ctx.font = "11px monospace";
    ctx.fillStyle = "#ef4444"; ctx.fillText("+X", axX[0] + 4, axX[1] + 4);
    ctx.fillStyle = "#10b981"; ctx.fillText("+Y", axY[0] - 18, axY[1] + 10);
    ctx.fillStyle = "#38bdf8"; ctx.fillText("+Z", axZ[0] + 4, axZ[1] - 4);

    // End-effector 3D trajectory trail
    ctx.strokeStyle = "rgba(56, 189, 248, 0.35)";
    ctx.lineWidth = 2;
    ctx.beginPath();
    for (var ti = 0; ti < ticks.length; ti++) {
      var ptsT = fk6DOF(ticks[ti].q);
      var eeP = proj(ptsT[ptsT.length - 1]);
      if (ti === 0) ctx.moveTo(eeP[0], eeP[1]); else ctx.lineTo(eeP[0], eeP[1]);
    }
    ctx.stroke();

    var tick = ticks[activeIdx];
    var pts = fk6DOF(tick.q);
    var p2d = pts.map(proj);

    // Human proximity sphere + protective separation shell
    var human = Array.isArray(tick.human_xyz) && tick.human_xyz.length === 3 ? tick.human_xyz : [0.55, 0.25, 0.55];
    var hRad = typeof tick.human_radius_m === "number" ? tick.human_radius_m : 0.22;
    var sP = typeof tick.protective_separation_m === "number" ? tick.protective_separation_m : 0.42;
    var dMin = typeof tick.min_distance_m === "number" ? tick.min_distance_m : 0.50;
    var hVal = typeof tick.barrier_value_m === "number" ? tick.barrier_value_m : (dMin - sP);
    var hp = proj(human);
    var hpFloor = proj([human[0], human[1], 0]);

    // Human vertical drop shadow
    ctx.strokeStyle = "rgba(245, 158, 11, 0.35)";
    ctx.setLineDash([4, 4]);
    ctx.beginPath(); ctx.moveTo(hp[0], hp[1]); ctx.lineTo(hpFloor[0], hpFloor[1]); ctx.stroke();
    ctx.setLineDash([]);

    // Outer protective separation sphere
    var outerR = Math.max(14, sP * scale * 0.72);
    ctx.fillStyle = tick.intervened ? "rgba(245, 158, 11, 0.14)" : "rgba(16, 185, 129, 0.10)";
    ctx.strokeStyle = tick.intervened ? "#f59e0b" : "#10b981";
    ctx.lineWidth = 1.5;
    ctx.setLineDash([5, 4]);
    ctx.beginPath(); ctx.arc(hp[0], hp[1], outerR, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
    ctx.setLineDash([]);

    // Inner human operator sphere
    var innerR = Math.max(10, hRad * scale * 0.72);
    ctx.fillStyle = "rgba(239, 68, 68, 0.32)";
    ctx.strokeStyle = "#ef4444";
    ctx.lineWidth = 2;
    ctx.beginPath(); ctx.arc(hp[0], hp[1], innerR, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
    ctx.fillStyle = "#fca5a5";
    ctx.font = "11px monospace";
    ctx.fillText("HUMAN", hp[0] - 18, hp[1] + 4);

    // Closest separation line from end-effector to human center
    var ee = p2d[p2d.length - 1];
    ctx.strokeStyle = hVal < 0 ? "#ef4444" : (tick.intervened ? "#f59e0b" : "#10b981");
    ctx.lineWidth = 1.5;
    ctx.setLineDash([3, 3]);
    ctx.beginPath(); ctx.moveTo(ee[0], ee[1]); ctx.lineTo(hp[0], hp[1]); ctx.stroke();
    ctx.setLineDash([]);

    // 6-DOF articulated manipulator links
    var linkColors = ["#64748b", "#38bdf8", "#0ea5e9", "#22d3ee", "#818cf8", "#a78bfa"];
    for (var li = 0; li < p2d.length - 1; li++) {
      ctx.strokeStyle = linkColors[li % linkColors.length];
      ctx.lineWidth = Math.max(3, 8 - li);
      ctx.lineCap = "round";
      ctx.beginPath();
      ctx.moveTo(p2d[li][0], p2d[li][1]);
      ctx.lineTo(p2d[li + 1][0], p2d[li + 1][1]);
      ctx.stroke();
    }
    for (var ji = 0; ji < p2d.length; ji++) {
      ctx.fillStyle = (ji === 0) ? "#94a3b8" : (ji === p2d.length - 1 ? "#f8fafc" : "#0b1220");
      ctx.strokeStyle = (ji === p2d.length - 1) ? "#38bdf8" : "#e2e8f0";
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(p2d[ji][0], p2d[ji][1], ji === p2d.length - 1 ? 6 : 4.5, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
    }

    // Safety-Distance Bar HUD (right panel)
    var bx = w - 235, by = 36, bw = 205, bh = 248;
    ctx.fillStyle = "rgba(17, 28, 51, 0.92)";
    ctx.strokeStyle = "#233554";
    ctx.lineWidth = 1;
    ctx.fillRect(bx, by, bw, bh);
    ctx.strokeRect(bx, by, bw, bh);

    ctx.fillStyle = "#e2e8f0";
    ctx.font = "bold 12px monospace";
    ctx.fillText("ISO/TS 15066 SAFETY BAR", bx + 12, by + 22);

    var barX = bx + 16, barY = by + 44, barW = bw - 32, barH = 18;
    var maxScaleM = Math.max(1.0, sP * 2.0, dMin * 1.15);
    var fillFrac = Math.max(0, Math.min(1, dMin / maxScaleM));
    var spFrac = Math.max(0, Math.min(1, sP / maxScaleM));

    ctx.fillStyle = "#0b1220";
    ctx.fillRect(barX, barY, barW, barH);
    ctx.fillStyle = hVal < 0 ? "#ef4444" : (tick.intervened ? "#f59e0b" : "#10b981");
    ctx.fillRect(barX, barY, barW * fillFrac, barH);
    // Protective separation S_p threshold marker
    ctx.strokeStyle = "#f8fafc";
    ctx.lineWidth = 2;
    var spX = barX + barW * spFrac;
    ctx.beginPath(); ctx.moveTo(spX, barY - 4); ctx.lineTo(spX, barY + barH + 4); ctx.stroke();

    ctx.font = "11px monospace";
    ctx.fillStyle = "#94a3b8";
    ctx.fillText("d_min:   " + dMin.toFixed(4) + " m", bx + 14, by + 90);
    ctx.fillText("S_p:     " + sP.toFixed(4) + " m", bx + 14, by + 110);
    ctx.fillStyle = hVal < 0 ? "#ef4444" : (tick.intervened ? "#f59e0b" : "#10b981");
    ctx.fillText("h(q):    " + (hVal >= 0 ? "+" : "") + hVal.toFixed(4) + " m", bx + 14, by + 130);
    ctx.fillStyle = "#cbd5e1";
    ctx.fillText("CBF:     " + (tick.reason || "accepted"), bx + 14, by + 154);
    ctx.fillText("Shield:  " + (tick.intervened ? "INTERVENED" : "NOMINAL"), bx + 14, by + 174);
    var ee3 = pts[pts.length - 1];
    ctx.fillStyle = "#94a3b8";
    ctx.fillText("EE XYZ:  [" + ee3[0].toFixed(2) + "," + ee3[1].toFixed(2) + "," + ee3[2].toFixed(2) + "]", bx + 14, by + 202);
    ctx.fillText("Tick:    " + activeIdx + " / " + (ticks.length - 1), bx + 14, by + 224);

    // Top-left header caption
    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px monospace";
    ctx.fillText("6-DOF Spatial Arm (Isometric 3D) · " + ticks.length + " ticks · Red=Human, Dashed=S_p", 16, 22);
  }

  function drawQuadrotor3DIsometric(ctx, w, h, ticks, activeIdx, env) {
    var titleEl = document.getElementById("plotTitle");
    if (titleEl) titleEl.textContent = "3D Isometric Quadrotor Aerial Geofence & Obstacle CBF Trajectory";

    var cfg = env || {};
    var xMin = typeof cfg.x_min_m === "number" ? cfg.x_min_m : -10.0;
    var xMax = typeof cfg.x_max_m === "number" ? cfg.x_max_m : 10.0;
    var yMin = typeof cfg.y_min_m === "number" ? cfg.y_min_m : -10.0;
    var yMax = typeof cfg.y_max_m === "number" ? cfg.y_max_m : 10.0;
    var zMin = typeof cfg.z_min_m === "number" ? cfg.z_min_m : 0.5;
    var zMax = typeof cfg.z_max_m === "number" ? cfg.z_max_m : 15.0;
    var obsX = typeof cfg.obs_x_m === "number" ? cfg.obs_x_m : 4.0;
    var obsY = typeof cfg.obs_y_m === "number" ? cfg.obs_y_m : 0.0;
    var obsZ = typeof cfg.obs_z_m === "number" ? cfg.obs_z_m : 5.0;
    var obsR = typeof cfg.obs_safe_radius_m === "number" ? cfg.obs_safe_radius_m : 2.0;

    var xMid = 0.5 * (xMin + xMax);
    var yMid = 0.5 * (yMin + yMax);
    var spanXY = Math.max(4.0, xMax - xMin, yMax - yMin);
    var spanZ = Math.max(4.0, zMax - zMin);
    var scale = Math.min(260 / spanXY, 165 / spanZ);
    var cx = w * 0.38;
    var cy = h * 0.72;
    var cos30 = 0.8660254;
    var sin30 = 0.5;
    function proj(p) {
      var dx = p[0] - xMid;
      var dy = p[1] - yMid;
      var dz = p[2] - zMin;
      return [
        cx + (dx - dy) * cos30 * scale,
        cy + (dx + dy) * sin30 * scale - dz * scale
      ];
    }

    // 3D Aerial Geofence Box wireframe (floor, ceiling, 4 vertical edges)
    var floorPts = [
      proj([xMin, yMin, zMin]), proj([xMax, yMin, zMin]),
      proj([xMax, yMax, zMin]), proj([xMin, yMax, zMin])
    ];
    var ceilPts = [
      proj([xMin, yMin, zMax]), proj([xMax, yMin, zMax]),
      proj([xMax, yMax, zMax]), proj([xMin, yMax, zMax])
    ];
    ctx.strokeStyle = "#1e3a5f";
    ctx.lineWidth = 1.2;
    ctx.beginPath();
    for (var fi = 0; fi < 4; fi++) {
      var fp = floorPts[fi];
      if (fi === 0) ctx.moveTo(fp[0], fp[1]); else ctx.lineTo(fp[0], fp[1]);
    }
    ctx.closePath();
    ctx.stroke();

    ctx.strokeStyle = "rgba(56, 189, 248, 0.35)";
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    for (var ci = 0; ci < 4; ci++) {
      var cp = ceilPts[ci];
      if (ci === 0) ctx.moveTo(cp[0], cp[1]); else ctx.lineTo(cp[0], cp[1]);
    }
    ctx.closePath();
    ctx.stroke();
    for (var vi = 0; vi < 4; vi++) {
      ctx.beginPath();
      ctx.moveTo(floorPts[vi][0], floorPts[vi][1]);
      ctx.lineTo(ceilPts[vi][0], ceilPts[vi][1]);
      ctx.stroke();
    }
    ctx.setLineDash([]);

    // Spherical obstacle CBF exclusion zone + floor drop shadow
    var obsP = proj([obsX, obsY, obsZ]);
    var obsFloor = proj([obsX, obsY, zMin]);
    ctx.strokeStyle = "rgba(239, 68, 68, 0.35)";
    ctx.setLineDash([3, 3]);
    ctx.beginPath(); ctx.moveTo(obsP[0], obsP[1]); ctx.lineTo(obsFloor[0], obsFloor[1]); ctx.stroke();
    ctx.setLineDash([]);

    var obsPixR = Math.max(12, obsR * scale * 0.9);
    ctx.fillStyle = "rgba(239, 68, 68, 0.18)";
    ctx.strokeStyle = "#ef4444";
    ctx.lineWidth = 1.8;
    ctx.beginPath(); ctx.arc(obsP[0], obsP[1], obsPixR, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
    ctx.strokeStyle = "rgba(245, 158, 11, 0.55)";
    ctx.setLineDash([4, 4]);
    ctx.beginPath(); ctx.arc(obsP[0], obsP[1], obsPixR * 1.25, 0, Math.PI * 2); ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = "#fca5a5";
    ctx.font = "10px monospace";
    ctx.fillText("OBS CBF", obsP[0] - 20, obsP[1] + 4);

    // Trajectory ground shadow on z = zMin
    ctx.strokeStyle = "rgba(148, 163, 184, 0.28)";
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    for (var si = 0; si < ticks.length; si++) {
      var sp = proj([ticks[si].x, ticks[si].y, zMin]);
      if (si === 0) ctx.moveTo(sp[0], sp[1]); else ctx.lineTo(sp[0], sp[1]);
    }
    ctx.stroke();

    // 3D Aerial trajectory trail
    ctx.strokeStyle = "#a78bfa";
    ctx.lineWidth = 2.6;
    ctx.beginPath();
    for (var ti = 0; ti < ticks.length; ti++) {
      var tp = proj([ticks[ti].x, ticks[ti].y, ticks[ti].z]);
      if (ti === 0) ctx.moveTo(tp[0], tp[1]); else ctx.lineTo(tp[0], tp[1]);
    }
    ctx.stroke();

    var tick = ticks[activeIdx];
    var qp = proj([tick.x, tick.y, tick.z]);
    var qFloor = proj([tick.x, tick.y, zMin]);
    // Altitude drop line
    ctx.strokeStyle = "rgba(56, 189, 248, 0.45)";
    ctx.setLineDash([3, 3]);
    ctx.beginPath(); ctx.moveTo(qp[0], qp[1]); ctx.lineTo(qFloor[0], qFloor[1]); ctx.stroke();
    ctx.setLineDash([]);

    // Quadrotor X-frame + 4 rotor rings
    var armLen = 11;
    var rPts = [
      [qp[0] - armLen, qp[1] - armLen * 0.65],
      [qp[0] + armLen, qp[1] - armLen * 0.65],
      [qp[0] - armLen, qp[1] + armLen * 0.65],
      [qp[0] + armLen, qp[1] + armLen * 0.65]
    ];
    ctx.strokeStyle = "#f8fafc";
    ctx.lineWidth = 2.2;
    ctx.beginPath();
    ctx.moveTo(rPts[0][0], rPts[0][1]); ctx.lineTo(rPts[3][0], rPts[3][1]);
    ctx.moveTo(rPts[1][0], rPts[1][1]); ctx.lineTo(rPts[2][0], rPts[2][1]);
    ctx.stroke();
    for (var ri = 0; ri < 4; ri++) {
      ctx.fillStyle = "rgba(56, 189, 248, 0.25)";
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(rPts[ri][0], rPts[ri][1], 5, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
    }

    // Compute live geofence & obstacle CBF margins
    var dGeo = Math.min(
      tick.x - xMin, xMax - tick.x,
      tick.y - yMin, yMax - tick.y,
      tick.z - zMin, zMax - tick.z
    );
    var distObs = Math.sqrt(
      Math.pow(tick.x - obsX, 2) + Math.pow(tick.y - obsY, 2) + Math.pow(tick.z - obsZ, 2)
    );
    var hObs = distObs - obsR;
    var speed = Math.sqrt(
      Math.pow(tick.vx || 0, 2) + Math.pow(tick.vy || 0, 2) + Math.pow(tick.vz || 0, 2)
    );
    var cbfActive = (hObs < 1.2) || (dGeo < 1.0) || Boolean(tick.intervened);

    // Closest line from quadrotor to obstacle center
    ctx.strokeStyle = hObs < 0 ? "#ef4444" : (cbfActive ? "#f59e0b" : "#10b981");
    ctx.lineWidth = 1.4;
    ctx.setLineDash([3, 3]);
    ctx.beginPath(); ctx.moveTo(qp[0], qp[1]); ctx.lineTo(obsP[0], obsP[1]); ctx.stroke();
    ctx.setLineDash([]);

    // Right-side Aerial CBF HUD
    var bx = w - 255, by = 34, bw = 228, bh = 266;
    ctx.fillStyle = "rgba(17, 28, 51, 0.92)";
    ctx.strokeStyle = "#233554";
    ctx.lineWidth = 1;
    ctx.fillRect(bx, by, bw, bh);
    ctx.strokeRect(bx, by, bw, bh);

    ctx.fillStyle = "#e2e8f0";
    ctx.font = "bold 12px monospace";
    ctx.fillText("QUADROTOR 3D AERIAL CBF", bx + 12, by + 22);

    var barX = bx + 14, barY = by + 40, barW = bw - 28, barH = 16;
    var obsFrac = Math.max(0, Math.min(1, distObs / Math.max(obsR * 3.0, 6.0)));
    var safeFrac = Math.max(0, Math.min(1, obsR / Math.max(obsR * 3.0, 6.0)));
    ctx.fillStyle = "#0b1220";
    ctx.fillRect(barX, barY, barW, barH);
    ctx.fillStyle = hObs < 0 ? "#ef4444" : (cbfActive ? "#f59e0b" : "#10b981");
    ctx.fillRect(barX, barY, barW * obsFrac, barH);
    ctx.strokeStyle = "#f8fafc";
    ctx.lineWidth = 2;
    var sx = barX + barW * safeFrac;
    ctx.beginPath(); ctx.moveTo(sx, barY - 3); ctx.lineTo(sx, barY + barH + 3); ctx.stroke();

    ctx.font = "11px monospace";
    ctx.fillStyle = "#94a3b8";
    ctx.fillText("Pos XYZ: [" + tick.x.toFixed(2) + "," + tick.y.toFixed(2) + "," + tick.z.toFixed(2) + "]", bx + 12, by + 82);
    ctx.fillText("Speed:   " + speed.toFixed(2) + " m/s", bx + 12, by + 102);
    ctx.fillStyle = dGeo < 0 ? "#ef4444" : "#10b981";
    ctx.fillText("h_geo:   " + (dGeo >= 0 ? "+" : "") + dGeo.toFixed(3) + " m", bx + 12, by + 124);
    ctx.fillStyle = hObs < 0 ? "#ef4444" : (cbfActive ? "#f59e0b" : "#10b981");
    ctx.fillText("h_obs:   " + (hObs >= 0 ? "+" : "") + hObs.toFixed(3) + " m", bx + 12, by + 144);
    ctx.fillStyle = "#cbd5e1";
    ctx.fillText("Accel:   [" + Number(tick.prev_ax || 0).toFixed(2) + "," + Number(tick.prev_ay || 0).toFixed(2) + "," + Number(tick.prev_az || 0).toFixed(2) + "]", bx + 12, by + 168);
    ctx.fillText("Shield:  " + (cbfActive ? "CBF ACTIVE" : "NOMINAL"), bx + 12, by + 190);
    ctx.fillStyle = "#94a3b8";
    ctx.fillText("Geofence Z: [" + zMin.toFixed(1) + ", " + zMax.toFixed(1) + "] m", bx + 12, by + 216);
    ctx.fillText("Tick:    " + activeIdx + " / " + (ticks.length - 1), bx + 12, by + 238);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px monospace";
    ctx.fillText("Quadrotor 3D Aerial Geofence & Obstacle CBF · " + ticks.length + " ticks · Red=Obstacle, Purple=3D Path", 16, 22);
  }

  function drawSwarmTopDown(ctx, w, h, ticks, activeIdx, env) {
    var titleEl = document.getElementById("plotTitle");
    if (titleEl) titleEl.textContent = "Multi-Robot Swarm Deconfliction (Top-Down X-Y CBF Safety Bubbles)";

    var cfg = env || {};
    var safeR = typeof cfg.safety_radius_m === "number" ? cfg.safety_radius_m : 1.0;
    var xs = [], ys = [];
    for (var ti = 0; ti < ticks.length; ti++) {
      var ags = ticks[ti].agents || [];
      for (var ai = 0; ai < ags.length; ai++) {
        var a = ags[ai];
        var ax = Array.isArray(a) ? a[0] : a.x;
        var ay = Array.isArray(a) ? a[1] : a.y;
        if (typeof ax === "number" && typeof ay === "number") { xs.push(ax); ys.push(ay); }
      }
    }
    var minX = xs.length ? Math.min.apply(null, xs) - 1.5 : -5;
    var maxX = xs.length ? Math.max.apply(null, xs) + 1.5 : 5;
    var minY = ys.length ? Math.min.apply(null, ys) - 1.5 : -5;
    var maxY = ys.length ? Math.max.apply(null, ys) + 1.5 : 5;
    var plotW = w - 280;
    var plotH = h - 72;
    var span = Math.max(maxX - minX, maxY - minY, 2.0);
    var scale = Math.min(plotW / span, plotH / span);
    var ox = 44 + (plotW - (maxX - minX) * scale) * 0.5;
    var oy = 38 + (plotH - (maxY - minY) * scale) * 0.5;
    function mapX(x) { return ox + (x - minX) * scale; }
    function mapY(y) { return h - oy - (y - minY) * scale; }

    // Workspace grid
    ctx.strokeStyle = "#16243d";
    ctx.lineWidth = 1;
    for (var gx = Math.ceil(minX); gx <= Math.floor(maxX); gx++) {
      var px = mapX(gx);
      ctx.beginPath(); ctx.moveTo(px, 32); ctx.lineTo(px, h - 28); ctx.stroke();
    }
    for (var gy = Math.ceil(minY); gy <= Math.floor(maxY); gy++) {
      var py = mapY(gy);
      ctx.beginPath(); ctx.moveTo(36, py); ctx.lineTo(w - 245, py); ctx.stroke();
    }

    var palette = ["#38bdf8", "#10b981", "#a78bfa", "#f59e0b", "#f472b6", "#22d3ee"];
    var curAgents = ticks[activeIdx].agents || [];
    var nAgents = curAgents.length;

    // Per-agent trajectory trails
    for (var k = 0; k < nAgents; k++) {
      ctx.strokeStyle = palette[k % palette.length];
      ctx.globalAlpha = 0.45;
      ctx.lineWidth = 2;
      ctx.beginPath();
      for (var t2 = 0; t2 < ticks.length; t2++) {
        var ak = (ticks[t2].agents || [])[k];
        if (!ak) continue;
        var kx = Array.isArray(ak) ? ak[0] : ak.x;
        var ky = Array.isArray(ak) ? ak[1] : ak.y;
        var ppx = mapX(kx), ppy = mapY(ky);
        if (t2 === 0) ctx.moveTo(ppx, ppy); else ctx.lineTo(ppx, ppy);
      }
      ctx.stroke();
      ctx.globalAlpha = 1.0;
    }

    // Pairwise separation check + closest pair line
    var minSep = Infinity;
    var closestPair = null;
    for (var i = 0; i < nAgents; i++) {
      var a1 = curAgents[i];
      var x1 = Array.isArray(a1) ? a1[0] : a1.x;
      var y1 = Array.isArray(a1) ? a1[1] : a1.y;
      for (var j = i + 1; j < nAgents; j++) {
        var a2 = curAgents[j];
        var x2 = Array.isArray(a2) ? a2[0] : a2.x;
        var y2 = Array.isArray(a2) ? a2[1] : a2.y;
        var d = Math.sqrt(Math.pow(x1 - x2, 2) + Math.pow(y1 - y2, 2));
        if (d < minSep) { minSep = d; closestPair = [[x1, y1], [x2, y2]]; }
      }
    }
    if (closestPair) {
      ctx.strokeStyle = minSep < safeR ? "#ef4444" : (minSep < safeR * 1.35 ? "#f59e0b" : "#10b981");
      ctx.lineWidth = 1.6;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.moveTo(mapX(closestPair[0][0]), mapY(closestPair[0][1]));
      ctx.lineTo(mapX(closestPair[1][0]), mapY(closestPair[1][1]));
      ctx.stroke();
      ctx.setLineDash([]);
    }

    // Active agents + CBF safety bubbles
    var intervenedCount = 0;
    for (var m = 0; m < nAgents; m++) {
      var ag = curAgents[m];
      var axm = Array.isArray(ag) ? ag[0] : ag.x;
      var aym = Array.isArray(ag) ? ag[1] : ag.y;
      var rSafe = (ag && typeof ag.safe_radius_m === "number") ? ag.safe_radius_m : safeR;
      if (ag && ag.intervened) intervenedCount++;
      var cxm = mapX(axm), cym = mapY(aym);
      var col = palette[m % palette.length];
      ctx.strokeStyle = col;
      ctx.lineWidth = 1.4;
      ctx.setLineDash([4, 3]);
      ctx.beginPath(); ctx.arc(cxm, cym, Math.max(10, rSafe * scale * 0.5), 0, Math.PI * 2); ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = col;
      ctx.beginPath(); ctx.arc(cxm, cym, 5.5, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = "#f8fafc";
      ctx.font = "10px monospace";
      ctx.fillText(ag && ag.id ? String(ag.id) : ("R" + m), cxm + 7, cym - 5);
    }

    // Right-side Swarm Deconfliction HUD
    var bx = w - 236, by = 34, bw = 212, bh = 240;
    ctx.fillStyle = "rgba(17, 28, 51, 0.92)";
    ctx.strokeStyle = "#233554";
    ctx.lineWidth = 1;
    ctx.fillRect(bx, by, bw, bh);
    ctx.strokeRect(bx, by, bw, bh);

    ctx.fillStyle = "#e2e8f0";
    ctx.font = "bold 12px monospace";
    ctx.fillText("SWARM DECONFLICTION HUD", bx + 12, by + 22);
    var hSwarm = (minSep === Infinity ? 0 : minSep - safeR);
    ctx.font = "11px monospace";
    ctx.fillStyle = "#94a3b8";
    ctx.fillText("Agents:  " + nAgents, bx + 12, by + 54);
    ctx.fillText("d_min:   " + (minSep === Infinity ? "-" : minSep.toFixed(3) + " m"), bx + 12, by + 78);
    ctx.fillText("r_safe:  " + safeR.toFixed(3) + " m", bx + 12, by + 100);
    ctx.fillStyle = hSwarm < 0 ? "#ef4444" : (hSwarm < 0.35 ? "#f59e0b" : "#10b981");
    ctx.fillText("h_swarm: " + (hSwarm >= 0 ? "+" : "") + hSwarm.toFixed(3) + " m", bx + 12, by + 124);
    ctx.fillStyle = "#cbd5e1";
    ctx.fillText("Shields: " + intervenedCount + " intervened", bx + 12, by + 150);
    ctx.fillStyle = "#94a3b8";
    ctx.fillText("Tick:    " + activeIdx + " / " + (ticks.length - 1), bx + 12, by + 176);

    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px monospace";
    ctx.fillText("Multi-Robot Swarm Top-Down Deconfliction · " + nAgents + " agents · Dashed=CBF Bubble", 16, 22);
  }

  function updateTickTelemetry(ticks, idx) {
    var tLabel = document.getElementById("tickLabel");
    var tPose = document.getElementById("tPose");
    var tVel = document.getElementById("tVel");
    var tHash = document.getElementById("tHash");
    if (!ticks.length) return;
    var t = ticks[idx];
    if (tLabel) tLabel.textContent = "Tick " + idx + " / " + (ticks.length - 1);
    if (is6DOFTick(t)) {
      var qStr = t.q.map(function (v) { return Number(v).toFixed(2); }).join(", ");
      var ee = Array.isArray(t.ee_xyz) ? t.ee_xyz.map(function (v) { return Number(v).toFixed(3); }).join(", ") : "-";
      if (tPose) tPose.textContent = "q=[" + qStr + "] rad | EE=[" + ee + "] m";
      var qd = Array.isArray(t.qdot) ? t.qdot.map(function (v) { return Number(v).toFixed(2); }).join(", ") : "-";
      var dStr = typeof t.min_distance_m === "number" ? ("d=" + t.min_distance_m.toFixed(3) + "m S_p=" + Number(t.protective_separation_m || 0).toFixed(3) + "m") : "";
      if (tVel) tVel.textContent = "qdot=[" + qd + "] | " + dStr + " (" + (t.reason || "ok") + ")";
    } else if (isSwarmTick(t)) {
      if (tPose) tPose.textContent = "agents=" + t.agents.length + " | top-down swarm deconfliction";
      if (tVel) tVel.textContent = "min_sep=" + (typeof t.min_separation_m === "number" ? t.min_separation_m.toFixed(3) + " m" : "computed_live");
    } else if (isQuad3DTick(t)) {
      if (tPose) tPose.textContent = "x=" + t.x.toFixed(3) + " m, y=" + t.y.toFixed(3) + " m, z=" + t.z.toFixed(3) + " m";
      if (tVel) tVel.textContent = "v=[" + Number(t.vx || 0).toFixed(2) + "," + Number(t.vy || 0).toFixed(2) + "," + Number(t.vz || 0).toFixed(2) + "] m/s | a=[" + Number(t.prev_ax || 0).toFixed(2) + "," + Number(t.prev_ay || 0).toFixed(2) + "," + Number(t.prev_az || 0).toFixed(2) + "]";
    } else if (typeof t.x === "number" && typeof t.y === "number") {
      if (tPose) tPose.textContent = "x=" + t.x.toFixed(3) + " m, y=" + t.y.toFixed(3) + " m, yaw=" + Number(t.yaw || 0).toFixed(3) + " rad";
      if (tVel) tVel.textContent = "v=" + Number(t.v || 0).toFixed(3) + " m/s, accel=" + Number(t.prev_accel || 0).toFixed(3) + ", steer=" + Number(t.prev_steer || 0).toFixed(3);
    } else {
      if (tPose) tPose.textContent = "position=" + Number(t.position || 0).toFixed(4);
      if (tVel) tVel.textContent = "velocity=" + Number(t.velocity || 0).toFixed(4) + ", prev_action=" + Number(t.prev_action || 0).toFixed(4);
    }
    var ph = (t.prev_hash || "").slice(0, 12);
    var eh = (t._entry_hash || t.entry_hash || "").slice(0, 16);
    if (tHash) tHash.textContent = "prev=" + ph + "... -> entry=" + eh + "...";
  }

  function drawTrace(ticks, activeIdx) {
    var c = document.getElementById("traceCanvas");
    var ctx = c.getContext("2d");
    var w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = "#070d18";
    ctx.fillRect(0, 0, w, h);
    if (!ticks.length) return;
    var idx = Math.max(0, Math.min(ticks.length - 1, typeof activeIdx === "number" ? activeIdx : ticks.length - 1));
    updateTickTelemetry(ticks, idx);

    if (is6DOFTick(ticks[0])) {
      drawArm6DOFIsometric(ctx, w, h, ticks, idx);
      return;
    }
    if (isSwarmTick(ticks[0])) {
      drawSwarmTopDown(ctx, w, h, ticks, idx, currentEnvelope);
      return;
    }
    if (isQuad3DTick(ticks[0])) {
      drawQuadrotor3DIsometric(ctx, w, h, ticks, idx, currentEnvelope);
      return;
    }

    var is2D = (typeof ticks[0].x === "number") && (typeof ticks[0].y === "number");
    var titleEl = document.getElementById("plotTitle");
    if (is2D) {
      if (titleEl) titleEl.textContent = "Recorded 2D Planar Trajectory (Top-Down X-Y)";
      var xs = ticks.map(function (t) { return t.x; });
      var ys = ticks.map(function (t) { return t.y; });
      var minX = Math.min.apply(null, xs), maxX = Math.max.apply(null, xs);
      var minY = Math.min.apply(null, ys), maxY = Math.max.apply(null, ys);
      if (maxX - minX < 1e-6) { minX -= 1; maxX += 1; }
      if (maxY - minY < 1e-6) { minY -= 1; maxY += 1; }
      var mapX = function (x) { return 48 + ((x - minX) / (maxX - minX)) * (w - 96); };
      var mapY = function (y) { return h - 36 - ((y - minY) / (maxY - minY)) * (h - 72); };
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 2.8;
      ctx.beginPath();
      ticks.forEach(function (t, i) {
        var px = mapX(t.x), py = mapY(t.y);
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      });
      ctx.stroke();
      ctx.fillStyle = "#10b981";
      ctx.beginPath(); ctx.arc(mapX(ticks[0].x), mapY(ticks[0].y), 5, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = "#f59e0b";
      var last = ticks[ticks.length - 1];
      ctx.beginPath(); ctx.arc(mapX(last.x), mapY(last.y), 5, 0, Math.PI * 2); ctx.fill();
      // Active scrubbed tick highlight
      var cur = ticks[idx];
      var cx2 = mapX(cur.x), cy2 = mapY(cur.y);
      ctx.strokeStyle = "#f8fafc";
      ctx.lineWidth = 2.5;
      ctx.beginPath(); ctx.arc(cx2, cy2, 9, 0, Math.PI * 2); ctx.stroke();
      ctx.fillStyle = "#38bdf8";
      ctx.beginPath(); ctx.arc(cx2, cy2, 4, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = "#94a3b8";
      ctx.font = "12px monospace";
      ctx.fillText("2D X:[" + minX.toFixed(2) + "," + maxX.toFixed(2) + "] Y:[" + minY.toFixed(2) + "," + maxY.toFixed(2) + "] (Tick " + idx + "/" + (ticks.length - 1) + " · green=start, amber=end)", 48, 22);
      return;
    }
    if (titleEl) titleEl.textContent = "Recorded 1D Trajectory (Position vs Step)";
    var vals = ticks.map(function (t) { return (typeof t.position === "number") ? t.position : 0; });
    var minP = Math.min.apply(null, vals);
    var maxP = Math.max.apply(null, vals);
    if (maxP - minP < 1e-6) { minP -= 1; maxP += 1; }
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2.5;
    ctx.beginPath();
    vals.forEach(function (v, i) {
      var px = 40 + (i / Math.max(1, vals.length - 1)) * (w - 80);
      var py = h - 36 - ((v - minP) / (maxP - minP)) * (h - 72);
      if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
    });
    ctx.stroke();
    var ax1 = 40 + (idx / Math.max(1, vals.length - 1)) * (w - 80);
    var ay1 = h - 36 - ((vals[idx] - minP) / (maxP - minP)) * (h - 72);
    ctx.strokeStyle = "rgba(248, 250, 252, 0.35)";
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(ax1, 28); ctx.lineTo(ax1, h - 24); ctx.stroke();
    ctx.fillStyle = "#f8fafc";
    ctx.beginPath(); ctx.arc(ax1, ay1, 6, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px monospace";
    ctx.fillText("Position range: [" + minP.toFixed(3) + ", " + maxP.toFixed(3) + "] across " + ticks.length + " ticks (Active Tick " + idx + ")", 40, 22);
  }

  function stopPlayback() {
    if (playTimer !== null) {
      clearInterval(playTimer);
      playTimer = null;
      var pb = document.getElementById("playPauseBtn");
      if (pb) pb.textContent = "Play";
    }
  }

  function setActiveTick(idx) {
    if (!currentTicks.length) return;
    activeTickIndex = Math.max(0, Math.min(currentTicks.length - 1, idx));
    var sc = document.getElementById("tickScrubber");
    if (sc) sc.value = String(activeTickIndex);
    drawTrace(currentTicks, activeTickIndex);
  }

  async function inspectBytes(name, arrayBuffer) {
    stopPlayback();
    var dec = new TextDecoder("utf-8");
    var enc = new TextEncoder();
    var reasons = [];
    var tarBytes = await gunzip(arrayBuffer);
    var members = parseTar(tarBytes);
    if (!members["MANIFEST.sha256.json"]) throw new Error("Missing MANIFEST.sha256.json");
    var manifest = JSON.parse(dec.decode(members["MANIFEST.sha256.json"]));
    var mBody = Object.assign({}, manifest);
    delete mBody.manifest_sha256;
    var calcM = await sha256Hex(enc.encode(canonicalJson(mBody)));
    var schemaOk = manifest.schema === "gpai.incident_bundle.manifest.v1";
    var cbOk = manifest.claim_boundary && manifest.claim_boundary.physical_execution_authorized === false;
    var formatOk = schemaOk && cbOk;
    if (!schemaOk) reasons.push("invalid_manifest_schema");
    if (!cbOk) reasons.push("invalid_claim_boundary");
    var archiveOk = calcM === manifest.manifest_sha256;
    if (!archiveOk) reasons.push("manifest_digest_mismatch");
    for (var req of ["envelope.json", "trace.jsonl"]) {
      if (!members[req]) { archiveOk = false; reasons.push("missing_member:" + req); continue; }
      var h = await sha256Hex(members[req]);
      if (!manifest.files || !manifest.files[req] || h !== manifest.files[req].sha256) {
        archiveOk = false; reasons.push("member_hash_mismatch:" + req);
      }
    }
    var ticks = [];
    var traceOk = true;
    var prev = "0".repeat(64);
    if (members["trace.jsonl"]) {
      var lines = dec.decode(members["trace.jsonl"]).split(/\\r?\\n/).filter(function (l) { return l.trim().length > 0; });
      for (var i = 0; i < lines.length; i++) {
        var rec = JSON.parse(lines[i]);
        var recHash = rec.entry_hash;
        delete rec.entry_hash;
        if (rec.prev_hash !== prev) { traceOk = false; reasons.push("trace_prev_hash_mismatch_at_line_" + i); break; }
        var calcH = await sha256Hex(enc.encode(canonicalJson(rec)));
        if (calcH !== recHash) { traceOk = false; reasons.push("trace_entry_hash_mismatch_at_line_" + i); break; }
        prev = calcH;
        rec._entry_hash = recHash;
        ticks.push(rec);
      }
      if (traceOk && ticks.length !== manifest.tick_count) { traceOk = false; reasons.push("tick_count_mismatch"); }
      if (traceOk && prev !== manifest.trace_tip_sha256) { traceOk = false; reasons.push("trace_tip_sha256_mismatch"); }
    } else { traceOk = false; }

    var parsedEnvelope = null;
    if (members["envelope.json"]) {
      try { parsedEnvelope = JSON.parse(dec.decode(members["envelope.json"])); } catch (e) { parsedEnvelope = null; }
    }
    currentEnvelope = parsedEnvelope;

    var pemText = (document.getElementById("pemInput").value || "").trim();
    var sigChecked = pemText.length > 0;
    var sigValid = false;
    var signerTrust = "unchecked";
    if (sigChecked) {
      if (!members["MANIFEST.sig"]) {
        signerTrust = "untrusted_or_invalid";
        reasons.push("missing_manifest_signature");
      } else {
        try {
          sigValid = await verifyEd25519WebCrypto(members["MANIFEST.sha256.json"], dec.decode(members["MANIFEST.sig"]), pemText);
          signerTrust = sigValid ? "trusted_root" : "untrusted_or_invalid";
          if (!sigValid) reasons.push("invalid_ed25519_manifest_signature");
        } catch (err) {
          signerTrust = "untrusted_or_invalid";
          reasons.push("ed25519_webcrypto_error:" + err.message);
        }
      }
    }
    var verified = formatOk && archiveOk && traceOk && (!sigChecked || sigValid);
    document.getElementById("kpis").style.display = "grid";
    document.getElementById("plotCard").style.display = "block";
    document.getElementById("detailCard").style.display = "block";
    var setK = function (id, txt, ok) { var el = document.getElementById(id); el.textContent = txt; el.className = "val " + (ok ? "ok" : "bad"); };
    setK("kVerified", verified ? "VERIFIED" : "REJECTED", verified);
    setK("kArchive", String(archiveOk && traceOk), archiveOk && traceOk);
    setK("kFormat", String(formatOk), formatOk);
    setK("kTrust", signerTrust, signerTrust === "trusted_root" || signerTrust === "unchecked");
    document.getElementById("kTicks").textContent = String(ticks.length);

    currentTicks = ticks;
    var sc = document.getElementById("tickScrubber");
    if (sc) {
      sc.min = "0";
      sc.max = String(Math.max(0, ticks.length - 1));
    }
    setActiveTick(Math.max(0, ticks.length - 1));

    var embodiment = is6DOFTick(ticks[0])
      ? "arm_6dof"
      : (isSwarmTick(ticks[0])
        ? "swarm_multi_robot"
        : (isQuad3DTick(ticks[0])
          ? "quadrotor_3d"
          : ((ticks[0] && typeof ticks[0].x === "number" && typeof ticks[0].y === "number") ? "bicycle_2d" : "cart_1d")));
    document.getElementById("reportOut").textContent = JSON.stringify({
      file: name,
      embodiment: embodiment,
      verified: verified,
      archive_integrity: archiveOk && traceOk,
      format_validity: formatOk,
      signature_checked: sigChecked,
      signature_validity: sigValid,
      signer_trust: signerTrust,
      tick_count: ticks.length,
      envelope_sha256: manifest.envelope_sha256 || "",
      field_provenance: manifest.field_provenance || "not_embedded",
      physical_execution_authorized: manifest.claim_boundary ? manifest.claim_boundary.physical_execution_authorized : null,
      reasons: reasons
    }, null, 2);
  }
  async function inspectFile(file) {
    return await inspectBytes(file.name, await file.arrayBuffer());
  }

  var EMBEDDED_SAMPLE_B64 = "__EMBEDDED_SAMPLE_B64__";
  var EMBEDDED_SAMPLE_PEM = __EMBEDDED_SAMPLE_PEM__;
  var EMBEDDED_ARM6DOF_SAMPLE_B64 = "__EMBEDDED_ARM6DOF_SAMPLE_B64__";
  var EMBEDDED_ARM6DOF_SAMPLE_PEM = __EMBEDDED_ARM6DOF_SAMPLE_PEM__;
  var EMBEDDED_QUAD3D_SAMPLE_B64 = "__EMBEDDED_QUAD3D_SAMPLE_B64__";
  var EMBEDDED_QUAD3D_SAMPLE_PEM = __EMBEDDED_QUAD3D_SAMPLE_PEM__;

  function loadSampleQuad3D() {
    document.getElementById("pemInput").value = EMBEDDED_QUAD3D_SAMPLE_PEM;
    var bytes = b64ToBytes(EMBEDDED_QUAD3D_SAMPLE_B64);
    return inspectBytes("embedded_signed_quadrotor_3d_sample.tar.gz", bytes.buffer).catch(function (err) { alert(err.message); });
  }
  window.loadSampleQuad3D = loadSampleQuad3D;

  var dz = document.getElementById("dropzone");
  var fi = document.getElementById("fileInput");
  var sampleBtn = document.getElementById("loadSampleBtn");
  var armSampleBtn = document.getElementById("loadArm6DOFSampleBtn");
  var quadSampleBtn = document.getElementById("loadQuad3DSampleBtn");
  var scrubber = document.getElementById("tickScrubber");
  var prevBtn = document.getElementById("prevTickBtn");
  var nextBtn = document.getElementById("nextTickBtn");
  var playBtn = document.getElementById("playPauseBtn");

  dz.addEventListener("click", function () { fi.click(); });
  fi.addEventListener("change", function () { if (fi.files[0]) inspectFile(fi.files[0]).catch(function (e) { alert(e.message); }); });
  dz.addEventListener("dragover", function (e) { e.preventDefault(); dz.classList.add("over"); });
  dz.addEventListener("dragleave", function () { dz.classList.remove("over"); });
  dz.addEventListener("drop", function (e) {
    e.preventDefault(); dz.classList.remove("over");
    if (e.dataTransfer.files[0]) inspectFile(e.dataTransfer.files[0]).catch(function (err) { alert(err.message); });
  });
  if (sampleBtn) {
    sampleBtn.addEventListener("click", function () {
      document.getElementById("pemInput").value = EMBEDDED_SAMPLE_PEM;
      var bytes = b64ToBytes(EMBEDDED_SAMPLE_B64);
      inspectBytes("embedded_signed_2d_bicycle_sample.tar.gz", bytes.buffer).catch(function (err) { alert(err.message); });
    });
  }
  if (armSampleBtn) {
    armSampleBtn.addEventListener("click", function () {
      document.getElementById("pemInput").value = EMBEDDED_ARM6DOF_SAMPLE_PEM;
      var bytes = b64ToBytes(EMBEDDED_ARM6DOF_SAMPLE_B64);
      inspectBytes("embedded_signed_6dof_arm_sample.tar.gz", bytes.buffer).catch(function (err) { alert(err.message); });
    });
  }
  if (quadSampleBtn) {
    quadSampleBtn.addEventListener("click", function () {
      loadSampleQuad3D();
    });
  }
  if (scrubber) {
    scrubber.addEventListener("input", function () {
      stopPlayback();
      setActiveTick(parseInt(scrubber.value, 10) || 0);
    });
  }
  if (prevBtn) {
    prevBtn.addEventListener("click", function () { stopPlayback(); setActiveTick(activeTickIndex - 1); });
  }
  if (nextBtn) {
    nextBtn.addEventListener("click", function () { stopPlayback(); setActiveTick(activeTickIndex + 1); });
  }
  if (playBtn) {
    playBtn.addEventListener("click", function () {
      if (!currentTicks.length) return;
      if (playTimer !== null) { stopPlayback(); return; }
      if (activeTickIndex >= currentTicks.length - 1) setActiveTick(0);
      playBtn.textContent = "Pause";
      playTimer = setInterval(function () {
        if (activeTickIndex >= currentTicks.length - 1) {
          stopPlayback();
        } else {
          setActiveTick(activeTickIndex + 1);
        }
      }, 180);
    });
  }
})();
</script>
</body>
</html>
"""


def _build_embedded_signed_2d_sample() -> tuple[str, str]:
    """Generate a compact Ed25519-signed 2D Bicycle OIF-v1 bundle + public key PEM for 1-click offline demo."""
    import base64
    import math
    import tempfile

    from gpai.attestation.measured_boot import generate_ed25519_keypair
    from gpai.systems.bicycle_2d import (
        Bicycle2DConfig,
        Bicycle2DTraceTick,
        export_bicycle2d_incident_bundle,
    )

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        priv, pub = generate_ed25519_keypair(p / "inspector_demo_root")
        ticks = [
            Bicycle2DTraceTick(
                step_index=k,
                obs_time_ms=1000.0 + k * 50.0,
                now_ms=1010.0 + k * 50.0,
                x=round(2.0 + k * 0.65, 4),
                y=round(0.45 * math.sin(k * 0.25), 4),
                yaw=round(0.11 * math.cos(k * 0.25), 4),
                v=6.5,
                prev_accel=0.1,
                prev_steer=0.02,
            )
            for k in range(20)
        ]
        b = p / "sample_2d.tar.gz"
        export_bicycle2d_incident_bundle(ticks=ticks, cfg=Bicycle2DConfig(), output_path=b, private_key_path=priv)
        return base64.b64encode(b.read_bytes()).decode("ascii"), pub.read_text(encoding="utf-8")


def _build_embedded_signed_6dof_arm_sample() -> tuple[str, str]:
    """Generate a compact Ed25519-signed 6-DOF Manipulator ISO/TS 15066 OIF-v1 bundle + public key PEM."""
    import base64
    import tempfile

    from gpai.attestation.measured_boot import generate_ed25519_keypair
    from gpai.common.crypto import canonical_json_bytes, sha256_bytes
    from gpai.control.manipulator_cbf import (
        HumanOperatorState,
        ManipulatorCBFFilter,
        ManipulatorSSMConfig,
    )
    from gpai.release.policy_diff import _add_tar_bytes, _sign_ed25519_bytes
    from gpai.robotics import forward_kinematics, spatial_6dof_arm

    cfg = ManipulatorSSMConfig()
    cbf = ManipulatorCBFFilter(config=cfg)
    arm = spatial_6dof_arm()

    q = [0.10, 0.55, -0.45, 0.15, 0.30, 0.0]
    ticks_raw: list[dict[str, object]] = []
    for k in range(20):
        # Human operator walks slightly closer to workspace during steps 6..14
        human_xyz = (
            round(0.62 - 0.012 * min(k, 12), 4),
            round(0.32 - 0.008 * min(k, 10), 4),
            0.55,
        )
        human = HumanOperatorState(center_xyz=human_xyz, velocity_xyz=(-0.05, -0.02, 0.0), radius_m=0.22)
        proposed_qdot = (0.35, -0.22, 0.18, 0.10, -0.08, 0.05)
        res = cbf.filter_velocity(q=tuple(q), proposed_qdot=proposed_qdot, human=human, dt_s=cfg.dt_s)
        fk = forward_kinematics(arm, tuple(q))
        ee = fk.joint_positions[-1]
        ticks_raw.append(
            {
                "step_index": k,
                "obs_time_ms": 2000.0 + k * 50.0,
                "now_ms": 2008.0 + k * 50.0,
                "q": [round(val, 4) for val in q],
                "qdot": [round(val, 4) for val in res.safe_qdot],
                "proposed_qdot": [round(val, 4) for val in proposed_qdot],
                "ee_xyz": [round(float(c), 4) for c in ee],
                "human_xyz": list(human_xyz),
                "human_radius_m": human.radius_m,
                "min_distance_m": round(res.min_distance_m, 4),
                "protective_separation_m": round(res.protective_separation_m, 4),
                "barrier_value_m": round(res.barrier_value_m, 4),
                "intervened": bool(res.intervened),
                "reason": res.reason,
            }
        )
        q = [q[i] + res.safe_qdot[i] * cfg.dt_s for i in range(6)]

    env_dict = {
        "schema": "gpai.operating_envelope.v1",
        "workcell_id": "cobot-6dof-iso15066-demo",
        "embodiment": "arm_6dof",
        **asdict(cfg),
    }
    env_sha = sha256_bytes(canonical_json_bytes(env_dict))
    env_bytes = (
        json.dumps({**env_dict, "envelope_sha256": env_sha}, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    prev_hash = "0" * 64
    trace_lines: list[str] = []
    for tick in ticks_raw:
        rec = {**tick, "prev_hash": prev_hash}
        entry_hash = sha256_bytes(canonical_json_bytes(rec))
        rec["entry_hash"] = entry_hash
        prev_hash = entry_hash
        trace_lines.append(json.dumps(rec, sort_keys=True, ensure_ascii=False))
    trace_bytes = ("\n".join(trace_lines) + "\n").encode("utf-8")

    members = {"envelope.json": env_bytes, "trace.jsonl": trace_bytes}
    manifest_body = {
        "schema": "gpai.incident_bundle.manifest.v1",
        "claim_boundary": {"physical_execution_authorized": False},
        "envelope_sha256": env_sha,
        "tick_count": len(ticks_raw),
        "trace_tip_sha256": prev_hash,
        "field_provenance": {
            "obs_time_ms": "recorded",
            "now_ms": "recorded",
            "q": "recorded",
            "qdot": "recorded",
            "proposed_qdot": "recorded",
            "ee_xyz": "computed_fk",
            "human_xyz": "recorded",
            "human_radius_m": "recorded",
            "min_distance_m": "computed_ssm",
            "protective_separation_m": "computed_ssm",
            "barrier_value_m": "computed_ssm",
            "intervened": "recorded",
            "reason": "recorded",
        },
        "files": {name: {"sha256": sha256_bytes(data), "bytes": len(data)} for name, data in sorted(members.items())},
    }
    manifest_sha = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest_bytes = (
        json.dumps({**manifest_body, "manifest_sha256": manifest_sha}, indent=2, sort_keys=True, ensure_ascii=False)
        + "\n"
    ).encode("utf-8")

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        priv, pub = generate_ed25519_keypair(p / "inspector_arm6dof_root")
        out_bundle = p / "sample_6dof_arm.tar.gz"
        with tarfile.open(out_bundle, mode="w:gz", compresslevel=6) as tf:
            _add_tar_bytes(tf, "MANIFEST.sha256.json", manifest_bytes)
            sig_b64 = _sign_ed25519_bytes(manifest_bytes, priv)
            _add_tar_bytes(tf, "MANIFEST.sig", (sig_b64 + "\n").encode("ascii"))
            for name in sorted(members):
                _add_tar_bytes(tf, name, members[name])
        return base64.b64encode(out_bundle.read_bytes()).decode("ascii"), pub.read_text(encoding="utf-8")


def _build_embedded_signed_quad3d_sample() -> tuple[str, str]:
    """Generate a compact Ed25519-signed Quadrotor 3D Aerial Geofence & Obstacle CBF OIF-v1 bundle + public key PEM."""
    import base64
    import tempfile

    from gpai.attestation.measured_boot import generate_ed25519_keypair
    from gpai.robotics.quadrotor_3d import (
        Quadrotor3DConfig,
        Quadrotor3DInput,
        Quadrotor3DTraceTick,
        eval_quadrotor_3d_shield,
        export_quadrotor_3d_incident_bundle,
    )

    cfg = Quadrotor3DConfig()
    x, y, z = -3.5, -1.0, 4.2
    vx, vy, vz = 2.6, 0.35, 0.25
    prev_ax, prev_ay, prev_az = 0.0, 0.0, 0.0
    ticks: list[Quadrotor3DTraceTick] = []
    for k in range(24):
        obs_t = 3000.0 + k * 50.0
        now_t = 3006.0 + k * 50.0
        inp = Quadrotor3DInput(
            x=x,
            y=y,
            z=z,
            vx=vx,
            vy=vy,
            vz=vz,
            proposed_ax=1.8 if k < 14 else 0.4,
            proposed_ay=0.35 if k < 10 else -0.45,
            proposed_az=0.30 if k < 12 else -0.15,
            prev_ax=prev_ax,
            prev_ay=prev_ay,
            prev_az=prev_az,
            obs_time_ms=obs_t,
            now_ms=now_t,
            estop_tripped=False,
        )
        out = eval_quadrotor_3d_shield(cfg, inp)
        ticks.append(
            Quadrotor3DTraceTick(
                step_index=k,
                obs_time_ms=obs_t,
                now_ms=now_t,
                x=round(x, 4),
                y=round(y, 4),
                z=round(z, 4),
                vx=round(vx, 4),
                vy=round(vy, 4),
                vz=round(vz, 4),
                prev_ax=round(out.safe_ax, 4),
                prev_ay=round(out.safe_ay, 4),
                prev_az=round(out.safe_az, 4),
                estop_tripped=False,
                sensor_valid=True,
            )
        )
        x = out.predicted_next_x
        y = out.predicted_next_y
        z = out.predicted_next_z
        vx = out.predicted_next_vx
        vy = out.predicted_next_vy
        vz = out.predicted_next_vz
        prev_ax, prev_ay, prev_az = out.safe_ax, out.safe_ay, out.safe_az

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        priv, pub = generate_ed25519_keypair(p / "inspector_quad3d_root")
        out_bundle = p / "sample_quad3d.tar.gz"
        export_quadrotor_3d_incident_bundle(
            ticks=ticks,
            cfg=cfg,
            output_path=out_bundle,
            workcell_id="quadrotor-3d-aerial-cbf-demo",
            private_key_path=priv,
        )
        return base64.b64encode(out_bundle.read_bytes()).decode("ascii"), pub.read_text(encoding="utf-8")


def write_oif_inspector_html(output_path: Path | str) -> Path:
    """Write the standalone zero-CDN Multi-Embodiment Forensic Web Studio HTML with signed 2D, 6-DOF & Quadrotor 3D samples."""
    out = Path(output_path)
    b64_2d, pem_2d = _build_embedded_signed_2d_sample()
    b64_6dof, pem_6dof = _build_embedded_signed_6dof_arm_sample()
    b64_quad3d, pem_quad3d = _build_embedded_signed_quad3d_sample()
    html = (
        INSPECTOR_HTML.replace("__EMBEDDED_SAMPLE_B64__", b64_2d)
        .replace("__EMBEDDED_SAMPLE_PEM__", json.dumps(pem_2d))
        .replace("__EMBEDDED_ARM6DOF_SAMPLE_B64__", b64_6dof)
        .replace("__EMBEDDED_ARM6DOF_SAMPLE_PEM__", json.dumps(pem_6dof))
        .replace("__EMBEDDED_QUAD3D_SAMPLE_B64__", b64_quad3d)
        .replace("__EMBEDDED_QUAD3D_SAMPLE_PEM__", json.dumps(pem_quad3d))
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    from gpai.qualification.house_skin import apply_house_skin

    out.write_text(apply_house_skin(html, "inspector", out.parent), encoding="utf-8")
    return out
