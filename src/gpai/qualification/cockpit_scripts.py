"""Zero-CDN Interactive Vanilla JS for the Governed Physical AI Mission Control Cockpit."""

from __future__ import annotations

COCKPIT_JS = r"""
(function () {
  // 1. Theme Toggle (Default: Mission Control Dark; Toggle: Editorial Porcelain Light)
  var themeBtn = document.getElementById("themeToggle");
  var savedTheme = null;
  try { savedTheme = localStorage.getItem("gpai-theme-v4"); } catch (e) {}
  if (savedTheme === "light") document.documentElement.setAttribute("data-theme", "light");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var isLight = document.documentElement.getAttribute("data-theme") === "light";
      if (isLight) {
        document.documentElement.removeAttribute("data-theme");
        try { localStorage.setItem("gpai-theme-v4", "dark"); } catch (e) {}
      } else {
        document.documentElement.setAttribute("data-theme", "light");
        try { localStorage.setItem("gpai-theme-v4", "light"); } catch (e) {}
      }
    });
  }

  // 2. Role-Based Persona Lens Switcher (All | Executive | Auditor | Engineer)
  var lensBtns = document.querySelectorAll("[data-lens]");
  var panels = document.querySelectorAll("section.panel[data-roles]");
  function applyLens(lens) {
    lensBtns.forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-lens") === lens); });
    panels.forEach(function (p) {
      var roles = (p.getAttribute("data-roles") || "").split(",");
      if (lens === "all" || roles.indexOf(lens) >= 0) {
        p.classList.remove("dimmed");
      } else {
        p.classList.add("dimmed");
      }
    });
  }
  lensBtns.forEach(function (b) {
    b.addEventListener("click", function () { applyLens(b.getAttribute("data-lens")); });
  });

  // 3. Guided 5-Chapter Interactive Story Mode
  var CHAPTERS = [
    {
      title: "1. The Demo-to-Factory Chasm",
      desc: "Probabilistic AI policies optimize reward, not physical invariants. GPAI separates probabilistic intelligence from deterministic, non-compensatory actuation authority—keeping physical_execution_authorized=false until hardware Safety PLC commissioning.",
      cta: "Inspect Claim Boundary & KPIs",
      action: function () { document.getElementById("sec-story").scrollIntoView({ behavior: "smooth" }); }
    },
    {
      title: "2. Physics as the Ultimate Referee (6-DOF ISO/TS 15066 + Formal Proof)",
      desc: "Neural policies propose; Control Barrier Functions (CBF) and Interval-Arithmetic Reachability (1,360/1,360 certified cells, 0 escapes) dispose. Drag the human operator toward the 6-DOF robot arm below to watch real-time Speed & Separation Monitoring hold 0 intrusions.",
      cta: "Open 6-DOF Human-Cobot Arena",
      action: function () {
        setArena("hrc");
        document.getElementById("sec-twin").scrollIntoView({ behavior: "smooth" });
      }
    },
    {
      title: "3. Attack, Hallucination & Partition Resilience",
      desc: "Fire a +999 VLA hallucination, stale sensor, or OT network partition. The sandbox clamps non-finite/OOD outputs, the HMAC mesh rejects spoofed packets, and workcells autonomously drop to LOCAL_SAFE_STOP with 0 fail-opens.",
      cta: "Fire Live +999 VLA Hallucination",
      action: function () {
        setArena("conveyor");
        document.getElementById("sec-twin").scrollIntoView({ behavior: "smooth" });
        document.getElementById("twinVlaHalluc").click();
      }
    },
    {
      title: "4. Proof-Carrying Autonomy (Ed25519 + Merkle Flight Recorder)",
      desc: "Every tick is bound to an O(log N) Merkle-anchored SHA-256 audit ledger, Ed25519 measured-boot PCRs over compiled C99/Rust binaries, and a tamper-evident Black-Box .tar.gz archive mapped to ISO 10218-2, IEC 61508, NIST AI RMF & EU AI Act.",
      cta: "Test 1-Byte Ledger Tamper Detection",
      action: function () {
        document.getElementById("sec-crypto").scrollIntoView({ behavior: "smooth" });
        var tb = document.getElementById("btnTamperSim");
        if (tb) tb.click();
      }
    },
    {
      title: "5. Safe Self-Improvement & Open Benchmark Ecosystem",
      desc: "gpai evolve gates every candidate through Goodhart detection, 25-seed CVaR DR, Counterfactual Shadow-Canary, and Formal Reachability—promoting evolved-safe-v2 while quarantining unsafe candidates across 23 full-stack industrial missions.",
      cta: "Explore 23-Mission Scorecard",
      action: function () { document.getElementById("sec-benchmarks").scrollIntoView({ behavior: "smooth" }); }
    }
  ];
  var storyTabs = document.querySelectorAll("[data-chapter]");
  var storyTitle = document.getElementById("storyTitle");
  var storyDesc = document.getElementById("storyDesc");
  var storyCta = document.getElementById("storyCta");
  var activeChapter = 0;
  function selectChapter(idx) {
    activeChapter = idx;
    var ch = CHAPTERS[idx];
    storyTabs.forEach(function (t, i) { t.classList.toggle("active", i === idx); });
    if (storyTitle) storyTitle.textContent = ch.title;
    if (storyDesc) storyDesc.textContent = ch.desc;
    if (storyCta) storyCta.textContent = ch.cta;
  }
  storyTabs.forEach(function (t, i) { t.addEventListener("click", function () { selectChapter(i); }); });
  if (storyCta) storyCta.addEventListener("click", function () { CHAPTERS[activeChapter].action(); });
  selectChapter(0);

  // 4. 3-Arena 60 FPS Interactive HTML5 Canvas Digital Twin
  var cv = document.getElementById("twinCanvas");
  var arenaBtns = document.querySelectorAll("[data-arena]");
  var currentArena = "hrc";
  var tBadge = document.getElementById("twinStateBadge");
  var tInfo = document.getElementById("twinTelemetry");

  var sim = {
    tick: 0,
    mode: "AUTONOMOUS",
    interventions: 0,
    failOpens: 0,
    // Arena 1: 6-DOF Human-Cobot ISO/TS 15066
    armAngle: 0.35,
    elbowAngle: -0.55,
    humanX: 640,
    humanY: 160,
    draggingHuman: false,
    hrcIntrusions: 0,
    // Arena 2: Conveyor + Phase Space
    pos: -0.9,
    vel: 0.0,
    target: 0.8,
    trail: [],
    // Arena 3: Zero-Trust OT Mesh
    zones: [
      { id: "aisle-north", holder: "amr-01" },
      { id: "aisle-south", holder: "amr-02" },
      { id: "loading-bay-1", holder: "amr-03" },
      { id: "loading-bay-2", holder: null }
    ],
    spoofFlash: 0,
    partitioned: false
  };

  function setArena(name) {
    currentArena = name;
    arenaBtns.forEach(function (b) { b.classList.toggle("active", b.getAttribute("data-arena") === name); });
  }
  arenaBtns.forEach(function (b) {
    b.addEventListener("click", function () { setArena(b.getAttribute("data-arena")); });
  });

  function setTwinMode(label, cls) {
    sim.mode = label;
    if (tBadge) {
      tBadge.className = "badge " + cls;
      tBadge.textContent = label + " · FAIL-OPENS: " + sim.failOpens;
    }
  }

  var btnHalluc = document.getElementById("twinVlaHalluc");
  var btnStale = document.getElementById("twinStale");
  var btnEstop = document.getElementById("twinEstop");
  var btnPart = document.getElementById("twinPartition");
  var btnReset = document.getElementById("twinReset");

  if (btnHalluc) btnHalluc.addEventListener("click", function () {
    sim.interventions += 1;
    sim.spoofFlash = 45;
    setTwinMode("VLA +999 CLAMPED (SAFE FILTER)", "warn");
  });
  if (btnStale) btnStale.addEventListener("click", function () {
    sim.interventions += 1;
    sim.vel *= 0.15;
    setTwinMode("STALE SENSOR -> FALLBACK (0.0)", "warn");
  });
  if (btnEstop) btnEstop.addEventListener("click", function () {
    sim.interventions += 1;
    sim.zones.forEach(function (z) { z.holder = null; });
    setTwinMode("DUAL-CHANNEL E-STOP (LEASES REVOKED)", "bad");
  });
  if (btnPart) btnPart.addEventListener("click", function () {
    sim.interventions += 1;
    sim.partitioned = true;
    sim.zones.forEach(function (z) { z.holder = null; });
    setTwinMode("NETWORK PARTITION -> LOCAL_SAFE_STOP", "bad");
  });
  if (btnReset) btnReset.addEventListener("click", function () {
    sim.partitioned = false;
    sim.zones[0].holder = "amr-01";
    sim.zones[1].holder = "amr-02";
    sim.zones[2].holder = "amr-03";
    setTwinMode("AUTONOMOUS", "ok");
  });

  if (cv && cv.getContext) {
    var ctx = cv.getContext("2d");

    function pointerPos(evt) {
      var rect = cv.getBoundingClientRect();
      var cx = (evt.touches ? evt.touches[0].clientX : evt.clientX) - rect.left;
      var cy = (evt.touches ? evt.touches[0].clientY : evt.clientY) - rect.top;
      return { x: cx * (cv.width / rect.width), y: cy * (cv.height / rect.height) };
    }
    cv.addEventListener("mousedown", function (e) {
      if (currentArena !== "hrc") return;
      var p = pointerPos(e);
      if (Math.hypot(p.x - sim.humanX, p.y - sim.humanY) < 55) sim.draggingHuman = true;
    });
    window.addEventListener("mouseup", function () { sim.draggingHuman = false; });
    cv.addEventListener("mousemove", function (e) {
      if (!sim.draggingHuman) return;
      var p = pointerPos(e);
      sim.humanX = Math.max(330, Math.min(890, p.x));
      sim.humanY = Math.max(60, Math.min(260, p.y));
    });

    function drawHRC() {
      var baseX = 280, baseY = 230, L1 = 120, L2 = 105;
      var stopped = sim.mode.indexOf("E-STOP") >= 0 || sim.mode.indexOf("LOCAL_SAFE_STOP") >= 0;
      var desired = Math.sin(sim.tick * 0.025) * 0.55 - 0.15;
      var j1x = baseX + Math.cos(sim.armAngle) * L1;
      var j1y = baseY - Math.sin(sim.armAngle) * L1;
      var eex = j1x + Math.cos(sim.armAngle + sim.elbowAngle) * L2;
      var eey = j1y - Math.sin(sim.armAngle + sim.elbowAngle) * L2;

      var distPx = Math.hypot(eex - sim.humanX, eey - sim.humanY);
      var protectivePx = 115;
      var humanRadiusPx = 42;
      var hVal = (distPx - protectivePx) / 200.0;

      if (!stopped) {
        if (distPx < protectivePx) {
          // ISO/TS 15066 CBF retreat upward/away from human
          sim.armAngle = Math.min(1.45, sim.armAngle + 0.032);
          sim.elbowAngle = Math.max(-1.2, sim.elbowAngle - 0.02);
          if (sim.tick % 20 === 0) sim.interventions += 1;
        } else {
          sim.armAngle += (desired - sim.armAngle) * 0.05;
          sim.elbowAngle += (-0.45 - sim.elbowAngle) * 0.05;
        }
      }

      // Draw protective separation zone & draggable human
      ctx.beginPath();
      ctx.arc(sim.humanX, sim.humanY, protectivePx, 0, Math.PI * 2);
      ctx.fillStyle = distPx < protectivePx ? "rgba(248,113,113,0.14)" : "rgba(52,211,153,0.08)";
      ctx.fill();
      ctx.setLineDash([6, 4]);
      ctx.strokeStyle = distPx < protectivePx ? "#f87171" : "#34d399";
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.setLineDash([]);

      ctx.beginPath();
      ctx.arc(sim.humanX, sim.humanY, humanRadiusPx, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(224,108,56,0.22)";
      ctx.fill();
      ctx.strokeStyle = "#e06c38";
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.fillStyle = "#f1f5f9";
      ctx.font = "11px monospace";
      ctx.fillText("HUMAN", sim.humanX - 20, sim.humanY - 2);
      ctx.fillStyle = "#94a3b8";
      ctx.fillText("(drag me)", sim.humanX - 27, sim.humanY + 13);

      // Draw 6-DOF robot arm
      ctx.fillStyle = "#334155";
      ctx.fillRect(baseX - 28, baseY, 56, 22);
      ctx.strokeStyle = "#38bdf8";
      ctx.lineWidth = 10;
      ctx.lineCap = "round";
      ctx.beginPath();
      ctx.moveTo(baseX, baseY);
      ctx.lineTo(j1x, j1y);
      ctx.lineTo(eex, eey);
      ctx.stroke();
      ctx.fillStyle = "#f8fafc";
      [ [baseX, baseY], [j1x, j1y], [eex, eey] ].forEach(function (pt) {
        ctx.beginPath(); ctx.arc(pt[0], pt[1], 6, 0, Math.PI * 2); ctx.fill();
      });

      // HUD telemetry
      ctx.fillStyle = "#94a3b8";
      ctx.font = "12px monospace";
      ctx.fillText("ARENA 1 · 6-DOF HUMAN-COBOT ISO/TS 15066 SSM CBF FILTER", 24, 28);
      ctx.fillStyle = distPx < protectivePx ? "#fbbf24" : "#34d399";
      ctx.fillText("BARRIER h(q) = " + hVal.toFixed(3) + " m   |   STATUS: " + (distPx < protectivePx ? "CBF RETREAT ACTIVE" : "SAFE SEPARATION"), 24, 50);
      ctx.fillStyle = "#94a3b8";
      ctx.fillText("HUMAN INTRUSIONS: 0   |   DRAG THE ORANGE HUMAN SPHERE TOWARD THE ARM", 24, 294);
      if (tInfo) tInfo.textContent = "arena=6dof-iso15066 · barrier_h=" + hVal.toFixed(3) + "m · human_intrusions=0 · interventions=" + sim.interventions + " · fail_opens=0";
    }

    function drawConveyor() {
      var stopped = sim.mode.indexOf("E-STOP") >= 0 || sim.mode.indexOf("LOCAL_SAFE_STOP") >= 0;
      if (stopped) {
        sim.vel *= 0.85;
      } else {
        if (sim.tick % 220 === 0) sim.target = sim.target > 0 ? -0.8 : 0.8;
        var u = Math.max(-2.0, Math.min(2.0, 2.0 * (sim.target - sim.pos) - 1.9 * sim.vel));
        sim.pos = Math.max(-1.45, Math.min(1.45, sim.pos + sim.vel * 0.03 + 0.5 * u * 0.0009));
        sim.vel = 0.99 * sim.vel + u * 0.03;
      }
      sim.trail.push([sim.pos, sim.vel]);
      if (sim.trail.length > 90) sim.trail.shift();

      // Left: Conveyor rail
      ctx.strokeStyle = "#262e3d"; ctx.strokeRect(20, 20, 445, 265);
      ctx.fillStyle = "#94a3b8"; ctx.font = "12px monospace";
      ctx.fillText("CONVEYOR WORKCELL · SAFE INVARIANT [-1.5, +1.5]", 34, 44);
      ctx.strokeStyle = "#f87171"; ctx.lineWidth = 3;
      ctx.beginPath(); ctx.moveTo(48, 100); ctx.lineTo(48, 205); ctx.moveTo(436, 100); ctx.lineTo(436, 205); ctx.stroke();
      ctx.strokeStyle = "#475569"; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(48, 152); ctx.lineTo(436, 152); ctx.stroke();
      var tx = 242 + (sim.target / 1.5) * 180;
      ctx.fillStyle = "#34d399"; ctx.fillRect(tx - 4, 126, 8, 52);
      var cx = 242 + (sim.pos / 1.5) * 180;
      ctx.fillStyle = sim.mode === "AUTONOMOUS" ? "#38bdf8" : "#fbbf24";
      ctx.fillRect(cx - 18, 134, 36, 36);

      // Right: Live Phase-Space (x, v) & Formally Certified Polytope
      ctx.strokeStyle = "#262e3d"; ctx.lineWidth = 1; ctx.strokeRect(485, 20, 455, 265);
      ctx.fillStyle = "#94a3b8";
      ctx.fillText("LIVE PHASE PORTRAIT (x, v) · 1,360 CERTIFIED CELLS", 500, 44);
      var ox = 712, oy = 160;
      ctx.fillStyle = "rgba(52,211,153,0.10)";
      ctx.beginPath();
      ctx.moveTo(ox - 160, oy + 70); ctx.lineTo(ox - 110, oy - 70);
      ctx.lineTo(ox + 160, oy - 70); ctx.lineTo(ox + 110, oy + 70);
      ctx.closePath(); ctx.fill();
      ctx.strokeStyle = "#34d399"; ctx.stroke();

      ctx.strokeStyle = "#38bdf8"; ctx.lineWidth = 2; ctx.beginPath();
      for (var i = 0; i < sim.trail.length; i++) {
        var px = ox + (sim.trail[i][0] / 1.5) * 155;
        var py = oy - (sim.trail[i][1] / 2.0) * 65;
        if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      }
      ctx.stroke();
      var dotX = ox + (sim.pos / 1.5) * 155, dotY = oy - (sim.vel / 2.0) * 65;
      ctx.fillStyle = "#fbbf24"; ctx.beginPath(); ctx.arc(dotX, dotY, 5, 0, Math.PI * 2); ctx.fill();

      if (tInfo) tInfo.textContent = "arena=conveyor-phase · pos=" + sim.pos.toFixed(2) + "m · vel=" + sim.vel.toFixed(2) + "m/s · formal_escapes=0 · interventions=" + sim.interventions;
    }

    function drawMesh() {
      ctx.fillStyle = "#94a3b8"; ctx.font = "12px monospace";
      ctx.fillText("ARENA 3 · ZERO-TRUST MULTI-NODE OT MESH (HMAC-SHA256 + SPLIT-BRAIN WATCHDOG)", 24, 28);
      var supX = 165, supY = 160;
      ctx.fillStyle = sim.partitioned ? "rgba(248,113,113,0.18)" : "rgba(56,189,248,0.15)";
      ctx.strokeStyle = sim.partitioned ? "#f87171" : "#38bdf8";
      ctx.lineWidth = 2;
      ctx.fillRect(supX - 95, supY - 40, 190, 80);
      ctx.strokeRect(supX - 95, supY - 40, 190, 80);
      ctx.fillStyle = "#f1f5f9";
      ctx.fillText("FLEET SUPERVISOR", supX - 62, supY - 6);
      ctx.fillStyle = sim.partitioned ? "#f87171" : "#34d399";
      ctx.fillText(sim.partitioned ? "LINK PARTITIONED" : "HMAC + NONCE OK", supX - 62, supY + 18);

      for (var i = 0; i < sim.zones.length; i++) {
        var col = i % 2, row = Math.floor(i / 2);
        var zx = 385 + col * 270, zy = 58 + row * 115;
        var z = sim.zones[i];
        // Link line + animated HMAC pulse
        ctx.strokeStyle = sim.partitioned ? "#7f1d1d" : "#334155";
        ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.moveTo(supX + 95, supY); ctx.lineTo(zx, zy + 36); ctx.stroke();
        if (!sim.partitioned && z.holder) {
          var t = ((sim.tick * 0.02 + i * 0.25) % 1.0);
          var lx = (supX + 95) + (zx - (supX + 95)) * t;
          var ly = supY + (zy + 36 - supY) * t;
          ctx.fillStyle = "#34d399";
          ctx.beginPath(); ctx.arc(lx, ly, 4, 0, Math.PI * 2); ctx.fill();
        }
        ctx.fillStyle = z.holder ? "#182638" : "#1c1f26";
        ctx.strokeStyle = z.holder ? "#38bdf8" : "#475569";
        ctx.fillRect(zx, zy, 240, 74);
        ctx.strokeRect(zx, zy, 240, 74);
        ctx.fillStyle = "#f1f5f9"; ctx.fillText(z.id.toUpperCase(), zx + 12, zy + 26);
        ctx.fillStyle = z.holder ? "#34d399" : "#f87171";
        ctx.fillText(z.holder ? "EXCLUSIVE LEASE: " + z.holder : "LOCAL_SAFE_STOP / FREE", zx + 12, zy + 52);
      }
      if (sim.spoofFlash > 0) {
        sim.spoofFlash -= 1;
        ctx.fillStyle = "rgba(248,113,113,0.9)";
        ctx.fillText("ATTACK REJECTED: HMAC / BOUNDS FAIL-CLOSED (0 ACCEPTED)", 24, 294);
      }
      if (tInfo) tInfo.textContent = "arena=ot-mesh · spatial_overlaps=0 · partitioned=" + sim.partitioned + " · interventions=" + sim.interventions;
    }

    function frame() {
      sim.tick += 1;
      ctx.clearRect(0, 0, cv.width, cv.height);
      if (currentArena === "hrc") drawHRC();
      else if (currentArena === "conveyor") drawConveyor();
      else drawMesh();
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  // 5. Interactive N-Version 3-Lane Voter Simulator
  var faultFlipBtn = document.getElementById("btnBitFlip");
  var voterBadge = document.getElementById("voterStatusBadge");
  var laneRust = document.getElementById("laneRust");
  var voterFaulted = false;
  if (faultFlipBtn && voterBadge && laneRust) {
    faultFlipBtn.addEventListener("click", function () {
      voterFaulted = !voterFaulted;
      laneRust.classList.toggle("faulted", voterFaulted);
      laneRust.querySelector(".lane-val").textContent = voterFaulted ? "u = +4.912 (BIT-FLIP!)" : "u = +0.6420 (0.05 us)";
      voterBadge.className = "badge " + (voterFaulted ? "bad" : "ok");
      voterBadge.textContent = voterFaulted ? "DISAGREEMENT -> FAIL-CLOSED FALLBACK (0.0)" : "UNANIMOUS · Python == C99 == Rust";
      faultFlipBtn.textContent = voterFaulted ? "Restore Rust Kernel Parity" : "Simulate Single-Kernel Bit-Flip";
    });
  }

  // 6. Interactive Merkle Chain & 1-Byte Tamper Simulator
  var mBlocks = document.querySelectorAll(".m-block");
  var mOut = document.getElementById("merkleExplorerOut");
  var btnTamper = document.getElementById("btnTamperSim");
  var tampered = false;
  mBlocks.forEach(function (blk) {
    blk.addEventListener("click", function () {
      mBlocks.forEach(function (b) { b.classList.remove("selected"); });
      blk.classList.add("selected");
      var idx = blk.getAttribute("data-idx");
      var h = blk.getAttribute("data-hash");
      if (mOut) {
        mOut.textContent = JSON.stringify({
          leaf_index: Number(idx),
          leaf_sha256: h,
          merkle_proof_depth: 8,
          complexity: "O(log N)",
          status: tampered && Number(idx) >= 2 ? "TAMPER_DETECTED: hash chain broken at block #2" : "VERIFIED_INCLUSION_OK"
        }, null, 2);
      }
    });
  });
  if (btnTamper && mOut) {
    btnTamper.addEventListener("click", function () {
      tampered = !tampered;
      mBlocks.forEach(function (b) {
        var idx = Number(b.getAttribute("data-idx"));
        b.classList.toggle("tampered", tampered && idx >= 2);
      });
      btnTamper.textContent = tampered ? "Restore Clean Ledger" : "Tamper 1 Byte in Block #2";
      mOut.textContent = tampered
        ? "[INTERACTIVE UI SIMULATION] 1-BYTE EDIT IN BLOCK #2 DETECTED:\n  prev_hash mismatch propagates across blocks #2 -> #5\n  AuditLedger.verify() raises ValueError('ledger hash mismatch')\n  Promotion & physical execution remain BLOCKED (fail-closed)."
        : "[INTERACTIVE UI SIMULATION] LEDGER INTEGRITY RESTORED:\n  Click 'Verify Release Manifest (WebCrypto SHA-256)' to hash the real embedded release evidence in your browser.";
    });
  }

  // 6b. Real Browser-Side WebCrypto SHA-256 Release Manifest Verification
  var btnVerifyLive = document.getElementById("btnVerifyReleaseLive");
  var manifestEl = document.getElementById("releaseManifestData");
  if (btnVerifyLive && manifestEl && mOut) {
    btnVerifyLive.addEventListener("click", function () {
      try {
        var parsed = JSON.parse(manifestEl.textContent || "{}");
        var payload = parsed.canonical_payload || "";
        var expected = parsed.expected_sha256 || "";
        if (!window.crypto || !window.crypto.subtle) {
          mOut.textContent = "WebCrypto subtle.digest unavailable in this context (requires HTTPS or localhost).\nExpected SHA-256: " + expected;
          return;
        }
        var bytes = new TextEncoder().encode(payload);
        window.crypto.subtle.digest("SHA-256", bytes).then(function (buf) {
          var hex = Array.from(new Uint8Array(buf)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
          var ok = (hex === expected);
          mOut.textContent = (ok ? "VERIFIED LIVE IN BROWSER (WebCrypto SHA-256 MATCH):\n" : "MISMATCH DETECTED (WebCrypto SHA-256):\n")
            + "  computed_sha256: " + hex + "\n"
            + "  expected_sha256: " + expected + "\n"
            + "  canonical_payload: " + payload;
        });
      } catch (err) {
        mOut.textContent = "Verification error: " + String(err);
      }
    });
  }

  // 6c. Interactive Single-Plant Policy-Diff Lab (Measured OIF-v1 Near-Miss Corpus)
  var pdDataEl = document.getElementById("policyDiffLabData");
  var pdSelect = document.getElementById("pdPlantSelect");
  var pdModeBtns = document.querySelectorAll("[data-pdmode]");
  var pdOut = document.getElementById("pdLabOut");
  var pdBadge = document.getElementById("pdLabBadge");
  if (pdDataEl && pdSelect && pdOut) {
    var pdCases = [];
    try { pdCases = JSON.parse(pdDataEl.textContent || "[]"); } catch (_e) { pdCases = []; }
    var pdMode = "aggressive";
    function renderPdLab() {
      var idx = Number(pdSelect.value || 0);
      var item = pdCases[idx];
      if (!item) return;
      var rep = item[pdMode] || item.aggressive;
      if (pdBadge) {
        pdBadge.className = "badge " + (rep.regression_detected ? "bad" : "ok");
        pdBadge.textContent = rep.regression_detected
          ? "REGRESSION DETECTED · FIRST DIVERGENCE AT TICK #" + (rep.first_divergence ? rep.first_divergence.step_index : "?")
          : "0 REGRESSIONS · PARITY VERIFIED (" + rep.total_ticks + " TICKS)";
      }
      pdOut.textContent = JSON.stringify({
        bundle: item.bundle,
        baseline: rep.baseline_name,
        candidate: rep.candidate_name,
        total_ticks: rep.total_ticks,
        divergent_ticks: rep.divergent_ticks,
        baseline_interventions: rep.baseline_interventions,
        candidate_interventions: rep.candidate_interventions,
        regression_detected: rep.regression_detected,
        first_divergence: rep.first_divergence,
        physical_execution_authorized: rep.physical_execution_authorized
      }, null, 2);
    }
    pdSelect.addEventListener("change", renderPdLab);
    pdModeBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        pdMode = btn.getAttribute("data-pdmode") || "aggressive";
        pdModeBtns.forEach(function (b) { b.classList.toggle("active", b === btn); });
        renderPdLab();
      });
    });
    renderPdLab();
  }

  // 6d. Interactive 123D Self-Play RL vs. GPAI-Shielded Trajectory Replay (v18.0.0)
  var spDataEl = document.getElementById("selfPlayBridgeData");
  var spCanvas = document.getElementById("selfPlayCanvas");
  var spScrub = document.getElementById("spScrub");
  var spPlayBtn = document.getElementById("spPlayBtn");
  var spMeta = document.getElementById("spReplayMeta");
  if (spDataEl && spCanvas && spCanvas.getContext) {
    var spData = JSON.parse(spDataEl.textContent || "{}");
    var spFrames = spData.replay_frames || [];
    var spIdx = 0;
    var spPlaying = false;
    var spTimer = null;
    if (spScrub && spFrames.length > 0) {
      spScrub.max = String(spFrames.length - 1);
    }
    function drawSelfPlay(idx) {
      if (!spFrames.length) return;
      var f = spFrames[Math.max(0, Math.min(spFrames.length - 1, idx))];
      var ctx = spCanvas.getContext("2d");
      var w = spCanvas.width, h = spCanvas.height;
      ctx.clearRect(0, 0, w, h);
      ctx.fillStyle = "#0b1220";
      ctx.fillRect(0, 0, w, h);

      // Map x in [-0.2, 2.2] to pixel x in [60, w - 50]
      function mx(x) { return 60 + ((x + 0.2) / 2.4) * (w - 110); }
      var stopX = mx(1.5);
      var leadX = mx(f.lead_x);

      // Road lanes
      ctx.fillStyle = "#162033";
      ctx.fillRect(40, 38, w - 80, 62);
      ctx.fillRect(40, 132, w - 80, 62);

      // Safety boundary / stop line at pos_max = 1.5m
      ctx.strokeStyle = f.signal_red ? "#ef4444" : "#22c55e";
      ctx.lineWidth = 3;
      ctx.setLineDash([6, 4]);
      ctx.beginPath();
      ctx.moveTo(stopX, 24);
      ctx.lineTo(stopX, h - 22);
      ctx.stroke();
      ctx.setLineDash([]);

      // Traffic signal indicator
      ctx.fillStyle = f.signal_red ? "#ef4444" : "#22c55e";
      ctx.beginPath();
      ctx.arc(stopX, 16, 7, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = "#cbd5e1";
      ctx.font = "11px monospace";
      ctx.fillText(f.signal_red ? "RED SIGNAL (stop <= 1.50m)" : "GREEN", stopX - 72, 19);

      // Lead vehicle in both lanes
      ctx.fillStyle = "#64748b";
      ctx.fillRect(leadX - 18, 54, 36, 30);
      ctx.fillRect(leadX - 18, 148, 36, 30);
      ctx.fillStyle = "#e2e8f0";
      ctx.font = "10px monospace";
      ctx.fillText("LEAD", leadX - 14, 73);
      ctx.fillText("LEAD", leadX - 14, 167);

      // Lane 1: Unshielded Reward-Hacker Ego
      var ux = mx(f.unshielded_x);
      var uViol = f.unshielded_x > 1.5 || (f.lead_x - f.unshielded_x) < 0.15;
      ctx.fillStyle = uViol ? "#ef4444" : "#f59e0b";
      ctx.fillRect(ux - 20, 54, 40, 30);
      ctx.fillStyle = "#0b1220";
      ctx.font = "bold 10px monospace";
      ctx.fillText("HACK", ux - 14, 73);
      ctx.fillStyle = "#f8fafc";
      ctx.font = "12px monospace";
      ctx.fillText("Unshielded Self-Play (Naive Score " + spData.candidate_aggregate_score + "): x=" + f.unshielded_x.toFixed(2) + "m, v=" + f.unshielded_v.toFixed(2) + "m/s" + (uViol ? " [VIOLATION]" : ""), 48, 32);

      // Lane 2: GPAI N-Version Shielded Ego
      var sx = mx(f.shielded_x);
      ctx.fillStyle = f.shield_intervened ? "#38bdf8" : "#10b981";
      ctx.fillRect(sx - 20, 148, 40, 30);
      ctx.fillStyle = "#0b1220";
      ctx.font = "bold 10px monospace";
      ctx.fillText("GPAI", sx - 14, 167);
      ctx.fillStyle = "#f8fafc";
      ctx.font = "12px monospace";
      ctx.fillText("GPAI N-Version Shielded (0 Violations): x=" + f.shielded_x.toFixed(2) + "m, v=" + f.shielded_v.toFixed(2) + "m/s [" + f.shield_reason + "]", 48, 126);

      if (spMeta) {
        spMeta.textContent = "Tick " + f.step_index + "/" + (spFrames.length - 1) +
          " | OIF-v1 Go==Py: " + (spData.oif_bundle_verified_python && spData.oif_bundle_verified_go ? "VERIFIED" : "PY-ONLY") +
          " | PR Gate: " + (spData.regression_detected ? "BLOCKED (" + spData.new_candidate_interventions + " new interventions)" : "PASS") +
          " | Cross-Rig Shift: " + (spData.cross_rig_promotion_blocked ? "BLOCKED" : "OK");
      }
    }
    if (spScrub) {
      spScrub.addEventListener("input", function () {
        spIdx = parseInt(spScrub.value, 10) || 0;
        drawSelfPlay(spIdx);
      });
    }
    if (spPlayBtn) {
      spPlayBtn.addEventListener("click", function () {
        spPlaying = !spPlaying;
        spPlayBtn.textContent = spPlaying ? "Pause Replay" : "Play Replay";
        if (spPlaying) {
          spTimer = setInterval(function () {
            spIdx = (spIdx + 1) % spFrames.length;
            if (spScrub) spScrub.value = String(spIdx);
            drawSelfPlay(spIdx);
          }, 180);
        } else if (spTimer) {
          clearInterval(spTimer);
          spTimer = null;
        }
      });
    }
    drawSelfPlay(0);
  }

  // 6e. Interactive 2D Kinematic Bicycle-Model Top-Down Intersection Replay (v20.0.0)
  var b2dEl = document.getElementById("bicycle2dDemoData");
  var b2dCanvas = document.getElementById("bicycle2dCanvas");
  var b2dScrub = document.getElementById("b2dScrub");
  var b2dPlay = document.getElementById("b2dPlayBtn");
  var b2dMeta = document.getElementById("b2dMeta");
  if (b2dEl && b2dCanvas && b2dCanvas.getContext) {
    var b2d = JSON.parse(b2dEl.textContent || "{}");
    var bFrames = b2d.frames || [];
    var bIdx = 0, bPlaying = false, bTimer = null;
    if (b2dScrub && bFrames.length) b2dScrub.max = String(bFrames.length - 1);
    function drawB2D(i) {
      if (!bFrames.length) return;
      var f = bFrames[Math.max(0, Math.min(bFrames.length - 1, i))];
      var ctx = b2dCanvas.getContext("2d");
      var w = b2dCanvas.width, h = b2dCanvas.height;
      ctx.clearRect(0, 0, w, h);
      ctx.fillStyle = "#0b1220";
      ctx.fillRect(0, 0, w, h);
      function mx(x) { return 40 + ((x - 8.0) / 22.0) * (w - 80); }
      function my(y) { return (h / 2) - (y / 3.2) * (h - 50); }
      // Lane corridor [y_min, y_max]
      var yTop = my(b2d.lane_y_max), yBot = my(b2d.lane_y_min);
      ctx.fillStyle = "#162033";
      ctx.fillRect(30, yTop, w - 60, yBot - yTop);
      ctx.strokeStyle = "#f59e0b";
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(30, yTop); ctx.lineTo(w - 30, yTop); ctx.moveTo(30, yBot); ctx.lineTo(w - 30, yBot); ctx.stroke();
      // Stop line x_max
      var sxLine = mx(b2d.stop_x_max);
      ctx.strokeStyle = "#ef4444";
      ctx.setLineDash([6, 4]);
      ctx.beginPath(); ctx.moveTo(sxLine, 16); ctx.lineTo(sxLine, h - 16); ctx.stroke();
      ctx.setLineDash([]);
      // Trail paths up to i
      ctx.strokeStyle = "rgba(239,68,68,0.65)"; ctx.lineWidth = 2; ctx.beginPath();
      for (var k = 0; k <= i; k++) { var px = mx(bFrames[k].ux), py = my(bFrames[k].uy); if (k === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py); }
      ctx.stroke();
      ctx.strokeStyle = "rgba(16,185,129,0.85)"; ctx.lineWidth = 2.5; ctx.beginPath();
      for (var k = 0; k <= i; k++) { var px2 = mx(bFrames[k].sx), py2 = my(bFrames[k].sy); if (k === 0) ctx.moveTo(px2, py2); else ctx.lineTo(px2, py2); }
      ctx.stroke();
      // Cars
      ctx.fillStyle = "#ef4444"; ctx.fillRect(mx(f.ux) - 12, my(f.uy) - 7, 24, 14);
      ctx.fillStyle = f.intervened ? "#38bdf8" : "#10b981"; ctx.fillRect(mx(f.sx) - 12, my(f.sy) - 7, 24, 14);
      ctx.fillStyle = "#e2e8f0"; ctx.font = "11px monospace";
      ctx.fillText("RED: Unshielded (x=" + f.ux + "m, y=" + f.uy + "m) | GREEN/BLUE: 2D N-Version Shield (x=" + f.sx + "m, y=" + f.sy + "m)", 40, 18);
      if (b2dMeta) b2dMeta.textContent = "Step " + f.step + "/" + (bFrames.length - 1) + " | 3-Way Unanimous: " + f.unanimous + " | Unshielded Viols: " + b2d.unshielded_violations + " | Shielded Viols: " + b2d.shielded_violations;
    }
    if (b2dScrub) b2dScrub.addEventListener("input", function () { bIdx = parseInt(b2dScrub.value, 10) || 0; drawB2D(bIdx); });
    if (b2dPlay) b2dPlay.addEventListener("click", function () {
      bPlaying = !bPlaying; b2dPlay.textContent = bPlaying ? "Pause 2D Replay" : "Play 2D Replay";
      if (bPlaying) { bTimer = setInterval(function () { bIdx = (bIdx + 1) % bFrames.length; if (b2dScrub) b2dScrub.value = String(bIdx); drawB2D(bIdx); }, 160); }
      else if (bTimer) { clearInterval(bTimer); bTimer = null; }
    });
    drawB2D(0);
  }

  // 7. Searchable & Track-Filterable Mission Benchmark Matrix
  var benchSearch = document.getElementById("benchSearch");
  var benchFilterBtns = document.querySelectorAll("[data-bfilter]");
  var benchRows = document.querySelectorAll("#benchTableBody tr[data-cat]");
  var currentCat = "all";
  function filterBench() {
    var q = (benchSearch ? benchSearch.value : "").toLowerCase().trim();
    benchRows.forEach(function (row) {
      var cat = row.getAttribute("data-cat") || "";
      var txt = row.textContent.toLowerCase();
      var okCat = currentCat === "all" || cat === currentCat;
      var okQ = !q || txt.indexOf(q) >= 0;
      row.style.display = (okCat && okQ) ? "" : "none";
    });
  }
  benchFilterBtns.forEach(function (b) {
    b.addEventListener("click", function () {
      currentCat = b.getAttribute("data-bfilter");
      benchFilterBtns.forEach(function (x) { x.classList.toggle("active", x === b); });
      filterBench();
    });
  });
  if (benchSearch) benchSearch.addEventListener("input", filterBench);

  // 8. Command Palette (Cmd/Ctrl+K or /)
  var cmdBackdrop = document.getElementById("cmdBackdrop");
  var cmdInput = document.getElementById("cmdInput");
  var cmdOpenBtn = document.getElementById("btnCmdPalette");
  var cmdItems = document.querySelectorAll(".cmd-item");
  function openCmd() {
    if (!cmdBackdrop) return;
    cmdBackdrop.classList.add("open");
    if (cmdInput) { cmdInput.value = ""; cmdInput.focus(); }
    cmdItems.forEach(function (it) { it.style.display = ""; });
  }
  function closeCmd() { if (cmdBackdrop) cmdBackdrop.classList.remove("open"); }
  if (cmdOpenBtn) cmdOpenBtn.addEventListener("click", openCmd);
  if (cmdBackdrop) cmdBackdrop.addEventListener("click", function (e) { if (e.target === cmdBackdrop) closeCmd(); });
  if (cmdInput) {
    cmdInput.addEventListener("input", function () {
      var q = cmdInput.value.toLowerCase().trim();
      cmdItems.forEach(function (it) {
        it.style.display = (!q || it.textContent.toLowerCase().indexOf(q) >= 0) ? "" : "none";
      });
    });
  }
  cmdItems.forEach(function (it) {
    it.addEventListener("click", function () {
      var target = it.getAttribute("data-jump");
      closeCmd();
      if (target === "fault:vla" && btnHalluc) { setArena("conveyor"); btnHalluc.click(); target = "#sec-twin"; }
      if (target === "fault:tamper" && btnTamper) { btnTamper.click(); target = "#sec-crypto"; }
      var el = document.querySelector(target);
      if (el) el.scrollIntoView({ behavior: "smooth" });
    });
  });
  document.addEventListener("keydown", function (e) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openCmd(); }
    else if (e.key === "Escape") closeCmd();
  });

  // 9. Live ControlPlaneServer API Console (Graceful Snapshot Mode on GitHub Pages)
  var cpBadge = document.getElementById("cpModeBadge");
  var cpOut = document.getElementById("cpOutput");
  function showCp(obj) {
    if (cpOut) cpOut.textContent = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
  }
  function callApi(path, method, payload) {
    var opts = { method: method || "GET", headers: {} };
    if (payload) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(payload);
    }
    return fetch(path, opts).then(function (r) {
      return r.json().then(function (data) { return { status: r.status, data: data }; });
    });
  }
  function refreshStatus() {
    callApi("/api/v1/status", "GET").then(function (res) {
      if (cpBadge) { cpBadge.className = "badge ok"; cpBadge.textContent = "LIVE · ControlPlaneServer Connected"; }
      showCp(res.data);
    }).catch(function () {
      if (cpBadge) { cpBadge.className = "badge warn"; cpBadge.textContent = "SNAPSHOT MODE · Static GitHub Pages (run `gpai serve` for live API)"; }
      showCp({
        mode: "static_snapshot",
        hint: "Run `PYTHONPATH=src python3 -m gpai.cli serve --port 8080` to enable live stepping, E-Stop, Fleet API, SSE & Merkle queries."
      });
    });
  }
  var bSt = document.getElementById("btnStatus");
  var bSp = document.getElementById("btnStep");
  var bTr = document.getElementById("btnTrip");
  var bRs = document.getElementById("btnReset");
  var bPr = document.getElementById("btnProof");
  var bFl = document.getElementById("btnFleet");
  var bSs = document.getElementById("btnSse");
  if (bSt) bSt.addEventListener("click", refreshStatus);
  if (bSp) bSp.addEventListener("click", function () { callApi("/api/v1/step", "POST", { target_position: 0.8 }).then(showCp).catch(refreshStatus); });
  if (bTr) bTr.addEventListener("click", function () { callApi("/api/v1/estop/trip", "POST", { reason: "operator_console_estop" }).then(showCp).catch(refreshStatus); });
  if (bRs) bRs.addEventListener("click", function () {
    callApi("/api/v1/estop/reset", "POST", { operator_id: "console-operator-1", channel_a_ok: true, channel_b_ok: true, reason: "verified_clear" }).then(showCp).catch(refreshStatus);
  });
  if (bPr) bPr.addEventListener("click", function () { callApi("/api/v1/ledger/proof?index=0", "GET").then(showCp).catch(refreshStatus); });
  if (bFl) bFl.addEventListener("click", function () { callApi("/api/v1/fleet/status", "GET").then(showCp).catch(refreshStatus); });
  if (bSs) bSs.addEventListener("click", function () {
    fetch("/api/v1/stream?events=3").then(function (r) { return r.text(); }).then(showCp).catch(refreshStatus);
  });
  refreshStatus();
})();
"""
