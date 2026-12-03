"""Zero-Install, Zero-CDN Client-Side Browser OIF-v1 Forensic Inspector (v19.0.0).

Emits `site/inspector.html` alongside the Executive Cockpit so any safety auditor,
regulator, or controls engineer can drag-and-drop an OIF-v1 `.tar.gz` bundle directly
in their browser (using WebCrypto SHA-256 + browser DecompressionStream('gzip') +
pure-JS POSIX tar unpacker + RFC-8785 canonicalizer) without installing Python or Go.
"""

from __future__ import annotations

from pathlib import Path


INSPECTOR_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GPAI OIF-v1 Offline Forensic Inspector (Zero-Install WebCrypto)</title>
<style>
  :root { --bg:#0b1220; --card:#111c33; --border:#233554; --fg:#e2e8f0; --muted:#94a3b8; --ok:#10b981; --bad:#ef4444; --acc:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }
  header { padding:20px 28px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  h1 { margin:0; font-size:1.25rem; }
  a { color:var(--acc); text-decoration:none; }
  main { max-width:1040px; margin:24px auto; padding:0 20px 48px; }
  .dropzone { border:2px dashed var(--acc); border-radius:12px; padding:36px 20px; text-align:center; background:var(--card); cursor:pointer; transition:border-color 0.2s; }
  .dropzone.over { border-color:var(--ok); background:#13263e; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:12px; margin-top:18px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }
  .kpi .lbl { font-size:0.78rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }
  .kpi .val { font-size:1.1rem; font-weight:700; margin-top:4px; font-family:monospace; }
  .ok { color:var(--ok); }
  .bad { color:var(--bad); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-top:18px; }
  pre { background:#070d18; padding:12px; border-radius:8px; overflow:auto; font-size:0.82rem; max-height:320px; }
  canvas { width:100%; height:220px; background:#070d18; border-radius:8px; display:block; }
</style>
</head>
<body>
<header>
  <div>
    <h1>GPAI OIF-v1 Offline Forensic Inspector</h1>
    <div style="font-size:0.85rem;color:var(--muted)">100% Client-Side · Zero CDN · WebCrypto SHA-256 · RFC-8785 Canonicalizer</div>
  </div>
  <a href="./index.html">&larr; Back to Executive Cockpit</a>
</header>
<main>
  <div id="dropzone" class="dropzone">
    <p style="margin:0 0 8px;font-size:1.05rem;font-weight:600">Drop any OIF-v1 <code>.tar.gz</code> incident bundle here (or click to select)</p>
    <p style="margin:0;font-size:0.85rem;color:var(--muted)">Verifies MANIFEST.sha256.json, envelope digest, member hashes, claim_boundary, tick_count, trace hash chain, and optional Ed25519 MANIFEST.sig entirely offline.</p>
    <input id="fileInput" type="file" accept=".gz,.tar.gz" style="display:none">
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
    <h3 style="margin:0 0 10px">Recorded Trajectory (Position / Longitudinal X)</h3>
    <canvas id="traceCanvas" width="960" height="220"></canvas>
  </div>

  <div class="card" id="detailCard" style="display:none">
    <h3 style="margin:0 0 10px">Cryptographic Verification Report &amp; Field Provenance</h3>
    <pre id="reportOut"></pre>
  </div>
</main>
<script>
(function () {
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
  function drawTrace(ticks) {
    var c = document.getElementById("traceCanvas");
    var ctx = c.getContext("2d");
    var w = c.width, h = c.height;
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = "#070d18";
    ctx.fillRect(0, 0, w, h);
    if (!ticks.length) return;
    var vals = ticks.map(function (t) { return (typeof t.position === "number") ? t.position : (typeof t.x === "number" ? t.x : 0); });
    var minP = Math.min.apply(null, vals);
    var maxP = Math.max.apply(null, vals);
    if (maxP - minP < 1e-6) { minP -= 1; maxP += 1; }
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2.5;
    ctx.beginPath();
    vals.forEach(function (v, i) {
      var px = 40 + (i / Math.max(1, vals.length - 1)) * (w - 80);
      var py = h - 30 - ((v - minP) / (maxP - minP)) * (h - 60);
      if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
    });
    ctx.stroke();
    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px monospace";
    ctx.fillText("Position/X range: [" + minP.toFixed(3) + ", " + maxP.toFixed(3) + "] across " + ticks.length + " ticks", 40, 20);
  }
  async function inspectFile(file) {
    var dec = new TextDecoder("utf-8");
    var enc = new TextEncoder();
    var reasons = [];
    var tarBytes = await gunzip(await file.arrayBuffer());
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
        ticks.push(rec);
      }
      if (traceOk && ticks.length !== manifest.tick_count) { traceOk = false; reasons.push("tick_count_mismatch"); }
      if (traceOk && prev !== manifest.trace_tip_sha256) { traceOk = false; reasons.push("trace_tip_sha256_mismatch"); }
    } else { traceOk = false; }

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
    drawTrace(ticks);
    document.getElementById("reportOut").textContent = JSON.stringify({
      file: file.name,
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
  var dz = document.getElementById("dropzone");
  var fi = document.getElementById("fileInput");
  dz.addEventListener("click", function () { fi.click(); });
  fi.addEventListener("change", function () { if (fi.files[0]) inspectFile(fi.files[0]).catch(function (e) { alert(e.message); }); });
  dz.addEventListener("dragover", function (e) { e.preventDefault(); dz.classList.add("over"); });
  dz.addEventListener("dragleave", function () { dz.classList.remove("over"); });
  dz.addEventListener("drop", function (e) {
    e.preventDefault(); dz.classList.remove("over");
    if (e.dataTransfer.files[0]) inspectFile(e.dataTransfer.files[0]).catch(function (err) { alert(err.message); });
  });
})();
</script>
</body>
</html>
"""


def write_oif_inspector_html(output_path: Path) -> Path:
    """Write the standalone zero-CDN browser OIF-v1 forensic inspector HTML."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(INSPECTOR_HTML, encoding="utf-8")
    return output_path
