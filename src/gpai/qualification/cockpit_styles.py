"""Zero-CDN Vanilla CSS Design System for the Governed Physical AI Mission Control Cockpit."""

from __future__ import annotations

COCKPIT_CSS = """
:root {
  --bg: #0f1115;
  --bg-elev: #151921;
  --surface: #1a1f29;
  --surface-hover: #212836;
  --ink: #f1f5f9;
  --muted: #94a3b8;
  --subtle: #64748b;
  --border: #262e3d;
  --border-strong: #364154;
  --accent: #e06c38;
  --accent-soft: rgba(224, 108, 56, 0.14);
  --ok: #34d399;
  --ok-bg: rgba(16, 185, 129, 0.14);
  --warn: #fbbf24;
  --warn-bg: rgba(245, 158, 11, 0.14);
  --bad: #f87171;
  --bad-bg: rgba(239, 68, 68, 0.14);
  --info: #38bdf8;
  --info-bg: rgba(56, 189, 248, 0.14);
  --code-bg: #11151d;
  --shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
  --radius: 12px;
  --radius-sm: 8px;
  --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}

[data-theme="light"] {
  --bg: #f6f4ef;
  --bg-elev: #efece4;
  --surface: #ffffff;
  --surface-hover: #faf8f3;
  --ink: #171717;
  --muted: #52525b;
  --subtle: #71717a;
  --border: #e4e0d8;
  --border-strong: #cfcac0;
  --accent: #b84a18;
  --accent-soft: rgba(184, 74, 24, 0.10);
  --ok: #15803d;
  --ok-bg: #dcfce7;
  --warn: #a16207;
  --warn-bg: #fef9c3;
  --bad: #b91c1c;
  --bad-bg: #fee2e2;
  --info: #0369a1;
  --info-bg: #e0f2fe;
  --code-bg: #f1eee7;
  --shadow: 0 6px 20px rgba(23, 23, 23, 0.06);
}

* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  font-family: var(--font-sans);
  background: var(--bg);
  color: var(--ink);
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}

.wrap { max-width: 1200px; margin: 0 auto; padding: 0 24px; }

/* Sticky Command Bar */
.nav-bar {
  position: sticky;
  top: 0;
  z-index: 40;
  background: color-mix(in srgb, var(--bg-elev) 88%, transparent);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--border);
}
.nav-inner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 12px 24px;
  max-width: 1200px;
  margin: 0 auto;
  flex-wrap: wrap;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 700;
  font-size: 0.95rem;
  letter-spacing: -0.01em;
}
.brand-mark {
  width: 26px;
  height: 26px;
  border-radius: 6px;
  background: var(--accent);
  color: #fff;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-family: var(--font-mono);
  font-size: 0.78rem;
  font-weight: 800;
}
.segmented {
  display: inline-flex;
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 3px;
  gap: 2px;
}
.seg-btn {
  background: transparent;
  border: none;
  color: var(--muted);
  font-size: 0.8rem;
  font-weight: 600;
  padding: 5px 11px;
  border-radius: 6px;
  cursor: pointer;
  transition: background 0.15s ease, color 0.15s ease;
}
.seg-btn:hover { color: var(--ink); }
.seg-btn.active {
  background: var(--surface);
  color: var(--ink);
  box-shadow: 0 1px 3px rgba(0,0,0,0.2);
}

.nav-actions { display: flex; align-items: center; gap: 8px; }
.btn {
  background: var(--surface);
  color: var(--ink);
  border: 1px solid var(--border);
  padding: 7px 12px;
  border-radius: var(--radius-sm);
  cursor: pointer;
  font-size: 0.82rem;
  font-weight: 600;
  transition: background 0.15s ease, border-color 0.15s ease, transform 0.1s ease;
}
.btn:hover { background: var(--surface-hover); border-color: var(--border-strong); }
.btn:active { transform: translateY(1px); }
.btn-primary {
  background: var(--accent);
  color: #fff;
  border-color: var(--accent);
}
.btn-primary:hover { filter: brightness(1.08); background: var(--accent); border-color: var(--accent); }
.btn-danger {
  background: var(--bad-bg);
  color: var(--bad);
  border-color: transparent;
}
.btn-danger:hover { border-color: var(--bad); }
.kbd {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--code-bg);
  border: 1px solid var(--border);
  color: var(--muted);
  margin-left: 6px;
}

/* Hero */
.hero {
  padding: 40px 0 28px;
  border-bottom: 1px solid var(--border);
}
.kicker {
  font-family: var(--font-mono);
  font-size: 0.74rem;
  text-transform: uppercase;
  letter-spacing: 0.09em;
  color: var(--accent);
  font-weight: 700;
}
h1 {
  margin: 8px 0 12px;
  font-size: clamp(1.85rem, 3.6vw, 2.75rem);
  line-height: 1.12;
  letter-spacing: -0.03em;
  max-width: 820px;
}
.hero-lead {
  font-size: 1.04rem;
  color: var(--muted);
  max-width: 780px;
  margin: 0 0 20px;
}
.status-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 20px;
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 6px;
  font-family: var(--font-mono);
  font-size: 0.75rem;
  font-weight: 700;
}
.badge.ok { background: var(--ok-bg); color: var(--ok); }
.badge.warn { background: var(--warn-bg); color: var(--warn); }
.badge.bad { background: var(--bad-bg); color: var(--bad); }
.badge.info { background: var(--info-bg); color: var(--info); }

.boundary-bar {
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 3px solid var(--accent);
  border-radius: var(--radius-sm);
  padding: 12px 16px;
  font-size: 0.88rem;
  color: var(--muted);
}
.boundary-bar strong { color: var(--ink); }

/* KPI Strip */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
  gap: 12px;
  margin: 24px 0 32px;
}
.kpi {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
  box-shadow: var(--shadow);
}
.kpi .val {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 1.5rem;
  font-weight: 800;
  color: var(--ink);
  margin: 6px 0 4px;
  letter-spacing: -0.02em;
}
.kpi .sub { font-size: 0.79rem; color: var(--muted); }

/* Sections */
section.panel { margin: 40px 0; transition: opacity 0.2s ease; }
section.panel.dimmed { opacity: 0.42; }
.section-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  margin-bottom: 16px;
  padding-bottom: 10px;
  border-bottom: 1px solid var(--border);
}
h2 {
  margin: 4px 0 0;
  font-size: 1.38rem;
  letter-spacing: -0.02em;
}
h3 { margin: 4px 0 8px; font-size: 1.02rem; letter-spacing: -0.01em; }
p { margin: 0 0 10px; color: var(--muted); }

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
  box-shadow: var(--shadow);
}
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; }
.grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }

/* Guided 5-Chapter Story Stepper */
.story-steps {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 8px;
  margin-bottom: 16px;
}
.story-tab {
  text-align: left;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
  cursor: pointer;
  color: var(--muted);
  transition: border-color 0.15s ease, background 0.15s ease;
}
.story-tab:hover { border-color: var(--border-strong); color: var(--ink); }
.story-tab.active {
  background: var(--accent-soft);
  border-color: var(--accent);
  color: var(--ink);
}
.story-tab .num {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  color: var(--accent);
  font-weight: 700;
}
.story-tab .ttl { font-size: 0.86rem; font-weight: 700; display: block; margin-top: 2px; }
.story-body {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 18px;
  flex-wrap: wrap;
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 16px 18px;
}

/* Interactive Twin */
.canvas-shell {
  width: 100%;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: #0b0e14;
  overflow: hidden;
}
#twinCanvas { display: block; width: 100%; height: auto; cursor: grab; }
#twinCanvas:active { cursor: grabbing; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.telemetry-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  margin-top: 10px;
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  font-size: 0.8rem;
  color: var(--muted);
}

/* N-Version 3-Lane Voter & Evolve Funnel */
.voter-lanes {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 10px;
  margin: 12px 0;
}
.lane {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 12px;
  font-family: var(--font-mono);
  font-size: 0.82rem;
}
.lane.faulted { border-color: var(--bad); background: var(--bad-bg); }
.funnel-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin: 10px 0;
}
.gate-chip {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  padding: 5px 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--code-bg);
}
.gate-chip.pass { color: var(--ok); border-color: rgba(52, 211, 153, 0.35); }
.gate-chip.fail { color: var(--bad); border-color: rgba(248, 113, 113, 0.45); }

/* Merkle Chain Inspector */
.merkle-blocks {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin: 12px 0;
}
.m-block {
  font-family: var(--font-mono);
  font-size: 0.76rem;
  padding: 8px 10px;
  border-radius: 6px;
  background: var(--code-bg);
  border: 1px solid var(--border);
  cursor: pointer;
  color: var(--ink);
}
.m-block.selected { border-color: var(--info); background: var(--info-bg); }
.m-block.tampered { border-color: var(--bad); background: var(--bad-bg); color: var(--bad); }

/* Tables & Filters */
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 12px;
}
.search-input {
  background: var(--code-bg);
  color: var(--ink);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 7px 12px;
  font-size: 0.84rem;
  min-width: 220px;
}
.table-wrap {
  overflow-x: auto;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td { text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }
th {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--subtle);
  background: var(--bg-elev);
}
tr:last-child td { border-bottom: none; }
code {
  font-family: var(--font-mono);
  background: var(--code-bg);
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 0.8rem;
}
pre.console-out {
  margin: 0;
  padding: 14px;
  border-radius: var(--radius-sm);
  background: var(--code-bg);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 0.8rem;
  overflow-x: auto;
  max-height: 260px;
}
.links { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
.links a {
  color: var(--accent);
  text-decoration: none;
  font-weight: 600;
  font-size: 0.82rem;
  border: 1px solid var(--border);
  padding: 4px 10px;
  border-radius: 6px;
}
.links a:hover { border-color: var(--accent); }

/* Command Palette Modal */
.cmd-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.62);
  display: none;
  align-items: flex-start;
  justify-content: center;
  padding-top: 12vh;
  z-index: 100;
}
.cmd-backdrop.open { display: flex; }
.cmd-modal {
  width: min(560px, 92vw);
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius);
  box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
  overflow: hidden;
}
.cmd-input {
  width: 100%;
  border: none;
  border-bottom: 1px solid var(--border);
  background: var(--bg-elev);
  color: var(--ink);
  padding: 14px 16px;
  font-size: 0.95rem;
  outline: none;
}
.cmd-list { max-height: 320px; overflow-y: auto; padding: 6px; }
.cmd-item {
  width: 100%;
  text-align: left;
  background: transparent;
  border: none;
  color: var(--ink);
  padding: 10px 12px;
  border-radius: 6px;
  cursor: pointer;
  display: flex;
  justify-content: space-between;
  font-size: 0.86rem;
}
.cmd-item:hover { background: var(--surface-hover); }
.cmd-item span.hint { color: var(--subtle); font-family: var(--font-mono); font-size: 0.75rem; }

footer {
  padding: 28px 24px;
  text-align: center;
  font-size: 0.82rem;
  color: var(--subtle);
  border-top: 1px solid var(--border);
  margin-top: 48px;
}
"""
