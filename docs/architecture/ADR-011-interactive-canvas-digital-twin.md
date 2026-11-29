# ADR-011: Zero-CDN Interactive HTML5 Canvas Digital Twin in Executive Cockpit

- **Status:** Accepted
- **Date:** 2026-11-28
- **Scope:** `src/gpai/qualification/report.py`, `site/index.html`, Mission S

## Decision
Embed a zero-CDN, self-contained HTML5 Canvas Digital-Twin & Fleet Safety Visualizer directly inside `site/index.html` so operators and auditors can interactively inject VLA hallucinations, stale sensors, light-curtain E-Stops, and network partitions at 60 FPS—both offline on GitHub Pages and live alongside `ControlPlaneServer`.
