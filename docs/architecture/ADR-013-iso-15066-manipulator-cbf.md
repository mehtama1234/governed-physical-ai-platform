# ADR-013: Human-Cobot ISO/TS 15066 6-DOF Separation-Monitoring CBF Filter

- **Status:** Accepted · **Date:** 2026-11-28 · **Scope:** `src/gpai/control/manipulator_cbf.py`, Mission U

## Decision
Enforce **ISO/TS 15066 Speed & Separation Monitoring (SSM)** on 6-DOF manipulators via a real-time Control Barrier Function filter (`ManipulatorCBFFilter`) computing 3D link-to-human separation distance and numerical Jacobian projection, clamping any approaching joint velocity before the protective separation sphere can be breached (`0` human-zone intrusions).
