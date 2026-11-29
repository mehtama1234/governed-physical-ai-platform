# ADR-010: Zero-Trust Multi-Node OT Mesh & Split-Brain Partition Safety

- **Status:** Accepted
- **Date:** 2026-11-28
- **Scope:** `src/gpai/mesh/`, Mission R

## Decision
All inter-node OT traffic between `WorkcellMeshNode` and `FleetMeshSupervisor` uses `SignedMeshEnvelope` (HMAC-SHA256 + monotonic nonce replay cache + timestamp freshness). Spoofed, tampered, or replayed packets fail closed. Under network partition (loss of supervisor heartbeat beyond `heartbeat_timeout_ms`), every workcell autonomously enters `LOCAL_SAFE_STOP` without requiring central coordination.
