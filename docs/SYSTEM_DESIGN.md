# System Design — Governed Physical AI & Autonomy Platform (Monorepo)

## 1. Architectural Principles

1. **Strict Layered DAG (Enforced in CI):** Every module belongs to an explicit architectural layer. Layer 0 (`gpai.common`, `gpai.contracts`) has **zero upward dependencies**, enforced via AST inspection in `tests/test_architecture_boundaries.py`.
2. **Zero External Runtime Dependencies:** All 56 production streams, the unified 7-layer runtime, the threaded Modbus TCP HIL server/client, the CycloneDX 1.5 SBOM generator, and the Executive Cockpit builder run on pure Python 3.11/3.12 stdlib.
3. **Domain Facade Isolation:** Consumers import cleanly from top-level domain packages (`gpai.policy`, `gpai.control`, `gpai.harness`, `gpai.backends`, `gpai.robotics`, `gpai.systems`, `gpai.release`, `gpai.runtime`) without coupling to internal implementation layouts.
4. **Fail-Closed & Non-Compensatory Safety:** Safety violations, `NaN`/Inf clocks, future timestamps, stale observations, unauthorized `asset_id=None` calls, and unverified policies fail closed to deterministic safe fallback and force reward `0.0`.

---

## 2. Monorepo Layer Dependency Graph

```mermaid
flowchart TD
    L0["Layer 0 · Foundation\ngpai.common · gpai.contracts"]
    L1["Layer 1 · Policy & RL\ngpai.policy\n(PPO, CQL/IQL, DAgger, GRPO, OOD, INT8, Signing)"]
    L2["Layer 2 · Physics & Safe Control\ngpai.control\n(DARE LQR, iLQR, MPC, CBF-QP, Reachability, PINN, SINDy)"]
    L3["Layer 3 · Non-Compensatory Harness\ngpai.harness\n(ActionGateway, Authorizer, Leases, RBAC/SoD, E-Stop, AuditLedger, Merkle, Replay)"]
    L4["Layer 4 · Industrial Backends & HIL\ngpai.backends\n(PhysicsTwin, Modbus TCP/FC16, OPC UA, Sparkplug-B, EtherCAT, EKF, ROS 2)"]
    L5["Layer 5 · Robotics & Perception\ngpai.robotics\n(Kinematics/IK, Capsule Collision, Placement Oracle, Occlusion, Multimodal, BT, DR)"]
    L6["Layer 6 · AI Systems & Observability\ngpai.systems\n(WCET Guard, Zero-Alloc Ring, Roofline, KV-Cache, Dual-Rate Async, OTel, Soak, Chaos)"]
    L7["Layer 7 · Release & Governance\ngpai.release\n(CycloneDX SBOM, PII/Secret Gate, Signed Bundle, Shadow Canary, Drills, ISO/NIST, SVG Charts)"]
    RT["Unified Runtime & CLI\ngpai.runtime · gpai.qualification · gpai.cli"]

    L0 --> L1 & L2 & L3 & L4 & L5 & L6 & L7
    L1 & L2 & L3 & L4 & L5 & L6 & L7 --> RT
```

---

## 3. Unified Runtime Control Tick (`GovernedAutonomyRuntime`)

```mermaid
sequenceDiagram
    participant B as ExecutionBackend (Twin / Modbus HIL)
    participant S as Safety Preconditions (E-Stop + Lease + KillSwitch)
    participant P as Policy + OOD Detector
    participant C as ControlSafetyFilter + PINN Monitor
    participant H as ActionGateway + Authorizer + Idempotency
    participant O as AuditLedger + Merkle + Ring + OTel + WCET

    B->>S: Observation (position, velocity, temp, monotonic ts)
    S->>P: Preconditions OK -> OOD Mahalanobis check (autonomous vs supervised)
    P->>C: ActionProposal
    C->>H: Invariant-set projected ActionProposal + physics residual
    H->>B: Verified CommandEnvelope (idempotent, bounded, fresh)
    B-->>H: CommandAck (read-back verified + real TCP RTT)
    H->>O: Append SHA-256 ledger + zero-alloc ring + OTel histogram + WCET guard
```

---

## 4. Production CLI Reference (`gpai`)

| Command | Purpose |
|---|---|
| `gpai info` | Print platform version, domain inventory, and `56/56` stream status |
| `gpai qualify` | Run live Physics Twin + Threaded Modbus TCP HIL + 8-fault matrix + build `site/index.html` |
| `gpai verify` | Verify `site/index.html`, `release_readiness.json`, and SHA-256 `audit_ledger.jsonl` |
| `gpai security` | Run PII & Secret CI gate across `src/`, `docs/`, `site/`, `artifacts/`, `factory/` |
| `gpai sbom` | Generate & verify deterministic CycloneDX 1.5 SBOM + license/pinning compliance |
| `gpai compliance` | Verify 100% of ISO 10218 / IEC 61508 / NIST AI RMF control-to-code/test links |
| `gpai drills` | Execute all 4 operational incident drills (`stale_sensor`, `plc_disconnect`, `bad_deploy`, `tampered_log`) |
| `gpai soak --steps 10000` | Run continuous load soak verifying `0` FD leaks, `0` thread leaks, bounded heap |
| `gpai chaos --storm-steps 50` | Run compound simultaneous fault-storm proving `0` fail-opens |
