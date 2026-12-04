# v5.0.0 Technical Specification — Real 3D Physics, Live ROS 2 Bridge & One-Command Docker Sandbox

## Scope & Epics
1. **Epic 25 (`ADR-016`) — `gpai.sim` (16th Domain Facade):**
   - Zero-dependency URDF XML parser (`parse_urdf_xml`, `INDUSTRIAL_6DOF_URDF_XML`).
   - Pluggable `Physics3DBackend` protocol with `Deterministic3DPhysicsEngine` (3D rigid-body kinematics, spring-damper contact forces, human proximity, payload grasp), optional `MuJoCoPhysicsAdapter`, and ASCII OpenUSD `.usda` exporter (`export_openusd_stage`).
   - `Governed3DWorkcell` coupling 3D physics with the `ISO/TS 15066` 6-DOF CBF filter and bit-exact SHA-256 trajectory replay digest.
2. **Epic 26 (`ADR-017`) — Live ROS 2 Bridge Runtime (`gpai.backends.ros2_runtime`):**
   - Threaded localhost TCP/NDJSON ROS 2 topic router (`ROS2BridgeServer` / `ROS2BridgeClient`) routing `/joint_states`, `/cmd_vel`, and `/gpai/estop`.
   - Fail-closed QoS staleness watchdog, velocity envelope clamping, E-Stop zero-twist latching, and validated `rosbag2` metadata export.
3. **Epic 27 (`ADR-018`) — One-Command Live Sandbox (`gpai sandbox` + Docker):**
   - `LiveSandboxOrchestrator` booting `ModbusTCPServer`, `MockHTTPVLAServer`, `ROS2BridgeServer`, and `ControlPlaneServer` (serving the live Mission Control Cockpit at `/`) in a single command.
   - Production `Dockerfile` and `docker-compose.yml` for one-command `docker compose up` evaluation.
4. **Epic 28 — 26-Mission (`A–Z`) Benchmark Suite & `v5.0.0` Verification:**
   - Added `Mission X` (3D URDF Physics + OpenUSD), `Mission Y` (Live ROS 2 Bridge Runtime), and `Mission Z` (Live Sandbox Orchestrator).
   - Preserves `physical_execution_authorized: false` and zero required third-party Python runtime dependencies.
