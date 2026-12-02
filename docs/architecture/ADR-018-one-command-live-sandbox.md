# ADR-018: One-Command Live Sandbox Orchestrator & Docker Compose Deployment

- **Status:** Accepted (`v5.0.0`)
- **Context:** Evaluators and engineers need a single-command way to boot the entire live Governed Physical AI stack (Modbus HIL + VLA + ROS 2 Bridge + ControlPlane API + Mission Control Cockpit).
- **Decision:** Add `LiveSandboxOrchestrator` (`gpai sandbox`) plus `Dockerfile` and `docker-compose.yml` with a built-in end-to-end smoke check (`Mission Z`) while keeping `physical_execution_authorized: false`.
- **Consequences:** Enables instant local or containerized live evaluation of all platform layers in one command.
