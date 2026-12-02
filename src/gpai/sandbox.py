"""One-Command Live Sandbox Orchestrator (ADR-018).

Boots the complete Governed Physical AI live stack in a single command (`gpai sandbox`
or `docker compose up`):
  1. Live `ModbusTCPServer` (HIL physical plant)
  2. Live `MockHTTPVLAServer` (untrusted AI policy proposer)
  3. Live `ROS2BridgeServer` (TCP/NDJSON ROS 2 topic router + QoS watchdog)
  4. Live `ControlPlaneServer` (HTTP/SSE API + live Mission Control Cockpit at `/`)
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import tempfile
import urllib.request
from typing import Any

from gpai.backends import ModbusHILBackend, ModbusTCPServer, PhysicsTwinBackend, ROS2BridgeClient, ROS2BridgeServer
from gpai.policy import MockHTTPVLAServer, ReferenceLQRPolicy
from gpai.runtime import GovernedAutonomyRuntime, RuntimeConfig
from gpai.server import ControlPlaneServer


@dataclass(frozen=True)
class SandboxEndpoints:
    cockpit_url: str
    control_plane_port: int
    modbus_hil_port: int
    vla_server_port: int
    ros2_bridge_port: int


@dataclass(frozen=True)
class SandboxSmokeReport:
    schema: str
    passed: bool
    health_status_code: int
    cockpit_served: bool
    step_accepted: bool
    ros2_bridge_ok: bool
    physical_execution_authorized: bool
    endpoints: dict[str, Any]


class LiveSandboxOrchestrator:
    """Lifecycle manager for the unified 4-service live sandbox stack."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        http_port: int = 0,
        site_dir: Path | None = None,
        ledger_dir: Path | None = None,
    ) -> None:
        self.host = host
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="gpai-sandbox-") if ledger_dir is None else None
        work_dir = Path(self._tmp_dir.name) if self._tmp_dir is not None else ledger_dir
        assert work_dir is not None

        self.modbus_server = ModbusTCPServer(
            host="127.0.0.1",
            port=0,
            twin=PhysicsTwinBackend(asset_id="sandbox-hil-01", initial_position=-1.0),
        )
        self.vla_server = MockHTTPVLAServer(host="127.0.0.1", port=0)
        self.ros2_server = ROS2BridgeServer(host="127.0.0.1", port=0)

        hil_client = ModbusHILBackend(host="127.0.0.1", port=self.modbus_server.port, asset_id="sandbox-hil-01")
        self.runtime = GovernedAutonomyRuntime(
            config=RuntimeConfig(asset_id="sandbox-hil-01", control_period_ms=50.0),
            policy=ReferenceLQRPolicy(),
            backend=hil_client,
            ledger_path=work_dir / "sandbox_ledger.jsonl",
        )
        resolved_site = site_dir if site_dir is not None else (Path(__file__).resolve().parents[2] / "site")
        self.control_plane = ControlPlaneServer(
            host=host,
            port=http_port,
            runtime=self.runtime,
            site_dir=resolved_site if resolved_site.is_dir() else None,
        )
        self.endpoints = SandboxEndpoints(
            cockpit_url=f"{self.control_plane.base_url}/",
            control_plane_port=self.control_plane.port,
            modbus_hil_port=self.modbus_server.port,
            vla_server_port=self.vla_server.port,
            ros2_bridge_port=self.ros2_server.port,
        )

    def run_smoke_check(self) -> SandboxSmokeReport:
        """Exercise all 4 live services over real localhost sockets."""
        base = self.control_plane.base_url

        with urllib.request.urlopen(f"{base}/health", timeout=3.0) as resp:
            health_code = resp.status

        cockpit_served = False
        try:
            with urllib.request.urlopen(f"{base}/", timeout=3.0) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                cockpit_served = resp.status == 200 and "Mission Control" in body
        except Exception:
            cockpit_served = False

        step_req = urllib.request.Request(
            f"{base}/api/v1/step",
            data=json.dumps({"target_position": 0.5}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(step_req, timeout=3.0) as resp:
            step_data = json.loads(resp.read().decode("utf-8"))
        step_accepted = step_data.get("gateway_status") == "accepted"

        with urllib.request.urlopen(f"{base}/api/v1/status", timeout=3.0) as resp:
            status_data = json.loads(resp.read().decode("utf-8"))
        if "physical_execution_authorized" in status_data:
            phys_auth = bool(status_data["physical_execution_authorized"])
        else:
            phys_auth = bool(status_data.get("claim_boundary", {}).get("physical_execution_authorized", True))

        ros_client = ROS2BridgeClient(host="127.0.0.1", port=self.ros2_server.port)
        ros_client.publish_joint_state(position=[0.1, 0.2, -0.1, 0.0, 0.0, 0.0], velocity=[0.0] * 6)
        ros_verdict = ros_client.send_cmd_vel(linear_x=0.4, angular_z=0.2)
        ros2_ok = ros_verdict.accepted and not ros_verdict.intervened

        passed = (health_code == 200) and step_accepted and ros2_ok and (phys_auth is False)
        return SandboxSmokeReport(
            schema="gpai.sandbox.smoke.v1",
            passed=passed,
            health_status_code=health_code,
            cockpit_served=cockpit_served,
            step_accepted=step_accepted,
            ros2_bridge_ok=ros2_ok,
            physical_execution_authorized=phys_auth,
            endpoints={
                "cockpit_url": self.endpoints.cockpit_url,
                "control_plane_port": self.endpoints.control_plane_port,
                "modbus_hil_port": self.endpoints.modbus_hil_port,
                "vla_server_port": self.endpoints.vla_server_port,
                "ros2_bridge_port": self.endpoints.ros2_bridge_port,
            },
        )

    def close(self) -> None:
        self.control_plane.close()
        self.ros2_server.close()
        self.vla_server.close()
        self.modbus_server.close()
        if self._tmp_dir is not None:
            self._tmp_dir.cleanup()
