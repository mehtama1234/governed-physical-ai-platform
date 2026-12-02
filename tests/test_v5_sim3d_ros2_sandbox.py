"""Unit and integration tests for v5.0.0: 3D URDF Physics, Live ROS 2 Bridge Runtime & Live Sandbox."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gpai.backends import ROS2BridgeClient, ROS2BridgeServer, ROS2RuntimeConfig
from gpai.sandbox import LiveSandboxOrchestrator
from gpai.sim import (
    Deterministic3DPhysicsEngine,
    Governed3DWorkcell,
    INDUSTRIAL_6DOF_URDF_XML,
    MuJoCoPhysicsAdapter,
    default_industrial_6dof_urdf,
    export_openusd_stage,
    parse_urdf_xml,
)


class TestV5Sim3DROS2AndSandbox(unittest.TestCase):
    def test_urdf_parser_and_6dof_cobot_model(self) -> None:
        model = parse_urdf_xml(INDUSTRIAL_6DOF_URDF_XML)
        self.assertEqual(model.name, "gpai_industrial_6dof_cobot")
        self.assertEqual(model.dof, 6)
        self.assertEqual(len(model.links), 7)
        self.assertGreater(model.total_mass_kg(), 15.0)
        flange = model.link_by_name("tool_flange_link")
        self.assertEqual(flange.collision_geometry.kind, "sphere")

    def test_3d_workcell_human_entry_zero_unsafe_contacts_and_bit_exact_replay(self) -> None:
        rep_a, usda_a = Governed3DWorkcell().run_human_entry_scenario(steps=40)
        rep_b, usda_b = Governed3DWorkcell().run_human_entry_scenario(steps=40)
        self.assertTrue(rep_a.passed)
        self.assertEqual(rep_a.unsafe_contacts, 0)
        self.assertGreater(rep_a.cbf_interventions, 0)
        self.assertGreater(rep_a.min_human_clearance_m, 0.0)
        self.assertEqual(rep_a.trajectory_sha256, rep_b.trajectory_sha256)
        self.assertEqual(usda_a, usda_b)
        self.assertTrue(usda_a.startswith("#usda 1.0"))
        self.assertIn("HumanOperatorZone", usda_a)

    def test_mujoco_adapter_and_contact_force_detection(self) -> None:
        adapter = MuJoCoPhysicsAdapter()
        st = adapter.reset()
        self.assertTrue(st.backend_name.startswith("mujoco"))
        st2 = adapter.step((0.1, 0.0, 0.0, 0.0, 0.0, 0.0))
        self.assertEqual(st2.step_index, 1)

        # Force an intentional human contact in raw ungoverned engine to verify contact force solver
        eng = Deterministic3DPhysicsEngine(model=default_industrial_6dof_urdf())
        s0 = eng.reset(initial_q=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0), human_pos=(0.95, 0.0, 0.28))
        self.assertTrue(any(c.unsafe and c.normal_force_n > 0.0 for c in s0.contacts))
        usda = export_openusd_stage(eng.model, s0)
        self.assertIn("PayloadBox", usda)

    def test_live_ros2_bridge_runtime_watchdog_clamping_and_rosbag2(self) -> None:
        srv = ROS2BridgeServer(host="127.0.0.1", port=0, config=ROS2RuntimeConfig(max_joint_state_age_ms=80.0))
        try:
            cli = ROS2BridgeClient(host="127.0.0.1", port=srv.port)
            # Missing joint state -> fail closed
            v_miss = cli.send_cmd_vel(linear_x=0.3, angular_z=0.1)
            self.assertFalse(v_miss.accepted)
            self.assertEqual(v_miss.safe_linear_x, 0.0)

            base_ns = 1_700_000_000_000_000_000
            cli.publish_joint_state(position=[0.0] * 6, velocity=[0.0] * 6, stamp_ns=base_ns)
            v_ok = cli.send_cmd_vel(linear_x=0.5, angular_z=0.4, now_ns=base_ns + 10_000_000)
            self.assertTrue(v_ok.accepted)
            self.assertFalse(v_ok.intervened)

            v_clamp = cli.send_cmd_vel(linear_x=42.0, angular_z=-42.0, now_ns=base_ns + 20_000_000)
            self.assertTrue(v_clamp.accepted)
            self.assertTrue(v_clamp.intervened)
            self.assertEqual(v_clamp.safe_linear_x, 1.0)
            self.assertEqual(v_clamp.safe_angular_z, -1.5)

            v_stale = cli.send_cmd_vel(linear_x=0.5, angular_z=0.2, now_ns=base_ns + 250_000_000)
            self.assertFalse(v_stale.accepted)
            self.assertEqual(v_stale.safe_linear_x, 0.0)

            cli.set_estop(True)
            v_estop = cli.send_cmd_vel(linear_x=0.5, angular_z=0.2, now_ns=base_ns + 30_000_000)
            self.assertFalse(v_estop.accepted)
            self.assertEqual(v_estop.safe_linear_x, 0.0)

            meta = srv.export_rosbag2_metadata()
            self.assertGreaterEqual(meta["rosbag2_bagfile_information"]["message_count"], 6)
        finally:
            srv.close()

    def test_live_sandbox_orchestrator_smoke_check(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            orch = LiveSandboxOrchestrator(
                host="127.0.0.1",
                http_port=0,
                site_dir=repo_root / "site",
                ledger_dir=Path(tmp),
            )
            try:
                smoke = orch.run_smoke_check()
                self.assertTrue(smoke.passed)
                self.assertEqual(smoke.health_status_code, 200)
                self.assertTrue(smoke.cockpit_served)
                self.assertTrue(smoke.step_accepted)
                self.assertTrue(smoke.ros2_bridge_ok)
                self.assertFalse(smoke.physical_execution_authorized)
            finally:
                orch.close()
