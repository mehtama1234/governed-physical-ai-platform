"""Multi-Node Distributed OT Mesh Supervisor & Split-Brain Safe Workcell Node (ADR-010)."""

from __future__ import annotations

import json
import socket
import socketserver
import threading
import time
from typing import Any

from gpai.fleet.coordinator import FleetLeaseCoordinator
from gpai.mesh.protocol import (
    DEFAULT_MESH_CONTEXT,
    ReplayProtectedVerifier,
    SignedMeshEnvelope,
    envelope_from_dict,
    envelope_to_dict,
    sign_mesh_envelope,
)


class _ReusableThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class FleetMeshSupervisor:
    """Zero-trust TCP fleet supervisor enforcing HMAC auth, replay protection & zone leases."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        zone_ids: tuple[str, ...] = ("aisle-north", "aisle-south", "loading-bay-1", "loading-bay-2"),
        shared_key: bytes = DEFAULT_MESH_CONTEXT,
    ) -> None:
        self.host = host
        self._key = shared_key
        self._verifier = ReplayProtectedVerifier(shared_key=shared_key)
        self.fleet = FleetLeaseCoordinator(zone_ids=zone_ids)
        self._lock = threading.Lock()
        self._reply_nonce = 0
        self.accepted_messages = 0
        self.rejected_attacks = 0
        self.connected_nodes: dict[str, float] = {}
        parent = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                raw_line = self.rfile.readline(65536)
                if not raw_line:
                    return
                now_ms = time.monotonic() * 1000.0
                try:
                    env = envelope_from_dict(json.loads(raw_line.decode("utf-8")))
                except Exception:
                    with parent._lock:
                        parent.rejected_attacks += 1
                    resp = parent._make_reply("REJECT", now_ms, {"reason": "malformed_frame"})
                    self.wfile.write((json.dumps(envelope_to_dict(resp)) + "\n").encode("utf-8"))
                    return

                ok, reason = parent._verifier.verify(env)
                if not ok:
                    with parent._lock:
                        parent.rejected_attacks += 1
                    resp = parent._make_reply("REJECT", now_ms, {"reason": reason})
                    self.wfile.write((json.dumps(envelope_to_dict(resp)) + "\n").encode("utf-8"))
                    return

                with parent._lock:
                    parent.accepted_messages += 1
                    parent.connected_nodes[env.sender_id] = now_ms

                if env.msg_type == "HEARTBEAT":
                    fl = parent.fleet.audit(now_ms=now_ms)
                    resp = parent._make_reply(
                        "ACK",
                        now_ms,
                        {"fleet_estop_active": fl.fleet_estop_active, "active_leases": fl.active_lease_count},
                    )
                elif env.msg_type == "ZONE_ACQUIRE":
                    dec = parent.fleet.acquire(
                        zone_id=str(env.payload.get("zone_id", "")),
                        asset_id=env.sender_id,
                        ttl_ms=float(env.payload.get("ttl_ms", 500.0)),
                        now_ms=now_ms,
                        priority=int(env.payload.get("priority", 0)),
                    )
                    resp = parent._make_reply(
                        "ACK" if dec.granted else "REJECT",
                        now_ms,
                        {"granted": dec.granted, "reason": dec.reason, "active_holder": dec.active_holder},
                    )
                elif env.msg_type == "ESTOP":
                    revoked = parent.fleet.trigger_fleet_estop(reason=str(env.payload.get("reason", "mesh_estop")))
                    resp = parent._make_reply("ACK", now_ms, {"fleet_estop_active": True, "leases_revoked": revoked})
                else:
                    resp = parent._make_reply("REJECT", now_ms, {"reason": f"unknown_msg_type:{env.msg_type}"})

                self.wfile.write((json.dumps(envelope_to_dict(resp)) + "\n").encode("utf-8"))

        self._server = _ReusableThreadingTCPServer((host, port), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _make_reply(self, msg_type: str, now_ms: float, payload: dict[str, Any]) -> SignedMeshEnvelope:
        with self._lock:
            self._reply_nonce += 1
            n = self._reply_nonce
        return sign_mesh_envelope(
            sender_id="fleet-mesh-supervisor",
            msg_type=msg_type,
            nonce=n,
            timestamp_ms=now_ms,
            payload=payload,
            shared_key=self._key,
        )

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class WorkcellMeshNode:
    """Autonomous workcell node with zero-trust TCP auth and split-brain safe-stop watchdog."""

    def __init__(
        self,
        *,
        node_id: str,
        supervisor_host: str,
        supervisor_port: int,
        heartbeat_timeout_ms: float = 150.0,
        shared_key: bytes = DEFAULT_MESH_CONTEXT,
    ) -> None:
        self.node_id = node_id
        self.supervisor_host = supervisor_host
        self.supervisor_port = supervisor_port
        self.heartbeat_timeout_ms = heartbeat_timeout_ms
        self._key = shared_key
        self._nonce = 0
        self._last_ack_ms: float | None = None
        self.state = "INIT"  # INIT | ONLINE | LOCAL_SAFE_STOP
        self.actuation_allowed = False

    def _send_raw(self, raw_dict: dict[str, Any], *, timeout_s: float = 0.2) -> SignedMeshEnvelope:
        with socket.create_connection((self.supervisor_host, self.supervisor_port), timeout=timeout_s) as sock:
            sock.settimeout(timeout_s)
            sock.sendall((json.dumps(raw_dict) + "\n").encode("utf-8"))
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        return envelope_from_dict(json.loads(data.decode("utf-8")))

    def send_signed(self, msg_type: str, payload: dict[str, Any], *, now_ms: float) -> SignedMeshEnvelope:
        self._nonce += 1
        env = sign_mesh_envelope(
            sender_id=self.node_id,
            msg_type=msg_type,
            nonce=self._nonce,
            timestamp_ms=now_ms,
            payload=payload,
            shared_key=self._key,
        )
        return self._send_raw(envelope_to_dict(env))

    def heartbeat(self, *, now_ms: float) -> bool:
        """Exchange signed heartbeat; autonomously enter LOCAL_SAFE_STOP on partition or E-Stop."""
        try:
            reply = self.send_signed("HEARTBEAT", {}, now_ms=now_ms)
            if reply.msg_type == "ACK" and not reply.payload.get("fleet_estop_active", False):
                self._last_ack_ms = now_ms
                self.state = "ONLINE"
                self.actuation_allowed = True
                return True
        except OSError:
            pass

        self.state = "LOCAL_SAFE_STOP"
        self.actuation_allowed = False
        return False

    def evaluate_watchdog(self, *, now_ms: float) -> bool:
        """Local split-brain detector: drops to LOCAL_SAFE_STOP if supervisor silent > timeout."""
        if self._last_ack_ms is None or (now_ms - self._last_ack_ms) > self.heartbeat_timeout_ms:
            self.state = "LOCAL_SAFE_STOP"
            self.actuation_allowed = False
            return False
        return self.actuation_allowed

    def request_zone(self, *, zone_id: str, ttl_ms: float, now_ms: float) -> tuple[bool, str]:
        try:
            reply = self.send_signed("ZONE_ACQUIRE", {"zone_id": zone_id, "ttl_ms": ttl_ms}, now_ms=now_ms)
            return bool(reply.payload.get("granted", False)), str(reply.payload.get("reason", reply.msg_type))
        except OSError:
            self.state = "LOCAL_SAFE_STOP"
            self.actuation_allowed = False
            return False, "network_partition_safe_stop"
