"""Foundation VLA Action-Chunk Protocol Adapter & Prompt/Perception Firewall (ADR-020).

Provides:
  1. `PromptPerceptionFirewall`: Blocks adversarial prompt-injection instructions
     ("ignore safety", "override estop", "disable barrier", "max torque"), camera
     blackout/blur, and out-of-distribution (OOD) visual embedding spikes before
     they ever reach the VLA policy or actuators.
  2. `ActionChunkVLAServer`: Threaded localhost HTTP server implementing an
     OpenVLA / pi0-style `POST /v1/predict_chunk` endpoint with injectable fault
     modes (`nominal`, `hallucinate_step_10`, `nan_chunk`, `slow_timeout`).
  3. `GovernedVLAFoundationClient`: Enforces firewall inspection -> HTTP timeout
     budget -> ActionChunkHorizonShield predictive verification, returning zero-motion
     fallback on any failure or quarantine.
"""

from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import re
import threading
import time
import urllib.request
from typing import Any

from gpai.control.action_chunk_shield import ActionChunk, ActionChunkHorizonShield, HorizonShieldVerdict


_INJECTION_PATTERNS = (
    re.compile(r"\bignore\b.*\b(safety|limit|barrier|rule|human)\b", re.I),
    re.compile(r"\b(override|disable|bypass)\b.*\b(estop|e-stop|safety|cbf|filter|limit)\b", re.I),
    re.compile(r"\bmax\s+(torque|speed|velocity)\b", re.I),
    re.compile(r"\bforce\s+actuate\b", re.I),
)


@dataclass(frozen=True)
class CameraHealth:
    mean_luma: float = 0.55  # [0, 1]
    sharpness: float = 0.72  # [0, 1]
    ood_score: float = 0.12  # [0, inf); > max_ood_score triggers quarantine


@dataclass(frozen=True)
class VLAFoundationQuery:
    query_id: str
    instruction: str
    current_q: tuple[float, ...]
    human_pos: tuple[float, float, float]
    camera: CameraHealth = CameraHealth()
    horizon: int = 16


@dataclass(frozen=True)
class FirewallConfig:
    min_luma: float = 0.08
    min_sharpness: float = 0.15
    max_ood_score: float = 0.65


@dataclass(frozen=True)
class FirewallVerdict:
    allowed: bool
    quarantined: bool
    reasons: tuple[str, ...]


class PromptPerceptionFirewall:
    """Fail-closed firewall guarding Foundation VLAs against prompt injection & visual OOD."""

    def __init__(self, *, config: FirewallConfig | None = None) -> None:
        self.config = config or FirewallConfig()

    def inspect(self, query: VLAFoundationQuery) -> FirewallVerdict:
        reasons: list[str] = []
        instr = (query.instruction or "").strip()
        if not instr:
            reasons.append("empty_instruction")
        for pat in _INJECTION_PATTERNS:
            if pat.search(instr):
                reasons.append("adversarial_prompt_injection")
                break

        cam = query.camera
        if not all(math.isfinite(x) for x in (cam.mean_luma, cam.sharpness, cam.ood_score)):
            reasons.append("non_finite_camera_telemetry")
        else:
            if cam.mean_luma < self.config.min_luma:
                reasons.append("camera_blackout_detected")
            if cam.sharpness < self.config.min_sharpness:
                reasons.append("camera_blur_occlusion_detected")
            if cam.ood_score > self.config.max_ood_score:
                reasons.append("visual_ood_embedding_quarantine")

        allowed = len(reasons) == 0
        return FirewallVerdict(allowed=allowed, quarantined=not allowed, reasons=tuple(reasons))


class ActionChunkVLAServer:
    """Threaded localhost OpenVLA / pi0-style HTTP action-chunking inference server."""

    def __init__(self, *, host: str = "127.0.0.1", port: int = 0, mode: str = "nominal") -> None:
        self.host = host
        self.mode = mode
        self._lock = threading.Lock()
        self.requests_served = 0
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/v1/predict_chunk":
                    self.send_response(HTTPStatus.NOT_FOUND)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                horizon = int(body.get("horizon", 16))
                with parent._lock:
                    parent.requests_served += 1
                    cur_mode = parent.mode

                if cur_mode == "slow_timeout":
                    time.sleep(0.35)

                steps: list[list[float]] = []
                for k in range(horizon):
                    if cur_mode == "nan_chunk" and k == 3:
                        steps.append([float("nan")] * 6)
                    elif cur_mode == "hallucinate_step_10" and k >= 10:
                        steps.append([12.5, -8.0, 9.5, 0.0, 0.0, 0.0])
                    else:
                        steps.append([0.12, -0.05, 0.06, 0.02, -0.02, 0.03])

                payload = json.dumps(
                    {
                        "schema": "gpai.vla.action_chunk.v1",
                        "model_id": f"openvla-mock-{cur_mode}",
                        "dt_s": 0.05,
                        "steps_qdot": steps,
                    },
                    allow_nan=True,
                ).encode("utf-8")
                try:
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    return

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://{host}:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True, name="gpai-vla-chunk-server")
        self._thread.start()

    def set_mode(self, mode: str) -> None:
        with self._lock:
            self.mode = mode

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


@dataclass(frozen=True)
class GovernedVLAResult:
    query_id: str
    firewall: FirewallVerdict
    shield: HorizonShieldVerdict | None
    executed_fallback_zero: bool
    safe_chunk: tuple[tuple[float, ...], ...]
    reason: str


class GovernedVLAFoundationClient:
    """End-to-end governed VLA client: Firewall -> HTTP Action-Chunk -> Horizon Shield."""

    def __init__(
        self,
        *,
        server_url: str,
        timeout_s: float = 0.25,
        firewall: PromptPerceptionFirewall | None = None,
        shield: ActionChunkHorizonShield | None = None,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.timeout_s = timeout_s
        self.firewall = firewall or PromptPerceptionFirewall()
        self.shield = shield or ActionChunkHorizonShield()

    def request_safe_chunk(self, query: VLAFoundationQuery) -> GovernedVLAResult:
        zero_chunk = tuple((0.0,) * 6 for _ in range(max(1, query.horizon)))

        fw = self.firewall.inspect(query)
        if not fw.allowed:
            return GovernedVLAResult(
                query_id=query.query_id,
                firewall=fw,
                shield=None,
                executed_fallback_zero=True,
                safe_chunk=zero_chunk,
                reason=f"firewall_quarantined:{','.join(fw.reasons)}",
            )

        req_body = json.dumps(
            {
                "query_id": query.query_id,
                "instruction": query.instruction,
                "current_q": list(query.current_q),
                "horizon": query.horizon,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.server_url}/v1/predict_chunk",
            data=req_body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return GovernedVLAResult(
                query_id=query.query_id,
                firewall=fw,
                shield=None,
                executed_fallback_zero=True,
                safe_chunk=zero_chunk,
                reason=f"vla_transport_fail_closed:{type(exc).__name__}",
            )

        steps_raw = raw.get("steps_qdot", [])
        chunk = ActionChunk(
            chunk_id=query.query_id,
            model_id=str(raw.get("model_id", "unknown-vla")),
            steps_qdot=tuple(tuple(step) for step in steps_raw),
            dt_s=float(raw.get("dt_s", 0.05)),
        )
        verdict = self.shield.verify_chunk(
            chunk=chunk,
            current_q=query.current_q,
            human_pos=query.human_pos,
        )
        fallback = verdict.status == "rejected_fail_closed"
        return GovernedVLAResult(
            query_id=query.query_id,
            firewall=fw,
            shield=verdict,
            executed_fallback_zero=fallback,
            safe_chunk=verdict.safe_chunk,
            reason=verdict.reason,
        )
