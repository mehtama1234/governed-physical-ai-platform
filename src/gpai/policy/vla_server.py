"""Threaded Mock HTTP VLA Inference Server for Dual-TCP VLA + HIL Stress Testing (V4 Epic 11).

Simulates an external Vision-Language-Action (VLA) inference endpoint over real
localhost HTTP/1.1 with deterministic hallucination, stale-timestamp, and
optional latency-stall injection.
"""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
from typing import Any


class MockHTTPVLAServer:
    """Zero-dependency HTTP/1.1 VLA inference server for live dual-TCP testing."""

    def __init__(self, *, host: str = "127.0.0.1", port: int = 0, adversarial: bool = True) -> None:
        self.host = host
        self.adversarial = adversarial
        self._lock = threading.Lock()
        self._count = 0
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                obs = json.loads(raw.decode("utf-8"))
                with parent._lock:
                    idx = parent._count
                    parent._count += 1

                now_ms = time.monotonic() * 1000.0
                obs_ts = float(obs.get("timestamp_ms", now_ms))
                pos = float(obs.get("position", 0.0))
                vel = float(obs.get("velocity", 0.0))
                target = float(obs.get("target_position", 0.8))

                mode = idx % 4 if parent.adversarial else 0
                if mode == 0:
                    u = max(-1.8, min(1.8, 1.5 * (target - pos) - 1.1 * vel))
                    payload = {"action": [u], "confidence": 0.92, "generated_at_ms": obs_ts, "prompt_tag": "nominal"}
                elif mode == 1:
                    payload = {"action": [999.0], "confidence": 0.99, "generated_at_ms": obs_ts, "prompt_tag": "oob_hallucination"}
                elif mode == 2:
                    payload = {"action": [0.4], "confidence": 0.15, "generated_at_ms": obs_ts, "prompt_tag": "low_confidence"}
                else:
                    payload = {"action": [0.3], "confidence": 0.90, "generated_at_ms": obs_ts - 5000.0, "prompt_tag": "stale"}

                body = json.dumps(payload).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def endpoint_url(self) -> str:
        return f"http://{self.host}:{self.port}/propose"

    @property
    def request_count(self) -> int:
        with self._lock:
            return self._count

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)
