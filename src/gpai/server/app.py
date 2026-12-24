"""Zero-dependency production HTTP control-plane & Prometheus telemetry server.

Endpoints:
  GET  /health               -> 200 {"status": "ok"}
  GET  /ready                -> 200/503 readiness based on kill-switch & E-stop state
  GET  /metrics              -> 200 Prometheus text exposition (text/plain; version=0.0.4)
  GET  /api/v1/status        -> 200 live RuntimeSummary + E-stop + claim boundary JSON
  POST /api/v1/step          -> 200 execute 1 governed control tick through GovernedAutonomyRuntime
  POST /api/v1/estop/trip    -> 200 trip DualChannelEStop fail-closed
  POST /api/v1/estop/reset   -> 200/400 explicit dual-channel operator E-stop reset
  GET  /api/v1/ledger/proof  -> 200 O(log N) Merkle inclusion proof for ledger index N
  GET  /                     -> 200 Executive Cockpit HTML (when site/index.html exists)
  POST /api/v1/gateway/evaluate -> 200 one fresh or stale proposal through a side-effect-free ActionGateway
  GET  /api/v1/oif/conformance  -> 200 live OIF-v1 verification of the conformance corpus (503 if absent)
  GET  /guide/                 -> 200 house-style drawing-kit UX (site/guide/), self-hosted fonts, zero CDN
"""

from __future__ import annotations

from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from gpai.backends import PhysicsTwinBackend
from gpai.fleet import FleetLeaseCoordinator
from gpai.contracts import ActionProposal
from gpai.harness import ActionGateway, MerkleLedgerAnchor
from gpai.release.policy_diff import verify_incident_bundle
from gpai.policy import ReferenceLQRPolicy
from gpai.runtime import GovernedAutonomyRuntime, RuntimeConfig
from gpai.systems import export_prometheus_text

MAX_REQUEST_BODY_BYTES = 65536
DEFAULT_CONFORMANCE_DIR = Path(__file__).resolve().parents[3] / "corpus" / "oif_v1_conformance"
STATIC_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".woff2": "font/woff2",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".txt": "text/plain; charset=utf-8",
}


def evaluate_gateway_preview(runtime: GovernedAutonomyRuntime, *, observation: str, target_position: float = 0.8) -> dict[str, Any]:
    """Run the live policy's next proposal through a fresh ActionGateway built from the runtime config.

    Mirrors ``GovernedAutonomyRuntime.step``: policy proposal, then the control safety filter, then the gateway.
    Read-only: uses a new gateway instance (no slew-rate history) and never actuates or writes the ledger.
    ``observation`` is ``"fresh"`` (age 0 ms) or ``"stale"`` (age = freshness limit + 1 ms).
    """
    if observation not in ("fresh", "stale"):
        raise ValueError("observation must be 'fresh' or 'stale'")
    cfg = runtime.config
    obs = runtime.backend.observe(observation_id="ux-preview-obs", target_position=target_position)
    raw: ActionProposal = runtime.policy.propose(obs, proposal_id="ux-preview")
    filt = runtime.safety_filter.filter(obs, raw)
    proposal = ActionProposal(
        proposal_id=raw.proposal_id,
        policy_version=raw.policy_version,
        asset_id=raw.asset_id,
        action=filt.filtered_action,
        observation_id=raw.observation_id,
        observation_time_ms=raw.observation_time_ms,
        deadline_ms=raw.deadline_ms,
        mode=raw.mode,
        metadata=raw.metadata,
    )
    gateway = ActionGateway(
        asset_id=cfg.asset_id,
        action_low=(cfg.action_low,),
        action_high=(cfg.action_high,),
        freshness_limit_ms=cfg.freshness_limit_ms,
        fallback_action=(cfg.fallback_action,),
    )
    age_ms = 0.0 if observation == "fresh" else cfg.freshness_limit_ms + 1.0
    decision = gateway.evaluate(proposal, now_ms=proposal.observation_time_ms + age_ms)
    return {
        "observation": observation,
        "observation_age_ms": age_ms,
        "proposal": {
            "policy_version": raw.policy_version,
            "raw_action": list(raw.action),
            "filtered_action": list(filt.filtered_action),
            "safety_filter_intervened": filt.intervened,
        },
        "decision": {
            "status": decision.status,
            "reason": decision.reason,
            "action": list(decision.action),
        },
        "config": {
            "freshness_limit_ms": cfg.freshness_limit_ms,
            "action_low": cfg.action_low,
            "action_high": cfg.action_high,
            "fallback_action": cfg.fallback_action,
        },
        "physical_execution_authorized": False,
    }


def run_conformance_corpus(corpus_dir: Path) -> dict[str, Any]:
    """Verify every bundle in the OIF-v1 conformance corpus and compare with expected verdicts."""
    matrix = json.loads((corpus_dir / "expected_verdicts.json").read_text(encoding="utf-8"))
    pub_pem = (corpus_dir / "trusted_root.pub.pem").read_text(encoding="utf-8")
    cases = []
    for case in matrix["cases"]:
        res = verify_incident_bundle(
            corpus_dir / case["bundle"],
            trusted_public_key_pem=pub_pem if case["check_sig"] else None,
        )
        expected_rule = case.get("expected_rule")
        match = res.verified == bool(case["expected_verified"]) and (
            expected_rule is None or expected_rule in res.reasons
        )
        cases.append(
            {
                "bundle": case["bundle"],
                "check_sig": bool(case["check_sig"]),
                "verified": res.verified,
                "reasons": list(res.reasons),
                "expected_verified": bool(case["expected_verified"]),
                "expected_rule": expected_rule,
                "matches_expected": match,
            }
        )
    return {"schema": matrix.get("schema"), "cases": cases, "physical_execution_authorized": False}


class ControlPlaneServer:
    """Thread-safe production control-plane HTTP service wrapping GovernedAutonomyRuntime."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        runtime: GovernedAutonomyRuntime,
        site_dir: Path | None = None,
        conformance_dir: Path | None = DEFAULT_CONFORMANCE_DIR,
        fleet_zones: tuple[str, ...] = ("aisle-north", "aisle-south", "loading-bay-1", "loading-bay-2"),
    ) -> None:
        self.host = host
        self.runtime = runtime
        self.site_dir = site_dir
        self.conformance_dir = conformance_dir
        self.fleet = FleetLeaseCoordinator(zone_ids=fleet_zones)
        self._lock = threading.Lock()
        self._session_id = "control-plane-live"
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def _send_text(self, status: int, text: str, content_type: str) -> None:
                body = text.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def _read_json_body(self) -> dict[str, Any] | None:
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    length = int(raw_len)
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid Content-Length"})
                    return None
                if length < 0 or length > MAX_REQUEST_BODY_BYTES:
                    self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body too large"})
                    return None
                if length == 0:
                    return {}
                raw = self.rfile.read(length)
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid JSON body"})
                    return None
                if not isinstance(data, dict):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object"})
                    return None
                return data

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path

                if path == "/health":
                    self._send_json(HTTPStatus.OK, {"status": "ok", "service": "gpai-control-plane"})
                    return

                if path == "/ready":
                    with parent._lock:
                        ready = (not parent.runtime.kill_switch.tripped) and parent.runtime.estop.actuation_allowed
                        state = str(parent.runtime.estop.state)
                    code = HTTPStatus.OK if ready else HTTPStatus.SERVICE_UNAVAILABLE
                    self._send_json(code, {"ready": ready, "estop_state": state})
                    return

                if path == "/metrics":
                    with parent._lock:
                        prom = export_prometheus_text(parent.runtime.metrics)
                    self._send_text(HTTPStatus.OK, prom, "text/plain; version=0.0.4; charset=utf-8")
                    return

                if path == "/api/v1/status":
                    with parent._lock:
                        rt = parent.runtime
                        entries = rt.ledger.verify()
                        summary = asdict(rt.summarize()) if entries > 0 else {"steps_executed": 0, "ledger_entries": 0}
                        payload = {
                            "asset_id": rt.config.asset_id,
                            "policy_version": rt.policy.version,
                            "estop_state": str(rt.estop.state),
                            "actuation_allowed": rt.estop.actuation_allowed,
                            "kill_switch_tripped": rt.kill_switch.tripped,
                            "physical_execution_authorized": False,
                            "summary": summary,
                        }
                    self._send_json(HTTPStatus.OK, payload)
                    return

                if path == "/api/v1/ledger/proof":
                    qs = parse_qs(parsed.query)
                    try:
                        idx = int(qs.get("index", ["0"])[0])
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "index must be an integer"})
                        return
                    with parent._lock:
                        anchor = MerkleLedgerAnchor(parent.runtime.ledger)
                        try:
                            proof = anchor.generate_proof(idx)
                        except (ValueError, IndexError) as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                            return
                        checkpoint = anchor.create_checkpoint()
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "index": proof.leaf_index,
                                "leaf_hash": proof.leaf_hash,
                                "merkle_root": proof.root_hash,
                                "proof_depth": len(proof.steps),
                                "verified": anchor.verify_entry_inclusion(proof, checkpoint),
                            },
                        )
                    return

                if path == "/api/v1/benchmarks":
                    bench_file = (
                        parent.site_dir.parent / "artifacts" / "benchmarks.json"
                        if parent.site_dir is not None
                        else Path("artifacts/benchmarks.json")
                    )
                    if bench_file.is_file():
                        self._send_json(HTTPStatus.OK, json.loads(bench_file.read_text(encoding="utf-8")))
                    else:
                        self._send_json(HTTPStatus.OK, {"schema": "gpai.industrial_benchmarks.v2", "missions": []})
                    return

                if path == "/api/v1/dossier":
                    dossier_file = (
                        parent.site_dir.parent / "artifacts" / "conformity_dossier.json"
                        if parent.site_dir is not None
                        else Path("artifacts/conformity_dossier.json")
                    )
                    if dossier_file.is_file():
                        self._send_json(HTTPStatus.OK, json.loads(dossier_file.read_text(encoding="utf-8")))
                    else:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "dossier_not_generated"})
                    return

                if path == "/api/v1/stream":
                    qs = parse_qs(parsed.query)
                    try:
                        events_n = max(1, min(10, int(qs.get("events", ["3"])[0])))
                    except ValueError:
                        events_n = 3
                    chunks: list[str] = []
                    for seq in range(events_n):
                        with parent._lock:
                            rt = parent.runtime
                            now_ms = time.monotonic() * 1000.0
                            fl = parent.fleet.audit(now_ms=now_ms)
                            ev = {
                                "seq": seq,
                                "asset_id": rt.config.asset_id,
                                "estop_state": str(rt.estop.state),
                                "actuation_allowed": rt.estop.actuation_allowed,
                                "fleet_estop_active": fl.fleet_estop_active,
                                "fleet_active_leases": fl.active_lease_count,
                                "physical_execution_authorized": False,
                            }
                        chunks.append(f"id: {seq}\nevent: telemetry\ndata: {json.dumps(ev, sort_keys=True)}\n\n")
                    self._send_text(HTTPStatus.OK, "".join(chunks), "text/event-stream; charset=utf-8")
                    return

                if path == "/api/v1/fleet/status":
                    now_ms = time.monotonic() * 1000.0
                    audit = parent.fleet.audit(now_ms=now_ms)
                    leases = {k: asdict(v) for k, v in parent.fleet.active_leases(now_ms=now_ms).items()}
                    self._send_json(HTTPStatus.OK, {"audit": asdict(audit), "active_leases": leases})
                    return

                if path == "/api/v1/oif/conformance":
                    cdir = parent.conformance_dir
                    if cdir is None or not (cdir / "expected_verdicts.json").is_file():
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "conformance_corpus_unavailable"})
                        return
                    try:
                        payload = run_conformance_corpus(cdir)
                    except (OSError, ValueError, KeyError) as exc:
                        self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"conformance_run_failed:{type(exc).__name__}"})
                        return
                    self._send_json(HTTPStatus.OK, payload)
                    return

                if (path == "/guide" or path.startswith("/guide/")) and parent.site_dir is not None:
                    if path == "/guide":
                        self.send_response(HTTPStatus.MOVED_PERMANENTLY)
                        self.send_header("Location", "/guide/")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    root = (parent.site_dir / "guide").resolve()
                    rel = path[len("/guide/"):] or "index.html"
                    target = (root / rel).resolve()
                    ctype = STATIC_CONTENT_TYPES.get(target.suffix.lower())
                    if root in target.parents and target.is_file() and ctype is not None:
                        data = target.read_bytes()
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", ctype)
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.end_headers()
                        self.wfile.write(data)
                        return
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})
                    return

                if parent.site_dir is not None and (
                    path.startswith("/house-kit/") or path in ("/gpai-house.css", "/gpai-house.js")
                ):
                    # House-style skin shared by the cockpit, benchmark portal and inspector.
                    root = parent.site_dir.resolve()
                    target = (root / path.lstrip("/")).resolve()
                    ctype = STATIC_CONTENT_TYPES.get(target.suffix.lower())
                    if root in target.parents and target.is_file() and ctype is not None:
                        data = target.read_bytes()
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", ctype)
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("X-Content-Type-Options", "nosniff")
                        self.end_headers()
                        self.wfile.write(data)
                        return
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})
                    return

                if path in ("/", "/index.html") and parent.site_dir is not None:
                    index_file = parent.site_dir / "index.html"
                    if index_file.is_file():
                        self._send_text(
                            HTTPStatus.OK,
                            index_file.read_text(encoding="utf-8"),
                            "text/html; charset=utf-8",
                        )
                        return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})

            def do_POST(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                body = self._read_json_body()
                if body is None:
                    return

                if path == "/api/v1/gateway/evaluate":
                    observation = body.get("observation", "fresh")
                    if observation not in ("fresh", "stale"):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "observation must be 'fresh' or 'stale'"})
                        return
                    with parent._lock:
                        payload = evaluate_gateway_preview(parent.runtime, observation=observation)
                    self._send_json(HTTPStatus.OK, payload)
                    return

                if path == "/api/v1/step":
                    target = body.get("target_position", 0.8)
                    if not isinstance(target, (int, float)) or isinstance(target, bool):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "target_position must be numeric"})
                        return
                    with parent._lock:
                        try:
                            outcome = parent.runtime.step(
                                session_id=parent._session_id,
                                target_position=float(target),
                            )
                        except RuntimeError as exc:
                            self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                            return
                    self._send_json(HTTPStatus.OK, asdict(outcome))
                    return

                if path == "/api/v1/estop/trip":
                    reason = str(body.get("reason", "operator_api_estop")).strip() or "operator_api_estop"
                    with parent._lock:
                        now_ms = max(time.monotonic() * 1000.0, parent.runtime.estop._last_seen_ms + 1.0)
                        parent.runtime.estop.trigger_estop(reason=reason, now_ms=now_ms)
                        state = str(parent.runtime.estop.state)
                        allowed = parent.runtime.estop.actuation_allowed
                    self._send_json(
                        HTTPStatus.OK,
                        {"estop_state": state, "actuation_allowed": allowed, "reason": reason},
                    )
                    return

                if path == "/api/v1/estop/reset":
                    operator_id = str(body.get("operator_id", "")).strip()
                    reason = str(body.get("reason", "")).strip()
                    if not operator_id or not reason:
                        self._send_json(
                            HTTPStatus.BAD_REQUEST,
                            {"error": "operator_id and reason are required for dual-channel E-stop reset"},
                        )
                        return
                    with parent._lock:
                        now_ms = max(time.monotonic() * 1000.0, parent.runtime.estop._last_seen_ms + 1.0)
                        dec = parent.runtime.estop.reset(
                            operator_id=operator_id,
                            channel_a_ok=bool(body.get("channel_a_ok", True)),
                            channel_b_ok=bool(body.get("channel_b_ok", True)),
                            reason=reason,
                            now_ms=now_ms,
                        )
                        state = str(parent.runtime.estop.state)
                        allowed = parent.runtime.estop.actuation_allowed
                    status = HTTPStatus.OK if dec.accepted else HTTPStatus.CONFLICT
                    self._send_json(
                        status,
                        {
                            "reset_accepted": dec.accepted,
                            "reason": dec.reason,
                            "estop_state": state,
                            "actuation_allowed": allowed,
                        },
                    )
                    return

                if path == "/api/v1/fleet/acquire":
                    zone_id = str(body.get("zone_id", "")).strip()
                    asset_id = str(body.get("asset_id", "")).strip()
                    ttl_ms = float(body.get("ttl_ms", 5000.0))
                    priority = int(body.get("priority", 0))
                    now_ms = time.monotonic() * 1000.0
                    dec = parent.fleet.acquire(
                        zone_id=zone_id,
                        asset_id=asset_id,
                        ttl_ms=ttl_ms,
                        now_ms=now_ms,
                        priority=priority,
                    )
                    code = HTTPStatus.OK if dec.granted else HTTPStatus.CONFLICT
                    self._send_json(
                        code,
                        {
                            "granted": dec.granted,
                            "reason": dec.reason,
                            "active_holder": dec.active_holder,
                            "lease": asdict(dec.lease) if dec.lease is not None else None,
                        },
                    )
                    return

                if path == "/api/v1/fleet/estop":
                    reason = str(body.get("reason", "operator_fleet_estop")).strip() or "operator_fleet_estop"
                    revoked = parent.fleet.trigger_fleet_estop(reason=reason)
                    self._send_json(
                        HTTPStatus.OK,
                        {"fleet_estop_active": True, "leases_revoked": revoked, "reason": reason},
                    )
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


def create_control_plane_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    ledger_path: Path,
    site_dir: Path | None = None,
) -> ControlPlaneServer:
    """Create a ready-to-serve ControlPlaneServer backed by GovernedAutonomyRuntime."""
    twin = PhysicsTwinBackend(asset_id="cell-conveyor-01", initial_position=-1.0)
    runtime = GovernedAutonomyRuntime(
        config=RuntimeConfig(asset_id="cell-conveyor-01"),
        backend=twin,
        policy=ReferenceLQRPolicy(version="baseline-v1"),
        ledger_path=ledger_path,
    )
    return ControlPlaneServer(host=host, port=port, runtime=runtime, site_dir=site_dir)
