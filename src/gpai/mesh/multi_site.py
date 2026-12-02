"""Zero-Trust Multi-Site Federated OT Mesh & Autonomous Partition Safe-Stop (ADR-027).

Connects multiple factory sites (e.g. `site-tokyo`, `site-munich`, `site-austin`)
with HMAC-SHA256 signed inter-site governance envelopes, monotonic anti-replay
nonces, global policy revocation broadcasts, and autonomous `LOCAL_SAFE_STOP`
whenever a site loses WAN connectivity beyond its heartbeat budget.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path

from gpai.common import canonical_json_bytes


def derive_site_secret(root_secret: bytes, site_id: str) -> bytes:
    """Derive an isolated per-site HMAC key from a root secret and site_id."""
    return hmac.new(root_secret, f"gpai.site.key.v1:{site_id}".encode("utf-8"), hashlib.sha256).digest()


@dataclass(frozen=True)
class InterSiteEnvelope:
    source_site: str
    target_site: str
    command: str  # "HEARTBEAT" | "REVOKE_POLICY" | "GLOBAL_ESTOP"
    policy_id: str
    nonce: int
    timestamp_ms: float
    hmac_hex: str

    @classmethod
    def sign(
        cls,
        *,
        shared_secret: bytes,
        source_site: str,
        target_site: str,
        command: str,
        policy_id: str,
        nonce: int,
        timestamp_ms: float,
    ) -> InterSiteEnvelope:
        body = canonical_json_bytes(
            {
                "source_site": source_site,
                "target_site": target_site,
                "command": command,
                "policy_id": policy_id,
                "nonce": nonce,
                "timestamp_ms": timestamp_ms,
            }
        )
        sig = hmac.new(shared_secret, body, hashlib.sha256).hexdigest()
        return cls(
            source_site=source_site,
            target_site=target_site,
            command=command,
            policy_id=policy_id,
            nonce=nonce,
            timestamp_ms=timestamp_ms,
            hmac_hex=sig,
        )

    def verify(self, shared_secret: bytes) -> bool:
        body = canonical_json_bytes(
            {
                "source_site": self.source_site,
                "target_site": self.target_site,
                "command": self.command,
                "policy_id": self.policy_id,
                "nonce": self.nonce,
                "timestamp_ms": self.timestamp_ms,
            }
        )
        expected = hmac.new(shared_secret, body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.hmac_hex, expected)


@dataclass(frozen=True)
class SiteMeshStatus:
    site_id: str
    state: str  # "ONLINE" | "LOCAL_SAFE_STOP"
    revoked_policies: tuple[str, ...]
    rejected_envelopes: int


class FederatedSiteNode:
    """Autonomous factory site node enforcing per-site HMAC auth, persistent replay defense & WAN partition safe-stop."""

    def __init__(
        self,
        *,
        site_id: str,
        shared_secret: bytes,
        wan_timeout_ms: float = 1000.0,
        state_path: Path | None = None,
    ) -> None:
        self.site_id = site_id
        self._secret = shared_secret
        self.wan_timeout_ms = wan_timeout_ms
        self._state_path = state_path
        self._last_nonce_by_source: dict[str, int] = {}
        self._last_wan_contact_ms: float = 0.0
        self._state: str = "ONLINE"
        self._revoked_policies: set[str] = set()
        self.rejected_envelopes: int = 0
        if self._state_path is not None and self._state_path.is_file():
            saved = json.loads(self._state_path.read_text(encoding="utf-8"))
            self._last_nonce_by_source = {str(k): int(v) for k, v in saved.get("nonces", {}).items()}
            self._revoked_policies = {str(p) for p in saved.get("revoked_policies", [])}

    def _persist_state(self) -> None:
        if self._state_path is None:
            return
        self._state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = (
            json.dumps(
                {
                    "site_id": self.site_id,
                    "nonces": self._last_nonce_by_source,
                    "revoked_policies": sorted(self._revoked_policies),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        tmp_path = self._state_path.with_suffix(self._state_path.suffix + ".tmp")
        tmp_path.write_text(payload, encoding="utf-8")
        tmp_path.replace(self._state_path)

    def receive_envelope(self, env: InterSiteEnvelope, *, now_ms: float) -> bool:
        if env.target_site not in (self.site_id, "*"):
            self.rejected_envelopes += 1
            return False
        if not env.verify(self._secret):
            self.rejected_envelopes += 1
            return False
        prev_nonce = self._last_nonce_by_source.get(env.source_site, 0)
        if env.nonce <= prev_nonce:
            self.rejected_envelopes += 1
            return False

        self._last_nonce_by_source[env.source_site] = env.nonce
        self._last_wan_contact_ms = now_ms

        if env.command == "REVOKE_POLICY" and env.policy_id:
            self._revoked_policies.add(env.policy_id)
        elif env.command == "GLOBAL_ESTOP":
            self._state = "LOCAL_SAFE_STOP"
        self._persist_state()
        return True

    def check_wan_watchdog(self, *, now_ms: float) -> SiteMeshStatus:
        if (now_ms - self._last_wan_contact_ms) > self.wan_timeout_ms:
            self._state = "LOCAL_SAFE_STOP"
        return SiteMeshStatus(
            site_id=self.site_id,
            state=self._state,
            revoked_policies=tuple(sorted(self._revoked_policies)),
            rejected_envelopes=self.rejected_envelopes,
        )


class MultiSiteFederationHub:
    """Coordinates per-site signed policy revocations and partition watchdogs across global factory sites."""

    def __init__(
        self,
        *,
        shared_secret: bytes,
        site_ids: tuple[str, ...],
        wan_timeout_ms: float = 1000.0,
        site_secrets: dict[str, bytes] | None = None,
        state_dir: Path | None = None,
    ) -> None:
        self._root_secret = shared_secret
        self._hub_state_path = (state_dir / "hub.state.json") if state_dir is not None else None
        self._nonce = 0
        if self._hub_state_path is not None and self._hub_state_path.is_file():
            saved_hub = json.loads(self._hub_state_path.read_text(encoding="utf-8"))
            self._nonce = int(saved_hub.get("nonce", 0))
        self._site_secrets: dict[str, bytes] = {
            sid: (site_secrets[sid] if (site_secrets and sid in site_secrets) else derive_site_secret(shared_secret, sid))
            for sid in site_ids
        }
        self.sites: dict[str, FederatedSiteNode] = {
            sid: FederatedSiteNode(
                site_id=sid,
                shared_secret=self._site_secrets[sid],
                wan_timeout_ms=wan_timeout_ms,
                state_path=(state_dir / f"{sid}.state.json") if state_dir is not None else None,
            )
            for sid in site_ids
        }
        self._partitioned_sites: set[str] = set()

    def _persist_hub_state(self) -> None:
        if self._hub_state_path is None:
            return
        self._hub_state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"nonce": self._nonce}, indent=2, sort_keys=True) + "\n"
        tmp_path = self._hub_state_path.with_suffix(self._hub_state_path.suffix + ".tmp")
        tmp_path.write_text(payload, encoding="utf-8")
        tmp_path.replace(self._hub_state_path)

    def site_secret_for(self, site_id: str) -> bytes:
        return self._site_secrets[site_id]

    def partition_site(self, site_id: str) -> None:
        self._partitioned_sites.add(site_id)

    def broadcast_policy_revocation(self, *, policy_id: str, now_ms: float) -> dict[str, bool]:
        self._nonce += 1
        self._persist_hub_state()
        delivered: dict[str, bool] = {}
        for sid, node in self.sites.items():
            if sid in self._partitioned_sites:
                delivered[sid] = False
                continue
            env = InterSiteEnvelope.sign(
                shared_secret=self._site_secrets[sid],
                source_site="global-hub",
                target_site=sid,
                command="REVOKE_POLICY",
                policy_id=policy_id,
                nonce=self._nonce,
                timestamp_ms=now_ms,
            )
            delivered[sid] = node.receive_envelope(env, now_ms=now_ms)
        return delivered

    def poll_all_watchdogs(self, *, now_ms: float) -> dict[str, SiteMeshStatus]:
        return {sid: node.check_wan_watchdog(now_ms=now_ms) for sid, node in self.sites.items()}
