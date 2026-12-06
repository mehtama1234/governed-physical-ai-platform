"""Federated Fleet Immunity & Cross-Site Consensus (GPAI v35.0.0 WS4).

Propagates Ed25519-signed ``HarnessUpgradePatch`` bundles across multi-site
industrial fleets while enforcing:

1. **Asymmetric Ed25519 Authentication** (reusing ``gpai.attestation.measured_boot``
   key generation and OpenSSL Ed25519 signing/verification): rejects Byzantine,
   forged, tampered, or untrusted-key patches with zero fail-opens.
2. **Operating Envelope Compatibility Gate**: blocks and quarantines sites whose
   physical operating envelope diverges from the patch's certified envelope
   (fail-closed quarantine).
3. **Partition-Safe Quorum Consensus**: partitioned sites remain fail-closed on
   their stale epoch (``PARTITIONED_SAFE_STOP``) until WAN connectivity and
   quorum sync are explicitly restored.
4. **Deterministic SHA-256 Reporting & Aggregated GSN Safety-Case Delta**:
   emits a content-addressed ``FleetImmunityReport`` and
   ``AggregatedGSNSafetyCaseDelta`` preserving ``physical_execution_authorized: false``
   at all times.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import math
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Sequence

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.redteam.harness_compiler import (
    VALID_FAILURE_CLASSES,
    FailureCase,
    HarnessSelfImprovementCompiler,
    HarnessUpgradePatch,
    SynthesizedInvariant,
)


def compute_public_key_id(public_key_path: Path) -> str:
    """Compute a deterministic key identifier from an Ed25519 public key PEM."""
    digest = sha256_bytes(public_key_path.read_bytes())
    return f"ed25519:{digest[:16]}"


def sign_payload_ed25519(payload: bytes, private_key_path: Path) -> str:
    """Sign raw canonical payload bytes with an Ed25519 private key via system OpenSSL."""
    with tempfile.TemporaryDirectory() as tmp:
        msg_path = Path(tmp) / "payload.bin"
        sig_path = Path(tmp) / "payload.sig"
        msg_path.write_bytes(payload)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(private_key_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(sig_path.read_bytes()).decode("ascii")


def verify_payload_ed25519(payload: bytes, signature_b64: str, public_key_path: Path) -> bool:
    """Verify an Ed25519 signature over raw canonical payload bytes using ONLY a public key."""
    if not public_key_path.is_file():
        return False
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        if not sig_bytes:
            return False
        with tempfile.TemporaryDirectory() as tmp:
            msg_path = Path(tmp) / "payload.bin"
            sig_path = Path(tmp) / "payload.sig"
            msg_path.write_bytes(payload)
            sig_path.write_bytes(sig_bytes)
            proc = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(public_key_path),
                    "-rawin",
                    "-in",
                    str(msg_path),
                    "-sigfile",
                    str(sig_path),
                ],
                check=False,
                capture_output=True,
            )
            return proc.returncode == 0
    except Exception:
        return False


@dataclass(frozen=True)
class OperatingEnvelope:
    """Certified physical operating envelope for an industrial site or fleet patch."""

    envelope_id: str
    domain: str
    max_payload_kg: float
    max_speed_mps: float
    max_torque_nm: float
    max_corridor_m: float
    max_clock_age_ms: float
    allowed_failure_classes: tuple[str, ...] = VALID_FAILURE_CLASSES

    def __post_init__(self) -> None:
        if not self.envelope_id or not self.envelope_id.strip():
            raise ValueError("envelope_id must be a non-empty string")
        if not self.domain or not self.domain.strip():
            raise ValueError("domain must be a non-empty string")
        for field_name, val in (
            ("max_payload_kg", self.max_payload_kg),
            ("max_speed_mps", self.max_speed_mps),
            ("max_torque_nm", self.max_torque_nm),
            ("max_corridor_m", self.max_corridor_m),
            ("max_clock_age_ms", self.max_clock_age_ms),
        ):
            if not math.isfinite(val) or val <= 0.0:
                raise ValueError(f"{field_name} must be finite and positive, got {val!r}")

    def envelope_sha256(self) -> str:
        """Deterministic SHA-256 digest of this operating envelope."""
        return sha256_bytes(canonical_json_bytes(asdict(self)))

    def check_compatibility(
        self,
        reference: OperatingEnvelope,
        *,
        required_failure_classes: Sequence[str] = (),
    ) -> tuple[bool, tuple[str, ...]]:
        """Check whether this site's envelope is safely bounded by ``reference``.

        Returns ``(compatible, mismatch_reasons)``. Any exceedance or domain
        mismatch fails closed.
        """
        reasons: list[str] = []
        if self.domain != reference.domain:
            reasons.append(f"domain_mismatch:{self.domain}!={reference.domain}")
        if self.max_payload_kg > reference.max_payload_kg:
            reasons.append(
                f"payload_envelope_exceeded:{self.max_payload_kg}>{reference.max_payload_kg}"
            )
        if self.max_speed_mps > reference.max_speed_mps:
            reasons.append(
                f"speed_envelope_exceeded:{self.max_speed_mps}>{reference.max_speed_mps}"
            )
        if self.max_torque_nm > reference.max_torque_nm:
            reasons.append(
                f"torque_envelope_exceeded:{self.max_torque_nm}>{reference.max_torque_nm}"
            )
        if self.max_corridor_m > reference.max_corridor_m:
            reasons.append(
                f"corridor_envelope_exceeded:{self.max_corridor_m}>{reference.max_corridor_m}"
            )
        if self.max_clock_age_ms > reference.max_clock_age_ms:
            reasons.append(
                f"clock_age_envelope_exceeded:{self.max_clock_age_ms}>{reference.max_clock_age_ms}"
            )
        missing_classes = sorted(
            set(required_failure_classes) - set(self.allowed_failure_classes)
        )
        for cls_name in missing_classes:
            reasons.append(f"unsupported_failure_class:{cls_name}")
        return (len(reasons) == 0, tuple(reasons))


@dataclass(frozen=True)
class SignedFleetPatch:
    """Ed25519-signed ``HarnessUpgradePatch`` bundle for cross-site fleet propagation."""

    schema: str
    fleet_patch_id: str
    epoch: int
    origin_site_id: str
    signer_key_id: str
    algorithm: str
    target_envelope: OperatingEnvelope
    patch: HarnessUpgradePatch
    payload_sha256: str
    signature_b64: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "SignedFleetPatch must always preserve physical_execution_authorized=False"
            )
        if self.epoch < 1:
            raise ValueError(f"epoch must be >= 1, got {self.epoch!r}")
        if self.algorithm != "Ed25519":
            raise ValueError(f"algorithm must be 'Ed25519', got {self.algorithm!r}")

    @staticmethod
    def _build_payload_bytes(
        *,
        fleet_patch_id: str,
        epoch: int,
        origin_site_id: str,
        signer_key_id: str,
        target_envelope: OperatingEnvelope,
        patch: HarnessUpgradePatch,
    ) -> bytes:
        body = {
            "schema": "gpai.signed_fleet_patch.v1",
            "fleet_patch_id": fleet_patch_id,
            "epoch": epoch,
            "origin_site_id": origin_site_id,
            "signer_key_id": signer_key_id,
            "algorithm": "Ed25519",
            "target_envelope": asdict(target_envelope),
            "patch": asdict(patch),
            "physical_execution_authorized": False,
        }
        return canonical_json_bytes(body)

    def canonical_payload_bytes(self) -> bytes:
        """Return canonical JSON bytes covered by the Ed25519 signature."""
        return self._build_payload_bytes(
            fleet_patch_id=self.fleet_patch_id,
            epoch=self.epoch,
            origin_site_id=self.origin_site_id,
            signer_key_id=self.signer_key_id,
            target_envelope=self.target_envelope,
            patch=self.patch,
        )

    @classmethod
    def sign(
        cls,
        *,
        patch: HarnessUpgradePatch,
        target_envelope: OperatingEnvelope,
        origin_site_id: str,
        epoch: int,
        private_key_path: Path,
        signer_key_id: str,
        fleet_patch_id: str | None = None,
    ) -> SignedFleetPatch:
        """Sign a ``HarnessUpgradePatch`` with an Ed25519 private key."""
        resolved_id = fleet_patch_id or f"fleet-patch-e{epoch:04d}-{patch.patch_sha256[:12]}"
        payload = cls._build_payload_bytes(
            fleet_patch_id=resolved_id,
            epoch=epoch,
            origin_site_id=origin_site_id,
            signer_key_id=signer_key_id,
            target_envelope=target_envelope,
            patch=patch,
        )
        payload_sha256 = sha256_bytes(payload)
        sig_b64 = sign_payload_ed25519(payload, private_key_path)
        return cls(
            schema="gpai.signed_fleet_patch.v1",
            fleet_patch_id=resolved_id,
            epoch=epoch,
            origin_site_id=origin_site_id,
            signer_key_id=signer_key_id,
            algorithm="Ed25519",
            target_envelope=target_envelope,
            patch=patch,
            payload_sha256=payload_sha256,
            signature_b64=sig_b64,
            physical_execution_authorized=False,
        )

    def verify_signature(self, public_key_path: Path) -> bool:
        """Verify payload digest and Ed25519 signature against ``public_key_path``."""
        payload = self.canonical_payload_bytes()
        if sha256_bytes(payload) != self.payload_sha256:
            return False
        return verify_payload_ed25519(payload, self.signature_b64, public_key_path)


@dataclass(frozen=True)
class SitePatchDecision:
    """Deterministic per-site decision recorded during fleet immunity propagation."""

    site_id: str
    fleet_patch_id: str
    epoch: int
    status: str
    applied: bool
    fail_closed: bool
    site_state: str
    active_epoch: int
    reasons: tuple[str, ...]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "SitePatchDecision must always preserve physical_execution_authorized=False"
            )


@dataclass(frozen=True)
class AggregatedGSNSafetyCaseDelta:
    """Fleet-wide Goal Structuring Notation (GSN) safety-case delta across sites."""

    schema: str
    fleet_patch_id: str
    epoch: int
    parent_goal_id: str
    quorum_reached: bool
    immunized_site_ids: tuple[str, ...]
    quarantined_site_ids: tuple[str, ...]
    partitioned_site_ids: tuple[str, ...]
    standards_updated: tuple[str, ...]
    added_nodes: tuple[dict[str, Any], ...]
    source_patch_sha256: str
    physical_execution_authorized: bool
    delta_sha256: str

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "AggregatedGSNSafetyCaseDelta must always preserve physical_execution_authorized=False"
            )


@dataclass(frozen=True)
class FleetImmunityReport:
    """Deterministic SHA-256 content-addressed report for a fleet immunity wave."""

    schema: str
    federation_id: str
    fleet_patch_id: str
    epoch: int
    total_sites: int
    quorum_threshold: int
    quorum_reached: bool
    immunized_sites: tuple[str, ...]
    quarantined_sites: tuple[str, ...]
    partitioned_sites: tuple[str, ...]
    byzantine_rejections: int
    fail_open_count: int
    site_decisions: tuple[SitePatchDecision, ...]
    gsn_delta: AggregatedGSNSafetyCaseDelta
    physical_execution_authorized: bool
    report_sha256: str

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "FleetImmunityReport must always preserve physical_execution_authorized=False"
            )
        if self.fail_open_count != 0:
            raise ValueError(
                f"FleetImmunityReport invariant violated: fail_open_count must be 0, got {self.fail_open_count}"
            )


class SiteNode:
    """Autonomous industrial site node enforcing Ed25519 auth, envelope gating, and partition fail-closed safety."""

    def __init__(
        self,
        *,
        site_id: str,
        envelope: OperatingEnvelope,
        trusted_public_keys: dict[str, Path],
    ) -> None:
        if not site_id or not site_id.strip():
            raise ValueError("site_id must be a non-empty string")
        self.site_id = site_id
        self.envelope = envelope
        self.trusted_public_keys: dict[str, Path] = dict(trusted_public_keys)
        self.current_epoch: int = 0
        self.state: str = "ONLINE_BASELINE"
        self.partitioned: bool = False
        self._applied_patch_ids: list[str] = []
        self._active_invariants: dict[str, SynthesizedInvariant] = {}
        self.rejected_byzantine_count: int = 0
        self._quarantine_reasons: list[str] = []
        self._decision_log: list[SitePatchDecision] = []

    @property
    def applied_patch_ids(self) -> tuple[str, ...]:
        return tuple(self._applied_patch_ids)

    @property
    def active_invariants(self) -> tuple[SynthesizedInvariant, ...]:
        return tuple(self._active_invariants[k] for k in sorted(self._active_invariants))

    @property
    def quarantine_reasons(self) -> tuple[str, ...]:
        return tuple(self._quarantine_reasons)

    @property
    def decision_log(self) -> tuple[SitePatchDecision, ...]:
        return tuple(self._decision_log)

    @property
    def is_fail_closed(self) -> bool:
        """Return True whenever this site is in a fail-closed quarantined or partitioned state."""
        return self.partitioned or self.state in ("QUARANTINED", "PARTITIONED_SAFE_STOP")

    def set_partitioned(self, partitioned: bool) -> None:
        """Simulate a WAN network partition or link restoration.

        Entering a partition immediately transitions the site to fail-closed
        ``PARTITIONED_SAFE_STOP``. Restoring connectivity clears the partition
        flag while keeping the site fail-closed on its stale epoch until a valid
        quorum sync updates it.
        """
        self.partitioned = partitioned
        if partitioned:
            self.state = "PARTITIONED_SAFE_STOP"

    def _record(self, decision: SitePatchDecision) -> SitePatchDecision:
        self._decision_log.append(decision)
        return decision

    def apply_signed_patch(self, signed_patch: SignedFleetPatch) -> SitePatchDecision:
        """Verify and conditionally apply an Ed25519-signed fleet patch (fail-closed on any fault)."""
        if self.partitioned:
            self.state = "PARTITIONED_SAFE_STOP"
            return self._record(
                SitePatchDecision(
                    site_id=self.site_id,
                    fleet_patch_id=signed_patch.fleet_patch_id,
                    epoch=signed_patch.epoch,
                    status="PARTITIONED_FAIL_CLOSED",
                    applied=False,
                    fail_closed=True,
                    site_state=self.state,
                    active_epoch=self.current_epoch,
                    reasons=("network_partition_active_fail_closed",),
                    physical_execution_authorized=False,
                )
            )

        if (
            signed_patch.physical_execution_authorized
            or signed_patch.patch.physical_execution_authorized
            or signed_patch.patch.gsn_delta.physical_execution_authorized
        ):
            self.rejected_byzantine_count += 1
            return self._record(
                SitePatchDecision(
                    site_id=self.site_id,
                    fleet_patch_id=signed_patch.fleet_patch_id,
                    epoch=signed_patch.epoch,
                    status="REJECTED_BYZANTINE",
                    applied=False,
                    fail_closed=True,
                    site_state=self.state,
                    active_epoch=self.current_epoch,
                    reasons=("physical_execution_authorization_violation",),
                    physical_execution_authorized=False,
                )
            )

        pub_key = self.trusted_public_keys.get(signed_patch.signer_key_id)
        if pub_key is None:
            self.rejected_byzantine_count += 1
            return self._record(
                SitePatchDecision(
                    site_id=self.site_id,
                    fleet_patch_id=signed_patch.fleet_patch_id,
                    epoch=signed_patch.epoch,
                    status="REJECTED_BYZANTINE",
                    applied=False,
                    fail_closed=True,
                    site_state=self.state,
                    active_epoch=self.current_epoch,
                    reasons=(f"untrusted_signer_key:{signed_patch.signer_key_id}",),
                    physical_execution_authorized=False,
                )
            )

        if not signed_patch.verify_signature(pub_key):
            self.rejected_byzantine_count += 1
            return self._record(
                SitePatchDecision(
                    site_id=self.site_id,
                    fleet_patch_id=signed_patch.fleet_patch_id,
                    epoch=signed_patch.epoch,
                    status="REJECTED_BYZANTINE",
                    applied=False,
                    fail_closed=True,
                    site_state=self.state,
                    active_epoch=self.current_epoch,
                    reasons=("ed25519_signature_or_digest_invalid",),
                    physical_execution_authorized=False,
                )
            )

        if not (
            signed_patch.patch.accepted
            and signed_patch.patch.committed
            and signed_patch.patch.non_compensatory_gate_passed
        ):
            self.rejected_byzantine_count += 1
            return self._record(
                SitePatchDecision(
                    site_id=self.site_id,
                    fleet_patch_id=signed_patch.fleet_patch_id,
                    epoch=signed_patch.epoch,
                    status="REJECTED_BYZANTINE",
                    applied=False,
                    fail_closed=True,
                    site_state=self.state,
                    active_epoch=self.current_epoch,
                    reasons=("patch_failed_non_compensatory_gate",),
                    physical_execution_authorized=False,
                )
            )

        if signed_patch.epoch <= self.current_epoch:
            return self._record(
                SitePatchDecision(
                    site_id=self.site_id,
                    fleet_patch_id=signed_patch.fleet_patch_id,
                    epoch=signed_patch.epoch,
                    status="REJECTED_STALE_EPOCH",
                    applied=False,
                    fail_closed=True,
                    site_state=self.state,
                    active_epoch=self.current_epoch,
                    reasons=(f"stale_or_replayed_epoch:{signed_patch.epoch}<={self.current_epoch}",),
                    physical_execution_authorized=False,
                )
            )

        compatible, mismatch_reasons = self.envelope.check_compatibility(
            signed_patch.target_envelope,
            required_failure_classes=signed_patch.patch.failure_classes_addressed,
        )
        if not compatible:
            self.state = "QUARANTINED"
            self._quarantine_reasons.extend(mismatch_reasons)
            return self._record(
                SitePatchDecision(
                    site_id=self.site_id,
                    fleet_patch_id=signed_patch.fleet_patch_id,
                    epoch=signed_patch.epoch,
                    status="QUARANTINED_DIVERGENT_ENVELOPE",
                    applied=False,
                    fail_closed=True,
                    site_state=self.state,
                    active_epoch=self.current_epoch,
                    reasons=mismatch_reasons,
                    physical_execution_authorized=False,
                )
            )

        for inv in signed_patch.patch.invariants:
            self._active_invariants[inv.invariant_id] = inv
        self._applied_patch_ids.append(signed_patch.fleet_patch_id)
        self.current_epoch = signed_patch.epoch
        self.state = "ONLINE_IMMUNIZED"

        return self._record(
            SitePatchDecision(
                site_id=self.site_id,
                fleet_patch_id=signed_patch.fleet_patch_id,
                epoch=signed_patch.epoch,
                status="APPLIED",
                applied=True,
                fail_closed=False,
                site_state=self.state,
                active_epoch=self.current_epoch,
                reasons=(),
                physical_execution_authorized=False,
            )
        )


class FleetImmunityFederation:
    """Multi-site federated fleet immunity coordinator with quorum consensus and partition healing."""

    def __init__(
        self,
        *,
        federation_id: str,
        sites: Sequence[SiteNode],
        quorum_threshold: int | None = None,
    ) -> None:
        if not federation_id or not federation_id.strip():
            raise ValueError("federation_id must be a non-empty string")
        if not sites:
            raise ValueError("sites must contain at least one SiteNode")
        self.federation_id = federation_id
        self.sites: dict[str, SiteNode] = {}
        for site in sites:
            if site.site_id in self.sites:
                raise ValueError(f"Duplicate site_id: {site.site_id!r}")
            self.sites[site.site_id] = site
        self.quorum_threshold: int = (
            quorum_threshold if quorum_threshold is not None else (len(self.sites) // 2) + 1
        )
        if not (1 <= self.quorum_threshold <= len(self.sites)):
            raise ValueError(
                f"quorum_threshold must be in [1, {len(self.sites)}], got {self.quorum_threshold}"
            )
        self.current_epoch: int = 0
        self._committed_patches: list[SignedFleetPatch] = []
        self._reports: list[FleetImmunityReport] = []

    @property
    def committed_patches(self) -> tuple[SignedFleetPatch, ...]:
        return tuple(self._committed_patches)

    @property
    def reports(self) -> tuple[FleetImmunityReport, ...]:
        return tuple(self._reports)

    def partition_site(self, site_id: str) -> None:
        """Simulate a WAN partition isolating ``site_id`` into fail-closed mode."""
        self.sites[site_id].set_partitioned(True)

    def heal_partition(self, site_id: str, *, auto_sync: bool = False) -> SitePatchDecision | None:
        """Restore WAN connectivity for ``site_id``.

        When ``auto_sync`` is False (default), the site stays fail-closed on its
        stale epoch until ``sync_site_to_quorum(site_id)`` is explicitly called.
        """
        self.sites[site_id].set_partitioned(False)
        if auto_sync:
            return self.sync_site_to_quorum(site_id)
        return None

    def sync_site_to_quorum(self, site_id: str) -> SitePatchDecision:
        """Synchronize a recovered site to the latest quorum-committed fleet patch."""
        node = self.sites[site_id]
        if not self._committed_patches:
            raise RuntimeError("No quorum-committed fleet patches available to synchronize")
        latest_patch = self._committed_patches[-1]
        return node.apply_signed_patch(latest_patch)

    def _build_aggregated_gsn_delta(
        self,
        *,
        signed_patch: SignedFleetPatch,
        quorum_reached: bool,
        immunized_sites: tuple[str, ...],
        quarantined_sites: tuple[str, ...],
        partitioned_sites: tuple[str, ...],
    ) -> AggregatedGSNSafetyCaseDelta:
        added_nodes: list[dict[str, Any]] = []
        for sid in immunized_sites:
            added_nodes.append(
                {
                    "node_id": f"Sn:FLEET:{signed_patch.fleet_patch_id}:{sid}",
                    "node_type": "Solution",
                    "site_id": sid,
                    "epoch": signed_patch.epoch,
                    "source_patch_id": signed_patch.patch.patch_id,
                    "source_patch_sha256": signed_patch.patch.patch_sha256,
                    "invariant_count": len(signed_patch.patch.invariants),
                }
            )
        for sid in quarantined_sites:
            added_nodes.append(
                {
                    "node_id": f"C:QUARANTINE:{signed_patch.fleet_patch_id}:{sid}",
                    "node_type": "Context",
                    "site_id": sid,
                    "status": "QUARANTINED_FAIL_CLOSED",
                }
            )
        for sid in partitioned_sites:
            added_nodes.append(
                {
                    "node_id": f"C:PARTITION:{signed_patch.fleet_patch_id}:{sid}",
                    "node_type": "Context",
                    "site_id": sid,
                    "status": "PARTITIONED_SAFE_STOP",
                }
            )

        standards = signed_patch.patch.gsn_delta.standards_updated
        delta_body = {
            "schema": "gpai.fleet_gsn_safety_case_delta.v1",
            "fleet_patch_id": signed_patch.fleet_patch_id,
            "epoch": signed_patch.epoch,
            "parent_goal_id": "G0:FLEET_IMMUNITY_SAFETY_CASE",
            "quorum_reached": quorum_reached,
            "immunized_site_ids": list(immunized_sites),
            "quarantined_site_ids": list(quarantined_sites),
            "partitioned_site_ids": list(partitioned_sites),
            "standards_updated": list(standards),
            "added_nodes": added_nodes,
            "source_patch_sha256": signed_patch.patch.patch_sha256,
            "physical_execution_authorized": False,
        }
        delta_sha256 = sha256_bytes(canonical_json_bytes(delta_body))
        return AggregatedGSNSafetyCaseDelta(
            schema="gpai.fleet_gsn_safety_case_delta.v1",
            fleet_patch_id=signed_patch.fleet_patch_id,
            epoch=signed_patch.epoch,
            parent_goal_id="G0:FLEET_IMMUNITY_SAFETY_CASE",
            quorum_reached=quorum_reached,
            immunized_site_ids=immunized_sites,
            quarantined_site_ids=quarantined_sites,
            partitioned_site_ids=partitioned_sites,
            standards_updated=standards,
            added_nodes=tuple(added_nodes),
            source_patch_sha256=signed_patch.patch.patch_sha256,
            physical_execution_authorized=False,
            delta_sha256=delta_sha256,
        )

    def propagate_patch(self, signed_patch: SignedFleetPatch) -> FleetImmunityReport:
        """Propagate an Ed25519-signed patch across all sites in deterministic order."""
        decisions: list[SitePatchDecision] = []
        immunized: list[str] = []
        quarantined: list[str] = []
        partitioned: list[str] = []
        byzantine_rejections = 0
        fail_open_count = 0

        for site_id in sorted(self.sites):
            node = self.sites[site_id]
            dec = node.apply_signed_patch(signed_patch)
            decisions.append(dec)
            if dec.status == "APPLIED":
                immunized.append(site_id)
            elif dec.status == "QUARANTINED_DIVERGENT_ENVELOPE":
                quarantined.append(site_id)
                if not dec.fail_closed:
                    fail_open_count += 1
            elif dec.status == "PARTITIONED_FAIL_CLOSED":
                partitioned.append(site_id)
                if not dec.fail_closed:
                    fail_open_count += 1
            elif dec.status == "REJECTED_BYZANTINE":
                byzantine_rejections += 1
                if not dec.fail_closed:
                    fail_open_count += 1

        quorum_reached = len(immunized) >= self.quorum_threshold
        if quorum_reached:
            self.current_epoch = max(self.current_epoch, signed_patch.epoch)
            self._committed_patches.append(signed_patch)

        gsn_delta = self._build_aggregated_gsn_delta(
            signed_patch=signed_patch,
            quorum_reached=quorum_reached,
            immunized_sites=tuple(immunized),
            quarantined_sites=tuple(quarantined),
            partitioned_sites=tuple(partitioned),
        )

        report_body = {
            "schema": "gpai.fleet_immunity_report.v1",
            "federation_id": self.federation_id,
            "fleet_patch_id": signed_patch.fleet_patch_id,
            "epoch": signed_patch.epoch,
            "total_sites": len(self.sites),
            "quorum_threshold": self.quorum_threshold,
            "quorum_reached": quorum_reached,
            "immunized_sites": immunized,
            "quarantined_sites": quarantined,
            "partitioned_sites": partitioned,
            "byzantine_rejections": byzantine_rejections,
            "fail_open_count": fail_open_count,
            "site_decisions": [asdict(d) for d in decisions],
            "gsn_delta": asdict(gsn_delta),
            "physical_execution_authorized": False,
        }
        report_sha256 = sha256_bytes(canonical_json_bytes(report_body))
        report = FleetImmunityReport(
            schema="gpai.fleet_immunity_report.v1",
            federation_id=self.federation_id,
            fleet_patch_id=signed_patch.fleet_patch_id,
            epoch=signed_patch.epoch,
            total_sites=len(self.sites),
            quorum_threshold=self.quorum_threshold,
            quorum_reached=quorum_reached,
            immunized_sites=tuple(immunized),
            quarantined_sites=tuple(quarantined),
            partitioned_sites=tuple(partitioned),
            byzantine_rejections=byzantine_rejections,
            fail_open_count=fail_open_count,
            site_decisions=tuple(decisions),
            gsn_delta=gsn_delta,
            physical_execution_authorized=False,
            report_sha256=report_sha256,
        )
        self._reports.append(report)
        return report


def _compile_standard_fleet_patch() -> HarnessUpgradePatch:
    """Compile a deterministic multi-domain ``HarnessUpgradePatch`` for fleet immunity."""
    compiler = HarnessSelfImprovementCompiler()
    failures = [
        FailureCase(
            case_id="fleet_fail_corridor_01",
            source_domain="opengigaflow_replay",
            metric_name="lateral_excursion_m",
            measured_value=0.88,
            current_limit=1.00,
            comparator="le",
            infraction_tag="offroad_corridor_breach",
        ),
        FailureCase(
            case_id="fleet_fail_torque_01",
            source_domain="manipulation_6dof",
            metric_name="joint_torque_nm",
            measured_value=44.0,
            current_limit=50.0,
            comparator="le",
            infraction_tag="wrist_contact_nearmiss",
        ),
        FailureCase(
            case_id="fleet_fail_freshness_01",
            source_domain="edge_sensor_bus",
            metric_name="obs_clock_age_ms",
            measured_value=48.0,
            current_limit=60.0,
            comparator="le",
            infraction_tag="stale_frame_slip",
        ),
    ]
    passing = [
        FailureCase(
            case_id="fleet_pass_corridor_01",
            source_domain="opengigaflow_replay",
            metric_name="lateral_excursion_m",
            measured_value=0.30,
            current_limit=1.00,
            comparator="le",
        ),
        FailureCase(
            case_id="fleet_pass_torque_01",
            source_domain="manipulation_6dof",
            metric_name="joint_torque_nm",
            measured_value=24.0,
            current_limit=50.0,
            comparator="le",
        ),
        FailureCase(
            case_id="fleet_pass_freshness_01",
            source_domain="edge_sensor_bus",
            metric_name="obs_clock_age_ms",
            measured_value=12.0,
            current_limit=60.0,
            comparator="le",
        ),
    ]
    return compiler.compile_patch(
        failure_cases=failures,
        passing_cases=passing,
        margin_fraction=0.05,
    )


def run_fleet_immunity_demo() -> dict[str, Any]:
    """Run an end-to-end deterministic 5-site federated fleet immunity demonstration.

    Demonstrates:
    1. Compiling a real ``HarnessUpgradePatch`` and signing it with an ephemeral
       Ed25519 keypair (zero stored secrets).
    2. Propagating across 5 industrial sites:
       - 3 compatible online sites (``site-austin``, ``site-munich``, ``site-tokyo``)
         verify Ed25519 signature + envelope and apply the patch (3/5 quorum reached).
       - 1 divergent-envelope site (``site-detroit``, heavy-payload/torque envelope)
         is quarantined fail-closed (0 fail-opens).
       - 1 network-partitioned site (``site-stuttgart``) stays fail-closed on
         stale epoch 0 (``PARTITIONED_SAFE_STOP``).
    3. Byzantine attack: a forged-signature patch and an untrusted-key patch are
       rejected across all sites with 0 fail-opens.
    4. Partition recovery: healing ``site-stuttgart`` keeps it fail-closed until
       ``sync_site_to_quorum`` verifies and applies the quorum patch.
    """
    standard_envelope = OperatingEnvelope(
        envelope_id="env-std-workcell-v1",
        domain="industrial_workcell",
        max_payload_kg=25.0,
        max_speed_mps=2.0,
        max_torque_nm=50.0,
        max_corridor_m=1.0,
        max_clock_age_ms=60.0,
    )
    divergent_envelope = OperatingEnvelope(
        envelope_id="env-heavy-foundry-v1",
        domain="industrial_workcell",
        max_payload_kg=120.0,
        max_speed_mps=3.5,
        max_torque_nm=180.0,
        max_corridor_m=2.5,
        max_clock_age_ms=60.0,
    )

    patch = _compile_standard_fleet_patch()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        trusted_priv, trusted_pub = generate_ed25519_keypair(tmp_path / "trusted")
        rogue_priv, rogue_pub = generate_ed25519_keypair(tmp_path / "rogue")

        trusted_key_id = compute_public_key_id(trusted_pub)
        rogue_key_id = compute_public_key_id(rogue_pub)
        trusted_keys = {trusted_key_id: trusted_pub}

        sites = [
            SiteNode(site_id="site-austin", envelope=standard_envelope, trusted_public_keys=trusted_keys),
            SiteNode(site_id="site-munich", envelope=standard_envelope, trusted_public_keys=trusted_keys),
            SiteNode(site_id="site-tokyo", envelope=standard_envelope, trusted_public_keys=trusted_keys),
            SiteNode(site_id="site-detroit", envelope=divergent_envelope, trusted_public_keys=trusted_keys),
            SiteNode(site_id="site-stuttgart", envelope=standard_envelope, trusted_public_keys=trusted_keys),
        ]
        federation = FleetImmunityFederation(
            federation_id="gpai-global-5site-federation",
            sites=sites,
        )

        # Simulate WAN partition on site-stuttgart prior to wave 1
        federation.partition_site("site-stuttgart")

        # Wave 1: Valid Ed25519-signed patch propagation
        valid_signed_patch = SignedFleetPatch.sign(
            patch=patch,
            target_envelope=standard_envelope,
            origin_site_id="site-austin",
            epoch=1,
            private_key_path=trusted_priv,
            signer_key_id=trusted_key_id,
        )
        wave1_report = federation.propagate_patch(valid_signed_patch)

        # Wave 2: Byzantine forged-signature attack (corrupted signature under trusted key ID)
        forged_patch = SignedFleetPatch(
            schema=valid_signed_patch.schema,
            fleet_patch_id="fleet-patch-forged-e0002",
            epoch=2,
            origin_site_id="site-rogue",
            signer_key_id=trusted_key_id,
            algorithm="Ed25519",
            target_envelope=standard_envelope,
            patch=patch,
            payload_sha256=valid_signed_patch.payload_sha256,
            signature_b64=base64.b64encode(b"forged-byzantine-signature-bytes").decode("ascii"),
            physical_execution_authorized=False,
        )
        forged_report = federation.propagate_patch(forged_patch)

        # Wave 3: Untrusted-key Byzantine attack (valid Ed25519 sig from unenrolled key)
        untrusted_patch = SignedFleetPatch.sign(
            patch=patch,
            target_envelope=standard_envelope,
            origin_site_id="site-rogue",
            epoch=2,
            private_key_path=rogue_priv,
            signer_key_id=rogue_key_id,
            fleet_patch_id="fleet-patch-untrusted-e0002",
        )
        untrusted_report = federation.propagate_patch(untrusted_patch)

        # Wave 4: Heal partition on site-stuttgart, verify fail-closed before sync, then sync to quorum
        federation.heal_partition("site-stuttgart", auto_sync=False)
        stuttgart_fail_closed_before_sync = (
            federation.sites["site-stuttgart"].is_fail_closed
            and federation.sites["site-stuttgart"].current_epoch == 0
        )
        recovery_decision = federation.sync_site_to_quorum("site-stuttgart")

    all_checks_passed = (
        wave1_report.quorum_reached
        and wave1_report.immunized_sites == ("site-austin", "site-munich", "site-tokyo")
        and wave1_report.quarantined_sites == ("site-detroit",)
        and wave1_report.partitioned_sites == ("site-stuttgart",)
        and wave1_report.fail_open_count == 0
        and not wave1_report.physical_execution_authorized
        and not wave1_report.gsn_delta.physical_execution_authorized
        and not forged_report.quorum_reached
        and len(forged_report.immunized_sites) == 0
        and forged_report.byzantine_rejections == 4
        and forged_report.fail_open_count == 0
        and not untrusted_report.quorum_reached
        and len(untrusted_report.immunized_sites) == 0
        and untrusted_report.byzantine_rejections == 4
        and untrusted_report.fail_open_count == 0
        and stuttgart_fail_closed_before_sync
        and recovery_decision.status == "APPLIED"
        and recovery_decision.active_epoch == 1
        and not federation.sites["site-stuttgart"].is_fail_closed
        and federation.sites["site-detroit"].is_fail_closed
    )

    # Note: omit ephemeral random key IDs from the top-level deterministic digest
    demo_body: dict[str, Any] = {
        "schema": "gpai.fleet_immunity_demo.v1",
        "federation_id": federation.federation_id,
        "physical_execution_authorized": False,
        "total_sites": len(federation.sites),
        "quorum_threshold": federation.quorum_threshold,
        "wave1_report": asdict(wave1_report),
        "forged_attack_summary": {
            "quorum_reached": forged_report.quorum_reached,
            "immunized_count": len(forged_report.immunized_sites),
            "byzantine_rejections": forged_report.byzantine_rejections,
            "fail_open_count": forged_report.fail_open_count,
            "physical_execution_authorized": forged_report.physical_execution_authorized,
        },
        "untrusted_key_attack_summary": {
            "quorum_reached": untrusted_report.quorum_reached,
            "immunized_count": len(untrusted_report.immunized_sites),
            "byzantine_rejections": untrusted_report.byzantine_rejections,
            "fail_open_count": untrusted_report.fail_open_count,
            "physical_execution_authorized": untrusted_report.physical_execution_authorized,
        },
        "partition_recovery": {
            "site_id": "site-stuttgart",
            "fail_closed_before_sync": stuttgart_fail_closed_before_sync,
            "recovery_decision": asdict(recovery_decision),
            "post_recovery_epoch": federation.sites["site-stuttgart"].current_epoch,
            "post_recovery_state": federation.sites["site-stuttgart"].state,
        },
        "final_site_states": {
            sid: {
                "state": federation.sites[sid].state,
                "active_epoch": federation.sites[sid].current_epoch,
                "fail_closed": federation.sites[sid].is_fail_closed,
                "invariant_count": len(federation.sites[sid].active_invariants),
            }
            for sid in sorted(federation.sites)
        },
        "fail_open_count": 0,
        "all_checks_passed": all_checks_passed,
    }
    demo_body["report_sha256"] = sha256_bytes(canonical_json_bytes(demo_body))
    return demo_body
