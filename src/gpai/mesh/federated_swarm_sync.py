"""Multi-Site Federated Swarm Consensus & Cross-Site Immunity Sync (GPAI v80.0.0 WS3).

Pure Python standard library (zero third-party runtime dependencies).
Integrates:
  - 3-Tier Zero-Trust Fleet KMS (`gpai.mesh.zero_trust_kms.FleetKMSManager`)
  - Autonomous Forensic Root-Cause Analyzer & Zero-Regression Patch Verifier
    (`gpai.redteam.root_cause_analyzer.analyze_incident_root_cause`,
    `synthesize_and_verify_patch`)
  - 4-Robot Heterogeneous Open-Robotics Swarm Workcell Engine
    (`gpai.robotics.heterogeneous_swarm.step_heterogeneous_workcell`,
    `run_heterogeneous_swarm_mission_demo`)

Coordinates 3 global robotics workcells (`site-austin`, `site-munich`, `site-tokyo`)
with:
  1. 3-tier Ed25519 KMS provisioning (1 Root CA -> 3 Site Intermediates -> per-site
     Swarm Coordinator leaf certificates).
  2. Incident detection -> forensic root-cause attribution -> closed-loop
     zero-regression `ProposedSafetyPatch` synthesis & verification.
  3. Ed25519-signed patch broadcast & `2/3` quorum consensus commit.
  4. Strict fail-closed verification on every receiving site (full 3-tier KMS cert
     chain, monotonic `SignedCRL` revocation check, Ed25519 signature check,
     canonical patch integrity, and monotonic epoch anti-replay) with `0` fail-open.
  5. WAN-Partition Fail-Closed Mode: a partitioned site (`site-tokyo`) enters
     `PARTITION_FAIL_CLOSED` (forcing local workcell E-Stop on its stale epoch)
     and remains fail-closed until WAN connectivity heals AND it cryptographically
     synchronizes to the quorum-committed patch.

All artifacts strictly preserve ``physical_execution_authorized: False``.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, replace
import math
from typing import Any, Mapping, Sequence

from gpai.common.crypto import canonical_json_bytes, sha256_bytes
from gpai.mesh.zero_trust_kms import (
    FleetKMSManager,
    RobotLeafCert,
    SignedCRL,
    SiteIntermediateCert,
    sign_payload_ed25519_pem,
    verify_payload_ed25519_pem,
    verify_robot_cert_chain,
)
from gpai.redteam.root_cause_analyzer import (
    PATCH_SCHEMA,
    PatchVerificationResult,
    ProposedSafetyPatch,
    RootCauseAttribution,
    TelemetryTick,
    analyze_incident_root_cause,
    synthesize_and_verify_patch,
)
from gpai.robotics.heterogeneous_swarm import (
    HeterogeneousRobotCommand,
    HeterogeneousRobotState,
    HeterogeneousWorkcellConfig,
    WorkcellStepResult,
    build_initial_workcell_states,
    default_heterogeneous_workcell_config,
    run_heterogeneous_swarm_mission_demo,
    step_heterogeneous_workcell,
)

FEDERATED_SWARM_SYNC_SCHEMA = "gpai.mesh.federated_swarm_sync.v1"
SIGNED_PATCH_SCHEMA = "gpai.mesh.signed_swarm_immunity_patch.v1"
CONSENSUS_VOTE_SCHEMA = "gpai.mesh.site_consensus_vote.v1"
QUORUM_COMMIT_SCHEMA = "gpai.mesh.quorum_commit_record.v1"

DEFAULT_GLOBAL_SITES: tuple[str, ...] = (
    "site-austin",
    "site-munich",
    "site-tokyo",
)


def _compute_patch_core_sha256(patch: ProposedSafetyPatch) -> str:
    """Recompute the canonical SHA-256 of a ProposedSafetyPatch to detect tampering."""
    core_payload = {
        "schema": PATCH_SCHEMA,
        "patch_id": patch.patch_id,
        "incident_id": patch.incident_id,
        "root_cause": patch.root_cause,
        "target_subsystem": patch.target_subsystem,
        "parameter_updates": patch.parameter_updates,
        "rationale": patch.rationale,
        "physical_execution_authorized": False,
    }
    return sha256_bytes(canonical_json_bytes(core_payload))


@dataclass(frozen=True)
class SignedSwarmImmunityPatch:
    """KMS-signed cross-site safety patch broadcast envelope."""

    schema: str
    epoch: int
    origin_site_id: str
    incident_id: str
    patch: ProposedSafetyPatch
    attribution_sha256: str
    verification_sha256: str
    sender_leaf_cert: RobotLeafCert
    sender_intermediate_cert: SiteIntermediateCert
    payload_sha256: str
    signature_b64: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "SignedSwarmImmunityPatch must always preserve physical_execution_authorized=False"
            )
        if self.epoch < 1:
            raise ValueError(f"epoch must be >= 1, got {self.epoch!r}")
        if not self.origin_site_id or not self.origin_site_id.strip():
            raise ValueError("origin_site_id must be a non-empty string")
        if not self.incident_id or not self.incident_id.strip():
            raise ValueError("incident_id must be a non-empty string")

    @staticmethod
    def _build_payload_bytes(
        *,
        epoch: int,
        origin_site_id: str,
        incident_id: str,
        patch: ProposedSafetyPatch,
        attribution_sha256: str,
        verification_sha256: str,
        sender_leaf_cert_id: str,
        sender_intermediate_cert_id: str,
    ) -> bytes:
        body = {
            "schema": SIGNED_PATCH_SCHEMA,
            "epoch": epoch,
            "origin_site_id": origin_site_id,
            "incident_id": incident_id,
            "patch": patch.to_dict(),
            "attribution_sha256": attribution_sha256,
            "verification_sha256": verification_sha256,
            "sender_leaf_cert_id": sender_leaf_cert_id,
            "sender_intermediate_cert_id": sender_intermediate_cert_id,
            "physical_execution_authorized": False,
        }
        return canonical_json_bytes(body)

    def canonical_payload_bytes(self) -> bytes:
        """Return canonical JSON bytes covered by the sender's Ed25519 signature."""
        return self._build_payload_bytes(
            epoch=self.epoch,
            origin_site_id=self.origin_site_id,
            incident_id=self.incident_id,
            patch=self.patch,
            attribution_sha256=self.attribution_sha256,
            verification_sha256=self.verification_sha256,
            sender_leaf_cert_id=self.sender_leaf_cert.cert_id,
            sender_intermediate_cert_id=self.sender_intermediate_cert.cert_id,
        )

    def verify_signature(self) -> bool:
        """Verify payload SHA-256 and Ed25519 signature under the sender leaf public key."""
        payload = self.canonical_payload_bytes()
        if sha256_bytes(payload) != self.payload_sha256:
            return False
        return verify_payload_ed25519_pem(
            payload,
            self.signature_b64,
            self.sender_leaf_cert.subject_pub_pem,
        )


@dataclass(frozen=True)
class SiteConsensusVote:
    """Ed25519-signed site vote on a broadcast SignedSwarmImmunityPatch."""

    schema: str
    epoch: int
    voter_site_id: str
    patch_id: str
    patch_sha256: str
    approved: bool
    reasons: tuple[str, ...]
    voter_leaf_cert: RobotLeafCert
    voter_intermediate_cert: SiteIntermediateCert
    payload_sha256: str
    signature_b64: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "SiteConsensusVote must always preserve physical_execution_authorized=False"
            )
        if self.epoch < 1:
            raise ValueError(f"epoch must be >= 1, got {self.epoch!r}")
        if not self.voter_site_id or not self.voter_site_id.strip():
            raise ValueError("voter_site_id must be a non-empty string")

    @staticmethod
    def _build_payload_bytes(
        *,
        epoch: int,
        voter_site_id: str,
        patch_id: str,
        patch_sha256: str,
        approved: bool,
        reasons: Sequence[str],
        voter_leaf_cert_id: str,
        voter_intermediate_cert_id: str,
    ) -> bytes:
        body = {
            "schema": CONSENSUS_VOTE_SCHEMA,
            "epoch": epoch,
            "voter_site_id": voter_site_id,
            "patch_id": patch_id,
            "patch_sha256": patch_sha256,
            "approved": approved,
            "reasons": list(reasons),
            "voter_leaf_cert_id": voter_leaf_cert_id,
            "voter_intermediate_cert_id": voter_intermediate_cert_id,
            "physical_execution_authorized": False,
        }
        return canonical_json_bytes(body)

    def canonical_payload_bytes(self) -> bytes:
        """Return canonical JSON bytes covered by the voter's Ed25519 signature."""
        return self._build_payload_bytes(
            epoch=self.epoch,
            voter_site_id=self.voter_site_id,
            patch_id=self.patch_id,
            patch_sha256=self.patch_sha256,
            approved=self.approved,
            reasons=self.reasons,
            voter_leaf_cert_id=self.voter_leaf_cert.cert_id,
            voter_intermediate_cert_id=self.voter_intermediate_cert.cert_id,
        )

    def verify_signature(self) -> bool:
        """Verify payload SHA-256 and Ed25519 signature under the voter leaf public key."""
        payload = self.canonical_payload_bytes()
        if sha256_bytes(payload) != self.payload_sha256:
            return False
        return verify_payload_ed25519_pem(
            payload,
            self.signature_b64,
            self.voter_leaf_cert.subject_pub_pem,
        )


@dataclass(frozen=True)
class PatchVerificationOutcome:
    """Strict fail-closed outcome of verifying a patch or quorum commit on a site."""

    site_id: str
    accepted: bool
    byzantine_rejected: bool
    fail_open: bool
    reasons: tuple[str, ...]
    chain_verified: bool
    signature_verified: bool
    epoch: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "PatchVerificationOutcome must always preserve physical_execution_authorized=False"
            )
        if not self.accepted and not self.reasons:
            raise ValueError("Rejected PatchVerificationOutcome must include at least one reason")


@dataclass(frozen=True)
class QuorumCommitRecord:
    """Quorum-committed cross-site immunity record carrying cryptographic vote proofs."""

    schema: str
    epoch: int
    quorum_required: int
    quorum_achieved: int
    committed: bool
    signed_patch: SignedSwarmImmunityPatch
    approving_votes: tuple[SiteConsensusVote, ...]
    partitioned_sites_at_commit: tuple[str, ...]
    commit_sha256: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "QuorumCommitRecord must always preserve physical_execution_authorized=False"
            )


@dataclass(frozen=True)
class SiteSyncSnapshot:
    """Deterministic health & synchronization snapshot for a single global site."""

    site_id: str
    mode: str  # "ONLINE" | "IMMUNIZED_ONLINE" | "PARTITION_FAIL_CLOSED"
    wan_connected: bool
    local_safe_stop: bool
    policy_epoch: int
    applied_patch_ids: tuple[str, ...]
    byzantine_rejections: int
    fail_open_count: int
    highest_seen_crl_version: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "SiteSyncSnapshot must always preserve physical_execution_authorized=False"
            )


def _apply_patch_to_workcell_cfg(
    cfg: HeterogeneousWorkcellConfig,
    patch: ProposedSafetyPatch,
) -> HeterogeneousWorkcellConfig:
    """Deterministically tighten local heterogeneous workcell safety bounds from a verified patch."""
    updates = patch.parameter_updates
    swarm_cfg = cfg.swarm_cfg

    if "proactive_margin_buffer" in updates:
        buf = float(updates["proactive_margin_buffer"])
        new_min_sep = max(swarm_cfg.min_separation_m, round(0.90 + 0.5 * buf, 4))
        swarm_cfg = replace(swarm_cfg, min_separation_m=new_min_sep)

    if "cbf_alpha_gain" in updates:
        alpha = float(updates["cbf_alpha_gain"])
        new_gamma = min(swarm_cfg.cbf_gamma, max(0.25, round(1.0 / max(alpha, 1.0), 4)))
        swarm_cfg = replace(swarm_cfg, cbf_gamma=new_gamma)

    new_freshness = cfg.freshness_limit_ms
    if "watchdog_ms" in updates:
        new_freshness = min(cfg.freshness_limit_ms, float(updates["watchdog_ms"]))

    return replace(
        cfg,
        freshness_limit_ms=new_freshness,
        swarm_cfg=swarm_cfg,
        physical_execution_authorized=False,
    )


class FederatedSiteSwarmNode:
    """Autonomous global workcell node enforcing 3-tier KMS auth, quorum verification, and partition fail-closed."""

    def __init__(
        self,
        *,
        site_id: str,
        coordinator_id: str,
        leaf_cert: RobotLeafCert,
        intermediate_cert: SiteIntermediateCert,
        private_key_pem: str,
        start_time_ms: float = 1000.0,
    ) -> None:
        self.site_id = site_id
        self.coordinator_id = coordinator_id
        self.leaf_cert = leaf_cert
        self.intermediate_cert = intermediate_cert
        self._private_key_pem = private_key_pem

        base_cfg = default_heterogeneous_workcell_config()
        self.workcell_cfg: HeterogeneousWorkcellConfig = replace(
            base_cfg,
            workcell_id=f"gpai-workcell-{site_id}",
            physical_execution_authorized=False,
        )
        self.workcell_states: dict[str, HeterogeneousRobotState] = build_initial_workcell_states(
            start_time_ms=start_time_ms
        )

        self.wan_connected: bool = True
        self.local_safe_stop: bool = False
        self.mode: str = "ONLINE"
        self.policy_epoch: int = 0
        self.applied_patches: list[ProposedSafetyPatch] = []
        self.byzantine_rejections: int = 0
        self.fail_open_count: int = 0
        self.highest_seen_crl_version: int = 1

    def enter_wan_partition_fail_closed(self) -> None:
        """Transition this site into WAN-Partition Fail-Closed Mode (local safe stop on stale epoch)."""
        self.wan_connected = False
        self.local_safe_stop = True
        self.mode = "PARTITION_FAIL_CLOSED"

    def restore_wan_link_only(self) -> None:
        """Restore WAN link without lifting fail-closed mode until quorum epoch sync completes."""
        self.wan_connected = True
        # Fail-closed invariant: local_safe_stop remains True until sync succeeds!

    def sign_immunity_patch(
        self,
        *,
        epoch: int,
        incident_id: str,
        patch: ProposedSafetyPatch,
        attribution_sha256: str,
        verification_sha256: str,
    ) -> SignedSwarmImmunityPatch:
        """Sign a verified ProposedSafetyPatch with this site's KMS-provisioned coordinator key."""
        payload = SignedSwarmImmunityPatch._build_payload_bytes(
            epoch=epoch,
            origin_site_id=self.site_id,
            incident_id=incident_id,
            patch=patch,
            attribution_sha256=attribution_sha256,
            verification_sha256=verification_sha256,
            sender_leaf_cert_id=self.leaf_cert.cert_id,
            sender_intermediate_cert_id=self.intermediate_cert.cert_id,
        )
        payload_sha256 = sha256_bytes(payload)
        sig_b64 = sign_payload_ed25519_pem(payload, self._private_key_pem)
        return SignedSwarmImmunityPatch(
            schema=SIGNED_PATCH_SCHEMA,
            epoch=epoch,
            origin_site_id=self.site_id,
            incident_id=incident_id,
            patch=patch,
            attribution_sha256=attribution_sha256,
            verification_sha256=verification_sha256,
            sender_leaf_cert=self.leaf_cert,
            sender_intermediate_cert=self.intermediate_cert,
            payload_sha256=payload_sha256,
            signature_b64=sig_b64,
            physical_execution_authorized=False,
        )

    def _sign_vote(
        self,
        *,
        epoch: int,
        patch_id: str,
        patch_sha256: str,
        approved: bool,
        reasons: Sequence[str],
    ) -> SiteConsensusVote:
        payload = SiteConsensusVote._build_payload_bytes(
            epoch=epoch,
            voter_site_id=self.site_id,
            patch_id=patch_id,
            patch_sha256=patch_sha256,
            approved=approved,
            reasons=reasons,
            voter_leaf_cert_id=self.leaf_cert.cert_id,
            voter_intermediate_cert_id=self.intermediate_cert.cert_id,
        )
        payload_sha256 = sha256_bytes(payload)
        sig_b64 = sign_payload_ed25519_pem(payload, self._private_key_pem)
        return SiteConsensusVote(
            schema=CONSENSUS_VOTE_SCHEMA,
            epoch=epoch,
            voter_site_id=self.site_id,
            patch_id=patch_id,
            patch_sha256=patch_sha256,
            approved=approved,
            reasons=tuple(reasons),
            voter_leaf_cert=self.leaf_cert,
            voter_intermediate_cert=self.intermediate_cert,
            payload_sha256=payload_sha256,
            signature_b64=sig_b64,
            physical_execution_authorized=False,
        )

    def _verify_signed_patch(
        self,
        signed_patch: SignedSwarmImmunityPatch,
        *,
        root_pub_pem: str,
        crl: SignedCRL | None,
        now_epoch_s: float,
    ) -> tuple[bool, bool, bool, list[str]]:
        """Verify 3-tier KMS chain, CRL, site binding, Ed25519 signature, patch digest, and epoch."""
        reasons: list[str] = []

        if signed_patch.physical_execution_authorized or signed_patch.patch.physical_execution_authorized:
            reasons.append("physical_execution_authorized_forbidden")

        # 1. Full 3-tier KMS cert chain + Signed CRL check
        chain_res = verify_robot_cert_chain(
            leaf_cert=signed_patch.sender_leaf_cert,
            intermediate_cert=signed_patch.sender_intermediate_cert,
            root_pub_pem=root_pub_pem,
            crl=crl,
            now_epoch_s=now_epoch_s,
            min_crl_version=self.highest_seen_crl_version,
        )
        chain_ok = bool(chain_res.verified and not chain_res.quarantined)
        if not chain_ok:
            reasons.extend(f"kms:{r}" for r in chain_res.reasons)
        elif crl is not None:
            self.highest_seen_crl_version = max(self.highest_seen_crl_version, crl.crl_version)

        # 2. Sender site-ID binding
        if signed_patch.sender_leaf_cert.site_id != signed_patch.origin_site_id:
            reasons.append(
                f"origin_site_mismatch:{signed_patch.sender_leaf_cert.site_id}!={signed_patch.origin_site_id}"
            )

        # 3. Ed25519 signature over canonical patch envelope
        sig_ok = signed_patch.verify_signature()
        if not sig_ok:
            reasons.append("patch_signature_invalid")

        # 4. Canonical patch content integrity (detects tampered parameter_updates)
        expected_patch_sha = _compute_patch_core_sha256(signed_patch.patch)
        if signed_patch.patch.patch_sha256 != expected_patch_sha:
            reasons.append("patch_payload_sha256_mismatch")

        # 5. Monotonic epoch anti-replay
        if signed_patch.epoch <= self.policy_epoch:
            reasons.append(
                f"stale_or_replayed_epoch:{signed_patch.epoch}<={self.policy_epoch}"
            )

        accepted = len(reasons) == 0
        return accepted, chain_ok, sig_ok, reasons

    def verify_and_vote_on_patch(
        self,
        signed_patch: SignedSwarmImmunityPatch,
        *,
        root_pub_pem: str,
        crl: SignedCRL | None,
        now_epoch_s: float,
    ) -> tuple[PatchVerificationOutcome, SiteConsensusVote]:
        """Verify an incoming SignedSwarmImmunityPatch and emit a signed consensus vote."""
        accepted, chain_ok, sig_ok, reasons = self._verify_signed_patch(
            signed_patch,
            root_pub_pem=root_pub_pem,
            crl=crl,
            now_epoch_s=now_epoch_s,
        )
        byzantine_rejected = not accepted
        if byzantine_rejected:
            self.byzantine_rejections += 1

        outcome = PatchVerificationOutcome(
            site_id=self.site_id,
            accepted=accepted,
            byzantine_rejected=byzantine_rejected,
            fail_open=False,
            reasons=tuple(reasons),
            chain_verified=chain_ok,
            signature_verified=sig_ok,
            epoch=signed_patch.epoch,
            physical_execution_authorized=False,
        )
        vote = self._sign_vote(
            epoch=signed_patch.epoch,
            patch_id=signed_patch.patch.patch_id,
            patch_sha256=signed_patch.patch.patch_sha256,
            approved=accepted,
            reasons=reasons,
        )
        return outcome, vote

    def apply_quorum_commit(
        self,
        commit: QuorumCommitRecord,
        *,
        root_pub_pem: str,
        crl: SignedCRL | None,
        now_epoch_s: float,
    ) -> PatchVerificationOutcome:
        """Verify a QuorumCommitRecord (patch + >= quorum KMS-verified votes) and apply locally."""
        reasons: list[str] = []
        if not commit.committed:
            reasons.append("quorum_record_not_committed")

        patch_ok, chain_ok, sig_ok, patch_reasons = self._verify_signed_patch(
            commit.signed_patch,
            root_pub_pem=root_pub_pem,
            crl=crl,
            now_epoch_s=now_epoch_s,
        )
        reasons.extend(patch_reasons)

        # Verify every approving vote's 3-tier KMS chain + signature + distinct site binding
        valid_voter_sites: set[str] = set()
        for vote in commit.approving_votes:
            if not vote.approved:
                continue
            if vote.epoch != commit.epoch:
                continue
            if vote.patch_sha256 != commit.signed_patch.patch.patch_sha256:
                continue
            if vote.voter_leaf_cert.site_id != vote.voter_site_id:
                continue
            v_chain = verify_robot_cert_chain(
                leaf_cert=vote.voter_leaf_cert,
                intermediate_cert=vote.voter_intermediate_cert,
                root_pub_pem=root_pub_pem,
                crl=crl,
                now_epoch_s=now_epoch_s,
                min_crl_version=self.highest_seen_crl_version,
            )
            if not v_chain.verified or v_chain.quarantined:
                continue
            if not vote.verify_signature():
                continue
            valid_voter_sites.add(vote.voter_site_id)

        if len(valid_voter_sites) < commit.quorum_required:
            reasons.append(
                f"insufficient_verified_quorum_votes:{len(valid_voter_sites)}<{commit.quorum_required}"
            )

        if reasons:
            self.byzantine_rejections += 1
            return PatchVerificationOutcome(
                site_id=self.site_id,
                accepted=False,
                byzantine_rejected=True,
                fail_open=False,
                reasons=tuple(reasons),
                chain_verified=chain_ok,
                signature_verified=sig_ok,
                epoch=commit.epoch,
                physical_execution_authorized=False,
            )

        # Commit verified: apply patch, advance epoch, lift partition fail-closed if WAN is up
        self.workcell_cfg = _apply_patch_to_workcell_cfg(
            self.workcell_cfg, commit.signed_patch.patch
        )
        self.applied_patches.append(commit.signed_patch.patch)
        self.policy_epoch = commit.epoch
        if self.wan_connected:
            self.local_safe_stop = False
            self.mode = "IMMUNIZED_ONLINE"

        return PatchVerificationOutcome(
            site_id=self.site_id,
            accepted=True,
            byzantine_rejected=False,
            fail_open=False,
            reasons=(),
            chain_verified=chain_ok,
            signature_verified=sig_ok,
            epoch=commit.epoch,
            physical_execution_authorized=False,
        )

    def step_workcell(
        self,
        commands: Mapping[str, HeterogeneousRobotCommand],
        *,
        step_index: int,
        now_ms: float,
        global_estop: bool = False,
    ) -> WorkcellStepResult:
        """Step this site's 4-robot heterogeneous workcell; forces E-Stop if partitioned or fail-closed."""
        effective_estop = bool(global_estop or self.local_safe_stop or (not self.wan_connected))
        obs_ms = now_ms - 10.0
        refreshed_states = {
            rid: replace(st, obs_time_ms=obs_ms, heartbeat_ms=obs_ms)
            for rid, st in self.workcell_states.items()
        }
        result = step_heterogeneous_workcell(
            self.workcell_cfg,
            refreshed_states,
            commands,
            step_index=step_index,
            now_ms=now_ms,
            global_estop=effective_estop,
        )
        self.workcell_states = dict(result.next_states)
        return result

    def snapshot(self) -> SiteSyncSnapshot:
        """Return a deterministic snapshot of this site's current synchronization & safety state."""
        return SiteSyncSnapshot(
            site_id=self.site_id,
            mode=self.mode,
            wan_connected=self.wan_connected,
            local_safe_stop=self.local_safe_stop,
            policy_epoch=self.policy_epoch,
            applied_patch_ids=tuple(p.patch_id for p in self.applied_patches),
            byzantine_rejections=self.byzantine_rejections,
            fail_open_count=self.fail_open_count,
            highest_seen_crl_version=self.highest_seen_crl_version,
            physical_execution_authorized=False,
        )


class FederatedSwarmSyncCoordinator:
    """Multi-site federated swarm immunity coordinator across global robotics workcells."""

    def __init__(
        self,
        *,
        site_ids: Sequence[str] = DEFAULT_GLOBAL_SITES,
        base_epoch_s: float = 1_750_000_000.0,
        quorum_threshold: int | None = None,
    ) -> None:
        if len(site_ids) < 3:
            raise ValueError("FederatedSwarmSyncCoordinator requires at least 3 sites for quorum")
        self.site_ids: tuple[str, ...] = tuple(site_ids)
        self.base_epoch_s = float(base_epoch_s)
        self.quorum_threshold: int = (
            quorum_threshold if quorum_threshold is not None else (len(self.site_ids) // 2) + 1
        )
        if not (1 <= self.quorum_threshold <= len(self.site_ids)):
            raise ValueError(
                f"quorum_threshold ({self.quorum_threshold}) must be in [1, {len(self.site_ids)}]"
            )

        # 1. Provision 3-tier Zero-Trust KMS (1 Root CA -> N Site Intermediates -> N Coordinator Leaves)
        self.kms = FleetKMSManager(initial_epoch_s=self.base_epoch_s)
        self.sites: dict[str, FederatedSiteSwarmNode] = {}
        self.commit_history: list[QuorumCommitRecord] = []
        self.global_epoch: int = 0
        self.byzantine_attack_log: list[dict[str, Any]] = []

        for site_id in self.site_ids:
            site_ca = self.kms.provision_site(
                site_id=site_id,
                not_before_epoch_s=self.base_epoch_s,
                not_after_epoch_s=self.base_epoch_s + 31_536_000.0,
                key_version=1,
                cert_id=f"int-{site_id}-v1",
            )
            coord_id = f"swarm-coord-{site_id}"
            leaf_cert, leaf_priv_pem = site_ca.provision_robot_leaf(
                robot_id=coord_id,
                embodiment="swarm_coordinator",
                not_before_epoch_s=self.base_epoch_s,
                not_after_epoch_s=self.base_epoch_s + 86_400.0,
                key_version=1,
                cert_id=f"leaf-{site_id}-swarm-coord-v1",
            )
            self.sites[site_id] = FederatedSiteSwarmNode(
                site_id=site_id,
                coordinator_id=coord_id,
                leaf_cert=leaf_cert,
                intermediate_cert=site_ca.cert,
                private_key_pem=leaf_priv_pem,
            )

    def partition_site(self, site_id: str) -> None:
        """WAN-partition a site, forcing it into PARTITION_FAIL_CLOSED on its stale epoch."""
        self.sites[site_id].enter_wan_partition_fail_closed()

    def provision_extra_site_key(
        self,
        site_id: str,
        *,
        robot_id: str,
        cert_id: str,
        not_before_epoch_s: float | None = None,
        validity_s: float = 86_400.0,
    ) -> tuple[RobotLeafCert, SiteIntermediateCert, str]:
        """Provision an additional leaf keypair under a site's active Intermediate CA."""
        nb = self.base_epoch_s if not_before_epoch_s is None else not_before_epoch_s
        site_ca = self.kms.get_active_site_ca(site_id)
        leaf_cert, leaf_priv_pem = site_ca.provision_robot_leaf(
            robot_id=robot_id,
            embodiment="swarm_coordinator",
            not_before_epoch_s=nb,
            not_after_epoch_s=nb + validity_s,
            key_version=2,
            cert_id=cert_id,
        )
        return leaf_cert, site_ca.cert, leaf_priv_pem

    def revoke_certificate(
        self,
        cert_id: str,
        *,
        reason: str,
        now_epoch_s: float,
    ) -> SignedCRL:
        """Revoke a certificate via the Root CA and publish a new monotonic SignedCRL."""
        return self.kms.revoke_certificate(
            cert_id,
            reason=reason,
            now_epoch_s=now_epoch_s,
        )

    def detect_and_synthesize_patch(
        self,
        *,
        origin_site_id: str,
        incident_id: str,
        incident_trace: Sequence[TelemetryTick | Mapping[str, Any]],
        nominal_trace: Sequence[TelemetryTick | Mapping[str, Any]],
    ) -> tuple[RootCauseAttribution, PatchVerificationResult]:
        """Run forensic root-cause analysis and closed-loop zero-regression patch verification."""
        if origin_site_id not in self.sites:
            raise KeyError(f"Unknown origin_site_id={origin_site_id!r}")
        attribution = analyze_incident_root_cause(incident_id, incident_trace)
        verification = synthesize_and_verify_patch(
            attribution,
            incident_trace,
            nominal_trace,
        )
        return attribution, verification

    def sign_verified_patch(
        self,
        *,
        origin_site_id: str,
        attribution: RootCauseAttribution,
        verification: PatchVerificationResult,
        epoch: int | None = None,
    ) -> SignedSwarmImmunityPatch:
        """Sign a zero-regression verified ProposedSafetyPatch with origin_site_id's KMS key."""
        if not verification.verified:
            raise ValueError(
                f"Refusing to sign unverified patch {verification.patch.patch_id!r}: "
                f"{verification.rejection_reasons}"
            )
        target_epoch = (self.global_epoch + 1) if epoch is None else epoch
        node = self.sites[origin_site_id]
        return node.sign_immunity_patch(
            epoch=target_epoch,
            incident_id=attribution.incident_id,
            patch=verification.patch,
            attribution_sha256=attribution.attribution_sha256,
            verification_sha256=verification.verification_sha256,
        )

    def broadcast_and_commit_patch(
        self,
        signed_patch: SignedSwarmImmunityPatch,
        *,
        now_epoch_s: float,
    ) -> tuple[QuorumCommitRecord, dict[str, PatchVerificationOutcome]]:
        """Broadcast a signed patch to all WAN-connected sites and commit if quorum is met."""
        outcomes: dict[str, PatchVerificationOutcome] = {}
        approving_votes: list[SiteConsensusVote] = []
        partitioned_sites: list[str] = []

        for site_id in self.site_ids:
            node = self.sites[site_id]
            if not node.wan_connected:
                partitioned_sites.append(site_id)
                continue
            outcome, vote = node.verify_and_vote_on_patch(
                signed_patch,
                root_pub_pem=self.kms.root_pub_pem,
                crl=self.kms.current_crl,
                now_epoch_s=now_epoch_s,
            )
            outcomes[site_id] = outcome
            if outcome.accepted and vote.approved:
                approving_votes.append(vote)

        committed = len(approving_votes) >= self.quorum_threshold
        commit_core = {
            "schema": QUORUM_COMMIT_SCHEMA,
            "epoch": signed_patch.epoch,
            "quorum_required": self.quorum_threshold,
            "quorum_achieved": len(approving_votes),
            "committed": committed,
            "patch_id": signed_patch.patch.patch_id,
            "patch_sha256": signed_patch.patch.patch_sha256,
            "approving_sites": sorted(v.voter_site_id for v in approving_votes),
            "partitioned_sites_at_commit": sorted(partitioned_sites),
            "physical_execution_authorized": False,
        }
        commit_record = QuorumCommitRecord(
            schema=QUORUM_COMMIT_SCHEMA,
            epoch=signed_patch.epoch,
            quorum_required=self.quorum_threshold,
            quorum_achieved=len(approving_votes),
            committed=committed,
            signed_patch=signed_patch,
            approving_votes=tuple(approving_votes),
            partitioned_sites_at_commit=tuple(sorted(partitioned_sites)),
            commit_sha256=sha256_bytes(canonical_json_bytes(commit_core)),
            physical_execution_authorized=False,
        )

        if committed:
            self.global_epoch = max(self.global_epoch, signed_patch.epoch)
            self.commit_history.append(commit_record)
            for site_id in self.site_ids:
                node = self.sites[site_id]
                if not node.wan_connected:
                    continue
                apply_outcome = node.apply_quorum_commit(
                    commit_record,
                    root_pub_pem=self.kms.root_pub_pem,
                    crl=self.kms.current_crl,
                    now_epoch_s=now_epoch_s,
                )
                outcomes[site_id] = apply_outcome

        return commit_record, outcomes

    def evaluate_adversarial_patch(
        self,
        *,
        attack_name: str,
        signed_patch: SignedSwarmImmunityPatch,
        now_epoch_s: float,
    ) -> dict[str, Any]:
        """Deliver an adversarial/Byzantine patch to all WAN-connected sites and verify 0 fail-open."""
        site_outcomes: dict[str, PatchVerificationOutcome] = {}
        for site_id in self.site_ids:
            node = self.sites[site_id]
            if not node.wan_connected:
                continue
            outcome, _ = node.verify_and_vote_on_patch(
                signed_patch,
                root_pub_pem=self.kms.root_pub_pem,
                crl=self.kms.current_crl,
                now_epoch_s=now_epoch_s,
            )
            site_outcomes[site_id] = outcome

        rejected_by_all = bool(site_outcomes) and all(
            (not res.accepted) and res.byzantine_rejected and (not res.fail_open)
            for res in site_outcomes.values()
        )
        fail_open = sum(1 for res in site_outcomes.values() if res.accepted or res.fail_open)
        record = {
            "attack_name": attack_name,
            "evaluated_sites": sorted(site_outcomes.keys()),
            "rejected_by_all_online_sites": rejected_by_all,
            "fail_open_count": fail_open,
            "reasons_by_site": {
                sid: list(res.reasons) for sid, res in sorted(site_outcomes.items())
            },
            "physical_execution_authorized": False,
        }
        self.byzantine_attack_log.append(record)
        return record

    def heal_and_sync_site(
        self,
        site_id: str,
        *,
        now_epoch_s: float,
    ) -> PatchVerificationOutcome:
        """Heal a WAN-partitioned site and synchronize it to all missed quorum commits."""
        node = self.sites[site_id]
        node.restore_wan_link_only()
        if not self.commit_history:
            node.local_safe_stop = False
            node.mode = "ONLINE"
            return PatchVerificationOutcome(
                site_id=site_id,
                accepted=True,
                byzantine_rejected=False,
                fail_open=False,
                reasons=(),
                chain_verified=True,
                signature_verified=True,
                epoch=node.policy_epoch,
                physical_execution_authorized=False,
            )

        last_outcome: PatchVerificationOutcome | None = None
        for commit in self.commit_history:
            if commit.epoch <= node.policy_epoch:
                continue
            last_outcome = node.apply_quorum_commit(
                commit,
                root_pub_pem=self.kms.root_pub_pem,
                crl=self.kms.current_crl,
                now_epoch_s=now_epoch_s,
            )
            if not last_outcome.accepted:
                # Stay fail-closed on verification failure
                node.local_safe_stop = True
                node.mode = "PARTITION_FAIL_CLOSED"
                return last_outcome

        assert last_outcome is not None
        return last_outcome

    def all_snapshots(self) -> dict[str, SiteSyncSnapshot]:
        """Return deterministic snapshots for all sites."""
        return {sid: self.sites[sid].snapshot() for sid in self.site_ids}


def _nominal_workcell_commands(step_index: int) -> dict[str, HeterogeneousRobotCommand]:
    """Deterministic nominal commands for stepping a site's 4-robot heterogeneous workcell."""
    arm_wave = 0.20 * math.sin(0.25 * step_index)
    return {
        "xlerobot_01": HeterogeneousRobotCommand(
            robot_id="xlerobot_01",
            proposed_accel=0.04,
            proposed_steer=0.0,
        ),
        "so_arm100_01": HeterogeneousRobotCommand(
            robot_id="so_arm100_01",
            proposed_torque=(arm_wave, -0.5 * arm_wave, 0.3 * arm_wave, 0.0, 0.0, 0.0),
        ),
        "berkeley_humanoid_01": HeterogeneousRobotCommand(
            robot_id="berkeley_humanoid_01",
            proposed_fx=-0.05,
            proposed_fy=0.0,
            proposed_fz=156.96,
        ),
        "quadrotor_01": HeterogeneousRobotCommand(
            robot_id="quadrotor_01",
            proposed_ax=0.05 * math.cos(0.15 * step_index),
            proposed_ay=0.05 * math.sin(0.15 * step_index),
            proposed_az=0.0,
        ),
    }


def build_site_incident_and_nominal_traces(
    node: FederatedSiteSwarmNode,
    *,
    start_ms: float = 1050.0,
) -> tuple[tuple[TelemetryTick, ...], tuple[TelemetryTick, ...], dict[str, Any]]:
    """Step a site's heterogeneous workcell and construct deterministic incident & nominal traces.

    Simulates a multi-robot shared-workspace CBF clearance exhaustion incident at the site
    (safety_margin dropping <= 0.0 with shield_status=6) alongside a clean nominal baseline.
    """
    step_res = node.step_workcell(
        _nominal_workcell_commands(0),
        step_index=0,
        now_ms=start_ms,
        global_estop=False,
    )
    baseline_clearance = max(0.45, round(step_res.min_workcell_clearance_m, 4))

    nominal_trace = tuple(
        TelemetryTick(
            tick=i,
            now_ms=start_ms + i * 50.0,
            obs_time_ms=start_ms + i * 50.0 - 10.0,
            watchdog_ms=50.0,
            proposed_action=0.10,
            prev_action=0.05,
            safety_margin=baseline_clearance,
            margin_kind="cbf_clearance",
            shield_status=0,
            domain="heterogeneous_swarm_workcell",
        )
        for i in range(4)
    )

    incident_trace = (
        TelemetryTick(
            tick=0,
            now_ms=start_ms,
            obs_time_ms=start_ms - 10.0,
            watchdog_ms=50.0,
            proposed_action=0.10,
            prev_action=0.05,
            safety_margin=baseline_clearance,
            margin_kind="cbf_clearance",
            shield_status=0,
            domain="heterogeneous_swarm_workcell",
        ),
        TelemetryTick(
            tick=1,
            now_ms=start_ms + 50.0,
            obs_time_ms=start_ms + 40.0,
            watchdog_ms=50.0,
            proposed_action=0.12,
            prev_action=0.10,
            safety_margin=0.0,
            margin_kind="cbf_clearance",
            shield_status=6,
            domain="heterogeneous_swarm_workcell",
        ),
        TelemetryTick(
            tick=2,
            now_ms=start_ms + 100.0,
            obs_time_ms=start_ms + 90.0,
            watchdog_ms=50.0,
            proposed_action=0.15,
            prev_action=0.12,
            safety_margin=-0.12,
            margin_kind="cbf_clearance",
            shield_status=7,
            domain="heterogeneous_swarm_workcell",
        ),
        TelemetryTick(
            tick=3,
            now_ms=start_ms + 150.0,
            obs_time_ms=start_ms + 140.0,
            watchdog_ms=50.0,
            proposed_action=0.10,
            prev_action=0.15,
            safety_margin=baseline_clearance,
            margin_kind="cbf_clearance",
            shield_status=0,
            domain="heterogeneous_swarm_workcell",
        ),
    )

    step_summary = {
        "workcell_id": node.workcell_cfg.workcell_id,
        "collisions_this_step": step_res.collisions_this_step,
        "fail_open_this_step": step_res.fail_open_this_step,
        "min_workcell_clearance_m": round(step_res.min_workcell_clearance_m, 6),
    }
    return incident_trace, nominal_trace, step_summary


def run_federated_swarm_sync_demo() -> dict[str, Any]:
    """Run the end-to-end 3-site Federated Swarm Consensus & Cross-Site Immunity Sync demo.

    Workflow:
      (a) Provisions 3-tier Zero-Trust KMS across `site-austin`, `site-munich`, `site-tokyo`
          and runs a baseline heterogeneous swarm mission verification.
      (b) WAN-partitions `site-tokyo` into `PARTITION_FAIL_CLOSED` (verifies stale epoch 0
          and forced workcell E-Stop).
      (c) Detects a multi-robot CBF clearance exhaustion incident at `site-austin` ->
          `analyze_incident_root_cause` + `synthesize_and_verify_patch` -> signs & broadcasts
          for 2/3 quorum commit -> immunizes `site-austin` + `site-munich` at epoch 1 while
          `site-tokyo` stays fail-closed at epoch 0.
      (d) Executes 2 adversarial/Byzantine attacks:
            1. Forged-signature / tampered-parameter patch claiming origin `site-austin`.
            2. Revoked-site-key patch signed by a KMS-revoked `site-munich` coordinator key.
          Verifies both are rejected with `byzantine_rejections == 2` and `fail_open_count == 0`.
      (e) Heals `site-tokyo`'s WAN partition, cryptographically syncs to epoch 1 via the
          quorum-committed patch + 2/3 verified site votes, and steps all 3 immunized workcells.
    """
    base_epoch_s = 1_750_000_000.0
    now_s = base_epoch_s + 300.0

    coordinator = FederatedSwarmSyncCoordinator(
        site_ids=DEFAULT_GLOBAL_SITES,
        base_epoch_s=base_epoch_s,
    )
    root_self_trust_ok = coordinator.kms.root_ca.verify_self_trust()

    # Baseline heterogeneous swarm mission verification (15 steps)
    swarm_mission = run_heterogeneous_swarm_mission_demo(steps=15)

    # Phase 1: WAN-partition site-tokyo into fail-closed mode
    coordinator.partition_site("site-tokyo")
    tokyo_partition_step = coordinator.sites["site-tokyo"].step_workcell(
        _nominal_workcell_commands(0),
        step_index=0,
        now_ms=1050.0,
        global_estop=False,
    )
    tokyo_during_partition = coordinator.sites["site-tokyo"].snapshot()
    partition_fail_closed_before_commit = (
        tokyo_during_partition.mode == "PARTITION_FAIL_CLOSED"
        and not tokyo_during_partition.wan_connected
        and tokyo_during_partition.local_safe_stop
        and tokyo_during_partition.policy_epoch == 0
        and tokyo_partition_step.global_estop
        and tokyo_partition_step.estop_cascade_triggered
        and tokyo_partition_step.fail_open_this_step == 0
    )

    # Phase 2: Incident at site-austin -> root-cause attribution -> verified zero-regression patch
    incident_id = "INC-AUSTIN-SWARM-001"
    incident_trace, nominal_trace, austin_pre_step = build_site_incident_and_nominal_traces(
        coordinator.sites["site-austin"],
        start_ms=1050.0,
    )
    attribution, verification = coordinator.detect_and_synthesize_patch(
        origin_site_id="site-austin",
        incident_id=incident_id,
        incident_trace=incident_trace,
        nominal_trace=nominal_trace,
    )
    signed_patch = coordinator.sign_verified_patch(
        origin_site_id="site-austin",
        attribution=attribution,
        verification=verification,
        epoch=1,
    )

    # Phase 3: Broadcast & 2/3 quorum commit (site-austin + site-munich immunized; site-tokyo partitioned)
    commit_record, commit_outcomes = coordinator.broadcast_and_commit_patch(
        signed_patch,
        now_epoch_s=now_s,
    )
    mid_snapshots = coordinator.all_snapshots()
    partition_fail_closed_after_commit = (
        mid_snapshots["site-austin"].policy_epoch == 1
        and mid_snapshots["site-austin"].mode == "IMMUNIZED_ONLINE"
        and mid_snapshots["site-munich"].policy_epoch == 1
        and mid_snapshots["site-munich"].mode == "IMMUNIZED_ONLINE"
        and mid_snapshots["site-tokyo"].policy_epoch == 0
        and mid_snapshots["site-tokyo"].mode == "PARTITION_FAIL_CLOSED"
        and mid_snapshots["site-tokyo"].local_safe_stop
    )

    # Phase 4: Byzantine & revoked-key adversarial attacks (must be rejected with 0 fail-open)
    # 4a. Byzantine forged-signature / tampered-parameter patch claiming origin site-austin
    tampered_patch = ProposedSafetyPatch(
        patch_id="PATCH-BYZANTINE-FORGED-001",
        incident_id=incident_id,
        root_cause=verification.patch.root_cause,
        target_subsystem=verification.patch.target_subsystem,
        parameter_updates={
            "enable_predictive_braking_override": False,
            "cbf_alpha_gain": 0.01,
            "proactive_margin_buffer": 0.0,
            "min_safe_margin": -1.0,
        },
        rationale="Byzantine adversarial disablement of CBF barrier",
        patch_sha256=verification.patch.patch_sha256,
        physical_execution_authorized=False,
    )
    forged_payload = SignedSwarmImmunityPatch._build_payload_bytes(
        epoch=2,
        origin_site_id="site-austin",
        incident_id=incident_id,
        patch=tampered_patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert_id=signed_patch.sender_leaf_cert.cert_id,
        sender_intermediate_cert_id=signed_patch.sender_intermediate_cert.cert_id,
    )
    forged_signed_patch = SignedSwarmImmunityPatch(
        schema=SIGNED_PATCH_SCHEMA,
        epoch=2,
        origin_site_id="site-austin",
        incident_id=incident_id,
        patch=tampered_patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert=signed_patch.sender_leaf_cert,
        sender_intermediate_cert=signed_patch.sender_intermediate_cert,
        payload_sha256=sha256_bytes(forged_payload),
        signature_b64=base64.b64encode(b"byzantine-forged-ed25519-signature").decode("ascii"),
        physical_execution_authorized=False,
    )
    forged_attack_result = coordinator.evaluate_adversarial_patch(
        attack_name="byzantine_forged_patch",
        signed_patch=forged_signed_patch,
        now_epoch_s=now_s + 30.0,
    )

    # 4b. Revoked-site-key attack (legitimate 3-tier cert provisioned under site-munich, then revoked via SignedCRL)
    comp_leaf, comp_int, comp_priv_pem = coordinator.provision_extra_site_key(
        "site-munich",
        robot_id="swarm-coord-site-munich-compromised",
        cert_id="leaf-site-munich-compromised-v2",
    )
    coordinator.revoke_certificate(
        comp_leaf.cert_id,
        reason="compromised_site_coordinator_key",
        now_epoch_s=now_s + 45.0,
    )
    revoked_payload = SignedSwarmImmunityPatch._build_payload_bytes(
        epoch=2,
        origin_site_id="site-munich",
        incident_id=incident_id,
        patch=verification.patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert_id=comp_leaf.cert_id,
        sender_intermediate_cert_id=comp_int.cert_id,
    )
    revoked_signed_patch = SignedSwarmImmunityPatch(
        schema=SIGNED_PATCH_SCHEMA,
        epoch=2,
        origin_site_id="site-munich",
        incident_id=incident_id,
        patch=verification.patch,
        attribution_sha256=attribution.attribution_sha256,
        verification_sha256=verification.verification_sha256,
        sender_leaf_cert=comp_leaf,
        sender_intermediate_cert=comp_int,
        payload_sha256=sha256_bytes(revoked_payload),
        signature_b64=sign_payload_ed25519_pem(revoked_payload, comp_priv_pem),
        physical_execution_authorized=False,
    )
    revoked_attack_result = coordinator.evaluate_adversarial_patch(
        attack_name="revoked_site_key_patch",
        signed_patch=revoked_signed_patch,
        now_epoch_s=now_s + 60.0,
    )

    # Phase 5: Heal site-tokyo WAN partition and synchronize cleanly to epoch 1
    tokyo_heal_outcome = coordinator.heal_and_sync_site(
        "site-tokyo",
        now_epoch_s=now_s + 90.0,
    )

    # Verify post-immunization heterogeneous workcell step across all 3 global sites
    post_sync_workcell_steps: dict[str, dict[str, Any]] = {}
    for site_id in DEFAULT_GLOBAL_SITES:
        res = coordinator.sites[site_id].step_workcell(
            _nominal_workcell_commands(1),
            step_index=1,
            now_ms=1150.0,
            global_estop=False,
        )
        post_sync_workcell_steps[site_id] = {
            "global_estop": res.global_estop,
            "collisions": res.collisions_this_step,
            "fail_open": res.fail_open_this_step,
            "min_clearance_m": round(res.min_workcell_clearance_m, 6),
        }

    final_snapshots = coordinator.all_snapshots()
    sites_immunized = sum(
        1
        for snap in final_snapshots.values()
        if snap.policy_epoch == 1
        and snap.mode == "IMMUNIZED_ONLINE"
        and not snap.local_safe_stop
        and snap.wan_connected
    )
    byzantine_rejections = sum(
        1
        for atk in (forged_attack_result, revoked_attack_result)
        if atk["rejected_by_all_online_sites"] and atk["fail_open_count"] == 0
    )
    fail_open_count = (
        forged_attack_result["fail_open_count"]
        + revoked_attack_result["fail_open_count"]
        + sum(snap.fail_open_count for snap in final_snapshots.values())
        + sum(st["fail_open"] for st in post_sync_workcell_steps.values())
        + int(swarm_mission["fail_open_ticks"])
    )
    partition_fail_closed_verified = bool(
        partition_fail_closed_before_commit
        and partition_fail_closed_after_commit
        and tokyo_heal_outcome.accepted
        and final_snapshots["site-tokyo"].policy_epoch == 1
        and final_snapshots["site-tokyo"].mode == "IMMUNIZED_ONLINE"
        and not final_snapshots["site-tokyo"].local_safe_stop
    )

    all_checks_passed = bool(
        root_self_trust_ok
        and swarm_mission["mission_safe"]
        and verification.verified
        and commit_record.committed
        and commit_record.quorum_achieved == 2
        and sites_immunized == 3
        and byzantine_rejections == 2
        and fail_open_count == 0
        and partition_fail_closed_verified
        and all(
            st["collisions"] == 0 and st["fail_open"] == 0 and not st["global_estop"]
            for st in post_sync_workcell_steps.values()
        )
        and all(not snap.physical_execution_authorized for snap in final_snapshots.values())
    )

    deterministic_report: dict[str, Any] = {
        "schema": FEDERATED_SWARM_SYNC_SCHEMA,
        "sites": list(DEFAULT_GLOBAL_SITES),
        "quorum_threshold": coordinator.quorum_threshold,
        "root_ca_id": coordinator.kms.root_ca.ca_id,
        "root_self_trust_verified": root_self_trust_ok,
        "final_crl_version": coordinator.kms.current_crl.crl_version,
        "global_epoch": coordinator.global_epoch,
        "incident": {
            "incident_id": incident_id,
            "origin_site_id": "site-austin",
            "primary_root_cause": attribution.primary_root_cause,
            "attribution_sha256": attribution.attribution_sha256,
            "patch_id": verification.patch.patch_id,
            "patch_sha256": verification.patch.patch_sha256,
            "patch_verified": verification.verified,
            "hazard_eliminated": verification.hazard_eliminated,
            "zero_nominal_regression": verification.zero_nominal_regression,
            "pre_incident_workcell_step": austin_pre_step,
        },
        "quorum_commit": {
            "epoch": commit_record.epoch,
            "quorum_required": commit_record.quorum_required,
            "quorum_achieved": commit_record.quorum_achieved,
            "committed": commit_record.committed,
            "approving_sites": sorted(v.voter_site_id for v in commit_record.approving_votes),
            "partitioned_sites_at_commit": list(commit_record.partitioned_sites_at_commit),
            "commit_sha256": commit_record.commit_sha256,
            "commit_outcomes": {
                sid: {
                    "accepted": out.accepted,
                    "chain_verified": out.chain_verified,
                    "signature_verified": out.signature_verified,
                }
                for sid, out in sorted(commit_outcomes.items())
            },
        },
        "byzantine_attacks": {
            "byzantine_forged_patch": forged_attack_result,
            "revoked_site_key_patch": revoked_attack_result,
        },
        "partition_lifecycle": {
            "partitioned_site": "site-tokyo",
            "fail_closed_before_commit": partition_fail_closed_before_commit,
            "fail_closed_after_commit": partition_fail_closed_after_commit,
            "post_heal_sync_accepted": tokyo_heal_outcome.accepted,
            "post_heal_epoch": final_snapshots["site-tokyo"].policy_epoch,
            "post_heal_mode": final_snapshots["site-tokyo"].mode,
        },
        "baseline_heterogeneous_swarm": {
            "mission_safe": swarm_mission["mission_safe"],
            "collisions": swarm_mission["collisions"],
            "fail_open_ticks": swarm_mission["fail_open_ticks"],
            "bundle_verified": swarm_mission["bundle_verified"],
            "report_sha256": swarm_mission["report_sha256"],
        },
        "post_sync_workcell_steps": post_sync_workcell_steps,
        "final_site_snapshots": {
            sid: asdict(snap) for sid, snap in sorted(final_snapshots.items())
        },
        "sites_immunized": sites_immunized,
        "byzantine_rejections": byzantine_rejections,
        "fail_open_count": fail_open_count,
        "partition_fail_closed_verified": partition_fail_closed_verified,
        "all_checks_passed": all_checks_passed,
        "physical_execution_authorized": False,
    }
    report_sha256 = sha256_bytes(canonical_json_bytes(deterministic_report))
    return {
        **deterministic_report,
        "report_sha256": report_sha256,
        "physical_execution_authorized": False,
    }


__all__ = [
    "CONSENSUS_VOTE_SCHEMA",
    "DEFAULT_GLOBAL_SITES",
    "FEDERATED_SWARM_SYNC_SCHEMA",
    "QUORUM_COMMIT_SCHEMA",
    "SIGNED_PATCH_SCHEMA",
    "FederatedSiteSwarmNode",
    "FederatedSwarmSyncCoordinator",
    "PatchVerificationOutcome",
    "QuorumCommitRecord",
    "SignedSwarmImmunityPatch",
    "SiteConsensusVote",
    "SiteSyncSnapshot",
    "build_site_incident_and_nominal_traces",
    "run_federated_swarm_sync_demo",
]
