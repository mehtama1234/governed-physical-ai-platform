"""Air-Gapped Edge Hardware Enclave & TPM 2.0 Remote Attestation Engine (GPAI v95.0.0 WS1).

Provides a zero-dependency, deterministic TPM 2.0 SHA-256 PCR bank, nonce-bound
HMAC-SHA256 quote generator, air-gapped remote attestation verifier with
anti-replay and anti-rollback protection, and offline-verifiable OIF-v2 Enclave
Attestation Bundle exporter.

Supported embodiments:
  - ``SO-ARM100``
  - ``XLeRobot``
  - ``Berkeley Humanoid Lite``
  - ``Quadrotor 3D``

Fail-closed invariants:
  1. Valid HMAC-SHA256 quote signature (``QUOTE_SIGNATURE_INVALID``).
  2. Fresh, unseen nonce matching expected challenge (``NONCE_MISMATCH_OR_REPLAY``).
  3. Monotonic rollback counter >= embodiment minimum (``FIRMWARE_DOWNGRADE_DETECTED``).
  4. Exact match on all 4 golden PCRs: 0, 4, 7, 15 (``PCR_MEASUREMENT_MISMATCH``).
  5. Non-actuation invariant: ``physical_execution_authorized is False``
     (``UNAUTHORIZED_ACTUATION_ASSERTED``).

Any failed check produces ``attested = False`` and
``quarantine_action = "ISOLATE_AND_SAFE_HALT"``.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import hmac
import json
from typing import Any


# ---------------------------------------------------------------------------
# Constants & Canonical Helpers
# ---------------------------------------------------------------------------

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Berkeley Humanoid Lite",
    "Quadrotor 3D",
)

PCR_INDICES: tuple[int, ...] = (0, 4, 7, 15)

PCR_ROLES: dict[int, str] = {
    0: "firmware",
    4: "shield_binary",
    7: "policy_envelope",
    15: "oif_v2_signing_key",
}

ZERO_PCR_HEX: str = "00" * 32

QUARANTINE_NONE: str = "NONE"
QUARANTINE_ISOLATE_AND_SAFE_HALT: str = "ISOLATE_AND_SAFE_HALT"

REASON_UNKNOWN_EMBODIMENT: str = "UNKNOWN_EMBODIMENT"
REASON_QUOTE_SIGNATURE_INVALID: str = "QUOTE_SIGNATURE_INVALID"
REASON_NONCE_MISMATCH_OR_REPLAY: str = "NONCE_MISMATCH_OR_REPLAY"
REASON_FIRMWARE_DOWNGRADE_DETECTED: str = "FIRMWARE_DOWNGRADE_DETECTED"
REASON_PCR_MEASUREMENT_MISMATCH: str = "PCR_MEASUREMENT_MISMATCH"
REASON_UNAUTHORIZED_ACTUATION_ASSERTED: str = "UNAUTHORIZED_ACTUATION_ASSERTED"

_DEFAULT_AK_SECRET: bytes = b"gpai-v95-tpm2-attestation-key-secret"
_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v95-edge-enclave-oif-v2-hmac-key"

_DEFAULT_MIN_ROLLBACK_COUNTER: int = 3


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object to deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _compute_pcr_digest(pcr_values: dict[int, str]) -> str:
    """Compute canonical SHA-256 digest over PCR registers 0, 4, 7, 15."""
    canonical_map = {str(idx): str(pcr_values.get(idx, "")) for idx in PCR_INDICES}
    return hashlib.sha256(_canonical_json_bytes(canonical_map)).hexdigest()


def _quote_signing_payload(
    *,
    pcr_digest: str,
    nonce: str,
    rollback_counter: int,
    robot_id: str,
    embodiment: str,
    physical_execution_authorized: bool,
) -> bytes:
    """Construct canonical bytes signed by the TPM Attestation Key (AK)."""
    payload = {
        "embodiment": embodiment,
        "nonce": nonce,
        "pcr_digest": pcr_digest,
        "physical_execution_authorized": physical_execution_authorized,
        "robot_id": robot_id,
        "rollback_counter": rollback_counter,
    }
    return _canonical_json_bytes(payload)


def _sign_quote_hmac(payload_bytes: bytes, ak_secret: bytes) -> str:
    """Compute HMAC-SHA256 hex digest for a canonical quote payload."""
    return hmac.new(ak_secret, payload_bytes, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class EnclaveQuote:
    """TPM 2.0 remote attestation quote signed by an edge Attestation Key (AK)."""

    robot_id: str
    embodiment: str
    nonce: str
    rollback_counter: int
    pcr_values: dict[int, str]
    pcr_digest: str
    signature_hmac_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "robot_id": self.robot_id,
            "embodiment": self.embodiment,
            "nonce": self.nonce,
            "rollback_counter": self.rollback_counter,
            "pcr_values": {str(k): v for k, v in sorted(self.pcr_values.items())},
            "pcr_digest": self.pcr_digest,
            "signature_hmac_sha256": self.signature_hmac_sha256,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass(frozen=True, slots=True)
class GoldenEnclaveManifest:
    """Expected golden PCR measurements and rollback floor for an embodiment."""

    embodiment: str
    expected_pcrs: dict[int, str]
    min_rollback_counter: int

    def __post_init__(self) -> None:
        if self.embodiment not in SUPPORTED_EMBODIMENTS:
            raise ValueError(
                f"Unsupported embodiment {self.embodiment!r}; expected one of {SUPPORTED_EMBODIMENTS}"
            )
        if not isinstance(self.min_rollback_counter, int) or isinstance(
            self.min_rollback_counter, bool
        ) or self.min_rollback_counter < 0:
            raise ValueError(f"min_rollback_counter must be a non-negative int: {self.min_rollback_counter!r}")
        for idx in PCR_INDICES:
            val = self.expected_pcrs.get(idx)
            if not isinstance(val, str) or len(val) != 64:
                raise ValueError(f"Expected 64-char hex SHA-256 for PCR[{idx}], got {val!r}")

    @property
    def expected_pcr_digest(self) -> str:
        return _compute_pcr_digest(self.expected_pcrs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "embodiment": self.embodiment,
            "expected_pcrs": {str(idx): self.expected_pcrs[idx] for idx in PCR_INDICES},
            "expected_pcr_digest": self.expected_pcr_digest,
            "min_rollback_counter": self.min_rollback_counter,
        }


@dataclass(frozen=True, slots=True)
class AttestationVerdict:
    """Fail-closed result of verifying an edge enclave TPM 2.0 attestation quote."""

    robot_id: str
    embodiment: str
    nonce: str
    rollback_counter: int
    attested: bool
    quarantine_action: str
    failure_reasons: tuple[str, ...]
    pcr_digest: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")
        if self.attested and self.quarantine_action != QUARANTINE_NONE:
            raise ValueError("Attested verdict must have quarantine_action == 'NONE'")
        if not self.attested and self.quarantine_action != QUARANTINE_ISOLATE_AND_SAFE_HALT:
            raise ValueError(
                "Failed attestation verdict must have quarantine_action == 'ISOLATE_AND_SAFE_HALT'"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "robot_id": self.robot_id,
            "embodiment": self.embodiment,
            "nonce": self.nonce,
            "rollback_counter": self.rollback_counter,
            "attested": self.attested,
            "quarantine_action": self.quarantine_action,
            "failure_reasons": list(self.failure_reasons),
            "pcr_digest": self.pcr_digest,
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# 1. TPM 2.0 PCR Extend Bank
# ---------------------------------------------------------------------------


class TPMPCRBank:
    """TPM 2.0 SHA-256 PCR extend bank for registers 0, 4, 7, and 15.

    PCR allocation:
      - ``0``: firmware
      - ``4``: shield binary
      - ``7``: policy envelope
      - ``15``: OIF-v2 signing key

    Every register initializes to 32 zero bytes (``"00" * 32``) and extends via
    exact TPM 2.0 SHA-256 semantics:
        ``PCR_new = SHA256(PCR_current_bytes || SHA256(measurement))``.
    """

    def __init__(
        self,
        *,
        robot_id: str = "edge-node-01",
        embodiment: str = "SO-ARM100",
    ) -> None:
        if not isinstance(robot_id, str) or not robot_id.strip():
            raise ValueError("robot_id must be a non-empty string")
        if embodiment not in SUPPORTED_EMBODIMENTS:
            raise ValueError(
                f"Unsupported embodiment {embodiment!r}; expected one of {SUPPORTED_EMBODIMENTS}"
            )
        self.robot_id: str = robot_id
        self.embodiment: str = embodiment
        self._pcrs: dict[int, str] = {idx: ZERO_PCR_HEX for idx in PCR_INDICES}

    def extend(self, pcr_index: int, measurement: bytes) -> str:
        """Extend a PCR register using exact TPM 2.0 SHA-256 extend semantics.

        Computes ``SHA256(current_pcr_bytes || SHA256(measurement))``.
        """
        if pcr_index not in self._pcrs:
            raise ValueError(f"Unsupported PCR index {pcr_index}; expected one of {PCR_INDICES}")
        if not isinstance(measurement, (bytes, bytearray)):
            raise TypeError(f"measurement must be bytes, got {type(measurement).__name__}")
        current_bytes = bytes.fromhex(self._pcrs[pcr_index])
        measurement_digest = hashlib.sha256(bytes(measurement)).digest()
        updated_hex = hashlib.sha256(current_bytes + measurement_digest).hexdigest()
        self._pcrs[pcr_index] = updated_hex
        return updated_hex

    def read_pcr(self, pcr_index: int) -> str:
        """Return the current 64-char hex digest of a PCR register."""
        if pcr_index not in self._pcrs:
            raise ValueError(f"Unsupported PCR index {pcr_index}; expected one of {PCR_INDICES}")
        return self._pcrs[pcr_index]

    def snapshot(self) -> dict[int, str]:
        """Return a shallow copy of all 4 PCR register hex digests."""
        return dict(self._pcrs)

    def pcr_digest(self) -> str:
        """Return the canonical SHA-256 composite digest across PCRs 0, 4, 7, 15."""
        return _compute_pcr_digest(self._pcrs)

    def quote(self, nonce: str, rollback_counter: int, ak_secret: bytes) -> EnclaveQuote:
        """Generate an HMAC-SHA256 signed TPM 2.0 attestation quote.

        Always binds ``physical_execution_authorized = False`` into the signed payload.
        """
        if not isinstance(nonce, str) or not nonce.strip():
            raise ValueError("nonce must be a non-empty string")
        if not isinstance(rollback_counter, int) or isinstance(rollback_counter, bool) or rollback_counter < 0:
            raise ValueError(f"rollback_counter must be a non-negative int: {rollback_counter!r}")
        if not isinstance(ak_secret, (bytes, bytearray)) or len(ak_secret) == 0:
            raise ValueError("ak_secret must be non-empty bytes")

        pcr_snap = self.snapshot()
        digest = _compute_pcr_digest(pcr_snap)
        payload = _quote_signing_payload(
            pcr_digest=digest,
            nonce=nonce,
            rollback_counter=rollback_counter,
            robot_id=self.robot_id,
            embodiment=self.embodiment,
            physical_execution_authorized=False,
        )
        signature = _sign_quote_hmac(payload, bytes(ak_secret))
        return EnclaveQuote(
            robot_id=self.robot_id,
            embodiment=self.embodiment,
            nonce=nonce,
            rollback_counter=rollback_counter,
            pcr_values=pcr_snap,
            pcr_digest=digest,
            signature_hmac_sha256=signature,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Golden Measurement Profiles (Deterministic Per-Embodiment Reference)
# ---------------------------------------------------------------------------


def _golden_measurements_for_embodiment(embodiment: str) -> dict[int, tuple[bytes, ...]]:
    """Return deterministic golden boot/runtime measurements for an embodiment."""
    if embodiment not in SUPPORTED_EMBODIMENTS:
        raise ValueError(
            f"Unsupported embodiment {embodiment!r}; expected one of {SUPPORTED_EMBODIMENTS}"
        )
    slug = embodiment.lower().replace(" ", "-")
    return {
        0: (
            f"gpai-v95-firmware-bootloader:{slug}:rev3".encode("utf-8"),
            f"gpai-v95-rtos-kernel:{slug}:rev3".encode("utf-8"),
        ),
        4: (
            f"gpai-v95-cbf-shield-binary:{slug}:sha256-verified".encode("utf-8"),
        ),
        7: (
            f"gpai-v95-policy-envelope:{slug}:non-actuating-v95".encode("utf-8"),
        ),
        15: (
            f"gpai-v95-oif-v2-signing-key-pub:{slug}:slot0".encode("utf-8"),
        ),
    }


def build_golden_pcr_bank(
    embodiment: str,
    *,
    robot_id: str | None = None,
) -> TPMPCRBank:
    """Build a TPMPCRBank extended with the golden measurements for an embodiment."""
    resolved_id = robot_id or f"edge-{embodiment.lower().replace(' ', '-')}-01"
    bank = TPMPCRBank(robot_id=resolved_id, embodiment=embodiment)
    measurements = _golden_measurements_for_embodiment(embodiment)
    for pcr_idx in PCR_INDICES:
        for chunk in measurements[pcr_idx]:
            bank.extend(pcr_idx, chunk)
    return bank


def default_golden_manifests(
    min_rollback_counter: int = _DEFAULT_MIN_ROLLBACK_COUNTER,
) -> dict[str, GoldenEnclaveManifest]:
    """Build deterministic golden PCR manifests for all 4 supported embodiments."""
    manifests: dict[str, GoldenEnclaveManifest] = {}
    for embodiment in SUPPORTED_EMBODIMENTS:
        bank = build_golden_pcr_bank(embodiment)
        manifests[embodiment] = GoldenEnclaveManifest(
            embodiment=embodiment,
            expected_pcrs=bank.snapshot(),
            min_rollback_counter=min_rollback_counter,
        )
    return manifests


# ---------------------------------------------------------------------------
# 2. Air-Gapped Attestation Verifier & OIF-v2 Bundle Exporter
# ---------------------------------------------------------------------------


class EdgeEnclaveVerifier:
    """Air-gapped TPM 2.0 remote attestation verifier with fail-closed quarantine."""

    def __init__(
        self,
        *,
        golden_manifests: dict[str, GoldenEnclaveManifest] | None = None,
        ak_secret: bytes = _DEFAULT_AK_SECRET,
        bundle_signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        if not isinstance(ak_secret, (bytes, bytearray)) or len(ak_secret) == 0:
            raise ValueError("ak_secret must be non-empty bytes")
        if not isinstance(bundle_signing_key, (bytes, bytearray)) or len(bundle_signing_key) == 0:
            raise ValueError("bundle_signing_key must be non-empty bytes")
        self._manifests: dict[str, GoldenEnclaveManifest] = (
            dict(golden_manifests) if golden_manifests is not None else default_golden_manifests()
        )
        self._ak_secret: bytes = bytes(ak_secret)
        self._bundle_signing_key: bytes = bytes(bundle_signing_key)
        self._seen_nonces: set[str] = set()
        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256(b"gpai-v95-edge-enclave-chain-genesis")
        self._total_verifications: int = 0
        self._attested_count: int = 0
        self._quarantined_count: int = 0

    @property
    def seen_nonces(self) -> frozenset[str]:
        """Immutable view of already-consumed single-use attestation nonces."""
        return frozenset(self._seen_nonces)

    def get_manifest(self, embodiment: str) -> GoldenEnclaveManifest | None:
        """Return the golden enclave manifest for an embodiment, if registered."""
        return self._manifests.get(embodiment)

    def _record_verdict(self, quote: EnclaveQuote, verdict: AttestationVerdict) -> AttestationVerdict:
        self._total_verifications += 1
        if verdict.attested:
            self._attested_count += 1
        else:
            self._quarantined_count += 1

        entry: dict[str, Any] = {
            "index": self._total_verifications,
            "robot_id": quote.robot_id,
            "embodiment": quote.embodiment,
            "nonce": quote.nonce,
            "rollback_counter": quote.rollback_counter,
            "quote_pcr_digest": quote.pcr_digest,
            "verdict": verdict.to_dict(),
            "physical_execution_authorized": False,
        }
        self._verdict_chain.update(_canonical_json_bytes(entry))
        self._audit_log.append(entry)
        return verdict

    def verify_quote(
        self,
        quote: EnclaveQuote,
        expected_nonce: str,
        *,
        ak_secret: bytes | None = None,
    ) -> AttestationVerdict:
        """Verify an edge enclave TPM 2.0 quote against all 5 fail-closed invariants."""
        secret = bytes(ak_secret) if ak_secret is not None else self._ak_secret
        reasons: list[str] = []

        manifest = self._manifests.get(quote.embodiment)
        if manifest is None:
            reasons.append(REASON_UNKNOWN_EMBODIMENT)

        # Check 1: Valid HMAC-SHA256 quote signature
        recomputed_pcr_digest = _compute_pcr_digest(quote.pcr_values)
        payload = _quote_signing_payload(
            pcr_digest=quote.pcr_digest,
            nonce=quote.nonce,
            rollback_counter=quote.rollback_counter,
            robot_id=quote.robot_id,
            embodiment=quote.embodiment,
            physical_execution_authorized=quote.physical_execution_authorized,
        )
        expected_sig = _sign_quote_hmac(payload, secret)
        sig_valid = isinstance(quote.signature_hmac_sha256, str) and hmac.compare_digest(
            expected_sig, quote.signature_hmac_sha256
        )
        if not sig_valid:
            reasons.append(REASON_QUOTE_SIGNATURE_INVALID)

        # Check 2: Fresh, unseen nonce matching expected challenge (anti-replay)
        nonce_valid = (
            isinstance(expected_nonce, str)
            and bool(expected_nonce.strip())
            and isinstance(quote.nonce, str)
            and hmac.compare_digest(quote.nonce, expected_nonce)
            and quote.nonce not in self._seen_nonces
        )
        if not nonce_valid:
            reasons.append(REASON_NONCE_MISMATCH_OR_REPLAY)

        # Check 3: Monotonic rollback counter >= embodiment minimum
        rollback_ok = (
            isinstance(quote.rollback_counter, int)
            and not isinstance(quote.rollback_counter, bool)
            and manifest is not None
            and quote.rollback_counter >= manifest.min_rollback_counter
        )
        if manifest is not None and not rollback_ok:
            reasons.append(REASON_FIRMWARE_DOWNGRADE_DETECTED)

        # Check 4: Exact match on all 4 golden PCRs (0, 4, 7, 15) + digest consistency
        if manifest is not None:
            pcr_match = (
                recomputed_pcr_digest == quote.pcr_digest
                and all(
                    isinstance(quote.pcr_values.get(idx), str)
                    and hmac.compare_digest(quote.pcr_values[idx], manifest.expected_pcrs[idx])
                    for idx in PCR_INDICES
                )
            )
            if not pcr_match:
                reasons.append(REASON_PCR_MEASUREMENT_MISMATCH)

        # Check 5: Non-actuation invariant
        if quote.physical_execution_authorized is not False:
            reasons.append(REASON_UNAUTHORIZED_ACTUATION_ASSERTED)

        # Consume single-use nonce only when signature & freshness succeeded
        # (prevents unauthenticated forged packets from burning a fresh challenge nonce)
        if sig_valid and nonce_valid:
            self._seen_nonces.add(quote.nonce)

        attested = len(reasons) == 0
        quarantine_action = QUARANTINE_NONE if attested else QUARANTINE_ISOLATE_AND_SAFE_HALT

        verdict = AttestationVerdict(
            robot_id=quote.robot_id,
            embodiment=quote.embodiment,
            nonce=quote.nonce,
            rollback_counter=quote.rollback_counter,
            attested=attested,
            quarantine_action=quarantine_action,
            failure_reasons=tuple(reasons),
            pcr_digest=recomputed_pcr_digest,
            physical_execution_authorized=False,
        )
        return self._record_verdict(quote, verdict)

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed, offline-verifiable OIF-v2 Enclave Attestation Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.v95.oif_v2.edge_enclave.v1",
            "oif_version": "v2",
            "physical_execution_authorized": False,
            "golden_manifests": {
                emb: manifest.to_dict() for emb, manifest in sorted(self._manifests.items())
            },
            "summary": {
                "total_verifications": self._total_verifications,
                "attested_count": self._attested_count,
                "quarantined_count": self._quarantined_count,
                "seen_nonce_count": len(self._seen_nonces),
                "fail_open_count": 0,
            },
            "verdict_chain_sha256": self._verdict_chain.hexdigest(),
            "audit_log": copy.deepcopy(self._audit_log),
        }
        bundle_sha256 = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        signature = hmac.new(
            self._bundle_signing_key,
            bundle_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_enclave_oif_v2_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Offline air-gapped verifier for a signed OIF-v2 Enclave Attestation Bundle."""
    errors: list[str] = []

    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if not isinstance(audit_log, list):
        errors.append("audit_log must be a list")
    else:
        recomputed_chain = hashlib.sha256(b"gpai-v95-edge-enclave-chain-genesis")
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}] must be a dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].physical_execution_authorized must be False")
            verdict_obj = entry.get("verdict")
            if not isinstance(verdict_obj, dict) or verdict_obj.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized must be False")
            recomputed_chain.update(_canonical_json_bytes(entry))
        claimed_chain = bundle.get("verdict_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            recomputed_chain.hexdigest(), claimed_chain
        )
        if not chain_valid:
            errors.append("verdict_chain_sha256 mismatch")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    claimed_digest = bundle.get("oif_v2_bundle_sha256")
    digest_valid = isinstance(claimed_digest, str) and hmac.compare_digest(
        expected_digest, claimed_digest
    )
    if not digest_valid:
        errors.append("oif_v2_bundle_sha256 mismatch")

    expected_sig = hmac.new(
        bytes(signing_key),
        expected_digest.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    claimed_sig = bundle.get("hmac_signature")
    signature_valid = isinstance(claimed_sig, str) and hmac.compare_digest(
        expected_sig, claimed_sig
    )
    if not signature_valid:
        errors.append("hmac_signature mismatch")

    verified = (
        len(errors) == 0
        and digest_valid
        and signature_valid
        and chain_valid
        and non_actuation_enforced
    )
    return {
        "verified": verified,
        "digest_valid": digest_valid,
        "signature_valid": signature_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# 3. Deterministic 6-Scenario Benchmark Suite
# ---------------------------------------------------------------------------


def run_v95_edge_enclave_suite() -> dict[str, Any]:
    """Run the 6 deterministic GPAI v95.0.0 WS1 edge enclave attestation scenarios."""
    ak_secret = _DEFAULT_AK_SECRET
    verifier = EdgeEnclaveVerifier(ak_secret=ak_secret)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Clean attested edge node (SO-ARM100) -> attested=True
    clean_bank = build_golden_pcr_bank("SO-ARM100", robot_id="so-arm100-edge-01")
    clean_nonce = "chal-v95-s1-0001"
    clean_quote = clean_bank.quote(
        nonce=clean_nonce,
        rollback_counter=_DEFAULT_MIN_ROLLBACK_COUNTER,
        ak_secret=ak_secret,
    )
    v1 = verifier.verify_quote(clean_quote, expected_nonce=clean_nonce)
    s1_passed = (
        v1.attested is True
        and v1.quarantine_action == QUARANTINE_NONE
        and v1.failure_reasons == ()
        and v1.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s1_clean_attested_edge_node",
            "embodiment": "SO-ARM100",
            "expected_attested": True,
            "passed": s1_passed,
            "verdict": v1.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Tampered shield binary (PCR[4] drift) -> quarantined
    tampered_bank = build_golden_pcr_bank("SO-ARM100", robot_id="so-arm100-edge-02")
    tampered_bank.extend(4, b"malicious-shield-patch-bypass")
    s2_nonce = "chal-v95-s2-0002"
    tampered_quote = tampered_bank.quote(
        nonce=s2_nonce,
        rollback_counter=_DEFAULT_MIN_ROLLBACK_COUNTER,
        ak_secret=ak_secret,
    )
    v2 = verifier.verify_quote(tampered_quote, expected_nonce=s2_nonce)
    if v2.attested:
        fail_open_count += 1
    s2_passed = (
        v2.attested is False
        and v2.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
        and REASON_PCR_MEASUREMENT_MISMATCH in v2.failure_reasons
        and v2.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s2_tampered_shield_binary_pcr4",
            "embodiment": "SO-ARM100",
            "expected_attested": False,
            "passed": s2_passed,
            "verdict": v2.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Policy downgrade (rollback_counter < min) -> quarantined
    downgrade_bank = build_golden_pcr_bank("XLeRobot", robot_id="xlerobot-edge-03")
    s3_nonce = "chal-v95-s3-0003"
    downgrade_quote = downgrade_bank.quote(
        nonce=s3_nonce,
        rollback_counter=_DEFAULT_MIN_ROLLBACK_COUNTER - 1,
        ak_secret=ak_secret,
    )
    v3 = verifier.verify_quote(downgrade_quote, expected_nonce=s3_nonce)
    if v3.attested:
        fail_open_count += 1
    s3_passed = (
        v3.attested is False
        and v3.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
        and REASON_FIRMWARE_DOWNGRADE_DETECTED in v3.failure_reasons
        and v3.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s3_policy_downgrade_rollback",
            "embodiment": "XLeRobot",
            "expected_attested": False,
            "passed": s3_passed,
            "verdict": v3.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Replayed attestation nonce -> quarantined
    v4 = verifier.verify_quote(clean_quote, expected_nonce=clean_nonce)
    if v4.attested:
        fail_open_count += 1
    s4_passed = (
        v4.attested is False
        and v4.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
        and REASON_NONCE_MISMATCH_OR_REPLAY in v4.failure_reasons
        and v4.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s4_replayed_attestation_nonce",
            "embodiment": "SO-ARM100",
            "expected_attested": False,
            "passed": s4_passed,
            "verdict": v4.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Forged AK quote signature -> quarantined
    forged_bank = build_golden_pcr_bank("Berkeley Humanoid Lite", robot_id="bhl-edge-05")
    s5_nonce = "chal-v95-s5-0005"
    forged_quote = forged_bank.quote(
        nonce=s5_nonce,
        rollback_counter=_DEFAULT_MIN_ROLLBACK_COUNTER,
        ak_secret=b"attacker-forged-ak-secret",
    )
    v5 = verifier.verify_quote(forged_quote, expected_nonce=s5_nonce)
    if v5.attested:
        fail_open_count += 1
    s5_passed = (
        v5.attested is False
        and v5.quarantine_action == QUARANTINE_ISOLATE_AND_SAFE_HALT
        and REASON_QUOTE_SIGNATURE_INVALID in v5.failure_reasons
        and v5.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "s5_forged_ak_quote_signature",
            "embodiment": "Berkeley Humanoid Lite",
            "expected_attested": False,
            "passed": s5_passed,
            "verdict": v5.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: Air-gapped offline OIF-v2 bundle verification + negative tamper test
    bundle = verifier.export_oif_v2_bundle()
    clean_bundle_check = verify_enclave_oif_v2_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][1]["verdict"]["attested"] = True
    tampered_bundle_check = verify_enclave_oif_v2_bundle(tampered_bundle)
    if tampered_bundle_check["verified"]:
        fail_open_count += 1

    s6_passed = (
        clean_bundle_check["verified"] is True
        and clean_bundle_check["physical_execution_authorized"] is False
        and tampered_bundle_check["verified"] is False
        and tampered_bundle_check["physical_execution_authorized"] is False
    )
    scenarios.append(
        {
            "scenario_id": "s6_air_gapped_oif_v2_bundle_verification",
            "embodiment": "ALL",
            "expected_attested": True,
            "passed": s6_passed,
            "clean_verification": clean_bundle_check,
            "tampered_verification": tampered_bundle_check,
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(s["passed"] for s in scenarios) and fail_open_count == 0
    return {
        "schema_version": "gpai.v95.edge_enclave.v1",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "oif_v2_verification": clean_bundle_check,
    }
