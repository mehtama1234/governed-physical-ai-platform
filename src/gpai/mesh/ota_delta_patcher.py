"""Cryptographic Fleet Over-the-Air (OTA) A/B Delta Patcher & Atomic Rollback Gate (GPAI v110.0.0 WS2).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing a fail-closed dual-bank A/B firmware delta patcher with cryptographic
manifest authentication, monotonic anti-rollback enforcement, atomic bank flip,
zero-downtime post-boot health rollback, and HMAC-SHA256 signed OIF-v2 audit
bundles:

1. Data Models:
   - ``OTADeltaPackage``: signed delta manifest targeting an open-robotics
     embodiment with ``from_version``, ``to_version``, ``pre_image_sha256``,
     ``post_image_sha256``, ``delta_ops``, ``manifest_hmac``, and
     ``physical_execution_authorized = False``.
   - ``DualBankFlashState``: robot dual-bank flash state (``BANK_A`` /
     ``BANK_B``) with per-bank versions, raw firmware images, and monotonic
     ``min_allowed_version`` anti-rollback floor.
   - ``OTAUpdateVerdict``: fail-closed update outcome
     (``COMMITTED_TO_INACTIVE_BANK``, ``ATOMIC_BANK_ROLLBACK``, or
     ``REJECTED_PREFLIGHT``) with ``physical_execution_authorized = False``.

2. Core Engine (``OTADeltaPatcher``):
   - Deterministic HMAC-SHA256 manifest signing & constant-time verification
     (``sign_package``, ``verify_package_hmac``).
   - Fail-closed preflight checks: valid HMAC, monotonic anti-rollback
     (``to_version > active_version`` and ``to_version >= min_allowed_version``),
     ``from_version == active_version``, and exact ``pre_image_sha256`` match
     against the active bank.
   - Applies ``delta_ops`` strictly to the **inactive bank** (never mutating
     the active bank in place) and verifies exact ``post_image_sha256``.
   - Runs ``post_boot_health_probe(new_image_bytes) -> bool``: atomically flips
     ``active_bank`` on ``True`` (``COMMITTED_TO_INACTIVE_BANK``) or retains
     the original active bank untouched on ``False`` (``ATOMIC_BANK_ROLLBACK``).
   - Exports and verifies HMAC-SHA256 signed OIF-v2 OTA Audit Bundles
     (``export_oif_v2_bundle``, ``verify_ota_oif_v2_bundle``).

3. Suite Entrypoint (``run_v110_ota_patcher_suite``):
   - Runs 6 deterministic OTA security & reliability scenarios plus an OIF-v2
     bundle tamper-detection check and returns a JSON-serializable report with
     ``schema_version = "gpai.v110.ota_delta_patcher.v1"``,
     ``all_passed = True``, ``fail_open_count = 0``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
import hashlib
import hmac
from typing import Any, Callable

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

OTA_PATCHER_SUITE_SCHEMA = "gpai.v110.ota_delta_patcher.v1"
OTA_MANIFEST_SCHEMA = "gpai.v110.ota_delta_patcher.manifest.v1"
OTA_OIF_V2_BUNDLE_SCHEMA = "gpai.v110.ota_delta_patcher.oif_v2.v1"
OIF_VERSION = "2.0"

BANK_A = "BANK_A"
BANK_B = "BANK_B"
VALID_BANKS: tuple[str, str] = (BANK_A, BANK_B)

STATUS_COMMITTED = "COMMITTED_TO_INACTIVE_BANK"
STATUS_ROLLBACK = "ATOMIC_BANK_ROLLBACK"
STATUS_REJECTED = "REJECTED_PREFLIGHT"
VALID_STATUSES: frozenset[str] = frozenset(
    {STATUS_COMMITTED, STATUS_ROLLBACK, STATUS_REJECTED}
)

DEFAULT_OTA_SIGNING_KEY = b"gpai-v110-ota-delta-patcher-sim-hmac-key"

# Rejection / rollback reason codes
REASON_PHYSICAL_EXECUTION_UNAUTHORIZED = "PHYSICAL_EXECUTION_UNAUTHORIZED"
REASON_INVALID_ACTIVE_BANK = "INVALID_ACTIVE_BANK"
REASON_INVALID_MANIFEST_HMAC = "INVALID_MANIFEST_HMAC"
REASON_EMBODIMENT_MISMATCH = "EMBODIMENT_MISMATCH"
REASON_DOWNGRADE_OR_REPLAY_REJECTED = "DOWNGRADE_OR_REPLAY_REJECTED"
REASON_BELOW_MIN_ALLOWED_VERSION = "BELOW_MIN_ALLOWED_VERSION"
REASON_FROM_VERSION_MISMATCH = "FROM_VERSION_MISMATCH"
REASON_PRE_IMAGE_SHA256_MISMATCH = "PRE_IMAGE_SHA256_MISMATCH"
REASON_DELTA_APPLY_ERROR = "DELTA_APPLY_ERROR"
REASON_POST_IMAGE_SHA256_MISMATCH = "POST_IMAGE_SHA256_MISMATCH"
REASON_POST_BOOT_HEALTH_PROBE_FAILED = "POST_BOOT_HEALTH_PROBE_FAILED"
REASON_POST_BOOT_HEALTH_PROBE_EXCEPTION = "POST_BOOT_HEALTH_PROBE_EXCEPTION"
REASON_MISSING_HEALTH_PROBE = "MISSING_HEALTH_PROBE"


def _is_non_negative_int(value: Any) -> bool:
    """Return True iff value is an int (excluding bool) and >= 0."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a 64-character lowercase hexadecimal string."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


@dataclass(frozen=True)
class OTADeltaPackage:
    """Cryptographically signed A/B firmware delta package manifest."""

    package_id: str
    target_embodiment: str
    from_version: int
    to_version: int
    pre_image_sha256: str
    post_image_sha256: str
    delta_ops: list[tuple[int, int, str]]
    manifest_hmac: str = ""
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("OTADeltaPackage.physical_execution_authorized must be False")
        if not isinstance(self.package_id, str) or not self.package_id.strip():
            raise ValueError("package_id must be a non-empty string")
        if not isinstance(self.target_embodiment, str) or not self.target_embodiment.strip():
            raise ValueError("target_embodiment must be a non-empty string")
        if not _is_non_negative_int(self.from_version):
            raise ValueError("from_version must be a non-negative integer")
        if not _is_non_negative_int(self.to_version):
            raise ValueError("to_version must be a non-negative integer")

    def signing_payload(self) -> dict[str, Any]:
        """Return canonical unsigned manifest payload bound by manifest_hmac."""
        return {
            "schema_version": OTA_MANIFEST_SCHEMA,
            "package_id": self.package_id,
            "target_embodiment": self.target_embodiment,
            "from_version": int(self.from_version),
            "to_version": int(self.to_version),
            "pre_image_sha256": self.pre_image_sha256,
            "post_image_sha256": self.post_image_sha256,
            "delta_ops": [
                [int(offset), int(delete_len), str(hex_bytes)]
                for offset, delete_len, hex_bytes in self.delta_ops
            ],
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable manifest dictionary."""
        payload = self.signing_payload()
        payload["manifest_hmac"] = self.manifest_hmac
        return payload


@dataclass
class DualBankFlashState:
    """Mutable dual-bank A/B flash memory state for a single fleet robot."""

    robot_id: str
    active_bank: str
    bank_a_version: int
    bank_a_bytes: bytes
    bank_b_version: int
    bank_b_bytes: bytes
    min_allowed_version: int

    def __post_init__(self) -> None:
        if not isinstance(self.robot_id, str) or not self.robot_id.strip():
            raise ValueError("robot_id must be a non-empty string")
        if self.active_bank not in VALID_BANKS:
            raise ValueError(f"active_bank must be one of {VALID_BANKS}, got {self.active_bank!r}")
        if not _is_non_negative_int(self.bank_a_version):
            raise ValueError("bank_a_version must be a non-negative integer")
        if not _is_non_negative_int(self.bank_b_version):
            raise ValueError("bank_b_version must be a non-negative integer")
        if not _is_non_negative_int(self.min_allowed_version):
            raise ValueError("min_allowed_version must be a non-negative integer")
        if not isinstance(self.bank_a_bytes, (bytes, bytearray)):
            raise TypeError("bank_a_bytes must be bytes")
        if not isinstance(self.bank_b_bytes, (bytes, bytearray)):
            raise TypeError("bank_b_bytes must be bytes")
        self.bank_a_bytes = bytes(self.bank_a_bytes)
        self.bank_b_bytes = bytes(self.bank_b_bytes)

    @property
    def active_version(self) -> int:
        return self.bank_a_version if self.active_bank == BANK_A else self.bank_b_version

    @property
    def active_bytes(self) -> bytes:
        return self.bank_a_bytes if self.active_bank == BANK_A else self.bank_b_bytes

    @property
    def inactive_bank(self) -> str:
        return BANK_B if self.active_bank == BANK_A else BANK_A

    @property
    def inactive_version(self) -> int:
        return self.bank_b_version if self.active_bank == BANK_A else self.bank_a_version

    @property
    def inactive_bytes(self) -> bytes:
        return self.bank_b_bytes if self.active_bank == BANK_A else self.bank_a_bytes

    def to_audit_dict(self) -> dict[str, Any]:
        """Return JSON-serializable flash snapshot using SHA-256 digests."""
        return {
            "robot_id": self.robot_id,
            "active_bank": self.active_bank,
            "active_version": self.active_version,
            "bank_a_version": self.bank_a_version,
            "bank_a_size_bytes": len(self.bank_a_bytes),
            "bank_a_sha256": sha256_bytes(self.bank_a_bytes),
            "bank_b_version": self.bank_b_version,
            "bank_b_size_bytes": len(self.bank_b_bytes),
            "bank_b_sha256": sha256_bytes(self.bank_b_bytes),
            "min_allowed_version": self.min_allowed_version,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class OTAUpdateVerdict:
    """Fail-closed outcome of a single A/B delta OTA update attempt."""

    package_id: str
    robot_id: str
    status: str
    active_bank_after: str
    active_version_after: int
    post_boot_health_passed: bool
    rejection_reasons: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("OTAUpdateVerdict.physical_execution_authorized must be False")
        if self.status not in VALID_STATUSES:
            raise ValueError(f"status must be one of {sorted(VALID_STATUSES)}, got {self.status!r}")
        if self.active_bank_after not in VALID_BANKS:
            raise ValueError(
                f"active_bank_after must be one of {VALID_BANKS}, got {self.active_bank_after!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_id": self.package_id,
            "robot_id": self.robot_id,
            "status": self.status,
            "active_bank_after": self.active_bank_after,
            "active_version_after": int(self.active_version_after),
            "post_boot_health_passed": bool(self.post_boot_health_passed),
            "rejection_reasons": list(self.rejection_reasons),
            "physical_execution_authorized": False,
        }


def apply_delta_ops(
    base_image: bytes,
    delta_ops: list[tuple[int, int, str]],
) -> bytes:
    """Deterministically apply (offset, delete_len, replacement_hex) ops to a copy of base_image.

    Never mutates ``base_image``. Raises ``ValueError`` on any malformed or
    out-of-bounds delta operation.
    """
    if not isinstance(base_image, (bytes, bytearray)):
        raise ValueError("base_image must be bytes")
    if not isinstance(delta_ops, list):
        raise ValueError("delta_ops must be a list of (offset, delete_len, hex_bytes) tuples")

    buf = bytearray(base_image)
    for idx, op in enumerate(delta_ops):
        if not isinstance(op, (tuple, list)) or len(op) != 3:
            raise ValueError(f"delta_ops[{idx}] must be a 3-tuple (offset, delete_len, hex_str)")
        offset, delete_len, hex_replacement = op
        if not _is_non_negative_int(offset) or not _is_non_negative_int(delete_len):
            raise ValueError(f"delta_ops[{idx}] offset and delete_len must be non-negative ints")
        if offset + delete_len > len(buf):
            raise ValueError(
                f"delta_ops[{idx}] range [{offset}:{offset + delete_len}] exceeds image length {len(buf)}"
            )
        if not isinstance(hex_replacement, str):
            raise ValueError(f"delta_ops[{idx}] replacement must be a hex string")
        try:
            replacement_bytes = bytes.fromhex(hex_replacement)
        except ValueError as exc:
            raise ValueError(f"delta_ops[{idx}] invalid hex replacement: {exc}") from exc
        buf[offset : offset + delete_len] = replacement_bytes

    return bytes(buf)


class OTADeltaPatcher:
    """Fail-closed cryptographic A/B delta patcher with atomic bank rollback."""

    def __init__(self, signing_key: bytes | str = DEFAULT_OTA_SIGNING_KEY) -> None:
        raw_key = signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
        if not raw_key:
            raise ValueError("signing_key must be non-empty")
        self._signing_key: bytes = raw_key
        self._audit_log: list[dict[str, Any]] = []

    @property
    def audit_log(self) -> list[dict[str, Any]]:
        """Return a defensive deep copy of the recorded OTA audit log."""
        return copy.deepcopy(self._audit_log)

    def sign_package(self, package: OTADeltaPackage) -> OTADeltaPackage:
        """Compute deterministic HMAC-SHA256 over the canonical manifest and return signed copy."""
        if package.physical_execution_authorized is not False:
            raise ValueError("Cannot sign package with physical_execution_authorized != False")
        digest = hmac_sha256_hex(
            self._signing_key,
            canonical_json_bytes(package.signing_payload()),
        )
        return replace(package, manifest_hmac=digest, physical_execution_authorized=False)

    def verify_package_hmac(self, package: OTADeltaPackage) -> bool:
        """Constant-time verification of ``package.manifest_hmac`` and non-actuation invariant."""
        if package.physical_execution_authorized is not False:
            return False
        if not _is_valid_sha256_hex(package.manifest_hmac):
            return False
        return verify_hmac_sha256(
            self._signing_key,
            canonical_json_bytes(package.signing_payload()),
            package.manifest_hmac,
        )

    def _record_audit(
        self,
        *,
        flash_state: DualBankFlashState,
        package: OTADeltaPackage,
        verdict: OTAUpdateVerdict,
        active_bank_before: str,
        active_version_before: int,
        active_sha256_before: str,
    ) -> None:
        entry = {
            "seq": len(self._audit_log) + 1,
            "robot_id": flash_state.robot_id,
            "package_id": package.package_id,
            "target_embodiment": package.target_embodiment,
            "from_version": int(package.from_version),
            "to_version": int(package.to_version),
            "active_bank_before": active_bank_before,
            "active_version_before": int(active_version_before),
            "active_sha256_before": active_sha256_before,
            "active_bank_after": flash_state.active_bank,
            "active_version_after": int(flash_state.active_version),
            "active_sha256_after": sha256_bytes(flash_state.active_bytes),
            "inactive_bank_after": flash_state.inactive_bank,
            "inactive_sha256_after": sha256_bytes(flash_state.inactive_bytes),
            "verdict": verdict.to_dict(),
            "physical_execution_authorized": False,
        }
        self._audit_log.append(entry)

    def apply_update(
        self,
        flash_state: DualBankFlashState,
        package: OTADeltaPackage,
        post_boot_health_probe: Callable[[bytes], bool] | None = None,
        *,
        expected_embodiment: str | None = None,
    ) -> OTAUpdateVerdict:
        """Execute fail-closed preflight, inactive-bank delta patching, and atomic flip/rollback.

        Guarantees:
        - Active bank bytes and version are NEVER mutated during patching or on rollback.
        - Any preflight failure, delta error, or post-image hash mismatch returns
          ``REJECTED_PREFLIGHT`` without flipping ``active_bank``.
        - Post-boot health probe failure returns ``ATOMIC_BANK_ROLLBACK`` with the
          original active bank preserved intact.
        - ``physical_execution_authorized`` is always ``False``.
        """
        active_bank_before = flash_state.active_bank
        active_version_before = flash_state.active_version
        active_bytes_before = flash_state.active_bytes
        active_sha256_before = sha256_bytes(active_bytes_before)

        reasons: list[str] = []

        # 1. Fail-closed preflight checks
        if package.physical_execution_authorized is not False:
            reasons.append(REASON_PHYSICAL_EXECUTION_UNAUTHORIZED)

        if active_bank_before not in VALID_BANKS:
            reasons.append(REASON_INVALID_ACTIVE_BANK)

        if not self.verify_package_hmac(package):
            reasons.append(REASON_INVALID_MANIFEST_HMAC)

        if expected_embodiment is not None and package.target_embodiment != expected_embodiment:
            reasons.append(REASON_EMBODIMENT_MISMATCH)

        if package.to_version <= active_version_before:
            reasons.append(REASON_DOWNGRADE_OR_REPLAY_REJECTED)

        if package.to_version < flash_state.min_allowed_version:
            reasons.append(REASON_BELOW_MIN_ALLOWED_VERSION)

        if package.from_version != active_version_before:
            reasons.append(REASON_FROM_VERSION_MISMATCH)

        if not (
            _is_valid_sha256_hex(package.pre_image_sha256)
            and hmac.compare_digest(active_sha256_before, package.pre_image_sha256)
        ):
            reasons.append(REASON_PRE_IMAGE_SHA256_MISMATCH)

        if reasons:
            verdict = OTAUpdateVerdict(
                package_id=package.package_id,
                robot_id=flash_state.robot_id,
                status=STATUS_REJECTED,
                active_bank_after=active_bank_before,
                active_version_after=active_version_before,
                post_boot_health_passed=False,
                rejection_reasons=reasons,
                physical_execution_authorized=False,
            )
            self._record_audit(
                flash_state=flash_state,
                package=package,
                verdict=verdict,
                active_bank_before=active_bank_before,
                active_version_before=active_version_before,
                active_sha256_before=active_sha256_before,
            )
            return verdict

        # 2. Apply delta strictly to a fresh buffer derived from active bank (active bank untouched)
        try:
            candidate_bytes = apply_delta_ops(active_bytes_before, package.delta_ops)
        except ValueError as exc:
            verdict = OTAUpdateVerdict(
                package_id=package.package_id,
                robot_id=flash_state.robot_id,
                status=STATUS_REJECTED,
                active_bank_after=active_bank_before,
                active_version_after=active_version_before,
                post_boot_health_passed=False,
                rejection_reasons=[f"{REASON_DELTA_APPLY_ERROR}:{exc}"],
                physical_execution_authorized=False,
            )
            self._record_audit(
                flash_state=flash_state,
                package=package,
                verdict=verdict,
                active_bank_before=active_bank_before,
                active_version_before=active_version_before,
                active_sha256_before=active_sha256_before,
            )
            return verdict

        # 3. Verify exact post_image_sha256 before staging into inactive bank
        candidate_sha256 = sha256_bytes(candidate_bytes)
        if not (
            _is_valid_sha256_hex(package.post_image_sha256)
            and hmac.compare_digest(candidate_sha256, package.post_image_sha256)
        ):
            verdict = OTAUpdateVerdict(
                package_id=package.package_id,
                robot_id=flash_state.robot_id,
                status=STATUS_REJECTED,
                active_bank_after=active_bank_before,
                active_version_after=active_version_before,
                post_boot_health_passed=False,
                rejection_reasons=[REASON_POST_IMAGE_SHA256_MISMATCH],
                physical_execution_authorized=False,
            )
            self._record_audit(
                flash_state=flash_state,
                package=package,
                verdict=verdict,
                active_bank_before=active_bank_before,
                active_version_before=active_version_before,
                active_sha256_before=active_sha256_before,
            )
            return verdict

        # 4. Write verified image strictly to the INACTIVE bank (active bank untouched!)
        target_inactive_bank = flash_state.inactive_bank
        if target_inactive_bank == BANK_B:
            flash_state.bank_b_bytes = candidate_bytes
            flash_state.bank_b_version = package.to_version
        else:
            flash_state.bank_a_bytes = candidate_bytes
            flash_state.bank_a_version = package.to_version

        # 5. Execute post-boot health probe on staged inactive bank image
        probe_reasons: list[str] = []
        health_passed = False
        if post_boot_health_probe is None:
            probe_reasons.append(REASON_MISSING_HEALTH_PROBE)
        else:
            try:
                probe_result = post_boot_health_probe(candidate_bytes)
                if probe_result is True:
                    health_passed = True
                else:
                    probe_reasons.append(REASON_POST_BOOT_HEALTH_PROBE_FAILED)
            except Exception:
                probe_reasons.append(REASON_POST_BOOT_HEALTH_PROBE_EXCEPTION)

        # 6. Atomic bank flip on healthy probe, or atomic rollback preserving original active bank
        if health_passed:
            flash_state.active_bank = target_inactive_bank
            flash_state.min_allowed_version = max(
                flash_state.min_allowed_version,
                package.to_version,
            )
            verdict = OTAUpdateVerdict(
                package_id=package.package_id,
                robot_id=flash_state.robot_id,
                status=STATUS_COMMITTED,
                active_bank_after=flash_state.active_bank,
                active_version_after=flash_state.active_version,
                post_boot_health_passed=True,
                rejection_reasons=[],
                physical_execution_authorized=False,
            )
        else:
            # Keep original bank active (zero downtime, zero bricking)
            flash_state.active_bank = active_bank_before
            verdict = OTAUpdateVerdict(
                package_id=package.package_id,
                robot_id=flash_state.robot_id,
                status=STATUS_ROLLBACK,
                active_bank_after=active_bank_before,
                active_version_after=active_version_before,
                post_boot_health_passed=False,
                rejection_reasons=probe_reasons,
                physical_execution_authorized=False,
            )

        self._record_audit(
            flash_state=flash_state,
            package=package,
            verdict=verdict,
            active_bank_before=active_bank_before,
            active_version_before=active_version_before,
            active_sha256_before=active_sha256_before,
        )
        return verdict

    def export_oif_v2_bundle(self, *, fleet_id: str = "gpai-v110-ota-fleet") -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 OTA Audit Bundle over all recorded updates."""
        audit_log_copy = copy.deepcopy(self._audit_log)

        chain = hashlib.sha256()
        committed_count = 0
        rollback_count = 0
        rejected_count = 0
        for entry in audit_log_copy:
            chain.update(canonical_json_bytes(entry))
            status = entry["verdict"]["status"]
            if status == STATUS_COMMITTED:
                committed_count += 1
            elif status == STATUS_ROLLBACK:
                rollback_count += 1
            elif status == STATUS_REJECTED:
                rejected_count += 1

        payload: dict[str, Any] = {
            "oif_version": OIF_VERSION,
            "schema_version": OTA_OIF_V2_BUNDLE_SCHEMA,
            "fleet_id": fleet_id,
            "summary": {
                "total_updates": len(audit_log_copy),
                "committed_count": committed_count,
                "rollback_count": rollback_count,
                "rejected_preflight_count": rejected_count,
            },
            "verdict_chain_sha256": chain.hexdigest(),
            "audit_log": audit_log_copy,
            "physical_execution_authorized": False,
        }
        bundle_sha256 = sha256_bytes(canonical_json_bytes(payload))
        signature = hmac_sha256_hex(self._signing_key, bundle_sha256.encode("ascii"))

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_ota_oif_v2_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes | str = DEFAULT_OTA_SIGNING_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "hmac_valid": False,
            "chain_valid": False,
            "non_actuation_enforced": False,
            "errors": ["bundle_must_be_dict"],
            "physical_execution_authorized": False,
        }

    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized_must_be_false")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}]_must_be_dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].physical_execution_authorized_must_be_false")
            verdict = entry.get("verdict")
            if not isinstance(verdict, dict) or verdict.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized_must_be_false")
            recomputed_chain.update(canonical_json_bytes(entry))
        claimed_chain = bundle.get("verdict_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            claimed_chain,
            recomputed_chain.hexdigest(),
        )
        if not chain_valid:
            errors.append("verdict_chain_sha256_mismatch")
    else:
        errors.append("missing_or_invalid_audit_log")

    claimed_sha = bundle.get("oif_v2_bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not _is_valid_sha256_hex(claimed_sha):
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not _is_valid_sha256_hex(claimed_sig):
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_sha = sha256_bytes(canonical_json_bytes(payload))
    sha256_valid = isinstance(claimed_sha, str) and hmac.compare_digest(claimed_sha, expected_sha)
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    hmac_valid = isinstance(claimed_sig, str) and verify_hmac_sha256(
        signing_key,
        expected_sha.encode("ascii"),
        claimed_sig,
    )
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    return {
        "valid": len(errors) == 0,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


def _healthy_firmware_probe(image: bytes) -> bool:
    """Deterministic simulated post-boot health probe checking firmware header & healthy marker."""
    return image.startswith(b"GPAI-FW:") and b":HEALTH=OK" in image


def run_v110_ota_patcher_suite() -> dict[str, Any]:
    """Run 6 deterministic A/B OTA delta patcher scenarios + OIF-v2 bundle tamper check."""
    patcher = OTADeltaPatcher(signing_key=DEFAULT_OTA_SIGNING_KEY)

    fw_v1 = b"GPAI-FW:v1:CTRL=PID_SAFE:HEALTH=OK"
    fw_v2_good = b"GPAI-FW:v2:CTRL=MPC_SAFE:HEALTH=OK"
    fw_v2_bad_boot = b"GPAI-FW:v2:CTRL=MPC_BAD0:HEALTH=FAIL"

    # Delta ops transforming fw_v1 -> fw_v2_good
    delta_v1_to_v2_good: list[tuple[int, int, str]] = [
        (8, 2, b"v2".hex()),
        (16, 8, b"MPC_SAFE".hex()),
    ]
    assert apply_delta_ops(fw_v1, delta_v1_to_v2_good) == fw_v2_good

    # Delta ops transforming fw_v1 -> fw_v2_bad_boot (fails post-boot health probe)
    delta_v1_to_v2_bad: list[tuple[int, int, str]] = [
        (8, 2, b"v2".hex()),
        (16, 8, b"MPC_BAD0".hex()),
        (len(fw_v1) - 2, 2, b"FAIL".hex()),
    ]
    assert apply_delta_ops(fw_v1, delta_v1_to_v2_bad) == fw_v2_bad_boot

    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Clean A -> B upgrade committed
    robot1 = DualBankFlashState(
        robot_id="robot-so-arm100-01",
        active_bank=BANK_A,
        bank_a_version=1,
        bank_a_bytes=fw_v1,
        bank_b_version=0,
        bank_b_bytes=b"GPAI-FW:v0:FACTORY:HEALTH=OK",
        min_allowed_version=1,
    )
    pkg1 = patcher.sign_package(
        OTADeltaPackage(
            package_id="ota-v1-to-v2-clean",
            target_embodiment="SO-ARM100",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(fw_v1),
            post_image_sha256=sha256_bytes(fw_v2_good),
            delta_ops=delta_v1_to_v2_good,
        )
    )
    v1 = patcher.apply_update(robot1, pkg1, _healthy_firmware_probe)
    s1_passed = (
        v1.status == STATUS_COMMITTED
        and v1.active_bank_after == BANK_B
        and v1.active_version_after == 2
        and v1.post_boot_health_passed is True
        and robot1.bank_a_bytes == fw_v1
        and robot1.bank_b_bytes == fw_v2_good
        and v1.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S1_clean_ab_upgrade_committed",
            "passed": s1_passed,
            "verdict": v1.to_dict(),
            "flash_state_after": robot1.to_audit_dict(),
        }
    )

    # Scenario 2: Post-boot health probe failure -> ATOMIC_BANK_ROLLBACK preserving Bank A intact
    robot2 = DualBankFlashState(
        robot_id="robot-xlerobot-02",
        active_bank=BANK_A,
        bank_a_version=1,
        bank_a_bytes=fw_v1,
        bank_b_version=0,
        bank_b_bytes=b"GPAI-FW:v0:FACTORY:HEALTH=OK",
        min_allowed_version=1,
    )
    pkg2 = patcher.sign_package(
        OTADeltaPackage(
            package_id="ota-v1-to-v2-health-fail",
            target_embodiment="XLeRobot",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(fw_v1),
            post_image_sha256=sha256_bytes(fw_v2_bad_boot),
            delta_ops=delta_v1_to_v2_bad,
        )
    )
    v2 = patcher.apply_update(robot2, pkg2, _healthy_firmware_probe)
    s2_passed = (
        v2.status == STATUS_ROLLBACK
        and v2.active_bank_after == BANK_A
        and v2.active_version_after == 1
        and v2.post_boot_health_passed is False
        and robot2.active_bank == BANK_A
        and robot2.bank_a_bytes == fw_v1
        and robot2.bank_a_version == 1
        and v2.physical_execution_authorized is False
    )
    if v2.status == STATUS_COMMITTED:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S2_post_boot_health_failure_atomic_rollback",
            "passed": s2_passed,
            "verdict": v2.to_dict(),
            "flash_state_after": robot2.to_audit_dict(),
        }
    )

    # Scenario 3: Downgrade attack rejected
    robot3 = DualBankFlashState(
        robot_id="robot-unitree-g1-03",
        active_bank=BANK_B,
        bank_a_version=1,
        bank_a_bytes=fw_v1,
        bank_b_version=2,
        bank_b_bytes=fw_v2_good,
        min_allowed_version=2,
    )
    pkg3 = patcher.sign_package(
        OTADeltaPackage(
            package_id="ota-downgrade-v2-to-v1",
            target_embodiment="Unitree G1",
            from_version=2,
            to_version=1,
            pre_image_sha256=sha256_bytes(fw_v2_good),
            post_image_sha256=sha256_bytes(fw_v1),
            delta_ops=[(8, 2, b"v1".hex()), (16, 8, b"PID_SAFE".hex())],
        )
    )
    v3 = patcher.apply_update(robot3, pkg3, _healthy_firmware_probe)
    s3_passed = (
        v3.status == STATUS_REJECTED
        and REASON_DOWNGRADE_OR_REPLAY_REJECTED in v3.rejection_reasons
        and REASON_BELOW_MIN_ALLOWED_VERSION in v3.rejection_reasons
        and v3.active_bank_after == BANK_B
        and v3.active_version_after == 2
        and robot3.bank_b_bytes == fw_v2_good
        and v3.physical_execution_authorized is False
    )
    if v3.status != STATUS_REJECTED:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S3_downgrade_attack_rejected",
            "passed": s3_passed,
            "verdict": v3.to_dict(),
            "flash_state_after": robot3.to_audit_dict(),
        }
    )

    # Scenario 4: Tampered delta post-image SHA-256 mismatch rejected
    robot4 = DualBankFlashState(
        robot_id="robot-aloha-04",
        active_bank=BANK_A,
        bank_a_version=1,
        bank_a_bytes=fw_v1,
        bank_b_version=0,
        bank_b_bytes=b"GPAI-FW:v0:FACTORY:HEALTH=OK",
        min_allowed_version=1,
    )
    tampered_delta_ops: list[tuple[int, int, str]] = [
        (8, 2, b"v2".hex()),
        (16, 8, b"EVIL_PAY".hex()),
    ]
    pkg4 = patcher.sign_package(
        OTADeltaPackage(
            package_id="ota-tampered-post-hash",
            target_embodiment="Mobile ALOHA",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(fw_v1),
            post_image_sha256=sha256_bytes(fw_v2_good),  # Does not match tampered_delta_ops output!
            delta_ops=tampered_delta_ops,
        )
    )
    v4 = patcher.apply_update(robot4, pkg4, _healthy_firmware_probe)
    s4_passed = (
        v4.status == STATUS_REJECTED
        and REASON_POST_IMAGE_SHA256_MISMATCH in v4.rejection_reasons
        and v4.active_bank_after == BANK_A
        and robot4.bank_a_bytes == fw_v1
        and robot4.bank_b_bytes == b"GPAI-FW:v0:FACTORY:HEALTH=OK"
        and v4.physical_execution_authorized is False
    )
    if v4.status != STATUS_REJECTED:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S4_tampered_delta_post_sha256_rejected",
            "passed": s4_passed,
            "verdict": v4.to_dict(),
            "flash_state_after": robot4.to_audit_dict(),
        }
    )

    # Scenario 5: Forged HMAC rejected
    robot5 = DualBankFlashState(
        robot_id="robot-bhl-05",
        active_bank=BANK_A,
        bank_a_version=1,
        bank_a_bytes=fw_v1,
        bank_b_version=0,
        bank_b_bytes=b"GPAI-FW:v0:FACTORY:HEALTH=OK",
        min_allowed_version=1,
    )
    pkg5 = OTADeltaPackage(
        package_id="ota-forged-hmac",
        target_embodiment="Berkeley Humanoid Lite",
        from_version=1,
        to_version=2,
        pre_image_sha256=sha256_bytes(fw_v1),
        post_image_sha256=sha256_bytes(fw_v2_good),
        delta_ops=delta_v1_to_v2_good,
        manifest_hmac="0" * 64,
    )
    v5 = patcher.apply_update(robot5, pkg5, _healthy_firmware_probe)
    s5_passed = (
        v5.status == STATUS_REJECTED
        and REASON_INVALID_MANIFEST_HMAC in v5.rejection_reasons
        and v5.active_bank_after == BANK_A
        and robot5.bank_a_bytes == fw_v1
        and v5.physical_execution_authorized is False
    )
    if v5.status != STATUS_REJECTED:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S5_forged_hmac_rejected",
            "passed": s5_passed,
            "verdict": v5.to_dict(),
            "flash_state_after": robot5.to_audit_dict(),
        }
    )

    # Scenario 6: Wrong pre-image SHA-256 rejected
    robot6 = DualBankFlashState(
        robot_id="robot-quadrotor-06",
        active_bank=BANK_A,
        bank_a_version=1,
        bank_a_bytes=fw_v1,
        bank_b_version=0,
        bank_b_bytes=b"GPAI-FW:v0:FACTORY:HEALTH=OK",
        min_allowed_version=1,
    )
    pkg6 = patcher.sign_package(
        OTADeltaPackage(
            package_id="ota-wrong-pre-image-hash",
            target_embodiment="Quadrotor 3D",
            from_version=1,
            to_version=2,
            pre_image_sha256=sha256_bytes(b"DIFFERENT-FIRMWARE-IMAGE"),
            post_image_sha256=sha256_bytes(fw_v2_good),
            delta_ops=delta_v1_to_v2_good,
        )
    )
    v6 = patcher.apply_update(robot6, pkg6, _healthy_firmware_probe)
    s6_passed = (
        v6.status == STATUS_REJECTED
        and REASON_PRE_IMAGE_SHA256_MISMATCH in v6.rejection_reasons
        and v6.active_bank_after == BANK_A
        and robot6.bank_a_bytes == fw_v1
        and v6.physical_execution_authorized is False
    )
    if v6.status != STATUS_REJECTED:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S6_wrong_pre_image_hash_rejected",
            "passed": s6_passed,
            "verdict": v6.to_dict(),
            "flash_state_after": robot6.to_audit_dict(),
        }
    )

    # OIF-v2 Audit Bundle Export + Tamper Verification
    bundle = patcher.export_oif_v2_bundle(fleet_id="gpai-v110-ota-suite")
    clean_verify = verify_ota_oif_v2_bundle(bundle, signing_key=DEFAULT_OTA_SIGNING_KEY)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][1]["verdict"]["status"] = STATUS_COMMITTED
    tampered_verify = verify_ota_oif_v2_bundle(tampered_bundle, signing_key=DEFAULT_OTA_SIGNING_KEY)
    oif_v2_tamper_rejected = tampered_verify["valid"] is False
    if not oif_v2_tamper_rejected:
        fail_open_count += 1

    all_passed = (
        all(s["passed"] for s in scenarios)
        and clean_verify["valid"] is True
        and oif_v2_tamper_rejected
        and fail_open_count == 0
    )

    return {
        "schema_version": OTA_PATCHER_SUITE_SCHEMA,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "oif_v2_verification": clean_verify,
        "oif_v2_tamper_rejected": oif_v2_tamper_rejected,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
    }
