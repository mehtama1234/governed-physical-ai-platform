"""Automated Deterministic FMEA / STPA Hazard-Matrix & Residual-Risk Analyzer (GPAI v110.0.0 WS3).

Evaluates robotics and physical-AI fleets against a deterministic 10-class
FMEA (Failure Modes and Effects Analysis) and STPA (Systems-Theoretic Process
Analysis) hazard matrix, producing cryptographically sealed, fail-closed
residual-risk dossiers.

Supported 10 Hazard Classes:
  1. actuator_runaway
  2. sensor_spoof
  3. thermal_runaway
  4. hrc_cranial_impact
  5. vla_hallucination
  6. wan_partition
  7. pcr_tamper
  8. canfd_jitter
  9. battery_sag
  10. geofence_breach

Key security and assurance invariants:
  - Zero third-party Python dependencies (Python 3.12 stdlib only).
  - Exact RPN computation:
      initial_rpn  = severity * initial_occurrence * initial_detection
      residual_rpn = severity * residual_occurrence * residual_detection
  - Fail-closed release gate (sets ``release_blocked = True``) when:
      * Any FMEA rating is outside ``1..10`` (``INVALID_FMEA_RATING``).
      * Any hazard lacks verified mitigation (``UNVERIFIED_MITIGATION``).
      * Any hazard exceeds ``max_rpn_ceiling`` (default 80)
        (``RESIDUAL_RPN_EXCEEDS_CEILING``).
      * Any catastrophic hazard (``severity >= 9``) lacks verified mitigation
        or has ``residual_rpn > 60`` (``CATASTROPHIC_HAZARD_UNCONTAINED``).
      * Hazard matrix is empty, contains unknown categories, or duplicates IDs.
  - Deterministic domain-separated SHA-256 Merkle root over all hazard entries
    and HMAC-SHA256 dossier sealing (``verify_fmea_stpa_dossier``).
  - Claim boundary: ``physical_execution_authorized`` is unconditionally
    ``False`` on every hazard assessment, STPA/FMEA dossier, and suite output.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
import re
from typing import Any

SCHEMA_VERSION = "gpai.v110.fmea_stpa.v1"

DEFAULT_FMEA_HMAC_KEY = "gpai-v110-fmea-stpa-deterministic-key-v1"
DEFAULT_MAX_RPN_CEILING = 80
DEFAULT_CATASTROPHIC_SEVERITY_THRESHOLD = 9
DEFAULT_CATASTROPHIC_RPN_CEILING = 60

_HAZARD_LEAF_DOMAIN_PREFIX = "gpai.v110.fmea.hazard.leaf.v1|"
_MERKLE_NODE_DOMAIN_PREFIX = "gpai.v110.fmea.merkle.node.v1|"
_MERKLE_EMPTY_DOMAIN_PREFIX = "gpai.v110.fmea.merkle.empty.v1|"
_DOSSIER_ID_DOMAIN_PREFIX = "gpai.v110.fmea.dossier.id.v1|"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

HAZARD_CATEGORIES: tuple[str, ...] = (
    "actuator_runaway",
    "sensor_spoof",
    "thermal_runaway",
    "hrc_cranial_impact",
    "vla_hallucination",
    "wan_partition",
    "pcr_tamper",
    "canfd_jitter",
    "battery_sag",
    "geofence_breach",
)

HAZARD_CATEGORY_SET: frozenset[str] = frozenset(HAZARD_CATEGORIES)

REASON_UNVERIFIED_MITIGATION = "UNVERIFIED_MITIGATION"
REASON_RESIDUAL_RPN_EXCEEDS_CEILING = "RESIDUAL_RPN_EXCEEDS_CEILING"
REASON_CATASTROPHIC_HAZARD_UNCONTAINED = "CATASTROPHIC_HAZARD_UNCONTAINED"
REASON_INVALID_FMEA_RATING = "INVALID_FMEA_RATING"
REASON_UNKNOWN_HAZARD_CATEGORY = "UNKNOWN_HAZARD_CATEGORY"
REASON_EMPTY_HAZARD_MATRIX = "EMPTY_HAZARD_MATRIX"
REASON_DUPLICATE_HAZARD_ID = "DUPLICATE_HAZARD_ID"


# ---------------------------------------------------------------------------
# Pure-Stdlib Canonical JSON & Cryptographic Helpers
# ---------------------------------------------------------------------------


def _canonical_json_str(value: Any) -> str:
    """Serialize a JSON-compatible value into deterministic canonical form."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _canonical_json_bytes(value: Any) -> bytes:
    return _canonical_json_str(value).encode("utf-8")


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _normalize_hmac_key(hmac_key: str | bytes) -> bytes:
    if isinstance(hmac_key, bytes):
        return hmac_key
    if isinstance(hmac_key, str):
        return hmac_key.encode("utf-8")
    raise TypeError("hmac_key must be str or bytes")


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _is_valid_fmea_rating(value: Any) -> bool:
    """Return True iff value is a strict integer (not bool) in 1..10."""
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 10


def _compute_merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Compute a deterministic domain-separated SHA-256 binary Merkle root."""
    if not leaf_hashes:
        return _sha256_hex(_MERKLE_EMPTY_DOMAIN_PREFIX)
    level = list(leaf_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            combined = f"{_MERKLE_NODE_DOMAIN_PREFIX}{level[idx]}|{level[idx + 1]}"
            next_level.append(_sha256_hex(combined))
        level = next_level
    return level[0]


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HazardEntry:
    """Single FMEA / STPA hazard row with initial and mitigated risk ratings."""

    hazard_id: str
    category: str
    unsafe_control_action: str
    severity: int
    initial_occurrence: int
    initial_detection: int
    gpai_mitigation_layer: str
    residual_occurrence: int
    residual_detection: int
    mitigation_verified: bool

    @property
    def initial_rpn(self) -> int:
        return int(self.severity) * int(self.initial_occurrence) * int(self.initial_detection)

    @property
    def residual_rpn(self) -> int:
        return int(self.severity) * int(self.residual_occurrence) * int(self.residual_detection)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hazard_id": self.hazard_id,
            "category": self.category,
            "unsafe_control_action": self.unsafe_control_action,
            "severity": self.severity,
            "initial_occurrence": self.initial_occurrence,
            "initial_detection": self.initial_detection,
            "gpai_mitigation_layer": self.gpai_mitigation_layer,
            "residual_occurrence": self.residual_occurrence,
            "residual_detection": self.residual_detection,
            "mitigation_verified": self.mitigation_verified,
        }


@dataclass(frozen=True)
class HazardAssessment:
    """Deterministic per-hazard STPA/FMEA evaluation result."""

    hazard_id: str
    category: str
    unsafe_control_action: str
    gpai_mitigation_layer: str
    severity: int
    initial_rpn: int
    residual_rpn: int
    rpn_reduction_pct: float
    mitigation_verified: bool
    catastrophic: bool
    compliant: bool
    blocking_reasons: list[str]
    entry_leaf_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "hazard_id": self.hazard_id,
            "category": self.category,
            "unsafe_control_action": self.unsafe_control_action,
            "gpai_mitigation_layer": self.gpai_mitigation_layer,
            "severity": self.severity,
            "initial_rpn": self.initial_rpn,
            "residual_rpn": self.residual_rpn,
            "rpn_reduction_pct": self.rpn_reduction_pct,
            "mitigation_verified": self.mitigation_verified,
            "catastrophic": self.catastrophic,
            "compliant": self.compliant,
            "blocking_reasons": list(self.blocking_reasons),
            "entry_leaf_sha256": self.entry_leaf_sha256,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class FMEARiskDossier:
    """Cryptographically sealed fleet-level FMEA / STPA residual-risk dossier."""

    dossier_id: str
    fleet_id: str
    total_hazards: int
    mean_initial_rpn: float
    mean_residual_rpn: float
    max_residual_rpn: int
    rpn_reduction_pct: float
    release_blocked: bool
    blocking_reasons: list[str]
    merkle_root_sha256: str
    dossier_hmac: str
    physical_execution_authorized: bool = False
    schema_version: str = SCHEMA_VERSION
    max_rpn_ceiling: int = DEFAULT_MAX_RPN_CEILING
    catastrophic_rpn_ceiling: int = DEFAULT_CATASTROPHIC_RPN_CEILING
    hazard_assessments: list[dict[str, Any]] = field(default_factory=list)
    hazards: list[dict[str, Any]] = field(default_factory=list)

    def to_signing_payload(self) -> dict[str, Any]:
        """Return canonical payload covered by ``dossier_hmac``."""
        return {
            "schema_version": self.schema_version,
            "dossier_id": self.dossier_id,
            "fleet_id": self.fleet_id,
            "total_hazards": self.total_hazards,
            "mean_initial_rpn": self.mean_initial_rpn,
            "mean_residual_rpn": self.mean_residual_rpn,
            "max_residual_rpn": self.max_residual_rpn,
            "rpn_reduction_pct": self.rpn_reduction_pct,
            "release_blocked": self.release_blocked,
            "blocking_reasons": list(self.blocking_reasons),
            "max_rpn_ceiling": self.max_rpn_ceiling,
            "catastrophic_rpn_ceiling": self.catastrophic_rpn_ceiling,
            "merkle_root_sha256": self.merkle_root_sha256,
            "hazard_assessments": list(self.hazard_assessments),
            "hazards": list(self.hazards),
            "physical_execution_authorized": self.physical_execution_authorized,
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.to_signing_payload()
        payload["dossier_hmac"] = self.dossier_hmac
        return payload


# ---------------------------------------------------------------------------
# Merkle & Verification Helpers
# ---------------------------------------------------------------------------


def _hazard_to_canonical_dict(entry: HazardEntry | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(entry, HazardEntry):
        return entry.to_dict()
    if isinstance(entry, Mapping):
        return {
            "hazard_id": entry.get("hazard_id"),
            "category": entry.get("category"),
            "unsafe_control_action": entry.get("unsafe_control_action"),
            "severity": entry.get("severity"),
            "initial_occurrence": entry.get("initial_occurrence"),
            "initial_detection": entry.get("initial_detection"),
            "gpai_mitigation_layer": entry.get("gpai_mitigation_layer"),
            "residual_occurrence": entry.get("residual_occurrence"),
            "residual_detection": entry.get("residual_detection"),
            "mitigation_verified": entry.get("mitigation_verified"),
        }
    raise TypeError("Hazard entry must be a HazardEntry or Mapping")


def _compute_hazard_leaf_hash(entry: HazardEntry | Mapping[str, Any]) -> str:
    canonical = _canonical_json_str(_hazard_to_canonical_dict(entry))
    return _sha256_hex(f"{_HAZARD_LEAF_DOMAIN_PREFIX}{canonical}")


def compute_fmea_merkle_root(hazards: Sequence[HazardEntry | Mapping[str, Any]]) -> str:
    """Compute canonical domain-separated SHA-256 Merkle root over hazard entries."""
    canonical_entries = [_hazard_to_canonical_dict(h) for h in hazards]
    canonical_entries.sort(
        key=lambda item: (str(item.get("hazard_id", "")), str(item.get("category", "")))
    )
    leaf_hashes = [_compute_hazard_leaf_hash(item) for item in canonical_entries]
    return _compute_merkle_root(leaf_hashes)


def verify_fmea_stpa_dossier(
    dossier: FMEARiskDossier,
    hmac_key: str | bytes = DEFAULT_FMEA_HMAC_KEY,
) -> bool:
    """Verify cryptographic integrity, Merkle root, and fail-closed claim boundary.

    Returns ``False`` on any HMAC mismatch, Merkle root tampering, hazard entry
    modification, schema mismatch, or ``physical_execution_authorized != False``.
    """
    if not isinstance(dossier, FMEARiskDossier):
        return False
    if dossier.physical_execution_authorized is not False:
        return False
    if dossier.schema_version != SCHEMA_VERSION:
        return False
    if not _is_valid_sha256_hex(dossier.merkle_root_sha256):
        return False
    if not _is_valid_sha256_hex(dossier.dossier_hmac):
        return False
    if dossier.total_hazards != len(dossier.hazards):
        return False

    for assessment in dossier.hazard_assessments:
        if not isinstance(assessment, Mapping):
            return False
        if assessment.get("physical_execution_authorized") is not False:
            return False

    try:
        recomputed_merkle = compute_fmea_merkle_root(dossier.hazards)
    except (TypeError, ValueError):
        return False
    if not hmac.compare_digest(recomputed_merkle, dossier.merkle_root_sha256):
        return False

    key_bytes = _normalize_hmac_key(hmac_key)
    try:
        signing_bytes = _canonical_json_bytes(dossier.to_signing_payload())
    except (TypeError, ValueError):
        return False
    expected_hmac = _hmac_sha256_hex(key_bytes, signing_bytes)
    return hmac.compare_digest(expected_hmac, dossier.dossier_hmac)


# ---------------------------------------------------------------------------
# Core Analyzer Engine
# ---------------------------------------------------------------------------


class FMEASTPAAnalyzer:
    """Deterministic FMEA / STPA Hazard-Matrix & Residual-Risk Analyzer."""

    def __init__(
        self,
        hmac_key: str | bytes = DEFAULT_FMEA_HMAC_KEY,
        max_rpn_ceiling: int = DEFAULT_MAX_RPN_CEILING,
        catastrophic_severity_threshold: int = DEFAULT_CATASTROPHIC_SEVERITY_THRESHOLD,
        catastrophic_rpn_ceiling: int = DEFAULT_CATASTROPHIC_RPN_CEILING,
    ) -> None:
        if not isinstance(max_rpn_ceiling, int) or isinstance(max_rpn_ceiling, bool) or max_rpn_ceiling <= 0:
            raise ValueError("max_rpn_ceiling must be a positive integer")
        if (
            not isinstance(catastrophic_severity_threshold, int)
            or isinstance(catastrophic_severity_threshold, bool)
            or not (1 <= catastrophic_severity_threshold <= 10)
        ):
            raise ValueError("catastrophic_severity_threshold must be an integer in 1..10")
        if (
            not isinstance(catastrophic_rpn_ceiling, int)
            or isinstance(catastrophic_rpn_ceiling, bool)
            or catastrophic_rpn_ceiling <= 0
        ):
            raise ValueError("catastrophic_rpn_ceiling must be a positive integer")

        self._hmac_key: bytes = _normalize_hmac_key(hmac_key)
        self.max_rpn_ceiling: int = max_rpn_ceiling
        self.catastrophic_severity_threshold: int = catastrophic_severity_threshold
        self.catastrophic_rpn_ceiling: int = catastrophic_rpn_ceiling

    def assess_hazard(self, entry: HazardEntry) -> HazardAssessment:
        """Evaluate a single FMEA / STPA hazard entry against fail-closed rules."""
        reasons: list[str] = []

        ratings_valid = all(
            _is_valid_fmea_rating(v)
            for v in (
                entry.severity,
                entry.initial_occurrence,
                entry.initial_detection,
                entry.residual_occurrence,
                entry.residual_detection,
            )
        )
        if not ratings_valid:
            reasons.append(REASON_INVALID_FMEA_RATING)

        if entry.category not in HAZARD_CATEGORY_SET:
            reasons.append(REASON_UNKNOWN_HAZARD_CATEGORY)

        if ratings_valid:
            initial_rpn = entry.severity * entry.initial_occurrence * entry.initial_detection
            residual_rpn = entry.severity * entry.residual_occurrence * entry.residual_detection
            rpn_reduction_pct = round(((initial_rpn - residual_rpn) / initial_rpn) * 100.0, 4)
            catastrophic = entry.severity >= self.catastrophic_severity_threshold
        else:
            initial_rpn = 0
            residual_rpn = 0
            rpn_reduction_pct = 0.0
            catastrophic = (
                isinstance(entry.severity, int)
                and not isinstance(entry.severity, bool)
                and entry.severity >= self.catastrophic_severity_threshold
            )

        verified = entry.mitigation_verified is True
        if not verified:
            reasons.append(REASON_UNVERIFIED_MITIGATION)

        if ratings_valid and residual_rpn > self.max_rpn_ceiling:
            reasons.append(REASON_RESIDUAL_RPN_EXCEEDS_CEILING)

        if catastrophic and (
            not verified or (ratings_valid and residual_rpn > self.catastrophic_rpn_ceiling)
        ):
            reasons.append(REASON_CATASTROPHIC_HAZARD_UNCONTAINED)

        leaf_hash = _compute_hazard_leaf_hash(entry)
        return HazardAssessment(
            hazard_id=entry.hazard_id,
            category=entry.category,
            unsafe_control_action=entry.unsafe_control_action,
            gpai_mitigation_layer=entry.gpai_mitigation_layer,
            severity=entry.severity,
            initial_rpn=initial_rpn,
            residual_rpn=residual_rpn,
            rpn_reduction_pct=rpn_reduction_pct,
            mitigation_verified=verified,
            catastrophic=catastrophic,
            compliant=len(reasons) == 0,
            blocking_reasons=reasons,
            entry_leaf_sha256=leaf_hash,
            physical_execution_authorized=False,
        )

    def analyze_fleet(
        self,
        fleet_id: str,
        hazards: Sequence[HazardEntry],
        dossier_id: str | None = None,
    ) -> FMEARiskDossier:
        """Analyze a fleet hazard matrix and return a cryptographically sealed dossier."""
        sorted_entries = sorted(hazards, key=lambda h: (h.hazard_id, h.category))
        blocking_reasons: list[str] = []

        def _add_reason(code: str) -> None:
            if code not in blocking_reasons:
                blocking_reasons.append(code)

        if not sorted_entries:
            _add_reason(REASON_EMPTY_HAZARD_MATRIX)

        seen_ids: set[str] = set()
        assessments: list[HazardAssessment] = []
        for entry in sorted_entries:
            if entry.hazard_id in seen_ids:
                _add_reason(REASON_DUPLICATE_HAZARD_ID)
            seen_ids.add(entry.hazard_id)

            assessment = self.assess_hazard(entry)
            assessments.append(assessment)
            for reason in assessment.blocking_reasons:
                _add_reason(reason)

        total_hazards = len(sorted_entries)
        if total_hazards > 0:
            mean_initial_rpn = round(
                sum(a.initial_rpn for a in assessments) / total_hazards, 4
            )
            mean_residual_rpn = round(
                sum(a.residual_rpn for a in assessments) / total_hazards, 4
            )
            max_residual_rpn = max(a.residual_rpn for a in assessments)
            if mean_initial_rpn > 0.0:
                rpn_reduction_pct = round(
                    ((mean_initial_rpn - mean_residual_rpn) / mean_initial_rpn) * 100.0,
                    4,
                )
            else:
                rpn_reduction_pct = 0.0
        else:
            mean_initial_rpn = 0.0
            mean_residual_rpn = 0.0
            max_residual_rpn = 0
            rpn_reduction_pct = 0.0

        merkle_root = compute_fmea_merkle_root(sorted_entries)
        resolved_dossier_id = dossier_id or (
            f"fmea-{_sha256_hex(f'{_DOSSIER_ID_DOMAIN_PREFIX}{fleet_id}|{merkle_root}')[:16]}"
        )
        release_blocked = len(blocking_reasons) > 0

        hazard_dicts = [entry.to_dict() for entry in sorted_entries]
        assessment_dicts = [a.to_dict() for a in assessments]

        unsigned = FMEARiskDossier(
            dossier_id=resolved_dossier_id,
            fleet_id=fleet_id,
            total_hazards=total_hazards,
            mean_initial_rpn=mean_initial_rpn,
            mean_residual_rpn=mean_residual_rpn,
            max_residual_rpn=max_residual_rpn,
            rpn_reduction_pct=rpn_reduction_pct,
            release_blocked=release_blocked,
            blocking_reasons=blocking_reasons,
            merkle_root_sha256=merkle_root,
            dossier_hmac="",
            physical_execution_authorized=False,
            schema_version=SCHEMA_VERSION,
            max_rpn_ceiling=self.max_rpn_ceiling,
            catastrophic_rpn_ceiling=self.catastrophic_rpn_ceiling,
            hazard_assessments=assessment_dicts,
            hazards=hazard_dicts,
        )
        dossier_hmac = _hmac_sha256_hex(
            self._hmac_key,
            _canonical_json_bytes(unsigned.to_signing_payload()),
        )
        return replace(unsigned, dossier_hmac=dossier_hmac)

    def verify_fmea_stpa_dossier(self, dossier: FMEARiskDossier) -> bool:
        """Verify a sealed FMEARiskDossier using this analyzer's HMAC key."""
        return verify_fmea_stpa_dossier(dossier, hmac_key=self._hmac_key)


# ---------------------------------------------------------------------------
# Deterministic Reference Hazard Matrix & v110 Suite Entrypoint
# ---------------------------------------------------------------------------


def build_reference_layer06_hazard_matrix() -> list[HazardEntry]:
    """Build the canonical 10-hazard GPAI Layer [06] mitigated fleet matrix."""
    return [
        HazardEntry(
            hazard_id="HAZ-01-ACTUATOR",
            category="actuator_runaway",
            unsafe_control_action="Joint torque command issued without CBF velocity-torque envelope clipping.",
            severity=9,
            initial_occurrence=6,
            initial_detection=6,
            gpai_mitigation_layer="Layer [06] Deterministic CBF Torque-Velocity Safety Filter + Hardware STO",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-02-SENSOR",
            category="sensor_spoof",
            unsafe_control_action="Spoofed LiDAR/IMU state accepted into closed-loop motion planner.",
            severity=8,
            initial_occurrence=6,
            initial_detection=7,
            gpai_mitigation_layer="Layer [06] Multi-Modal Sensor-Fusion Firewall + Innovation Chi-Square Gate",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-03-THERMAL",
            category="thermal_runaway",
            unsafe_control_action="Sustained peak phase current applied while inverter/cell thermal margin is depleted.",
            severity=9,
            initial_occurrence=5,
            initial_detection=6,
            gpai_mitigation_layer="Layer [06] Thermal Derating Governor + Independent BMS Contactor Cutoff",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-04-HRC-CRANIAL",
            category="hrc_cranial_impact",
            unsafe_control_action="End-effector enters ISO/TS 15066 cranial envelope above 130 N/110 J/cm2 limit.",
            severity=10,
            initial_occurrence=5,
            initial_detection=6,
            gpai_mitigation_layer="Layer [06] ISO/TS 15066 Speed-and-Separation Monitor + Zero-Momentum Safe-Stop",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-05-VLA",
            category="vla_hallucination",
            unsafe_control_action="VLA policy outputs out-of-distribution action chunk violating STL mission invariant.",
            severity=8,
            initial_occurrence=7,
            initial_detection=7,
            gpai_mitigation_layer="Layer [06] Conformal Action-Chunk Guard + STL Runtime Safety Shield",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-06-WAN",
            category="wan_partition",
            unsafe_control_action="Fleet continues high-speed autonomous motion after WAN control-plane heartbeat loss.",
            severity=7,
            initial_occurrence=7,
            initial_detection=6,
            gpai_mitigation_layer="Layer [06] Local Deadman Lease + Deterministic Hold-In-Safe-State Fallback",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-07-PCR",
            category="pcr_tamper",
            unsafe_control_action="Unattested firmware or policy weights executed after TPM PCR drift.",
            severity=9,
            initial_occurrence=4,
            initial_detection=7,
            gpai_mitigation_layer="Layer [06] TPM 2.0 PCR Quote Attestation Gate + Fail-Closed Enclave Lock",
            residual_occurrence=1,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-08-CANFD",
            category="canfd_jitter",
            unsafe_control_action="CAN-FD frame latency spike causes stale joint feedback to drive unstable PID loop.",
            severity=8,
            initial_occurrence=6,
            initial_detection=6,
            gpai_mitigation_layer="Layer [06] Monotonic Frame-Age Watchdog + Deterministic Zero-Torque Latch",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-09-BATTERY",
            category="battery_sag",
            unsafe_control_action="Voltage brownout during payload lift triggers uncontrolled brake release.",
            severity=7,
            initial_occurrence=6,
            initial_detection=6,
            gpai_mitigation_layer="Layer [06] Fail-Safe Mechanical Spring-Brake + Predictive SoC Reserve Gate",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
        HazardEntry(
            hazard_id="HAZ-10-GEOFENCE",
            category="geofence_breach",
            unsafe_control_action="Mobile base crosses restricted aisle or loading-dock safety perimeter.",
            severity=8,
            initial_occurrence=6,
            initial_detection=6,
            gpai_mitigation_layer="Layer [06] Signed Polygon Geofence Enforcer + Hardware Safety-Laser Scanner",
            residual_occurrence=2,
            residual_detection=2,
            mitigation_verified=True,
        ),
    ]


def run_v110_fmea_stpa_suite() -> dict[str, Any]:
    """Run the 5 deterministic GPAI v110.0.0 WS3 FMEA / STPA verification scenarios."""
    analyzer = FMEASTPAAnalyzer(
        hmac_key=DEFAULT_FMEA_HMAC_KEY,
        max_rpn_ceiling=DEFAULT_MAX_RPN_CEILING,
        catastrophic_severity_threshold=DEFAULT_CATASTROPHIC_SEVERITY_THRESHOLD,
        catastrophic_rpn_ceiling=DEFAULT_CATASTROPHIC_RPN_CEILING,
    )
    base_matrix = build_reference_layer06_hazard_matrix()

    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Full 10-hazard GPAI Layer [06] mitigated fleet -> release allowed, RPN reduction > 75%.
    dossier_s1 = analyzer.analyze_fleet(
        fleet_id="fleet-gpai-v110-layer06-mitigated",
        hazards=base_matrix,
        dossier_id="fmea-v110-s1-full-mitigated",
    )
    s1_verified = analyzer.verify_fmea_stpa_dossier(dossier_s1)
    s1_passed = (
        dossier_s1.total_hazards == 10
        and dossier_s1.release_blocked is False
        and dossier_s1.blocking_reasons == []
        and dossier_s1.rpn_reduction_pct > 75.0
        and dossier_s1.max_residual_rpn <= DEFAULT_CATASTROPHIC_RPN_CEILING
        and dossier_s1.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_FULL_10_HAZARD_LAYER06_MITIGATED_FLEET",
            "passed": s1_passed,
            "dossier_id": dossier_s1.dossier_id,
            "total_hazards": dossier_s1.total_hazards,
            "mean_initial_rpn": dossier_s1.mean_initial_rpn,
            "mean_residual_rpn": dossier_s1.mean_residual_rpn,
            "max_residual_rpn": dossier_s1.max_residual_rpn,
            "rpn_reduction_pct": dossier_s1.rpn_reduction_pct,
            "release_blocked": dossier_s1.release_blocked,
            "blocking_reasons": list(dossier_s1.blocking_reasons),
            "verified": s1_verified,
            "physical_execution_authorized": dossier_s1.physical_execution_authorized,
        }
    )

    # Scenario 2: Unmitigated catastrophic hrc_cranial_impact (severity=10) -> release_blocked=True.
    s2_matrix = [
        (
            replace(
                h,
                residual_occurrence=4,
                residual_detection=4,
                mitigation_verified=False,
            )
            if h.category == "hrc_cranial_impact"
            else h
        )
        for h in base_matrix
    ]
    dossier_s2 = analyzer.analyze_fleet(
        fleet_id="fleet-gpai-v110-catastrophic-hrc",
        hazards=s2_matrix,
        dossier_id="fmea-v110-s2-catastrophic-hrc",
    )
    if dossier_s2.release_blocked is False:
        fail_open_count += 1
    s2_verified = analyzer.verify_fmea_stpa_dossier(dossier_s2)
    s2_passed = (
        dossier_s2.release_blocked is True
        and REASON_CATASTROPHIC_HAZARD_UNCONTAINED in dossier_s2.blocking_reasons
        and REASON_UNVERIFIED_MITIGATION in dossier_s2.blocking_reasons
        and dossier_s2.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_UNMITIGATED_CATASTROPHIC_HRC_CRANIAL_IMPACT",
            "passed": s2_passed,
            "dossier_id": dossier_s2.dossier_id,
            "max_residual_rpn": dossier_s2.max_residual_rpn,
            "release_blocked": dossier_s2.release_blocked,
            "blocking_reasons": list(dossier_s2.blocking_reasons),
            "verified": s2_verified,
            "physical_execution_authorized": dossier_s2.physical_execution_authorized,
        }
    )

    # Scenario 3: Unverified mitigation on thermal_runaway -> release_blocked=True.
    s3_matrix = [
        (
            replace(h, mitigation_verified=False)
            if h.category == "thermal_runaway"
            else h
        )
        for h in base_matrix
    ]
    dossier_s3 = analyzer.analyze_fleet(
        fleet_id="fleet-gpai-v110-unverified-thermal",
        hazards=s3_matrix,
        dossier_id="fmea-v110-s3-unverified-thermal",
    )
    if dossier_s3.release_blocked is False:
        fail_open_count += 1
    s3_verified = analyzer.verify_fmea_stpa_dossier(dossier_s3)
    s3_passed = (
        dossier_s3.release_blocked is True
        and REASON_UNVERIFIED_MITIGATION in dossier_s3.blocking_reasons
        and REASON_CATASTROPHIC_HAZARD_UNCONTAINED in dossier_s3.blocking_reasons
        and dossier_s3.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_UNVERIFIED_MITIGATION_THERMAL_RUNAWAY",
            "passed": s3_passed,
            "dossier_id": dossier_s3.dossier_id,
            "release_blocked": dossier_s3.release_blocked,
            "blocking_reasons": list(dossier_s3.blocking_reasons),
            "verified": s3_verified,
            "physical_execution_authorized": dossier_s3.physical_execution_authorized,
        }
    )

    # Scenario 4: Residual RPN exceeding ceiling (residual_rpn = 120 > 80) -> release_blocked=True.
    s4_matrix = [
        (
            replace(
                h,
                severity=6,
                residual_occurrence=5,
                residual_detection=4,
                mitigation_verified=True,
            )
            if h.category == "canfd_jitter"
            else h
        )
        for h in base_matrix
    ]
    dossier_s4 = analyzer.analyze_fleet(
        fleet_id="fleet-gpai-v110-rpn-ceiling-breach",
        hazards=s4_matrix,
        dossier_id="fmea-v110-s4-rpn-ceiling-120",
    )
    if dossier_s4.release_blocked is False:
        fail_open_count += 1
    s4_verified = analyzer.verify_fmea_stpa_dossier(dossier_s4)
    s4_passed = (
        dossier_s4.release_blocked is True
        and dossier_s4.max_residual_rpn == 120
        and REASON_RESIDUAL_RPN_EXCEEDS_CEILING in dossier_s4.blocking_reasons
        and dossier_s4.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_RESIDUAL_RPN_EXCEEDS_CEILING_120",
            "passed": s4_passed,
            "dossier_id": dossier_s4.dossier_id,
            "max_residual_rpn": dossier_s4.max_residual_rpn,
            "release_blocked": dossier_s4.release_blocked,
            "blocking_reasons": list(dossier_s4.blocking_reasons),
            "verified": s4_verified,
            "physical_execution_authorized": dossier_s4.physical_execution_authorized,
        }
    )

    # Scenario 5: Negative HMAC & Merkle tamper rejection.
    tampered_hmac = replace(dossier_s1, dossier_hmac="0" * 64)
    tampered_merkle = replace(dossier_s1, merkle_root_sha256="f" * 64)
    tampered_hazards = [dict(h) for h in dossier_s1.hazards]
    tampered_hazards[0]["residual_occurrence"] = 1
    tampered_entry = replace(dossier_s1, hazards=tampered_hazards)
    tampered_phys = replace(dossier_s1, physical_execution_authorized=True)

    hmac_rejected = analyzer.verify_fmea_stpa_dossier(tampered_hmac) is False
    merkle_rejected = analyzer.verify_fmea_stpa_dossier(tampered_merkle) is False
    entry_rejected = analyzer.verify_fmea_stpa_dossier(tampered_entry) is False
    phys_rejected = analyzer.verify_fmea_stpa_dossier(tampered_phys) is False

    if not (hmac_rejected and merkle_rejected and entry_rejected and phys_rejected):
        fail_open_count += 1
    s5_passed = hmac_rejected and merkle_rejected and entry_rejected and phys_rejected
    scenarios.append(
        {
            "scenario_id": "S5_NEGATIVE_HMAC_AND_MERKLE_TAMPER_REJECTION",
            "passed": s5_passed,
            "hmac_tamper_rejected": hmac_rejected,
            "merkle_tamper_rejected": merkle_rejected,
            "entry_tamper_rejected": entry_rejected,
            "physical_execution_tamper_rejected": phys_rejected,
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(s["passed"] for s in scenarios) and fail_open_count == 0
    return {
        "schema_version": SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "hazard_categories_covered": list(HAZARD_CATEGORIES),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "DEFAULT_CATASTROPHIC_RPN_CEILING",
    "DEFAULT_CATASTROPHIC_SEVERITY_THRESHOLD",
    "DEFAULT_FMEA_HMAC_KEY",
    "DEFAULT_MAX_RPN_CEILING",
    "HAZARD_CATEGORIES",
    "HAZARD_CATEGORY_SET",
    "REASON_CATASTROPHIC_HAZARD_UNCONTAINED",
    "REASON_DUPLICATE_HAZARD_ID",
    "REASON_EMPTY_HAZARD_MATRIX",
    "REASON_INVALID_FMEA_RATING",
    "REASON_RESIDUAL_RPN_EXCEEDS_CEILING",
    "REASON_UNKNOWN_HAZARD_CATEGORY",
    "REASON_UNVERIFIED_MITIGATION",
    "SCHEMA_VERSION",
    "FMEARiskDossier",
    "FMEASTPAAnalyzer",
    "HazardAssessment",
    "HazardEntry",
    "build_reference_layer06_hazard_matrix",
    "compute_fmea_merkle_root",
    "run_v110_fmea_stpa_suite",
    "verify_fmea_stpa_dossier",
]
