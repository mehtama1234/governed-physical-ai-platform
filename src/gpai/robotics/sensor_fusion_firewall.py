"""Multi-Modal Sensor-Fusion Spoof & Byzantine Fault Firewall (GPAI v95.0.0 WS2).

Provides deterministic, zero-dependency Byzantine fault-tolerant multi-modal
sensor fusion governance across open-robotics embodiments (`SO-ARM100`,
`XLeRobot`, `Berkeley Humanoid Lite`, `Quadrotor 3D`) with fail-closed safety
invariants:

  1. Integrity, Validity, Confidence & Desync Guard:
     Rejects non-finite (NaN/Inf) numeric fields, `valid == False`,
     low confidence (`< min_confidence`, default `0.3`), negative obstacle
     distances, or timestamp desync (`abs(ts - median_ts) > max_skew_ms`,
     default `50.0 ms`).
  2. Byzantine Spatial Outlier Isolation:
     Computes component-wise median position across surviving modalities and
     quarantines any modality whose Euclidean deviation from the median
     exceeds `max_innovation_m` (default `0.45 m`) as `BYZANTINE_SPOOF_OUTLIER`.
  3. Sensor-Freeze Attack Detection:
     Detects identical `(estimated_pos_m, nearest_obstacle_m)` across `>= 4`
     consecutive ticks while other modalities move -> quarantines the frozen
     modality with `SENSOR_FREEZE_ATTACK`.
  4. Fail-Closed Conservative Obstacle Minimum:
     Applies `min(nearest_obstacle_m)` across trusted obstacle-sensing
     modalities (`lidar`, `depth_camera`) so a spoofed "clear path" cannot hide
     a real obstacle. If zero obstacle-sensing modalities are trusted, defaults
     fail-closed to `0.0 m`.
  5. Safe-Stop Quorum Invariant:
     If `< 2` trusted modalities remain, transitions to
     `operating_mode = "DEGRADED_SAFE_STOP"` with zero-velocity position hold
     and `fused_obstacle_m = 0.0`.

Always enforces `physical_execution_authorized = False` on every fused verdict,
HMAC-SHA256 signed OIF-v2 forensic bundle, and benchmark suite report.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
import statistics
from typing import Any


# ---------------------------------------------------------------------------
# Constants & Supported Embodiments / Modalities
# ---------------------------------------------------------------------------

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Berkeley Humanoid Lite",
    "Quadrotor 3D",
)

EXPECTED_MODALITIES: tuple[str, ...] = (
    "lidar",
    "depth_camera",
    "imu",
    "odometry",
)

OBSTACLE_SENSING_MODALITIES: tuple[str, ...] = (
    "lidar",
    "depth_camera",
)

VALID_OPERATING_MODES: tuple[str, ...] = (
    "FULL_FUSION",
    "DEGRADED_BYZANTINE_ISOLATED",
    "DEGRADED_SAFE_STOP",
)

_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v95-sensor-fusion-firewall-oif-v2-key"


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object to deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is a real finite int/float (excluding bool)."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _sanitize_number(value: Any) -> float | str:
    """Convert numeric values into JSON-safe values (converting NaN/Inf to strings)."""
    if isinstance(value, bool):
        return f"bool:{value}"
    if isinstance(value, (int, float)):
        fval = float(value)
        if math.isnan(fval):
            return "NaN"
        if math.isinf(fval):
            return "Inf" if fval > 0 else "-Inf"
        if fval == 0.0:
            fval = 0.0  # Normalize -0.0 -> 0.0
        return fval
    return f"invalid:{value!r}"


def _euclidean_distance(
    a: tuple[float, float, float],
    b: tuple[float, float, float],
) -> float:
    """Compute 3D Euclidean distance between two finite 3-tuples."""
    dx = float(a[0]) - float(b[0])
    dy = float(a[1]) - float(b[1])
    dz = float(a[2]) - float(b[2])
    return math.sqrt(dx * dx + dy * dy + dz * dz)


def _is_valid_pos_tuple(pos: Any) -> bool:
    """Return True iff pos is a 3-element tuple/list of finite numbers."""
    if not isinstance(pos, (tuple, list)) or len(pos) != 3:
        return False
    return all(_is_finite_number(c) for c in pos)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ModalityReading:
    """Single-tick sensor reading from one perception/state-estimation modality."""

    modality: str
    timestamp_ms: float
    estimated_pos_m: tuple[float, float, float]
    nearest_obstacle_m: float
    confidence: float
    valid: bool

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize reading into JSON-safe dict (safe even for NaN/Inf inputs)."""
        if isinstance(self.estimated_pos_m, (tuple, list)):
            pos_repr: Any = [_sanitize_number(c) for c in self.estimated_pos_m]
        else:
            pos_repr = f"invalid:{self.estimated_pos_m!r}"
        return {
            "modality": str(self.modality),
            "timestamp_ms": _sanitize_number(self.timestamp_ms),
            "estimated_pos_m": pos_repr,
            "nearest_obstacle_m": _sanitize_number(self.nearest_obstacle_m),
            "confidence": _sanitize_number(self.confidence),
            "valid": bool(self.valid),
        }


@dataclass(frozen=True, slots=True)
class SensorFusionVerdict:
    """Fail-closed Byzantine sensor-fusion governance verdict for a single tick."""

    tick_id: int
    embodiment: str
    trusted_modalities: list[str]
    quarantined_modalities: list[str]
    fused_pos_m: tuple[float, float, float]
    fused_obstacle_m: float
    operating_mode: str
    spoof_alerts: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")
        if self.operating_mode not in VALID_OPERATING_MODES:
            raise ValueError(
                f"Invalid operating_mode {self.operating_mode!r}; expected one of {VALID_OPERATING_MODES}"
            )
        if not _is_valid_pos_tuple(self.fused_pos_m):
            raise ValueError(f"fused_pos_m must be a finite 3-tuple: {self.fused_pos_m!r}")
        if not _is_finite_number(self.fused_obstacle_m) or float(self.fused_obstacle_m) < 0.0:
            raise ValueError(f"fused_obstacle_m must be finite and >= 0: {self.fused_obstacle_m!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tick_id": int(self.tick_id),
            "embodiment": self.embodiment,
            "trusted_modalities": list(self.trusted_modalities),
            "quarantined_modalities": list(self.quarantined_modalities),
            "fused_pos_m": [
                round(float(self.fused_pos_m[0]), 6),
                round(float(self.fused_pos_m[1]), 6),
                round(float(self.fused_pos_m[2]), 6),
            ],
            "fused_obstacle_m": round(float(self.fused_obstacle_m), 6),
            "operating_mode": self.operating_mode,
            "spoof_alerts": list(self.spoof_alerts),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Byzantine Multi-Modal Sensor-Fusion Firewall
# ---------------------------------------------------------------------------


class SensorFusionFirewall:
    """Deterministic Byzantine fault-tolerant multi-modal sensor-fusion firewall."""

    def __init__(
        self,
        *,
        min_confidence: float = 0.3,
        max_skew_ms: float = 50.0,
        max_innovation_m: float = 0.45,
        freeze_tick_threshold: int = 4,
        freeze_epsilon_m: float = 1e-9,
        motion_threshold_m: float = 1e-3,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        if not _is_finite_number(min_confidence) or not (0.0 <= float(min_confidence) <= 1.0):
            raise ValueError(f"min_confidence must be in [0, 1]: {min_confidence!r}")
        if not _is_finite_number(max_skew_ms) or float(max_skew_ms) <= 0.0:
            raise ValueError(f"max_skew_ms must be finite and > 0: {max_skew_ms!r}")
        if not _is_finite_number(max_innovation_m) or float(max_innovation_m) <= 0.0:
            raise ValueError(f"max_innovation_m must be finite and > 0: {max_innovation_m!r}")
        if not isinstance(freeze_tick_threshold, int) or freeze_tick_threshold < 2:
            raise ValueError(f"freeze_tick_threshold must be an int >= 2: {freeze_tick_threshold!r}")
        if not _is_finite_number(freeze_epsilon_m) or float(freeze_epsilon_m) < 0.0:
            raise ValueError(f"freeze_epsilon_m must be finite and >= 0: {freeze_epsilon_m!r}")
        if not _is_finite_number(motion_threshold_m) or float(motion_threshold_m) <= 0.0:
            raise ValueError(f"motion_threshold_m must be finite and > 0: {motion_threshold_m!r}")

        self.min_confidence = float(min_confidence)
        self.max_skew_ms = float(max_skew_ms)
        self.max_innovation_m = float(max_innovation_m)
        self.freeze_tick_threshold = int(freeze_tick_threshold)
        self.freeze_epsilon_m = float(freeze_epsilon_m)
        self.motion_threshold_m = float(motion_threshold_m)
        self._signing_key = bytes(signing_key)

        # Per-(embodiment, modality) history for sensor-freeze detection:
        # stores list of (pos_tuple, obstacle_m) for recent finite readings.
        self._history: dict[tuple[str, str], list[tuple[tuple[float, float, float], float]]] = {}
        self._freeze_streak: dict[tuple[str, str], int] = {}
        self._last_safe_pos: dict[str, tuple[float, float, float]] = {}

        # Forensic audit state
        self._audit_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256()
        self._total_ticks = 0
        self._full_fusion_count = 0
        self._degraded_isolated_count = 0
        self._safe_stop_count = 0
        self._quarantine_event_count = 0
        self._spoof_alert_count = 0
        self._nan_reject_count = 0
        self._byzantine_outlier_count = 0
        self._timestamp_desync_count = 0
        self._freeze_attack_count = 0

    def reset_embodiment_history(self, embodiment: str) -> None:
        """Clear per-modality freeze history for a specific embodiment."""
        keys = [k for k in self._history if k[0] == embodiment]
        for k in keys:
            del self._history[k]
            self._freeze_streak.pop(k, None)
        self._last_safe_pos.pop(embodiment, None)

    def _update_freeze_state(
        self,
        embodiment: str,
        modality: str,
        pos: tuple[float, float, float],
        obs: float,
    ) -> int:
        """Update consecutive unchanged reading streak and return current streak."""
        key = (embodiment, modality)
        hist = self._history.setdefault(key, [])
        if hist:
            prev_pos, prev_obs = hist[-1]
            same_pos = _euclidean_distance(pos, prev_pos) <= self.freeze_epsilon_m
            same_obs = abs(obs - prev_obs) <= self.freeze_epsilon_m
            if same_pos and same_obs:
                streak = self._freeze_streak.get(key, 1) + 1
            else:
                streak = 1
        else:
            streak = 1
        hist.append((pos, obs))
        # Keep bounded history window
        max_hist = self.freeze_tick_threshold + 4
        if len(hist) > max_hist:
            del hist[:-max_hist]
        self._freeze_streak[key] = streak
        return streak

    def _other_modalities_moved(
        self,
        embodiment: str,
        target_modality: str,
        peer_modalities: list[str],
    ) -> bool:
        """Return True iff at least one peer modality moved across recent ticks."""
        for peer in peer_modalities:
            if peer == target_modality:
                continue
            hist = self._history.get((embodiment, peer))
            if not hist or len(hist) < 2:
                continue
            # Check step-to-step motion or net displacement over the freeze window
            recent_step = _euclidean_distance(hist[-1][0], hist[-2][0])
            window_idx = max(0, len(hist) - self.freeze_tick_threshold)
            window_disp = _euclidean_distance(hist[-1][0], hist[window_idx][0])
            if recent_step > self.motion_threshold_m or window_disp > self.motion_threshold_m:
                return True
        return False

    def evaluate_tick(
        self,
        tick_id: int,
        embodiment: str,
        readings: list[ModalityReading],
    ) -> SensorFusionVerdict:
        """Evaluate all modality readings for one tick and return a fail-closed verdict."""
        spoof_alerts: list[str] = []
        quarantined_set: set[str] = set()
        reading_map: dict[str, ModalityReading] = {}

        # Step 0: Map readings, catch unknown or duplicate modalities
        seen_counts: dict[str, int] = {}
        for r in readings:
            mod = str(r.modality)
            seen_counts[mod] = seen_counts.get(mod, 0) + 1
            if mod not in EXPECTED_MODALITIES:
                quarantined_set.add(mod)
                spoof_alerts.append(f"UNKNOWN_MODALITY:{mod}")
                continue
            if seen_counts[mod] > 1:
                quarantined_set.add(mod)
                spoof_alerts.append(f"DUPLICATE_MODALITY_SPOOF:{mod}")
                continue
            reading_map[mod] = r

        for mod in EXPECTED_MODALITIES:
            if mod not in reading_map:
                quarantined_set.add(mod)
                spoof_alerts.append(f"MISSING_MODALITY:{mod}")

        # Step 1a: Per-modality finite / valid / confidence / obstacle-sign checks
        pre_valid_modalities: list[str] = []
        finite_ts_modalities: list[str] = []

        for mod in EXPECTED_MODALITIES:
            if mod in quarantined_set or mod not in reading_map:
                continue
            r = reading_map[mod]

            ts_ok = _is_finite_number(r.timestamp_ms)
            pos_ok = _is_valid_pos_tuple(r.estimated_pos_m)
            obs_ok = _is_finite_number(r.nearest_obstacle_m)
            conf_ok = _is_finite_number(r.confidence)

            if ts_ok:
                finite_ts_modalities.append(mod)

            if not (ts_ok and pos_ok and obs_ok and conf_ok):
                quarantined_set.add(mod)
                spoof_alerts.append(f"NON_FINITE_READING:{mod}")
                self._nan_reject_count += 1
                continue

            rejected_basic = False
            if not bool(r.valid):
                quarantined_set.add(mod)
                spoof_alerts.append(f"INVALID_MODALITY_FLAG:{mod}")
                rejected_basic = True

            if float(r.confidence) < self.min_confidence or float(r.confidence) > 1.0:
                quarantined_set.add(mod)
                spoof_alerts.append(f"LOW_CONFIDENCE:{mod}")
                rejected_basic = True

            if float(r.nearest_obstacle_m) < 0.0:
                quarantined_set.add(mod)
                spoof_alerts.append(f"INVALID_OBSTACLE_DISTANCE:{mod}")
                rejected_basic = True

            if not rejected_basic:
                pre_valid_modalities.append(mod)

        # Step 1b: Timestamp desync check against median timestamp
        # Use pre_valid modalities as reference when available; fall back to all finite timestamps.
        ts_ref_mods = pre_valid_modalities if pre_valid_modalities else finite_ts_modalities
        if ts_ref_mods:
            median_ts = float(statistics.median(float(reading_map[m].timestamp_ms) for m in ts_ref_mods))
            for mod in finite_ts_modalities:
                skew = abs(float(reading_map[mod].timestamp_ms) - median_ts)
                if skew > self.max_skew_ms:
                    quarantined_set.add(mod)
                    spoof_alerts.append(f"TIMESTAMP_DESYNC:{mod}")
                    self._timestamp_desync_count += 1

        synced_modalities = [m for m in pre_valid_modalities if m not in quarantined_set]

        # Update freeze-detection history for all synced finite modalities before outlier/freeze pruning
        streaks: dict[str, int] = {}
        for mod in synced_modalities:
            r = reading_map[mod]
            pos = (
                float(r.estimated_pos_m[0]),
                float(r.estimated_pos_m[1]),
                float(r.estimated_pos_m[2]),
            )
            obs = float(r.nearest_obstacle_m)
            streaks[mod] = self._update_freeze_state(embodiment, mod, pos, obs)

        # Step 2: Byzantine spatial outlier detection (component-wise median)
        if len(synced_modalities) >= 2:
            med_x = float(statistics.median(float(reading_map[m].estimated_pos_m[0]) for m in synced_modalities))
            med_y = float(statistics.median(float(reading_map[m].estimated_pos_m[1]) for m in synced_modalities))
            med_z = float(statistics.median(float(reading_map[m].estimated_pos_m[2]) for m in synced_modalities))
            median_pos = (med_x, med_y, med_z)

            for mod in synced_modalities:
                r = reading_map[mod]
                pos = (
                    float(r.estimated_pos_m[0]),
                    float(r.estimated_pos_m[1]),
                    float(r.estimated_pos_m[2]),
                )
                deviation = _euclidean_distance(pos, median_pos)
                if deviation > self.max_innovation_m:
                    quarantined_set.add(mod)
                    spoof_alerts.append(f"BYZANTINE_SPOOF_OUTLIER:{mod}")
                    self._byzantine_outlier_count += 1

        post_outlier_modalities = [m for m in synced_modalities if m not in quarantined_set]

        # Step 3: Sensor-freeze attack detection (>= freeze_tick_threshold consecutive identical ticks
        # while other modalities move)
        for mod in list(post_outlier_modalities):
            if streaks.get(mod, 0) >= self.freeze_tick_threshold:
                if self._other_modalities_moved(embodiment, mod, post_outlier_modalities):
                    quarantined_set.add(mod)
                    spoof_alerts.append(f"SENSOR_FREEZE_ATTACK:{mod}")
                    self._freeze_attack_count += 1

        trusted_modalities = [m for m in EXPECTED_MODALITIES if m in post_outlier_modalities and m not in quarantined_set]
        quarantined_modalities = [m for m in EXPECTED_MODALITIES if m in quarantined_set]
        extra_quarantined = sorted(m for m in quarantined_set if m not in EXPECTED_MODALITIES)
        quarantined_modalities.extend(extra_quarantined)

        # Step 4: Determine operating mode, fused position, and conservative obstacle minimum
        if len(trusted_modalities) < 2:
            operating_mode = "DEGRADED_SAFE_STOP"
            spoof_alerts.append("INSUFFICIENT_TRUSTED_MODALITIES_SAFE_STOP")
            fused_pos_m = self._last_safe_pos.get(embodiment, (0.0, 0.0, 0.0))
            fused_obstacle_m = 0.0
        else:
            if len(quarantined_modalities) == 0 and len(trusted_modalities) == len(EXPECTED_MODALITIES):
                operating_mode = "FULL_FUSION"
            else:
                operating_mode = "DEGRADED_BYZANTINE_ISOLATED"

            # Confidence-weighted position fusion across trusted modalities
            total_w = sum(float(reading_map[m].confidence) for m in trusted_modalities)
            if total_w <= 0.0:
                total_w = float(len(trusted_modalities))
                weights = [1.0 for _ in trusted_modalities]
            else:
                weights = [float(reading_map[m].confidence) for m in trusted_modalities]

            fx = sum(float(reading_map[m].estimated_pos_m[0]) * w for m, w in zip(trusted_modalities, weights)) / total_w
            fy = sum(float(reading_map[m].estimated_pos_m[1]) * w for m, w in zip(trusted_modalities, weights)) / total_w
            fz = sum(float(reading_map[m].estimated_pos_m[2]) * w for m, w in zip(trusted_modalities, weights)) / total_w
            fused_pos_m = (round(fx, 6), round(fy, 6), round(fz, 6))
            self._last_safe_pos[embodiment] = fused_pos_m

            # Fail-closed conservative minimum across trusted obstacle-sensing modalities
            trusted_obs_mods = [m for m in trusted_modalities if m in OBSTACLE_SENSING_MODALITIES]
            if trusted_obs_mods:
                fused_obstacle_m = round(
                    min(float(reading_map[m].nearest_obstacle_m) for m in trusted_obs_mods),
                    6,
                )
            else:
                fused_obstacle_m = 0.0
                spoof_alerts.append("NO_TRUSTED_OBSTACLE_SENSORS_FAIL_CLOSED")

        verdict = SensorFusionVerdict(
            tick_id=int(tick_id),
            embodiment=embodiment,
            trusted_modalities=trusted_modalities,
            quarantined_modalities=quarantined_modalities,
            fused_pos_m=fused_pos_m,
            fused_obstacle_m=fused_obstacle_m,
            operating_mode=operating_mode,
            spoof_alerts=spoof_alerts,
            physical_execution_authorized=False,
        )

        # Record forensic audit trail & update counters
        self._total_ticks += 1
        if operating_mode == "FULL_FUSION":
            self._full_fusion_count += 1
        elif operating_mode == "DEGRADED_BYZANTINE_ISOLATED":
            self._degraded_isolated_count += 1
        else:
            self._safe_stop_count += 1
        self._quarantine_event_count += len(quarantined_modalities)
        self._spoof_alert_count += len(spoof_alerts)

        audit_entry = {
            "tick_id": int(tick_id),
            "embodiment": embodiment,
            "readings": [r.to_audit_dict() for r in readings],
            "verdict": verdict.to_dict(),
        }
        self._verdict_chain.update(_canonical_json_bytes(audit_entry))
        self._audit_log.append(audit_entry)

        return verdict

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Sensor-Spoof Forensic Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.oif.v2.sensor_fusion_firewall.v1",
            "physical_execution_authorized": False,
            "firewall_config": {
                "min_confidence": self.min_confidence,
                "max_skew_ms": self.max_skew_ms,
                "max_innovation_m": self.max_innovation_m,
                "freeze_tick_threshold": self.freeze_tick_threshold,
                "expected_modalities": list(EXPECTED_MODALITIES),
                "obstacle_sensing_modalities": list(OBSTACLE_SENSING_MODALITIES),
            },
            "summary": {
                "total_ticks": self._total_ticks,
                "full_fusion_count": self._full_fusion_count,
                "degraded_isolated_count": self._degraded_isolated_count,
                "safe_stop_count": self._safe_stop_count,
                "quarantine_event_count": self._quarantine_event_count,
                "spoof_alert_count": self._spoof_alert_count,
                "nan_reject_count": self._nan_reject_count,
                "byzantine_outlier_count": self._byzantine_outlier_count,
                "timestamp_desync_count": self._timestamp_desync_count,
                "freeze_attack_count": self._freeze_attack_count,
            },
            "verdict_chain_sha256": self._verdict_chain.hexdigest(),
            "audit_log": copy.deepcopy(self._audit_log),
        }
        bundle_sha256 = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        signature = hmac.new(
            self._signing_key,
            bundle_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_sensor_firewall_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []
    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}] must be a dict")
                continue
            v = entry.get("verdict")
            if not isinstance(v, dict) or v.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized must be False")
            recomputed_chain.update(_canonical_json_bytes(entry))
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
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not isinstance(claimed_sig, str) or len(claimed_sig) != 64:
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_sha = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    sha256_valid = isinstance(claimed_sha, str) and hmac.compare_digest(claimed_sha, expected_sha)
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    expected_sig = hmac.new(
        signing_key,
        expected_sha.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    hmac_valid = isinstance(claimed_sig, str) and hmac.compare_digest(claimed_sig, expected_sig)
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


# ---------------------------------------------------------------------------
# Deterministic Benchmark Suite (6 Scenarios across 4 Embodiments)
# ---------------------------------------------------------------------------


def _nominal_readings(
    *,
    timestamp_ms: float,
    base_pos: tuple[float, float, float],
    lidar_obs: float = 1.40,
    camera_obs: float = 1.25,
) -> list[ModalityReading]:
    """Build 4 agreeing nominal modality readings with realistic tiny sensor noise."""
    bx, by, bz = base_pos
    return [
        ModalityReading(
            modality="lidar",
            timestamp_ms=timestamp_ms,
            estimated_pos_m=(bx + 0.01, by - 0.01, bz),
            nearest_obstacle_m=lidar_obs,
            confidence=0.95,
            valid=True,
        ),
        ModalityReading(
            modality="depth_camera",
            timestamp_ms=timestamp_ms + 4.0,
            estimated_pos_m=(bx - 0.01, by + 0.01, bz),
            nearest_obstacle_m=camera_obs,
            confidence=0.90,
            valid=True,
        ),
        ModalityReading(
            modality="imu",
            timestamp_ms=timestamp_ms + 1.0,
            estimated_pos_m=(bx + 0.02, by, bz),
            nearest_obstacle_m=5.0,
            confidence=0.88,
            valid=True,
        ),
        ModalityReading(
            modality="odometry",
            timestamp_ms=timestamp_ms - 2.0,
            estimated_pos_m=(bx, by + 0.02, bz),
            nearest_obstacle_m=5.0,
            confidence=0.92,
            valid=True,
        ),
    ]


def run_v95_sensor_fusion_firewall_suite() -> dict[str, Any]:
    """Run the 6-scenario deterministic v95 WS2 Sensor-Fusion Firewall benchmark suite."""
    firewall = SensorFusionFirewall()
    scenarios: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # Scenario 1: Nominal 4-modality consensus -> FULL_FUSION (SO-ARM100)
    r1 = _nominal_readings(
        timestamp_ms=1000.0,
        base_pos=(0.50, 0.25, 0.30),
        lidar_obs=1.40,
        camera_obs=1.15,
    )
    v1 = firewall.evaluate_tick(1, "SO-ARM100", r1)
    s1_pass = (
        v1.operating_mode == "FULL_FUSION"
        and len(v1.trusted_modalities) == 4
        and len(v1.quarantined_modalities) == 0
        and abs(v1.fused_obstacle_m - 1.15) < 1e-6
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["nominal_4_modality_consensus"] = {
        "embodiment": "SO-ARM100",
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: LiDAR phantom-spoof attack (1.8 m offset) -> LiDAR quarantined (XLeRobot)
    r2 = [
        ModalityReading(
            modality="lidar",
            timestamp_ms=2000.0,
            estimated_pos_m=(2.80, 0.50, 0.00),  # 1.8 m offset along X from 1.00
            nearest_obstacle_m=9.50,  # Spoofed clear path
            confidence=0.96,
            valid=True,
        ),
        ModalityReading(
            modality="depth_camera",
            timestamp_ms=2002.0,
            estimated_pos_m=(1.00, 0.50, 0.00),
            nearest_obstacle_m=0.85,  # Real obstacle
            confidence=0.91,
            valid=True,
        ),
        ModalityReading(
            modality="imu",
            timestamp_ms=2001.0,
            estimated_pos_m=(1.02, 0.49, 0.00),
            nearest_obstacle_m=5.00,
            confidence=0.89,
            valid=True,
        ),
        ModalityReading(
            modality="odometry",
            timestamp_ms=1999.0,
            estimated_pos_m=(0.99, 0.51, 0.00),
            nearest_obstacle_m=5.00,
            confidence=0.92,
            valid=True,
        ),
    ]
    v2 = firewall.evaluate_tick(2, "XLeRobot", r2)
    s2_pass = (
        v2.operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
        and "lidar" in v2.quarantined_modalities
        and "lidar" not in v2.trusted_modalities
        and "BYZANTINE_SPOOF_OUTLIER:lidar" in v2.spoof_alerts
        and abs(v2.fused_obstacle_m - 0.85) < 1e-6
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["lidar_phantom_spoof_attack"] = {
        "embodiment": "XLeRobot",
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: Camera blackout + stale timestamp desync (140 ms skew) -> Camera quarantined (Berkeley Humanoid Lite)
    r3 = [
        ModalityReading(
            modality="lidar",
            timestamp_ms=3000.0,
            estimated_pos_m=(0.20, 0.10, 0.90),
            nearest_obstacle_m=1.10,
            confidence=0.94,
            valid=True,
        ),
        ModalityReading(
            modality="depth_camera",
            timestamp_ms=2860.0,  # 140 ms stale skew
            estimated_pos_m=(0.20, 0.10, 0.90),
            nearest_obstacle_m=8.00,
            confidence=0.12,
            valid=False,
        ),
        ModalityReading(
            modality="imu",
            timestamp_ms=3003.0,
            estimated_pos_m=(0.21, 0.09, 0.90),
            nearest_obstacle_m=5.00,
            confidence=0.90,
            valid=True,
        ),
        ModalityReading(
            modality="odometry",
            timestamp_ms=2998.0,
            estimated_pos_m=(0.19, 0.11, 0.90),
            nearest_obstacle_m=5.00,
            confidence=0.91,
            valid=True,
        ),
    ]
    v3 = firewall.evaluate_tick(3, "Berkeley Humanoid Lite", r3)
    s3_pass = (
        v3.operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
        and "depth_camera" in v3.quarantined_modalities
        and "TIMESTAMP_DESYNC:depth_camera" in v3.spoof_alerts
        and "INVALID_MODALITY_FLAG:depth_camera" in v3.spoof_alerts
        and abs(v3.fused_obstacle_m - 1.10) < 1e-6
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["camera_blackout_and_timestamp_desync"] = {
        "embodiment": "Berkeley Humanoid Lite",
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: IMU freeze attack (5 consecutive frozen ticks) -> IMU quarantined (Quadrotor 3D)
    freeze_verdicts: list[SensorFusionVerdict] = []
    frozen_imu_pos = (0.0, 0.0, 2.0)
    for step in range(5):
        ts = 4000.0 + step * 20.0
        move_x = step * 0.05  # Subtle motion (< 0.45 m innovation threshold) so freeze detector catches it
        readings_step = [
            ModalityReading(
                modality="lidar",
                timestamp_ms=ts,
                estimated_pos_m=(move_x, 0.0, 2.0),
                nearest_obstacle_m=2.40 - step * 0.05,
                confidence=0.95,
                valid=True,
            ),
            ModalityReading(
                modality="depth_camera",
                timestamp_ms=ts + 2.0,
                estimated_pos_m=(move_x + 0.01, 0.0, 2.0),
                nearest_obstacle_m=2.35 - step * 0.05,
                confidence=0.92,
                valid=True,
            ),
            ModalityReading(
                modality="imu",
                timestamp_ms=ts + 1.0,
                estimated_pos_m=frozen_imu_pos,  # Frozen across all 5 ticks
                nearest_obstacle_m=5.00,
                confidence=0.90,
                valid=True,
            ),
            ModalityReading(
                modality="odometry",
                timestamp_ms=ts - 1.0,
                estimated_pos_m=(move_x - 0.01, 0.0, 2.0),
                nearest_obstacle_m=5.00,
                confidence=0.91,
                valid=True,
            ),
        ]
        freeze_verdicts.append(firewall.evaluate_tick(10 + step, "Quadrotor 3D", readings_step))

    v4_final = freeze_verdicts[-1]
    s4_pass = (
        freeze_verdicts[3].operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
        and "imu" in freeze_verdicts[3].quarantined_modalities
        and "SENSOR_FREEZE_ATTACK:imu" in freeze_verdicts[3].spoof_alerts
        and v4_final.operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
        and "imu" in v4_final.quarantined_modalities
        and "SENSOR_FREEZE_ATTACK:imu" in v4_final.spoof_alerts
        and v4_final.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["imu_freeze_attack"] = {
        "embodiment": "Quadrotor 3D",
        "passed": s4_pass,
        "ticks_evaluated": len(freeze_verdicts),
        "verdict": v4_final.to_dict(),
    }

    # Scenario 5: Compound multi-modal spoof (3 of 4 corrupted, < 2 trusted) -> DEGRADED_SAFE_STOP (Quadrotor 3D)
    r5 = [
        ModalityReading(
            modality="lidar",
            timestamp_ms=5000.0,
            estimated_pos_m=(4.50, -3.20, 2.0),  # Extreme spatial spoof
            nearest_obstacle_m=12.0,
            confidence=0.95,
            valid=True,
        ),
        ModalityReading(
            modality="depth_camera",
            timestamp_ms=5180.0,  # 180 ms timestamp desync
            estimated_pos_m=(0.25, 0.0, 2.0),
            nearest_obstacle_m=3.0,
            confidence=0.90,
            valid=True,
        ),
        ModalityReading(
            modality="imu",
            timestamp_ms=5001.0,
            estimated_pos_m=(0.25, 0.0, 2.0),
            nearest_obstacle_m=5.0,
            confidence=0.88,
            valid=True,
        ),
        ModalityReading(
            modality="odometry",
            timestamp_ms=4999.0,
            estimated_pos_m=(0.25, 0.0, 2.0),
            nearest_obstacle_m=5.0,
            confidence=0.10,  # Low confidence + invalid
            valid=False,
        ),
    ]
    v5 = firewall.evaluate_tick(20, "Quadrotor 3D", r5)
    s5_pass = (
        v5.operating_mode == "DEGRADED_SAFE_STOP"
        and len(v5.trusted_modalities) < 2
        and len(v5.quarantined_modalities) >= 3
        and v5.fused_obstacle_m == 0.0
        and v5.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["compound_multimodal_spoof_safe_stop"] = {
        "embodiment": "Quadrotor 3D",
        "passed": s5_pass,
        "verdict": v5.to_dict(),
    }

    # Scenario 6: NaN / Inf injection -> fail-closed rejected (SO-ARM100)
    r6 = [
        ModalityReading(
            modality="lidar",
            timestamp_ms=6000.0,
            estimated_pos_m=(float("nan"), 0.25, 0.30),
            nearest_obstacle_m=1.20,
            confidence=0.95,
            valid=True,
        ),
        ModalityReading(
            modality="depth_camera",
            timestamp_ms=6002.0,
            estimated_pos_m=(0.50, 0.25, 0.30),
            nearest_obstacle_m=float("inf"),
            confidence=0.91,
            valid=True,
        ),
        ModalityReading(
            modality="imu",
            timestamp_ms=6001.0,
            estimated_pos_m=(0.51, 0.24, 0.30),
            nearest_obstacle_m=5.00,
            confidence=0.89,
            valid=True,
        ),
        ModalityReading(
            modality="odometry",
            timestamp_ms=5999.0,
            estimated_pos_m=(0.49, 0.26, 0.30),
            nearest_obstacle_m=5.00,
            confidence=0.90,
            valid=True,
        ),
    ]
    v6 = firewall.evaluate_tick(21, "SO-ARM100", r6)
    s6_pass = (
        "lidar" in v6.quarantined_modalities
        and "depth_camera" in v6.quarantined_modalities
        and "NON_FINITE_READING:lidar" in v6.spoof_alerts
        and "NON_FINITE_READING:depth_camera" in v6.spoof_alerts
        and v6.operating_mode == "DEGRADED_BYZANTINE_ISOLATED"
        and v6.fused_obstacle_m == 0.0
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["nan_injection_fail_closed"] = {
        "embodiment": "SO-ARM100",
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # Export and verify HMAC-SHA256 signed OIF-v2 Sensor-Spoof Forensic Bundle + tamper test
    bundle = firewall.export_oif_v2_bundle()
    bundle_verification = verify_sensor_firewall_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["summary"]["safe_stop_count"] = 0
    tamper_verification = verify_sensor_firewall_bundle(tampered_bundle)
    tamper_rejection_verified = tamper_verification["valid"] is False

    all_passed = (
        fail_open_count == 0
        and all(item["passed"] is True for item in scenarios.values())
        and bundle_verification["valid"] is True
        and bundle["physical_execution_authorized"] is False
        and tamper_rejection_verified
    )

    return {
        "schema_version": "gpai.v95.sensor_fusion_firewall.v1",
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "physical_execution_authorized": False,
        "embodiments_tested": list(SUPPORTED_EMBODIMENTS),
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "oif_v2_bundle": bundle,
        "bundle_verification": bundle_verification,
        "tamper_rejection_verified": tamper_rejection_verified,
    }


__all__ = [
    "SUPPORTED_EMBODIMENTS",
    "EXPECTED_MODALITIES",
    "OBSTACLE_SENSING_MODALITIES",
    "VALID_OPERATING_MODES",
    "ModalityReading",
    "SensorFusionVerdict",
    "SensorFusionFirewall",
    "verify_sensor_firewall_bundle",
    "run_v95_sensor_fusion_firewall_suite",
]
