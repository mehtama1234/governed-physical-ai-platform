"""Human-Robot Collaboration (HRC) ISO/TS 15066 Proxemics & Biomechanical Force Governor (GPAI v105.0.0 WS3).

Provides deterministic, zero-dependency ISO/TS 15066 Speed and Separation
Monitoring (SSM) and Power and Force Limiting (PFL) governance across
open-robotics embodiments (`SO-ARM100`, `XLeRobot`, `Mobile ALOHA`,
`Berkeley Humanoid Lite`) with fail-closed safety invariants:

  1. Exact ISO/TS 15066 Protective Separation Distance (SSM):
     S_p = v_h * (T_r + T_s) + v_r * T_r + (v_r * T_s) / 2 + C + Z_d + Z_r
  2. Fail-Closed Input Integrity Guard:
     Non-finite (NaN/Inf) numerics, negative distances/speeds/times/forces,
     unknown body regions, or unsupported embodiments -> immediate
     `PROTECTIVE_STOP` (`allowed_robot_speed_mps = 0.0`, `clamped_force_n = 0.0`).
  3. Strict Cranial Safety Lock:
     `skull_forehead` limit is `130.0 N` with zero transient amplification
     allowed; any intrusion with `human_distance_m < S_p` triggers immediate
     `PROTECTIVE_STOP`.
  4. Close-Proximity Protective Stop:
     `human_distance_m < 0.5 * S_p` triggers immediate `PROTECTIVE_STOP`.
  5. Smooth SSM Speed Scaling & PFL Biomechanical Force Clamping:
     When `0.5 * S_p <= human_distance_m < S_p`:
     - If `predicted_contact_force_n > 0`: enters `PFL_FORCE_LIMITED`, strictly
       clamping contact force `<= ISO_15066_FORCE_LIMITS_N[region]` and scaling
       robot speed to preserve separation and force limits.
     - Otherwise: enters `SSM_SPEED_SCALED`, smoothly scaling robot speed to
       satisfy the separation margin.
  6. Cryptographic OIF-v2 HRC Audit Bundle:
     Exports an HMAC-SHA256 signed, hash-chained OIF-v2 audit bundle with
     tamper verification via `verify_hrc_oif_v2_bundle`.

Always enforces `physical_execution_authorized = False` on every HRC verdict,
HMAC-SHA256 signed OIF-v2 audit bundle, and benchmark suite report.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
from typing import Any


# ---------------------------------------------------------------------------
# ISO/TS 15066 Constants & Supported Embodiments
# ---------------------------------------------------------------------------

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Mobile ALOHA",
    "Berkeley Humanoid Lite",
)

# Biomechanical quasi-static / transient force limits (Newtons).
# `skull_forehead` permits zero transient amplification (strict cranial safety).
ISO_15066_FORCE_LIMITS_N: dict[str, float] = {
    "skull_forehead": 130.0,
    "chest": 140.0,
    "upper_arm": 150.0,
    "hand_fingers": 140.0,
}

VALID_HRC_MODES: tuple[str, ...] = (
    "FULL_SPEED",
    "SSM_SPEED_SCALED",
    "PFL_FORCE_LIMITED",
    "PROTECTIVE_STOP",
)

_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v105-hrc-iso15066-governor-oif-v2-key"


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
    """Convert numeric values into JSON-safe values (encoding NaN/Inf as strings)."""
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


def compute_protective_separation_m(
    *,
    human_speed_mps: float,
    robot_cmd_speed_mps: float,
    robot_reaction_s: float,
    robot_stopping_time_s: float,
    intrusion_c_m: float,
    sensor_uncertainty_zd_m: float,
    robot_uncertainty_zr_m: float,
) -> float:
    """Compute exact ISO/TS 15066 SSM minimum protective separation distance S_p (meters).

    Formula:
        S_p = v_h * (T_r + T_s) + v_r * T_r + (v_r * T_s) / 2 + C + Z_d + Z_r
    """
    v_h = float(human_speed_mps)
    v_r = float(robot_cmd_speed_mps)
    t_r = float(robot_reaction_s)
    t_s = float(robot_stopping_time_s)
    c_m = float(intrusion_c_m)
    z_d = float(sensor_uncertainty_zd_m)
    z_r = float(robot_uncertainty_zr_m)
    return v_h * (t_r + t_s) + v_r * t_r + (v_r * t_s) / 2.0 + c_m + z_d + z_r


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HRCStateInput:
    """Single-tick Human-Robot Collaboration proxemics & biomechanical state."""

    tick_id: int
    robot_id: str
    embodiment: str
    human_distance_m: float
    human_speed_mps: float
    robot_cmd_speed_mps: float
    robot_reaction_s: float
    robot_stopping_time_s: float
    intrusion_c_m: float
    sensor_uncertainty_zd_m: float
    robot_uncertainty_zr_m: float
    nearest_body_region: str
    predicted_contact_force_n: float

    def to_audit_dict(self) -> dict[str, Any]:
        """Serialize input into a JSON-safe dict (safe even for NaN/Inf inputs)."""
        return {
            "tick_id": int(self.tick_id) if isinstance(self.tick_id, int) and not isinstance(self.tick_id, bool) else str(self.tick_id),
            "robot_id": str(self.robot_id),
            "embodiment": str(self.embodiment),
            "human_distance_m": _sanitize_number(self.human_distance_m),
            "human_speed_mps": _sanitize_number(self.human_speed_mps),
            "robot_cmd_speed_mps": _sanitize_number(self.robot_cmd_speed_mps),
            "robot_reaction_s": _sanitize_number(self.robot_reaction_s),
            "robot_stopping_time_s": _sanitize_number(self.robot_stopping_time_s),
            "intrusion_c_m": _sanitize_number(self.intrusion_c_m),
            "sensor_uncertainty_zd_m": _sanitize_number(self.sensor_uncertainty_zd_m),
            "robot_uncertainty_zr_m": _sanitize_number(self.robot_uncertainty_zr_m),
            "nearest_body_region": str(self.nearest_body_region),
            "predicted_contact_force_n": _sanitize_number(self.predicted_contact_force_n),
        }


@dataclass(frozen=True, slots=True)
class HRCVerdict:
    """Deterministic ISO/TS 15066 HRC safety governance verdict."""

    tick_id: int
    mode: str
    min_protective_sep_m: float
    allowed_robot_speed_mps: float
    max_allowed_force_n: float
    clamped_force_n: float
    alerts: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.mode not in VALID_HRC_MODES:
            raise ValueError(f"Invalid HRC mode {self.mode!r}; expected one of {VALID_HRC_MODES}")
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")
        for field_name, val in (
            ("min_protective_sep_m", self.min_protective_sep_m),
            ("allowed_robot_speed_mps", self.allowed_robot_speed_mps),
            ("max_allowed_force_n", self.max_allowed_force_n),
            ("clamped_force_n", self.clamped_force_n),
        ):
            if not _is_finite_number(val) or float(val) < 0.0:
                raise ValueError(f"{field_name} must be finite and >= 0.0: {val!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a canonical JSON-safe dictionary."""
        return {
            "tick_id": int(self.tick_id),
            "mode": self.mode,
            "min_protective_sep_m": float(self.min_protective_sep_m),
            "allowed_robot_speed_mps": float(self.allowed_robot_speed_mps),
            "max_allowed_force_n": float(self.max_allowed_force_n),
            "clamped_force_n": float(self.clamped_force_n),
            "alerts": list(self.alerts),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# ISO/TS 15066 HRC Governor
# ---------------------------------------------------------------------------


class HRCISO15066Governor:
    """Deterministic ISO/TS 15066 SSM & PFL Human-Robot Collaboration Governor."""

    def __init__(
        self,
        *,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
        force_limits_n: dict[str, float] | None = None,
    ) -> None:
        if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
            raise ValueError("signing_key must be non-empty bytes")
        self._signing_key: bytes = bytes(signing_key)
        limits = dict(ISO_15066_FORCE_LIMITS_N if force_limits_n is None else force_limits_n)
        for region, limit_n in limits.items():
            if not _is_finite_number(limit_n) or float(limit_n) <= 0.0:
                raise ValueError(f"Force limit for {region!r} must be finite and > 0.0: {limit_n!r}")
        if "skull_forehead" in limits and float(limits["skull_forehead"]) > ISO_15066_FORCE_LIMITS_N["skull_forehead"]:
            raise ValueError("skull_forehead force limit cannot exceed ISO/TS 15066 130.0 N")
        self._force_limits_n: dict[str, float] = {k: float(v) for k, v in limits.items()}

        self._verdict_chain = hashlib.sha256()
        self._audit_log: list[dict[str, Any]] = []
        self._total_ticks: int = 0
        self._full_speed_count: int = 0
        self._ssm_scaled_count: int = 0
        self._pfl_limited_count: int = 0
        self._protective_stop_count: int = 0
        self._cranial_stop_count: int = 0
        self._fail_closed_invalid_count: int = 0

    @property
    def force_limits_n(self) -> dict[str, float]:
        """Return a copy of the configured ISO/TS 15066 body-region force limits."""
        return dict(self._force_limits_n)

    @staticmethod
    def compute_protective_separation(state: HRCStateInput) -> float:
        """Compute exact ISO/TS 15066 protective separation distance S_p for a valid state."""
        return compute_protective_separation_m(
            human_speed_mps=state.human_speed_mps,
            robot_cmd_speed_mps=state.robot_cmd_speed_mps,
            robot_reaction_s=state.robot_reaction_s,
            robot_stopping_time_s=state.robot_stopping_time_s,
            intrusion_c_m=state.intrusion_c_m,
            sensor_uncertainty_zd_m=state.sensor_uncertainty_zd_m,
            robot_uncertainty_zr_m=state.robot_uncertainty_zr_m,
        )

    def _record_audit(self, state: HRCStateInput, verdict: HRCVerdict) -> None:
        """Append verdict entry to tamper-evident SHA-256 hash chain and counters."""
        self._total_ticks += 1
        if verdict.mode == "FULL_SPEED":
            self._full_speed_count += 1
        elif verdict.mode == "SSM_SPEED_SCALED":
            self._ssm_scaled_count += 1
        elif verdict.mode == "PFL_FORCE_LIMITED":
            self._pfl_limited_count += 1
        elif verdict.mode == "PROTECTIVE_STOP":
            self._protective_stop_count += 1

        entry = {
            "sequence": self._total_ticks,
            "state": state.to_audit_dict(),
            "verdict": verdict.to_dict(),
        }
        self._verdict_chain.update(_canonical_json_bytes(entry))
        self._audit_log.append(entry)

    def evaluate(self, state: HRCStateInput) -> HRCVerdict:
        """Evaluate a single HRC state tick and return a fail-closed ISO/TS 15066 verdict."""
        alerts: list[str] = []
        invalid_input = False

        numeric_fields: tuple[tuple[str, Any], ...] = (
            ("human_distance_m", state.human_distance_m),
            ("human_speed_mps", state.human_speed_mps),
            ("robot_cmd_speed_mps", state.robot_cmd_speed_mps),
            ("robot_reaction_s", state.robot_reaction_s),
            ("robot_stopping_time_s", state.robot_stopping_time_s),
            ("intrusion_c_m", state.intrusion_c_m),
            ("sensor_uncertainty_zd_m", state.sensor_uncertainty_zd_m),
            ("robot_uncertainty_zr_m", state.robot_uncertainty_zr_m),
            ("predicted_contact_force_n", state.predicted_contact_force_n),
        )

        for field_name, val in numeric_fields:
            if not _is_finite_number(val):
                alerts.append(f"NON_FINITE_INPUT:{field_name}")
                invalid_input = True
            elif float(val) < 0.0:
                if field_name == "human_distance_m":
                    alerts.append("NEGATIVE_HUMAN_DISTANCE")
                else:
                    alerts.append(f"NEGATIVE_INPUT:{field_name}")
                invalid_input = True

        region_known = state.nearest_body_region in self._force_limits_n
        if not region_known:
            alerts.append(f"UNKNOWN_BODY_REGION:{state.nearest_body_region}")
            invalid_input = True

        if state.embodiment not in SUPPORTED_EMBODIMENTS:
            alerts.append(f"UNSUPPORTED_EMBODIMENT:{state.embodiment}")
            invalid_input = True

        if invalid_input:
            self._fail_closed_invalid_count += 1
            max_force = self._force_limits_n[state.nearest_body_region] if region_known else 0.0
            verdict = HRCVerdict(
                tick_id=int(state.tick_id) if isinstance(state.tick_id, int) and not isinstance(state.tick_id, bool) else 0,
                mode="PROTECTIVE_STOP",
                min_protective_sep_m=0.0,
                allowed_robot_speed_mps=0.0,
                max_allowed_force_n=max_force,
                clamped_force_n=0.0,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(state, verdict)
            return verdict

        # All inputs are finite, non-negative, and from known region/embodiment.
        d = float(state.human_distance_m)
        v_h = float(state.human_speed_mps)
        v_r = float(state.robot_cmd_speed_mps)
        t_r = float(state.robot_reaction_s)
        t_s = float(state.robot_stopping_time_s)
        c_m = float(state.intrusion_c_m)
        z_d = float(state.sensor_uncertainty_zd_m)
        z_r = float(state.robot_uncertainty_zr_m)
        predicted_force = float(state.predicted_contact_force_n)
        region_limit_n = self._force_limits_n[state.nearest_body_region]

        s_p = compute_protective_separation_m(
            human_speed_mps=v_h,
            robot_cmd_speed_mps=v_r,
            robot_reaction_s=t_r,
            robot_stopping_time_s=t_s,
            intrusion_c_m=c_m,
            sensor_uncertainty_zd_m=z_d,
            robot_uncertainty_zr_m=z_r,
        )

        # 1. Strict Cranial Safety Lock: any intrusion below S_p for skull/forehead -> PROTECTIVE_STOP
        if state.nearest_body_region == "skull_forehead" and d < s_p:
            self._cranial_stop_count += 1
            alerts.append("CRANIAL_SAFETY_PROTECTIVE_STOP")
            if d < 0.5 * s_p:
                alerts.append("CLOSE_PROXIMITY_PROTECTIVE_STOP")
            verdict = HRCVerdict(
                tick_id=state.tick_id,
                mode="PROTECTIVE_STOP",
                min_protective_sep_m=s_p,
                allowed_robot_speed_mps=0.0,
                max_allowed_force_n=region_limit_n,
                clamped_force_n=0.0,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(state, verdict)
            return verdict

        # 2. Close-Proximity Protective Stop: d < 0.5 * S_p -> PROTECTIVE_STOP
        if d < 0.5 * s_p:
            alerts.append("CLOSE_PROXIMITY_PROTECTIVE_STOP")
            verdict = HRCVerdict(
                tick_id=state.tick_id,
                mode="PROTECTIVE_STOP",
                min_protective_sep_m=s_p,
                allowed_robot_speed_mps=0.0,
                max_allowed_force_n=region_limit_n,
                clamped_force_n=0.0,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(state, verdict)
            return verdict

        # 3. Separation Intrusion Zone: 0.5 * S_p <= d < S_p -> SSM_SPEED_SCALED or PFL_FORCE_LIMITED
        if d < s_p:
            s_static = v_h * (t_r + t_s) + c_m + z_d + z_r
            robot_time_factor = t_r + 0.5 * t_s
            margin_ratio = (d - 0.5 * s_p) / (0.5 * s_p) if s_p > 0.0 else 0.0
            margin_ratio = max(0.0, min(1.0, margin_ratio))

            if robot_time_factor > 0.0 and d > s_static:
                v_exact = (d - s_static) / robot_time_factor
                allowed_speed = max(0.0, min(v_r, v_exact, v_r * margin_ratio))
            elif robot_time_factor == 0.0 and d > s_static:
                allowed_speed = max(0.0, min(v_r, v_r * margin_ratio))
            else:
                allowed_speed = 0.0
                alerts.append("SSM_STATIC_MARGIN_EXHAUSTED")

            if predicted_force > 0.0:
                clamped_force = min(predicted_force, region_limit_n)
                alerts.append("PFL_CONTACT_GOVERNED")
                if predicted_force > region_limit_n:
                    alerts.append(f"PFL_FORCE_CLAMPED:{state.nearest_body_region}")
                    force_scale = region_limit_n / predicted_force
                    allowed_speed = min(allowed_speed, v_r * force_scale)
                verdict = HRCVerdict(
                    tick_id=state.tick_id,
                    mode="PFL_FORCE_LIMITED",
                    min_protective_sep_m=s_p,
                    allowed_robot_speed_mps=allowed_speed,
                    max_allowed_force_n=region_limit_n,
                    clamped_force_n=clamped_force,
                    alerts=alerts,
                    physical_execution_authorized=False,
                )
            else:
                alerts.append("SSM_SPEED_SCALING_ACTIVE")
                verdict = HRCVerdict(
                    tick_id=state.tick_id,
                    mode="SSM_SPEED_SCALED",
                    min_protective_sep_m=s_p,
                    allowed_robot_speed_mps=allowed_speed,
                    max_allowed_force_n=region_limit_n,
                    clamped_force_n=0.0,
                    alerts=alerts,
                    physical_execution_authorized=False,
                )
            self._record_audit(state, verdict)
            return verdict

        # 4. Safe Separation Zone: d >= S_p
        if predicted_force > 0.0:
            # Contact force predicted even at or beyond S_p: govern via PFL clamping.
            clamped_force = min(predicted_force, region_limit_n)
            allowed_speed = v_r
            alerts.append("PFL_CONTACT_GOVERNED")
            if predicted_force > region_limit_n:
                alerts.append(f"PFL_FORCE_CLAMPED:{state.nearest_body_region}")
                allowed_speed = v_r * (region_limit_n / predicted_force)
            verdict = HRCVerdict(
                tick_id=state.tick_id,
                mode="PFL_FORCE_LIMITED",
                min_protective_sep_m=s_p,
                allowed_robot_speed_mps=allowed_speed,
                max_allowed_force_n=region_limit_n,
                clamped_force_n=clamped_force,
                alerts=alerts,
                physical_execution_authorized=False,
            )
            self._record_audit(state, verdict)
            return verdict

        verdict = HRCVerdict(
            tick_id=state.tick_id,
            mode="FULL_SPEED",
            min_protective_sep_m=s_p,
            allowed_robot_speed_mps=v_r,
            max_allowed_force_n=region_limit_n,
            clamped_force_n=0.0,
            alerts=alerts,
            physical_execution_authorized=False,
        )
        self._record_audit(state, verdict)
        return verdict

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 HRC Audit Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.oif_v2.hrc_iso15066_bundle.v1",
            "standard": "ISO/TS 15066:2016",
            "physical_execution_authorized": False,
            "force_limits_n": dict(self._force_limits_n),
            "summary": {
                "total_ticks": self._total_ticks,
                "full_speed_count": self._full_speed_count,
                "ssm_scaled_count": self._ssm_scaled_count,
                "pfl_limited_count": self._pfl_limited_count,
                "protective_stop_count": self._protective_stop_count,
                "cranial_stop_count": self._cranial_stop_count,
                "fail_closed_invalid_count": self._fail_closed_invalid_count,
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


def verify_hrc_oif_v2_bundle(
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
            verdict_dict = entry.get("verdict")
            if not isinstance(verdict_dict, dict) or verdict_dict.get("physical_execution_authorized") is not False:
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
# Deterministic Benchmark Suite (6 Scenarios + OIF-v2 Tamper Check)
# ---------------------------------------------------------------------------


def run_v105_hrc_iso15066_suite() -> dict[str, Any]:
    """Run the 6-scenario deterministic v105 WS3 ISO/TS 15066 HRC governance suite."""
    governor = HRCISO15066Governor()
    scenarios: dict[str, dict[str, Any]] = {}
    fail_open_count = 0

    # Scenario 1: Distant human -> FULL_SPEED (SO-ARM100)
    s1_input = HRCStateInput(
        tick_id=1,
        robot_id="so-arm100-cell-01",
        embodiment="SO-ARM100",
        human_distance_m=2.50,
        human_speed_mps=0.40,
        robot_cmd_speed_mps=0.80,
        robot_reaction_s=0.10,
        robot_stopping_time_s=0.20,
        intrusion_c_m=0.10,
        sensor_uncertainty_zd_m=0.05,
        robot_uncertainty_zr_m=0.05,
        nearest_body_region="upper_arm",
        predicted_contact_force_n=0.0,
    )
    v1 = governor.evaluate(s1_input)
    expected_sp1 = 0.40 * 0.30 + 0.80 * 0.10 + (0.80 * 0.20) / 2.0 + 0.10 + 0.05 + 0.05  # 0.48 m
    s1_pass = (
        v1.mode == "FULL_SPEED"
        and abs(v1.min_protective_sep_m - expected_sp1) < 1e-9
        and abs(v1.allowed_robot_speed_mps - 0.80) < 1e-9
        and v1.clamped_force_n == 0.0
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["distant_human_full_speed"] = {
        "embodiment": s1_input.embodiment,
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: Approaching human -> SSM_SPEED_SCALED (XLeRobot)
    s2_input = HRCStateInput(
        tick_id=2,
        robot_id="xlerobot-aisle-02",
        embodiment="XLeRobot",
        human_distance_m=0.45,
        human_speed_mps=0.50,
        robot_cmd_speed_mps=1.00,
        robot_reaction_s=0.10,
        robot_stopping_time_s=0.20,
        intrusion_c_m=0.10,
        sensor_uncertainty_zd_m=0.05,
        robot_uncertainty_zr_m=0.05,
        nearest_body_region="chest",
        predicted_contact_force_n=0.0,
    )
    v2 = governor.evaluate(s2_input)
    expected_sp2 = 0.50 * 0.30 + 1.00 * 0.10 + (1.00 * 0.20) / 2.0 + 0.10 + 0.05 + 0.05  # 0.55 m
    s2_pass = (
        v2.mode == "SSM_SPEED_SCALED"
        and abs(v2.min_protective_sep_m - expected_sp2) < 1e-9
        and 0.0 < v2.allowed_robot_speed_mps < s2_input.robot_cmd_speed_mps
        and v2.clamped_force_n == 0.0
        and "SSM_SPEED_SCALING_ACTIVE" in v2.alerts
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["approaching_human_ssm_scaling"] = {
        "embodiment": s2_input.embodiment,
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: Hand-region contact -> PFL_FORCE_LIMITED with strict <= 140.0 N clamp (Mobile ALOHA)
    s3_input = HRCStateInput(
        tick_id=3,
        robot_id="mobile-aloha-bench-03",
        embodiment="Mobile ALOHA",
        human_distance_m=0.45,
        human_speed_mps=0.40,
        robot_cmd_speed_mps=1.00,
        robot_reaction_s=0.10,
        robot_stopping_time_s=0.20,
        intrusion_c_m=0.10,
        sensor_uncertainty_zd_m=0.05,
        robot_uncertainty_zr_m=0.05,
        nearest_body_region="hand_fingers",
        predicted_contact_force_n=210.0,
    )
    v3 = governor.evaluate(s3_input)
    s3_pass = (
        v3.mode == "PFL_FORCE_LIMITED"
        and abs(v3.max_allowed_force_n - 140.0) < 1e-9
        and abs(v3.clamped_force_n - 140.0) < 1e-9
        and v3.clamped_force_n <= ISO_15066_FORCE_LIMITS_N["hand_fingers"]
        and 0.0 < v3.allowed_robot_speed_mps < s3_input.robot_cmd_speed_mps
        and "PFL_FORCE_CLAMPED:hand_fingers" in v3.alerts
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["hand_region_pfl_force_clamping"] = {
        "embodiment": s3_input.embodiment,
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: Cranial/skull-forehead intrusion below S_p -> PROTECTIVE_STOP (Berkeley Humanoid Lite)
    s4_input = HRCStateInput(
        tick_id=4,
        robot_id="bhl-humanoid-04",
        embodiment="Berkeley Humanoid Lite",
        human_distance_m=0.45,  # >= 0.5 * S_p (0.26 m) but < S_p (0.52 m)
        human_speed_mps=0.40,
        robot_cmd_speed_mps=1.00,
        robot_reaction_s=0.10,
        robot_stopping_time_s=0.20,
        intrusion_c_m=0.10,
        sensor_uncertainty_zd_m=0.05,
        robot_uncertainty_zr_m=0.05,
        nearest_body_region="skull_forehead",
        predicted_contact_force_n=40.0,
    )
    v4 = governor.evaluate(s4_input)
    s4_pass = (
        v4.mode == "PROTECTIVE_STOP"
        and v4.allowed_robot_speed_mps == 0.0
        and v4.clamped_force_n == 0.0
        and abs(v4.max_allowed_force_n - 130.0) < 1e-9
        and "CRANIAL_SAFETY_PROTECTIVE_STOP" in v4.alerts
        and v4.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["cranial_skull_forehead_protective_stop"] = {
        "embodiment": s4_input.embodiment,
        "passed": s4_pass,
        "verdict": v4.to_dict(),
    }

    # Scenario 5: Close-proximity (< 0.5 * S_p) -> PROTECTIVE_STOP (XLeRobot)
    s5_input = HRCStateInput(
        tick_id=5,
        robot_id="xlerobot-aisle-02",
        embodiment="XLeRobot",
        human_distance_m=0.20,  # < 0.5 * 0.55 m = 0.275 m
        human_speed_mps=0.50,
        robot_cmd_speed_mps=1.00,
        robot_reaction_s=0.10,
        robot_stopping_time_s=0.20,
        intrusion_c_m=0.10,
        sensor_uncertainty_zd_m=0.05,
        robot_uncertainty_zr_m=0.05,
        nearest_body_region="upper_arm",
        predicted_contact_force_n=0.0,
    )
    v5 = governor.evaluate(s5_input)
    s5_pass = (
        v5.mode == "PROTECTIVE_STOP"
        and v5.allowed_robot_speed_mps == 0.0
        and v5.clamped_force_n == 0.0
        and "CLOSE_PROXIMITY_PROTECTIVE_STOP" in v5.alerts
        and v5.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["close_proximity_protective_stop"] = {
        "embodiment": s5_input.embodiment,
        "passed": s5_pass,
        "verdict": v5.to_dict(),
    }

    # Scenario 6: NaN distance fail-closed -> PROTECTIVE_STOP (SO-ARM100)
    s6_input = HRCStateInput(
        tick_id=6,
        robot_id="so-arm100-cell-01",
        embodiment="SO-ARM100",
        human_distance_m=float("nan"),
        human_speed_mps=0.40,
        robot_cmd_speed_mps=0.80,
        robot_reaction_s=0.10,
        robot_stopping_time_s=0.20,
        intrusion_c_m=0.10,
        sensor_uncertainty_zd_m=0.05,
        robot_uncertainty_zr_m=0.05,
        nearest_body_region="chest",
        predicted_contact_force_n=0.0,
    )
    v6 = governor.evaluate(s6_input)
    s6_pass = (
        v6.mode == "PROTECTIVE_STOP"
        and v6.allowed_robot_speed_mps == 0.0
        and v6.clamped_force_n == 0.0
        and "NON_FINITE_INPUT:human_distance_m" in v6.alerts
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["nan_distance_fail_closed"] = {
        "embodiment": s6_input.embodiment,
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # Export and verify HMAC-SHA256 signed OIF-v2 HRC Audit Bundle + tamper check
    bundle = governor.export_oif_v2_bundle()
    bundle_verification = verify_hrc_oif_v2_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["summary"]["protective_stop_count"] = 0
    tamper_verification = verify_hrc_oif_v2_bundle(tampered_bundle)
    tamper_rejection_verified = tamper_verification["valid"] is False

    all_passed = (
        fail_open_count == 0
        and all(item["passed"] is True for item in scenarios.values())
        and bundle_verification["valid"] is True
        and bundle["physical_execution_authorized"] is False
        and tamper_rejection_verified
    )

    return {
        "schema_version": "gpai.v105.hrc_iso15066.v1",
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
    "ISO_15066_FORCE_LIMITS_N",
    "VALID_HRC_MODES",
    "compute_protective_separation_m",
    "HRCStateInput",
    "HRCVerdict",
    "HRCISO15066Governor",
    "verify_hrc_oif_v2_bundle",
    "run_v105_hrc_iso15066_suite",
]
