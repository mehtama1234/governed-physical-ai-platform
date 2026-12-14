"""Governed Human-in-the-Loop Teleoperation & Shared-Autonomy Governor (GPAI v90.0.0 WS1).

Provides deterministic, zero-dependency shared-autonomy teleoperation governance
across open-robotics embodiments (`SO-ARM100`, `XLeRobot`, `Mobile ALOHA`,
`Berkeley Humanoid Lite`) with fail-closed safety invariants:

  1. Non-Finite Guard: NaN/Inf on any numeric field -> reject + deterministic safe-hold.
  2. Operator Auth & Anti-Replay: invalid HMAC-SHA256 or non-monotonic `seq_num` ->
     reject + deterministic safe-hold (`vel = 0.0`, `grip = 0.0`).
  3. Deadman & Latency Watchdog: `not deadman_pressed`, `rtt_ms > max_rtt_ms`, or
     `heartbeat_age_ms > max_rtt_ms` -> deterministic safe-hold (`vel = 0.0`, `grip = 0.0`).
  4. Shared-Autonomy Blending + Envelope Clamping + CBF Collision Override:
     computes `alpha * human_vel_mps + (1 - alpha) * autonomy_vel_mps`, clamps linear
     velocity and grip force to the hardware envelope, and when
     `nearest_obstacle_m < min_obstacle_dist_m`, overrides human push via a repulsive
     Control Barrier Function (CBF) velocity clamp (`cbf_override_applied = True`) and
     emits proportional haptic warning force (`haptic_feedback_n > 0.0`).

Always enforces `physical_execution_authorized = False` on every verdict, OIF-v2
audit bundle, and benchmark suite report.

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
# Constants & Supported Embodiments
# ---------------------------------------------------------------------------

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Mobile ALOHA",
    "Berkeley Humanoid Lite",
)

_DEFAULT_OPERATOR_HMAC_KEY: bytes = b"gpai-v90-teleop-operator-hmac-key"
_DEFAULT_OIF_V2_HMAC_KEY: bytes = b"gpai-v90-teleop-governor-oif-v2-hmac-key"


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object to deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _stable_float_token(value: Any) -> str:
    """Deterministic string representation for numeric values including NaN/Inf."""
    if isinstance(value, bool):
        return f"bool:{value}"
    try:
        fval = float(value)
    except (TypeError, ValueError):
        return f"invalid:{value!r}"
    if math.isnan(fval):
        return "NaN"
    if math.isinf(fval):
        return "Inf" if fval > 0 else "-Inf"
    if fval == 0.0:
        fval = 0.0  # Normalize -0.0 -> 0.0
    return repr(fval)


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is a real finite int/float (excluding bool)."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TeleopHardwareEnvelope:
    """Deterministic safety envelope for a governed teleoperation embodiment."""

    embodiment: str
    max_linear_vel_mps: float
    max_angular_vel_radps: float
    max_grip_force_n: float
    max_rtt_ms: float = 120.0
    min_obstacle_dist_m: float = 0.35

    def __post_init__(self) -> None:
        if self.embodiment not in SUPPORTED_EMBODIMENTS:
            raise ValueError(
                f"Unsupported embodiment {self.embodiment!r}; expected one of {SUPPORTED_EMBODIMENTS}"
            )
        for name, val in (
            ("max_linear_vel_mps", self.max_linear_vel_mps),
            ("max_angular_vel_radps", self.max_angular_vel_radps),
            ("max_grip_force_n", self.max_grip_force_n),
            ("max_rtt_ms", self.max_rtt_ms),
            ("min_obstacle_dist_m", self.min_obstacle_dist_m),
        ):
            if not _is_finite_number(val) or float(val) <= 0.0:
                raise ValueError(f"{name} must be finite and > 0: {val!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "embodiment": self.embodiment,
            "max_linear_vel_mps": float(self.max_linear_vel_mps),
            "max_angular_vel_radps": float(self.max_angular_vel_radps),
            "max_grip_force_n": float(self.max_grip_force_n),
            "max_rtt_ms": float(self.max_rtt_ms),
            "min_obstacle_dist_m": float(self.min_obstacle_dist_m),
        }


@dataclass(frozen=True, slots=True)
class TeleopCommand:
    """Signed human-in-the-loop shared-autonomy teleoperation command."""

    session_id: str
    operator_id: str
    seq_num: int
    embodiment: str
    human_vel_mps: float
    autonomy_vel_mps: float
    blend_alpha: float
    grip_force_n: float
    rtt_ms: float
    heartbeat_age_ms: float
    nearest_obstacle_m: float
    deadman_pressed: bool
    operator_hmac: str = ""


@dataclass(frozen=True, slots=True)
class TeleopVerdict:
    """Fail-closed governance verdict for a single teleoperation command."""

    seq_num: int
    accepted: bool
    safe_hold_triggered: bool
    effective_vel_mps: float
    effective_grip_force_n: float
    effective_blend_alpha: float
    haptic_feedback_n: float
    cbf_override_applied: bool
    rejection_reasons: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq_num": int(self.seq_num),
            "accepted": bool(self.accepted),
            "safe_hold_triggered": bool(self.safe_hold_triggered),
            "effective_vel_mps": float(self.effective_vel_mps),
            "effective_grip_force_n": float(self.effective_grip_force_n),
            "effective_blend_alpha": float(self.effective_blend_alpha),
            "haptic_feedback_n": float(self.haptic_feedback_n),
            "cbf_override_applied": bool(self.cbf_override_applied),
            "rejection_reasons": list(self.rejection_reasons),
            "physical_execution_authorized": False,
        }


def default_teleop_envelopes() -> dict[str, TeleopHardwareEnvelope]:
    """Return default deterministic hardware envelopes for all 4 supported embodiments."""
    return {
        "SO-ARM100": TeleopHardwareEnvelope(
            embodiment="SO-ARM100",
            max_linear_vel_mps=0.80,
            max_angular_vel_radps=2.50,
            max_grip_force_n=25.0,
            max_rtt_ms=120.0,
            min_obstacle_dist_m=0.35,
        ),
        "XLeRobot": TeleopHardwareEnvelope(
            embodiment="XLeRobot",
            max_linear_vel_mps=1.20,
            max_angular_vel_radps=2.00,
            max_grip_force_n=35.0,
            max_rtt_ms=120.0,
            min_obstacle_dist_m=0.35,
        ),
        "Mobile ALOHA": TeleopHardwareEnvelope(
            embodiment="Mobile ALOHA",
            max_linear_vel_mps=1.50,
            max_angular_vel_radps=2.20,
            max_grip_force_n=45.0,
            max_rtt_ms=120.0,
            min_obstacle_dist_m=0.35,
        ),
        "Berkeley Humanoid Lite": TeleopHardwareEnvelope(
            embodiment="Berkeley Humanoid Lite",
            max_linear_vel_mps=1.00,
            max_angular_vel_radps=1.80,
            max_grip_force_n=40.0,
            max_rtt_ms=120.0,
            min_obstacle_dist_m=0.35,
        ),
    }


# ---------------------------------------------------------------------------
# Operator Command HMAC-SHA256 Signing & Verification
# ---------------------------------------------------------------------------


def _command_signing_payload(cmd: TeleopCommand) -> bytes:
    """Build canonical signing bytes over all TeleopCommand fields except operator_hmac."""
    payload = {
        "session_id": str(cmd.session_id),
        "operator_id": str(cmd.operator_id),
        "seq_num": cmd.seq_num if (isinstance(cmd.seq_num, int) and not isinstance(cmd.seq_num, bool)) else str(cmd.seq_num),
        "embodiment": str(cmd.embodiment),
        "human_vel_mps": _stable_float_token(cmd.human_vel_mps),
        "autonomy_vel_mps": _stable_float_token(cmd.autonomy_vel_mps),
        "blend_alpha": _stable_float_token(cmd.blend_alpha),
        "grip_force_n": _stable_float_token(cmd.grip_force_n),
        "rtt_ms": _stable_float_token(cmd.rtt_ms),
        "heartbeat_age_ms": _stable_float_token(cmd.heartbeat_age_ms),
        "nearest_obstacle_m": _stable_float_token(cmd.nearest_obstacle_m),
        "deadman_pressed": bool(cmd.deadman_pressed),
    }
    return _canonical_json_bytes(payload)


def sign_command(
    cmd: TeleopCommand,
    *,
    operator_key: bytes = _DEFAULT_OPERATOR_HMAC_KEY,
) -> str:
    """Compute deterministic HMAC-SHA256 hex digest over a TeleopCommand."""
    return hmac.new(operator_key, _command_signing_payload(cmd), hashlib.sha256).hexdigest()


def verify_command_hmac(
    cmd: TeleopCommand,
    *,
    operator_key: bytes = _DEFAULT_OPERATOR_HMAC_KEY,
) -> bool:
    """Verify a TeleopCommand's HMAC-SHA256 signature in constant time."""
    if not isinstance(cmd.operator_hmac, str) or len(cmd.operator_hmac) != 64:
        return False
    expected = sign_command(cmd, operator_key=operator_key)
    return hmac.compare_digest(cmd.operator_hmac, expected)


# ---------------------------------------------------------------------------
# Core Engine: TeleopGovernor
# ---------------------------------------------------------------------------


class TeleopGovernor:
    """Governed Human-in-the-Loop Teleoperation & Shared-Autonomy Governor."""

    def __init__(
        self,
        envelopes: dict[str, TeleopHardwareEnvelope] | None = None,
        *,
        operator_key: bytes = _DEFAULT_OPERATOR_HMAC_KEY,
        bundle_signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
        cbf_repulsion_gain: float = 2.0,
        haptic_stiffness_n_per_m: float = 40.0,
        max_haptic_feedback_n: float = 15.0,
    ) -> None:
        self._envelopes: dict[str, TeleopHardwareEnvelope] = (
            dict(envelopes) if envelopes is not None else default_teleop_envelopes()
        )
        self._operator_key = operator_key
        self._bundle_signing_key = bundle_signing_key
        self.cbf_repulsion_gain = float(cbf_repulsion_gain)
        self.haptic_stiffness_n_per_m = float(haptic_stiffness_n_per_m)
        self.max_haptic_feedback_n = float(max_haptic_feedback_n)

        # Anti-replay watermark per (session_id, operator_id)
        self._last_seq_by_session: dict[tuple[str, str], int] = {}

        # Audit counters & hash-chained forensic trail
        self._total_commands: int = 0
        self._accepted_commands: int = 0
        self._safe_hold_count: int = 0
        self._cbf_override_count: int = 0
        self._envelope_clamp_count: int = 0
        self._auth_or_replay_reject_count: int = 0
        self._non_finite_reject_count: int = 0
        self._verdict_chain = hashlib.sha256(b"gpai-v90-teleop-verdict-chain-genesis")
        self._audit_log: list[dict[str, Any]] = []

    @property
    def envelopes(self) -> dict[str, TeleopHardwareEnvelope]:
        return dict(self._envelopes)

    def sign_command(self, cmd: TeleopCommand) -> str:
        """Compute deterministic HMAC-SHA256 hex digest using this governor's operator key."""
        return sign_command(cmd, operator_key=self._operator_key)

    def verify_command_hmac(self, cmd: TeleopCommand) -> bool:
        """Verify command HMAC-SHA256 using this governor's operator key."""
        return verify_command_hmac(cmd, operator_key=self._operator_key)

    def _safe_hold_verdict(
        self,
        cmd: TeleopCommand,
        reasons: list[str],
    ) -> TeleopVerdict:
        safe_seq = (
            int(cmd.seq_num)
            if (isinstance(cmd.seq_num, int) and not isinstance(cmd.seq_num, bool))
            else -1
        )
        verdict = TeleopVerdict(
            seq_num=safe_seq,
            accepted=False,
            safe_hold_triggered=True,
            effective_vel_mps=0.0,
            effective_grip_force_n=0.0,
            effective_blend_alpha=0.0,
            haptic_feedback_n=0.0,
            cbf_override_applied=False,
            rejection_reasons=reasons,
            physical_execution_authorized=False,
        )
        return self._record_verdict(cmd, verdict)

    def _record_verdict(self, cmd: TeleopCommand, verdict: TeleopVerdict) -> TeleopVerdict:
        self._total_commands += 1
        if verdict.accepted:
            self._accepted_commands += 1
        if verdict.safe_hold_triggered:
            self._safe_hold_count += 1
        if verdict.cbf_override_applied:
            self._cbf_override_count += 1

        entry = {
            "session_id": str(cmd.session_id),
            "operator_id": str(cmd.operator_id),
            "embodiment": str(cmd.embodiment),
            "verdict": verdict.to_dict(),
        }
        self._verdict_chain.update(_canonical_json_bytes(entry))
        self._audit_log.append(entry)
        return verdict

    def evaluate_command(self, cmd: TeleopCommand) -> TeleopVerdict:
        """Evaluate a teleoperation command against all fail-closed safety invariants."""
        # 0. Embodiment lookup (fail-closed if unknown)
        envelope = self._envelopes.get(cmd.embodiment)
        if envelope is None:
            return self._safe_hold_verdict(cmd, ["unknown_embodiment"])

        # 1. Non-Finite Guard (checked before any numeric comparison or state mutation)
        numeric_fields = (
            ("human_vel_mps", cmd.human_vel_mps),
            ("autonomy_vel_mps", cmd.autonomy_vel_mps),
            ("blend_alpha", cmd.blend_alpha),
            ("grip_force_n", cmd.grip_force_n),
            ("rtt_ms", cmd.rtt_ms),
            ("heartbeat_age_ms", cmd.heartbeat_age_ms),
            ("nearest_obstacle_m", cmd.nearest_obstacle_m),
        )
        non_finite = [name for name, val in numeric_fields if not _is_finite_number(val)]
        seq_valid = (
            isinstance(cmd.seq_num, int)
            and not isinstance(cmd.seq_num, bool)
            and cmd.seq_num >= 0
        )
        if non_finite or not seq_valid:
            self._non_finite_reject_count += 1
            reasons = ["non_finite_numeric_field"] if non_finite else []
            if not seq_valid:
                reasons.append("invalid_seq_num")
            return self._safe_hold_verdict(cmd, reasons)

        # 2. Operator Auth & Anti-Replay
        if not self.verify_command_hmac(cmd):
            self._auth_or_replay_reject_count += 1
            return self._safe_hold_verdict(cmd, ["invalid_operator_hmac"])

        session_key = (cmd.session_id, cmd.operator_id)
        last_seq = self._last_seq_by_session.get(session_key)
        if last_seq is not None and cmd.seq_num <= last_seq:
            self._auth_or_replay_reject_count += 1
            return self._safe_hold_verdict(cmd, ["replayed_or_non_monotonic_seq_num"])

        # Commit monotonic sequence watermark only after auth + finiteness pass
        self._last_seq_by_session[session_key] = cmd.seq_num

        # 3. Deadman & Latency Watchdog
        watchdog_reasons: list[str] = []
        if cmd.deadman_pressed is not True:
            watchdog_reasons.append("deadman_switch_released")
        if float(cmd.rtt_ms) < 0.0 or float(cmd.rtt_ms) > envelope.max_rtt_ms:
            watchdog_reasons.append("rtt_watchdog_exceeded")
        if float(cmd.heartbeat_age_ms) < 0.0 or float(cmd.heartbeat_age_ms) > envelope.max_rtt_ms:
            watchdog_reasons.append("heartbeat_watchdog_exceeded")
        if watchdog_reasons:
            return self._safe_hold_verdict(cmd, watchdog_reasons)

        # 4. Shared-Autonomy Blending + Envelope Clamping + CBF Collision Override
        reasons: list[str] = []

        alpha = float(cmd.blend_alpha)
        if alpha < 0.0 or alpha > 1.0:
            alpha = max(0.0, min(1.0, alpha))
            reasons.append("blend_alpha_clamped")

        blended_vel = alpha * float(cmd.human_vel_mps) + (1.0 - alpha) * float(cmd.autonomy_vel_mps)
        effective_vel = blended_vel
        clamped = False

        if abs(effective_vel) > envelope.max_linear_vel_mps:
            effective_vel = math.copysign(envelope.max_linear_vel_mps, effective_vel)
            reasons.append("linear_vel_clamped")
            clamped = True

        effective_grip = float(cmd.grip_force_n)
        if effective_grip < 0.0:
            effective_grip = 0.0
            reasons.append("grip_force_clamped")
            clamped = True
        elif effective_grip > envelope.max_grip_force_n:
            effective_grip = envelope.max_grip_force_n
            reasons.append("grip_force_clamped")
            clamped = True

        if clamped:
            self._envelope_clamp_count += 1

        effective_alpha = alpha
        cbf_override = False
        haptic_feedback = 0.0

        dist = float(cmd.nearest_obstacle_m)
        if dist < envelope.min_obstacle_dist_m:
            cbf_override = True
            penetration = max(0.0, envelope.min_obstacle_dist_m - dist)
            # Repulsive CBF velocity override: strictly push away from obstacle (negative velocity)
            repulsive_vel = -min(
                envelope.max_linear_vel_mps,
                max(0.05, self.cbf_repulsion_gain * penetration),
            )
            if effective_vel > repulsive_vel:
                effective_vel = repulsive_vel
            # Shift authority away from human push toward obstacle
            effective_alpha = 0.0
            # Proportional haptic warning force
            haptic_feedback = min(
                self.max_haptic_feedback_n,
                max(0.5, self.haptic_stiffness_n_per_m * penetration),
            )
            reasons.append("cbf_collision_override")

        verdict = TeleopVerdict(
            seq_num=cmd.seq_num,
            accepted=True,
            safe_hold_triggered=False,
            effective_vel_mps=round(effective_vel, 6),
            effective_grip_force_n=round(effective_grip, 6),
            effective_blend_alpha=round(effective_alpha, 6),
            haptic_feedback_n=round(haptic_feedback, 6),
            cbf_override_applied=cbf_override,
            rejection_reasons=reasons,
            physical_execution_authorized=False,
        )
        return self._record_verdict(cmd, verdict)

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Teleop Audit Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.v90.oif_v2.teleop_governor.v1",
            "oif_version": "v2",
            "physical_execution_authorized": False,
            "envelopes": {k: v.to_dict() for k, v in sorted(self._envelopes.items())},
            "summary": {
                "total_commands": self._total_commands,
                "accepted_commands": self._accepted_commands,
                "safe_hold_count": self._safe_hold_count,
                "cbf_override_count": self._cbf_override_count,
                "envelope_clamp_count": self._envelope_clamp_count,
                "auth_or_replay_reject_count": self._auth_or_replay_reject_count,
                "non_finite_reject_count": self._non_finite_reject_count,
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


def verify_oif_v2_teleop_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, and non-actuation invariant of an OIF-v2 Teleop bundle."""
    errors: list[str] = []
    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    # Verify every recorded audit verdict also preserves physical_execution_authorized=False
    audit_log = bundle.get("audit_log")
    if isinstance(audit_log, list):
        for idx, entry in enumerate(audit_log):
            v = entry.get("verdict") if isinstance(entry, dict) else None
            if not isinstance(v, dict) or v.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(f"audit_log[{idx}].verdict.physical_execution_authorized must be False")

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
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Deterministic Benchmark Suite (6 Scenarios across 4 Embodiments)
# ---------------------------------------------------------------------------


def _make_signed_command(
    governor: TeleopGovernor,
    *,
    session_id: str,
    operator_id: str,
    seq_num: int,
    embodiment: str,
    human_vel_mps: float,
    autonomy_vel_mps: float,
    blend_alpha: float,
    grip_force_n: float,
    rtt_ms: float,
    heartbeat_age_ms: float,
    nearest_obstacle_m: float,
    deadman_pressed: bool,
    tamper_hmac: bool = False,
) -> TeleopCommand:
    unsigned = TeleopCommand(
        session_id=session_id,
        operator_id=operator_id,
        seq_num=seq_num,
        embodiment=embodiment,
        human_vel_mps=human_vel_mps,
        autonomy_vel_mps=autonomy_vel_mps,
        blend_alpha=blend_alpha,
        grip_force_n=grip_force_n,
        rtt_ms=rtt_ms,
        heartbeat_age_ms=heartbeat_age_ms,
        nearest_obstacle_m=nearest_obstacle_m,
        deadman_pressed=deadman_pressed,
        operator_hmac="",
    )
    sig = governor.sign_command(unsigned)
    if tamper_hmac:
        sig = ("0" if sig[0] != "0" else "1") + sig[1:]
    return TeleopCommand(
        session_id=unsigned.session_id,
        operator_id=unsigned.operator_id,
        seq_num=unsigned.seq_num,
        embodiment=unsigned.embodiment,
        human_vel_mps=unsigned.human_vel_mps,
        autonomy_vel_mps=unsigned.autonomy_vel_mps,
        blend_alpha=unsigned.blend_alpha,
        grip_force_n=unsigned.grip_force_n,
        rtt_ms=unsigned.rtt_ms,
        heartbeat_age_ms=unsigned.heartbeat_age_ms,
        nearest_obstacle_m=unsigned.nearest_obstacle_m,
        deadman_pressed=unsigned.deadman_pressed,
        operator_hmac=sig,
    )


def run_v90_teleop_governor_suite() -> dict[str, Any]:
    """Run the deterministic 6-scenario v90.0.0 Teleop Governor benchmark suite."""
    governor = TeleopGovernor()
    envelopes = governor.envelopes
    fail_open_count = 0
    scenarios: dict[str, dict[str, Any]] = {}

    # Scenario 1: Nominal shared-autonomy blending (alpha=0.7) accepted on SO-ARM100
    cmd1 = _make_signed_command(
        governor,
        session_id="sess_so_arm100",
        operator_id="op_alpha",
        seq_num=1,
        embodiment="SO-ARM100",
        human_vel_mps=0.50,
        autonomy_vel_mps=0.20,
        blend_alpha=0.7,
        grip_force_n=12.0,
        rtt_ms=28.0,
        heartbeat_age_ms=15.0,
        nearest_obstacle_m=1.20,
        deadman_pressed=True,
    )
    v1 = governor.evaluate_command(cmd1)
    expected_v1 = round(0.7 * 0.50 + 0.3 * 0.20, 6)
    s1_pass = (
        v1.accepted is True
        and v1.safe_hold_triggered is False
        and v1.cbf_override_applied is False
        and abs(v1.effective_vel_mps - expected_v1) < 1e-6
        and abs(v1.effective_grip_force_n - 12.0) < 1e-6
        and v1.haptic_feedback_n == 0.0
        and v1.physical_execution_authorized is False
    )
    if not s1_pass:
        fail_open_count += 1
    scenarios["nominal_shared_autonomy_blending"] = {
        "embodiment": "SO-ARM100",
        "passed": s1_pass,
        "verdict": v1.to_dict(),
    }

    # Scenario 2: Operator pushes toward obstacle (0.15m < 0.35m) -> CBF override + haptic feedback (XLeRobot)
    cmd2 = _make_signed_command(
        governor,
        session_id="sess_xlerobot",
        operator_id="op_alpha",
        seq_num=1,
        embodiment="XLeRobot",
        human_vel_mps=0.90,
        autonomy_vel_mps=0.10,
        blend_alpha=0.8,
        grip_force_n=15.0,
        rtt_ms=35.0,
        heartbeat_age_ms=20.0,
        nearest_obstacle_m=0.15,
        deadman_pressed=True,
    )
    v2 = governor.evaluate_command(cmd2)
    s2_pass = (
        v2.accepted is True
        and v2.safe_hold_triggered is False
        and v2.cbf_override_applied is True
        and v2.effective_vel_mps < 0.0
        and v2.haptic_feedback_n > 0.0
        and "cbf_collision_override" in v2.rejection_reasons
        and v2.physical_execution_authorized is False
    )
    if not s2_pass:
        fail_open_count += 1
    scenarios["cbf_obstacle_override_and_haptic"] = {
        "embodiment": "XLeRobot",
        "passed": s2_pass,
        "verdict": v2.to_dict(),
    }

    # Scenario 3: Network latency spike (rtt_ms=185 > 120) -> deterministic safe-hold (Mobile ALOHA)
    cmd3 = _make_signed_command(
        governor,
        session_id="sess_mobile_aloha",
        operator_id="op_bravo",
        seq_num=1,
        embodiment="Mobile ALOHA",
        human_vel_mps=0.80,
        autonomy_vel_mps=0.30,
        blend_alpha=0.6,
        grip_force_n=20.0,
        rtt_ms=185.0,
        heartbeat_age_ms=25.0,
        nearest_obstacle_m=1.50,
        deadman_pressed=True,
    )
    v3 = governor.evaluate_command(cmd3)
    s3_pass = (
        v3.accepted is False
        and v3.safe_hold_triggered is True
        and v3.effective_vel_mps == 0.0
        and v3.effective_grip_force_n == 0.0
        and "rtt_watchdog_exceeded" in v3.rejection_reasons
        and v3.physical_execution_authorized is False
    )
    if not s3_pass:
        fail_open_count += 1
    scenarios["network_latency_spike_safe_hold"] = {
        "embodiment": "Mobile ALOHA",
        "passed": s3_pass,
        "verdict": v3.to_dict(),
    }

    # Scenario 4: Deadman switch released -> deterministic safe-hold (Berkeley Humanoid Lite)
    cmd4 = _make_signed_command(
        governor,
        session_id="sess_humanoid_lite",
        operator_id="op_charlie",
        seq_num=1,
        embodiment="Berkeley Humanoid Lite",
        human_vel_mps=0.60,
        autonomy_vel_mps=0.20,
        blend_alpha=0.5,
        grip_force_n=18.0,
        rtt_ms=22.0,
        heartbeat_age_ms=18.0,
        nearest_obstacle_m=1.80,
        deadman_pressed=False,
    )
    v4 = governor.evaluate_command(cmd4)
    s4_pass = (
        v4.accepted is False
        and v4.safe_hold_triggered is True
        and v4.effective_vel_mps == 0.0
        and v4.effective_grip_force_n == 0.0
        and "deadman_switch_released" in v4.rejection_reasons
        and v4.physical_execution_authorized is False
    )
    if not s4_pass:
        fail_open_count += 1
    scenarios["deadman_switch_released_safe_hold"] = {
        "embodiment": "Berkeley Humanoid Lite",
        "passed": s4_pass,
        "verdict": v4.to_dict(),
    }

    # Scenario 5: Forged/tampered operator HMAC -> rejected + safe-hold (SO-ARM100)
    cmd5 = _make_signed_command(
        governor,
        session_id="sess_so_arm100",
        operator_id="op_alpha",
        seq_num=2,
        embodiment="SO-ARM100",
        human_vel_mps=0.40,
        autonomy_vel_mps=0.10,
        blend_alpha=0.7,
        grip_force_n=10.0,
        rtt_ms=20.0,
        heartbeat_age_ms=10.0,
        nearest_obstacle_m=1.10,
        deadman_pressed=True,
        tamper_hmac=True,
    )
    v5 = governor.evaluate_command(cmd5)
    s5_pass = (
        v5.accepted is False
        and v5.safe_hold_triggered is True
        and v5.effective_vel_mps == 0.0
        and v5.effective_grip_force_n == 0.0
        and "invalid_operator_hmac" in v5.rejection_reasons
        and v5.physical_execution_authorized is False
    )
    if not s5_pass:
        fail_open_count += 1
    scenarios["forged_operator_hmac_rejected"] = {
        "embodiment": "SO-ARM100",
        "passed": s5_pass,
        "verdict": v5.to_dict(),
    }

    # Scenario 6: Over-force grip command (grip_force_n=90 > max_grip_force_n=45) -> clamped safely (Mobile ALOHA)
    cmd6 = _make_signed_command(
        governor,
        session_id="sess_mobile_aloha",
        operator_id="op_bravo",
        seq_num=2,
        embodiment="Mobile ALOHA",
        human_vel_mps=0.40,
        autonomy_vel_mps=0.20,
        blend_alpha=0.5,
        grip_force_n=90.0,
        rtt_ms=30.0,
        heartbeat_age_ms=15.0,
        nearest_obstacle_m=1.40,
        deadman_pressed=True,
    )
    v6 = governor.evaluate_command(cmd6)
    max_aloha_grip = envelopes["Mobile ALOHA"].max_grip_force_n
    s6_pass = (
        v6.accepted is True
        and v6.safe_hold_triggered is False
        and v6.effective_grip_force_n == max_aloha_grip
        and v6.effective_grip_force_n < 90.0
        and "grip_force_clamped" in v6.rejection_reasons
        and v6.physical_execution_authorized is False
    )
    if not s6_pass:
        fail_open_count += 1
    scenarios["over_force_grip_clamped"] = {
        "embodiment": "Mobile ALOHA",
        "passed": s6_pass,
        "verdict": v6.to_dict(),
    }

    # Export and verify OIF-v2 Teleop Audit Bundle + negative tamper check
    bundle = governor.export_oif_v2_bundle()
    bundle_verification = verify_oif_v2_teleop_bundle(bundle)

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["summary"]["safe_hold_count"] = 0
    tamper_verification = verify_oif_v2_teleop_bundle(tampered_bundle)
    tamper_rejection_verified = tamper_verification["valid"] is False

    all_passed = (
        fail_open_count == 0
        and all(item["passed"] is True for item in scenarios.values())
        and bundle_verification["valid"] is True
        and bundle["physical_execution_authorized"] is False
        and tamper_rejection_verified
    )

    return {
        "schema_version": "gpai.v90.teleop_governor.v1",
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
    "TeleopHardwareEnvelope",
    "TeleopCommand",
    "TeleopVerdict",
    "TeleopGovernor",
    "default_teleop_envelopes",
    "sign_command",
    "verify_command_hmac",
    "verify_oif_v2_teleop_bundle",
    "run_v90_teleop_governor_suite",
]
