"""GPAI v145.0.0 WS3: ISO 26262 / IEC 61508 FMEDA & Hardware Diagnostic-Coverage Verifier.

Zero third-party dependencies (Python 3.12 stdlib only) deterministic Failure Modes,
Effects, and Diagnostic Analysis (FMEDA) hardware architectural metric verifier:
  1. ``HardwareFailureMode`` records with FIT rate (failures per 10^9 hours),
     safety-related classification, safety-mechanism presence, and single-point /
     latent diagnostic coverage (``dc_spf``, ``dc_lfm``).
  2. Exact ISO 26262 Part 5 metric computation (``compute_fmeda_metrics``):
     - Total safety-related failure rate (``lambda_sr``)
     - Single-point + residual fault rate (``lambda_spf_rf``)
     - Multiple-point fault pool detected by safety mechanism (``lambda_mpf``)
     - Latent multiple-point fault rate (``lambda_mpf_l``)
     - Single-Point Fault Metric (``spfm``)
     - Latent Fault Metric (``lfm``)
     - Probabilistic Metric for random Hardware Failures (``pmhf_fit``)
  3. Fail-closed ASIL architectural gate (``ASIL_B``, ``ASIL_C``, ``ASIL_D``)
     rejecting empty mode tables, non-positive safety-related FIT, NaN/Inf/negative
     FIT rates, out-of-range diagnostic coverage, unknown ASIL targets, or any
     SPFM / LFM / PMHF violation.
  4. Domain-separated SHA-256 + HMAC-SHA256 sealed ``FMEDAProofBundle`` and
     fail-closed ``verify_fmeda_proof_bundle``.

Safety Invariant:
  ``physical_execution_authorized`` is unconditionally ``False`` across every
  dataclass, verdict, proof bundle, and verification suite output.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Schema, Domain Separation, ASIL Targets, and Fail-Closed Reason Codes
# ---------------------------------------------------------------------------

FMEDA_SUITE_SCHEMA = "gpai.v145.fmeda_dc.v1"
FMEDA_VERDICT_SCHEMA = "gpai.v145.fmeda_dc.verdict.v1"
FMEDA_PROOF_BUNDLE_SCHEMA = "gpai.v145.fmeda_dc.proof_bundle.v1"

SHA256_DOMAIN_PREFIX = b"gpai.v145.fmeda_dc.payload.sha256.v1\x00"
HMAC_DOMAIN_PREFIX = b"gpai.v145.fmeda_dc.attestation.hmac_sha256.v1\x00"
SUITE_DIGEST_DOMAIN_PREFIX = b"gpai.v145.fmeda_dc.suite.sha256.v1\x00"

DEFAULT_FMEDA_SIGNING_CHANNEL = "gpai-v145-fmeda-dc-verifier-attestation-channel"

ASIL_B = "ASIL_B"
ASIL_C = "ASIL_C"
ASIL_D = "ASIL_D"

ASIL_TARGETS: dict[str, dict[str, float]] = {
    "ASIL_B": {"min_spfm": 0.90, "min_lfm": 0.60, "max_pmhf_fit": 100.0},
    "ASIL_C": {"min_spfm": 0.97, "min_lfm": 0.80, "max_pmhf_fit": 100.0},
    "ASIL_D": {"min_spfm": 0.99, "min_lfm": 0.90, "max_pmhf_fit": 10.0},
}

# Explicit fail-closed reason codes
REASON_EMPTY_FAILURE_MODES = "EMPTY_FAILURE_MODES"
REASON_INVALID_FAILURE_MODE = "INVALID_FAILURE_MODE"
REASON_INVALID_NUMERIC_FIELD = "INVALID_NUMERIC_FIELD"
REASON_NON_FINITE_FIT_RATE = "NON_FINITE_FIT_RATE"
REASON_NEGATIVE_FIT_RATE = "NEGATIVE_FIT_RATE"
REASON_DC_SPF_OUT_OF_RANGE = "DC_SPF_OUT_OF_RANGE"
REASON_DC_LFM_OUT_OF_RANGE = "DC_LFM_OUT_OF_RANGE"
REASON_ZERO_SAFETY_RELATED_FIT = "ZERO_SAFETY_RELATED_FIT"
REASON_UNKNOWN_TARGET_ASIL = "UNKNOWN_TARGET_ASIL"
REASON_SPFM_BELOW_ASIL_TARGET = "SPFM_BELOW_ASIL_TARGET"
REASON_LFM_BELOW_ASIL_TARGET = "LFM_BELOW_ASIL_TARGET"
REASON_PMHF_EXCEEDS_ASIL_TARGET = "PMHF_EXCEEDS_ASIL_TARGET"


# ---------------------------------------------------------------------------
# Internal Helpers (Canonical JSON, Domain-Separated Crypto, Invariant Checks)
# ---------------------------------------------------------------------------


def _enforce_non_physical_flag(value: bool, owner: str) -> None:
    if value is not False:
        raise ValueError(f"{owner}.physical_execution_authorized must always be False")


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _domain_sha256_hex(domain_prefix: bytes, payload: Any) -> str:
    return hashlib.sha256(domain_prefix + _canonical_json_bytes(payload)).hexdigest()


def _normalize_signing_key(signing_key: str | bytes) -> bytes:
    if isinstance(signing_key, str):
        raw = signing_key.encode("utf-8")
    elif isinstance(signing_key, (bytes, bytearray)):
        raw = bytes(signing_key)
    else:
        raise TypeError("signing_key must be str or bytes")
    if not raw:
        raise ValueError("signing_key must be non-empty")
    return raw


def _domain_hmac_sha256_hex(signing_key: str | bytes, domain_prefix: bytes, payload: Any) -> str:
    key_bytes = _normalize_signing_key(signing_key)
    return hmac.new(
        key_bytes,
        domain_prefix + _canonical_json_bytes(payload),
        hashlib.sha256,
    ).hexdigest()


def _sanitize_number_for_json(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "__NON_FINITE_NAN__"
        if math.isinf(value):
            return "__NON_FINITE_POS_INF__" if value > 0 else "__NON_FINITE_NEG_INF__"
        return value
    return str(value)


def _is_real_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HardwareFailureMode:
    """Single hardware failure mode entry in an ISO 26262 / IEC 61508 FMEDA table."""

    component_id: str
    mode_name: str
    fit_rate: float
    safety_related: bool
    has_safety_mechanism: bool
    dc_spf: float
    dc_lfm: float
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "HardwareFailureMode")

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_id": str(self.component_id),
            "mode_name": str(self.mode_name),
            "fit_rate": _sanitize_number_for_json(self.fit_rate),
            "safety_related": bool(self.safety_related),
            "has_safety_mechanism": bool(self.has_safety_mechanism),
            "dc_spf": _sanitize_number_for_json(self.dc_spf),
            "dc_lfm": _sanitize_number_for_json(self.dc_lfm),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class FMEDAMetrics:
    """Computed ISO 26262 Part 5 hardware architectural metrics."""

    lambda_sr: float
    lambda_spf_rf: float
    lambda_mpf: float
    lambda_mpf_l: float
    spfm: float
    lfm: float
    pmhf_fit: float
    total_mode_count: int
    safety_related_mode_count: int
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "FMEDAMetrics")

    def to_dict(self) -> dict[str, Any]:
        return {
            "lambda_sr": self.lambda_sr,
            "lambda_spf_rf": self.lambda_spf_rf,
            "lambda_mpf": self.lambda_mpf,
            "lambda_mpf_l": self.lambda_mpf_l,
            "spfm": self.spfm,
            "lfm": self.lfm,
            "pmhf_fit": self.pmhf_fit,
            "total_mode_count": self.total_mode_count,
            "safety_related_mode_count": self.safety_related_mode_count,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class FMEDAVerdict:
    """Fail-closed ASIL architectural compliance verdict for an FMEDA table."""

    schema_version: str
    analysis_id: str
    target_asil: str
    target_thresholds: dict[str, float] | None
    asil_gate_passed: bool
    metrics: FMEDAMetrics | None
    blocking_reasons: list[str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "FMEDAVerdict")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "analysis_id": self.analysis_id,
            "target_asil": self.target_asil,
            "target_thresholds": (
                dict(self.target_thresholds) if self.target_thresholds is not None else None
            ),
            "asil_gate_passed": self.asil_gate_passed,
            "metrics": self.metrics.to_dict() if self.metrics is not None else None,
            "blocking_reasons": list(self.blocking_reasons),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class FMEDAProofBundle:
    """Domain-separated SHA-256 + HMAC-SHA256 sealed FMEDA proof bundle."""

    schema_version: str
    analysis_id: str
    verdict: FMEDAVerdict
    failure_modes: list[dict[str, Any]]
    payload_sha256: str
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        _enforce_non_physical_flag(self.physical_execution_authorized, "FMEDAProofBundle")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "analysis_id": self.analysis_id,
            "verdict": self.verdict.to_dict(),
            "failure_modes": [dict(m) for m in self.failure_modes],
            "payload_sha256": self.payload_sha256,
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Validation & Exact ISO 26262 Metric Computation
# ---------------------------------------------------------------------------


def _validate_modes(modes: Any) -> list[str]:
    """Validate a sequence of HardwareFailureMode entries, returning fail-closed reason codes."""
    reasons: list[str] = []
    if isinstance(modes, (str, bytes)) or not isinstance(modes, Sequence):
        return [REASON_INVALID_FAILURE_MODE]
    if len(modes) == 0:
        return [REASON_EMPTY_FAILURE_MODES]

    for mode in modes:
        if not isinstance(mode, HardwareFailureMode):
            reasons.append(REASON_INVALID_FAILURE_MODE)
            continue

        if not isinstance(mode.component_id, str) or not mode.component_id.strip():
            reasons.append(REASON_INVALID_FAILURE_MODE)
        if not isinstance(mode.mode_name, str) or not mode.mode_name.strip():
            reasons.append(REASON_INVALID_FAILURE_MODE)
        if not isinstance(mode.safety_related, bool) or not isinstance(
            mode.has_safety_mechanism, bool
        ):
            reasons.append(REASON_INVALID_FAILURE_MODE)

        # Validate fit_rate
        if not _is_real_number(mode.fit_rate):
            reasons.append(REASON_INVALID_NUMERIC_FIELD)
        else:
            fit_f = float(mode.fit_rate)
            if not math.isfinite(fit_f):
                reasons.append(REASON_NON_FINITE_FIT_RATE)
            elif fit_f < 0.0:
                reasons.append(REASON_NEGATIVE_FIT_RATE)

        # Validate dc_spf in [0.0, 1.0]
        if not _is_real_number(mode.dc_spf):
            reasons.append(REASON_INVALID_NUMERIC_FIELD)
        else:
            dc_spf_f = float(mode.dc_spf)
            if not math.isfinite(dc_spf_f) or dc_spf_f < 0.0 or dc_spf_f > 1.0:
                reasons.append(REASON_DC_SPF_OUT_OF_RANGE)

        # Validate dc_lfm in [0.0, 1.0]
        if not _is_real_number(mode.dc_lfm):
            reasons.append(REASON_INVALID_NUMERIC_FIELD)
        else:
            dc_lfm_f = float(mode.dc_lfm)
            if not math.isfinite(dc_lfm_f) or dc_lfm_f < 0.0 or dc_lfm_f > 1.0:
                reasons.append(REASON_DC_LFM_OUT_OF_RANGE)

    return list(dict.fromkeys(reasons))


def _serialize_modes(modes: Any) -> list[dict[str, Any]]:
    if isinstance(modes, (str, bytes)) or not isinstance(modes, Sequence):
        return [{"invalid_modes_container": str(type(modes).__name__)}]
    serialized: list[dict[str, Any]] = []
    for mode in modes:
        if isinstance(mode, HardwareFailureMode):
            serialized.append(mode.to_dict())
        else:
            serialized.append({"invalid_mode_entry": str(mode)})
    return serialized


def compute_fmeda_metrics(modes: Sequence[HardwareFailureMode]) -> FMEDAMetrics:
    """Compute exact ISO 26262 Part 5 FMEDA architectural metrics (SPFM, LFM, PMHF).

    Fail-closed: raises ``ValueError`` with explicit reason code(s) on empty mode list,
    invalid mode fields, NaN/Inf/negative FIT rates, out-of-range diagnostic coverage,
    or non-positive total safety-related FIT (``lambda_sr <= 0``).
    """
    validation_errors = _validate_modes(modes)
    if validation_errors:
        raise ValueError(f"Invalid FMEDA inputs: {', '.join(validation_errors)}")

    sr_modes = [m for m in modes if m.safety_related]
    lambda_sr = sum(float(m.fit_rate) for m in sr_modes)
    if not math.isfinite(lambda_sr) or lambda_sr <= 0.0:
        raise ValueError(f"Invalid FMEDA inputs: {REASON_ZERO_SAFETY_RELATED_FIT}")

    lambda_spf_rf = sum(
        float(m.fit_rate) * (1.0 - (float(m.dc_spf) if m.has_safety_mechanism else 0.0))
        for m in sr_modes
    )
    lambda_mpf = sum(
        float(m.fit_rate) * float(m.dc_spf)
        for m in sr_modes
        if m.has_safety_mechanism
    )
    lambda_mpf_l = sum(
        float(m.fit_rate) * float(m.dc_spf) * (1.0 - float(m.dc_lfm))
        for m in sr_modes
        if m.has_safety_mechanism
    )

    spfm = 1.0 - (lambda_spf_rf / lambda_sr)
    mpf_denom = lambda_sr - lambda_spf_rf
    lfm = 1.0 - (lambda_mpf_l / mpf_denom) if mpf_denom > 0.0 else 0.0
    pmhf_fit = lambda_spf_rf + 0.01 * lambda_mpf_l

    return FMEDAMetrics(
        lambda_sr=lambda_sr,
        lambda_spf_rf=lambda_spf_rf,
        lambda_mpf=lambda_mpf,
        lambda_mpf_l=lambda_mpf_l,
        spfm=spfm,
        lfm=lfm,
        pmhf_fit=pmhf_fit,
        total_mode_count=len(modes),
        safety_related_mode_count=len(sr_modes),
        physical_execution_authorized=False,
    )


# ---------------------------------------------------------------------------
# Proof Bundle Sealing & Verification
# ---------------------------------------------------------------------------


def _build_core_payload(
    *,
    schema_version: str,
    analysis_id: str,
    verdict_dict: dict[str, Any],
    failure_modes: list[dict[str, Any]],
    physical_execution_authorized: bool,
) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "analysis_id": analysis_id,
        "verdict": verdict_dict,
        "failure_modes": failure_modes,
        "physical_execution_authorized": physical_execution_authorized,
    }


def verify_fmeda_proof_bundle(
    bundle: FMEDAProofBundle | dict[str, Any],
    signing_key: str | bytes = DEFAULT_FMEDA_SIGNING_CHANNEL,
) -> bool:
    """Verify domain-separated SHA-256 digest and HMAC-SHA256 attestation of a proof bundle.

    Fail-closed: returns ``False`` on any structural corruption, schema mismatch,
    ``physical_execution_authorized != False`` anywhere in the bundle, digest mismatch,
    HMAC mismatch, or invalid/wrong signing key.
    """
    try:
        data = bundle.to_dict() if isinstance(bundle, FMEDAProofBundle) else bundle
        if not isinstance(data, dict):
            return False

        if data.get("schema_version") != FMEDA_PROOF_BUNDLE_SCHEMA:
            return False
        if data.get("physical_execution_authorized") is not False:
            return False

        verdict_dict = data.get("verdict")
        if not isinstance(verdict_dict, dict):
            return False
        if verdict_dict.get("schema_version") != FMEDA_VERDICT_SCHEMA:
            return False
        if verdict_dict.get("physical_execution_authorized") is not False:
            return False

        metrics_dict = verdict_dict.get("metrics")
        if metrics_dict is not None:
            if not isinstance(metrics_dict, dict):
                return False
            if metrics_dict.get("physical_execution_authorized") is not False:
                return False

        analysis_id = data.get("analysis_id")
        failure_modes = data.get("failure_modes")
        payload_sha256 = data.get("payload_sha256")
        attestation_hmac = data.get("attestation_hmac")

        if (
            not isinstance(analysis_id, str)
            or not isinstance(failure_modes, list)
            or not isinstance(payload_sha256, str)
            or not isinstance(attestation_hmac, str)
        ):
            return False

        for mode_entry in failure_modes:
            if not isinstance(mode_entry, dict):
                return False
            if (
                "physical_execution_authorized" in mode_entry
                and mode_entry.get("physical_execution_authorized") is not False
            ):
                return False

        core_payload = _build_core_payload(
            schema_version=FMEDA_PROOF_BUNDLE_SCHEMA,
            analysis_id=analysis_id,
            verdict_dict=verdict_dict,
            failure_modes=failure_modes,
            physical_execution_authorized=False,
        )
        expected_sha256 = _domain_sha256_hex(SHA256_DOMAIN_PREFIX, core_payload)
        if not hmac.compare_digest(expected_sha256, payload_sha256):
            return False

        signed_envelope = {
            "core_payload": core_payload,
            "payload_sha256": payload_sha256,
        }
        expected_hmac = _domain_hmac_sha256_hex(
            signing_key,
            HMAC_DOMAIN_PREFIX,
            signed_envelope,
        )
        return hmac.compare_digest(expected_hmac, attestation_hmac)
    except (TypeError, ValueError, KeyError):
        return False


# ---------------------------------------------------------------------------
# Fail-Closed FMEDA Diagnostic-Coverage Verifier
# ---------------------------------------------------------------------------


class FMEDADCVerifier:
    """Fail-closed ISO 26262 / IEC 61508 FMEDA & Hardware Diagnostic-Coverage Verifier."""

    def __init__(self, signing_key: str | bytes = DEFAULT_FMEDA_SIGNING_CHANNEL) -> None:
        self._signing_key: bytes = _normalize_signing_key(signing_key)

    def evaluate(
        self,
        analysis_id: str,
        modes: Sequence[HardwareFailureMode],
        target_asil: str = ASIL_D,
    ) -> FMEDAVerdict:
        """Evaluate hardware failure modes against ISO 26262 ASIL SPFM/LFM/PMHF targets."""
        reasons: list[str] = []

        thresholds: dict[str, float] | None
        if not isinstance(target_asil, str) or target_asil not in ASIL_TARGETS:
            thresholds = None
            reasons.append(REASON_UNKNOWN_TARGET_ASIL)
        else:
            thresholds = dict(ASIL_TARGETS[target_asil])

        mode_errors = _validate_modes(modes)
        reasons.extend(mode_errors)

        if mode_errors:
            return FMEDAVerdict(
                schema_version=FMEDA_VERDICT_SCHEMA,
                analysis_id=str(analysis_id),
                target_asil=str(target_asil),
                target_thresholds=thresholds,
                asil_gate_passed=False,
                metrics=None,
                blocking_reasons=list(dict.fromkeys(reasons)),
                physical_execution_authorized=False,
            )

        # Compute metrics (check lambda_sr > 0 fail-closed)
        sr_fit = sum(float(m.fit_rate) for m in modes if m.safety_related)
        if not math.isfinite(sr_fit) or sr_fit <= 0.0:
            reasons.append(REASON_ZERO_SAFETY_RELATED_FIT)
            return FMEDAVerdict(
                schema_version=FMEDA_VERDICT_SCHEMA,
                analysis_id=str(analysis_id),
                target_asil=str(target_asil),
                target_thresholds=thresholds,
                asil_gate_passed=False,
                metrics=None,
                blocking_reasons=list(dict.fromkeys(reasons)),
                physical_execution_authorized=False,
            )

        metrics = compute_fmeda_metrics(modes)

        if thresholds is not None:
            if metrics.spfm < thresholds["min_spfm"]:
                reasons.append(REASON_SPFM_BELOW_ASIL_TARGET)
            if metrics.lfm < thresholds["min_lfm"]:
                reasons.append(REASON_LFM_BELOW_ASIL_TARGET)
            if metrics.pmhf_fit > thresholds["max_pmhf_fit"]:
                reasons.append(REASON_PMHF_EXCEEDS_ASIL_TARGET)

        dedup_reasons = list(dict.fromkeys(reasons))
        passed = len(dedup_reasons) == 0

        return FMEDAVerdict(
            schema_version=FMEDA_VERDICT_SCHEMA,
            analysis_id=str(analysis_id),
            target_asil=str(target_asil),
            target_thresholds=thresholds,
            asil_gate_passed=passed,
            metrics=metrics,
            blocking_reasons=dedup_reasons,
            physical_execution_authorized=False,
        )

    def verify_and_seal(
        self,
        analysis_id: str,
        modes: Sequence[HardwareFailureMode],
        target_asil: str = ASIL_D,
    ) -> FMEDAProofBundle:
        """Evaluate FMEDA modes and seal the verdict + inputs with SHA-256 + HMAC-SHA256."""
        verdict = self.evaluate(
            analysis_id=analysis_id,
            modes=modes,
            target_asil=target_asil,
        )
        serialized_modes = _serialize_modes(modes)
        core_payload = _build_core_payload(
            schema_version=FMEDA_PROOF_BUNDLE_SCHEMA,
            analysis_id=verdict.analysis_id,
            verdict_dict=verdict.to_dict(),
            failure_modes=serialized_modes,
            physical_execution_authorized=False,
        )
        payload_sha256 = _domain_sha256_hex(SHA256_DOMAIN_PREFIX, core_payload)
        signed_envelope = {
            "core_payload": core_payload,
            "payload_sha256": payload_sha256,
        }
        attestation_hmac = _domain_hmac_sha256_hex(
            self._signing_key,
            HMAC_DOMAIN_PREFIX,
            signed_envelope,
        )
        return FMEDAProofBundle(
            schema_version=FMEDA_PROOF_BUNDLE_SCHEMA,
            analysis_id=verdict.analysis_id,
            verdict=verdict,
            failure_modes=serialized_modes,
            payload_sha256=payload_sha256,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )


# ---------------------------------------------------------------------------
# Reference Deterministic Hardware FMEDA Scenarios & v145 Suite Entrypoint
# ---------------------------------------------------------------------------


def build_asild_lockstep_mcu_dual_sto_modes() -> list[HardwareFailureMode]:
    """Scenario 1: ASIL-D compliant lockstep MCU + dual-channel STO (PASS)."""
    return [
        HardwareFailureMode(
            component_id="MCU_LOCKSTEP_CORE",
            mode_name="alu_register_transient_or_permanent_fault",
            fit_rate=120.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.995,
            dc_lfm=0.95,
        ),
        HardwareFailureMode(
            component_id="ECC_SRAM_FLASH",
            mode_name="multi_bit_memory_corruption",
            fit_rate=80.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.995,
            dc_lfm=0.92,
        ),
        HardwareFailureMode(
            component_id="STO_CHANNEL_A",
            mode_name="gate_driver_stuck_closed",
            fit_rate=50.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.99,
            dc_lfm=0.95,
        ),
        HardwareFailureMode(
            component_id="STO_CHANNEL_B",
            mode_name="redundant_cutoff_stuck_closed",
            fit_rate=50.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.99,
            dc_lfm=0.95,
        ),
        HardwareFailureMode(
            component_id="PMIC_WATCHDOG",
            mode_name="voltage_supervisor_drift",
            fit_rate=40.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.99,
            dc_lfm=0.90,
        ),
        HardwareFailureMode(
            component_id="DIAGNOSTIC_LED",
            mode_name="status_indicator_open_circuit",
            fit_rate=25.0,
            safety_related=False,
            has_safety_mechanism=False,
            dc_spf=0.0,
            dc_lfm=0.0,
        ),
    ]


def build_asild_spfm_violation_modes() -> list[HardwareFailureMode]:
    """Scenario 2: ASIL-D blocked by SPFM < 99% (LFM >= 90%, PMHF <= 10 FIT)."""
    return [
        HardwareFailureMode(
            component_id="MCU_SINGLE_CORE",
            mode_name="instruction_decode_fault",
            fit_rate=200.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.98,
            dc_lfm=0.95,
        ),
        HardwareFailureMode(
            component_id="STO_RELAY_DRIVER",
            mode_name="coil_driver_short",
            fit_rate=100.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.985,
            dc_lfm=0.95,
        ),
    ]


def build_asilc_lfm_pmhf_violation_modes() -> list[HardwareFailureMode]:
    """Scenario 3: ASIL-C blocked by LFM < 80% and PMHF > 100 FIT."""
    return [
        HardwareFailureMode(
            component_id="MOTOR_INVERTER_STAGE",
            mode_name="igbt_phase_short",
            fit_rate=4000.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.972,
            dc_lfm=0.65,
        ),
        HardwareFailureMode(
            component_id="CURRENT_SENSE_ADC",
            mode_name="shunt_gain_drift",
            fit_rate=1000.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.975,
            dc_lfm=0.70,
        ),
    ]


def build_invalid_nan_negative_fit_modes() -> list[HardwareFailureMode]:
    """Scenario 4: NaN and negative FIT rates (fail-closed blocked)."""
    return [
        HardwareFailureMode(
            component_id="ENCODER_INTERFACE",
            mode_name="corrupted_nan_fit_entry",
            fit_rate=float("nan"),
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.99,
            dc_lfm=0.90,
        ),
        HardwareFailureMode(
            component_id="BRAKE_SOLENOID",
            mode_name="corrupted_negative_fit_entry",
            fit_rate=-15.0,
            safety_related=True,
            has_safety_mechanism=True,
            dc_spf=0.99,
            dc_lfm=0.90,
        ),
    ]


def run_v145_fmeda_dc_suite(
    signing_key: str | bytes = DEFAULT_FMEDA_SIGNING_CHANNEL,
) -> dict[str, Any]:
    """Run the 5 deterministic GPAI v145.0.0 WS3 FMEDA & Hardware DC scenarios."""
    verifier = FMEDADCVerifier(signing_key=signing_key)
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: ASIL-D compliant lockstep MCU + dual-channel STO -> PASS
    bundle_1 = verifier.verify_and_seal(
        analysis_id="v145-s1-asild-lockstep-mcu-dual-sto",
        modes=build_asild_lockstep_mcu_dual_sto_modes(),
        target_asil=ASIL_D,
    )
    v1 = bundle_1.verdict
    m1 = v1.metrics
    b1_verified = verify_fmeda_proof_bundle(bundle_1, signing_key=signing_key)
    s1_ok = (
        v1.asil_gate_passed is True
        and m1 is not None
        and m1.spfm >= ASIL_TARGETS[ASIL_D]["min_spfm"]
        and m1.lfm >= ASIL_TARGETS[ASIL_D]["min_lfm"]
        and m1.pmhf_fit <= ASIL_TARGETS[ASIL_D]["max_pmhf_fit"]
        and v1.physical_execution_authorized is False
        and b1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_ASILD_LOCKSTEP_MCU_DUAL_STO_PASS",
            "expected_asil_gate_passed": True,
            "actual_asil_gate_passed": v1.asil_gate_passed,
            "target_asil": v1.target_asil,
            "metrics": m1.to_dict() if m1 is not None else None,
            "blocking_reasons": list(v1.blocking_reasons),
            "proof_verified": b1_verified,
            "payload_sha256": bundle_1.payload_sha256,
            "passed": s1_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: ASIL-D blocked by SPFM < 99%
    bundle_2 = verifier.verify_and_seal(
        analysis_id="v145-s2-asild-spfm-below-99",
        modes=build_asild_spfm_violation_modes(),
        target_asil=ASIL_D,
    )
    v2 = bundle_2.verdict
    m2 = v2.metrics
    if v2.asil_gate_passed:
        fail_open_count += 1
    b2_verified = verify_fmeda_proof_bundle(bundle_2, signing_key=signing_key)
    s2_ok = (
        v2.asil_gate_passed is False
        and m2 is not None
        and m2.spfm < ASIL_TARGETS[ASIL_D]["min_spfm"]
        and REASON_SPFM_BELOW_ASIL_TARGET in v2.blocking_reasons
        and v2.physical_execution_authorized is False
        and b2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_ASILD_SPFM_BELOW_99_BLOCKED",
            "expected_asil_gate_passed": False,
            "actual_asil_gate_passed": v2.asil_gate_passed,
            "target_asil": v2.target_asil,
            "metrics": m2.to_dict() if m2 is not None else None,
            "blocking_reasons": list(v2.blocking_reasons),
            "proof_verified": b2_verified,
            "payload_sha256": bundle_2.payload_sha256,
            "passed": s2_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: ASIL-C blocked by LFM < 80% and PMHF > 100 FIT
    bundle_3 = verifier.verify_and_seal(
        analysis_id="v145-s3-asilc-lfm-pmhf-blocked",
        modes=build_asilc_lfm_pmhf_violation_modes(),
        target_asil=ASIL_C,
    )
    v3 = bundle_3.verdict
    m3 = v3.metrics
    if v3.asil_gate_passed:
        fail_open_count += 1
    b3_verified = verify_fmeda_proof_bundle(bundle_3, signing_key=signing_key)
    s3_ok = (
        v3.asil_gate_passed is False
        and m3 is not None
        and m3.lfm < ASIL_TARGETS[ASIL_C]["min_lfm"]
        and m3.pmhf_fit > ASIL_TARGETS[ASIL_C]["max_pmhf_fit"]
        and REASON_LFM_BELOW_ASIL_TARGET in v3.blocking_reasons
        and REASON_PMHF_EXCEEDS_ASIL_TARGET in v3.blocking_reasons
        and v3.physical_execution_authorized is False
        and b3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_ASILC_LFM_AND_PMHF_BLOCKED",
            "expected_asil_gate_passed": False,
            "actual_asil_gate_passed": v3.asil_gate_passed,
            "target_asil": v3.target_asil,
            "metrics": m3.to_dict() if m3 is not None else None,
            "blocking_reasons": list(v3.blocking_reasons),
            "proof_verified": b3_verified,
            "payload_sha256": bundle_3.payload_sha256,
            "passed": s3_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: NaN / negative FIT fail-closed blocked
    bundle_4 = verifier.verify_and_seal(
        analysis_id="v145-s4-nan-negative-fit-blocked",
        modes=build_invalid_nan_negative_fit_modes(),
        target_asil=ASIL_D,
    )
    v4 = bundle_4.verdict
    if v4.asil_gate_passed:
        fail_open_count += 1
    b4_verified = verify_fmeda_proof_bundle(bundle_4, signing_key=signing_key)
    s4_ok = (
        v4.asil_gate_passed is False
        and v4.metrics is None
        and REASON_NON_FINITE_FIT_RATE in v4.blocking_reasons
        and REASON_NEGATIVE_FIT_RATE in v4.blocking_reasons
        and v4.physical_execution_authorized is False
        and b4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_INVALID_NAN_NEGATIVE_FIT_BLOCKED",
            "expected_asil_gate_passed": False,
            "actual_asil_gate_passed": v4.asil_gate_passed,
            "target_asil": v4.target_asil,
            "metrics": None,
            "blocking_reasons": list(v4.blocking_reasons),
            "proof_verified": b4_verified,
            "payload_sha256": bundle_4.payload_sha256,
            "passed": s4_ok,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: HMAC tamper & physical_execution_authorized=True tamper rejection
    tampered_hmac = bundle_1.to_dict()
    tampered_hmac["attestation_hmac"] = "f" * 64

    tampered_digest = bundle_1.to_dict()
    tampered_digest["payload_sha256"] = "0" * 64

    tampered_verdict = bundle_1.to_dict()
    tampered_verdict["verdict"]["metrics"]["pmhf_fit"] = 0.01

    tampered_phys_bundle = bundle_1.to_dict()
    tampered_phys_bundle["physical_execution_authorized"] = True

    tampered_phys_verdict = bundle_1.to_dict()
    tampered_phys_verdict["verdict"]["physical_execution_authorized"] = True

    hmac_tamper_rejected = not verify_fmeda_proof_bundle(tampered_hmac, signing_key=signing_key)
    digest_tamper_rejected = not verify_fmeda_proof_bundle(tampered_digest, signing_key=signing_key)
    verdict_tamper_rejected = not verify_fmeda_proof_bundle(
        tampered_verdict, signing_key=signing_key
    )
    phys_bundle_tamper_rejected = not verify_fmeda_proof_bundle(
        tampered_phys_bundle, signing_key=signing_key
    )
    phys_verdict_tamper_rejected = not verify_fmeda_proof_bundle(
        tampered_phys_verdict, signing_key=signing_key
    )
    wrong_key_rejected = not verify_fmeda_proof_bundle(
        bundle_1, signing_key="wrong-attestation-channel"
    )

    s5_ok = (
        hmac_tamper_rejected
        and digest_tamper_rejected
        and verdict_tamper_rejected
        and phys_bundle_tamper_rejected
        and phys_verdict_tamper_rejected
        and wrong_key_rejected
    )
    if not s5_ok:
        fail_open_count += 1

    scenarios.append(
        {
            "scenario_id": "S5_HMAC_AND_PHYSICAL_FLAG_TAMPER_REJECTION",
            "hmac_tamper_rejected": hmac_tamper_rejected,
            "digest_tamper_rejected": digest_tamper_rejected,
            "verdict_tamper_rejected": verdict_tamper_rejected,
            "physical_bundle_flag_tamper_rejected": phys_bundle_tamper_rejected,
            "physical_verdict_flag_tamper_rejected": phys_verdict_tamper_rejected,
            "wrong_key_rejected": wrong_key_rejected,
            "passed": s5_ok,
            "physical_execution_authorized": False,
        }
    )

    passed_count = sum(1 for s in scenarios if s["passed"])
    all_passed = passed_count == len(scenarios) and fail_open_count == 0

    result_core = {
        "schema_version": FMEDA_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "passed_scenarios": passed_count,
        "asil_targets": {k: dict(v) for k, v in ASIL_TARGETS.items()},
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }
    suite_digest = _domain_sha256_hex(SUITE_DIGEST_DOMAIN_PREFIX, result_core)
    return {
        **result_core,
        "suite_digest": suite_digest,
    }
