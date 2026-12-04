"""Production Python SDK facade (`GPAIClient`) for Governed Physical AI."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
import platform
from typing import Any

from gpai.easy import ShieldedPolicy, shield_policy
from gpai.release.envelope_claims import EnvelopeChangeReport, evaluate_envelope_change
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    PolicyDiffReport,
    TraceTick,
    diff_precomputed_outputs_on_bundle,
    export_incident_bundle,
    verify_incident_bundle,
)
from gpai.release.trace_ingest import (
    ingest_123d_to_oif,
    ingest_csv_to_oif,
    ingest_lerobot_to_oif,
    ingest_ndjson_to_oif,
    ingest_ros2_twist_to_oif,
)
from gpai.systems.bicycle_2d import (
    Bicycle2DConfig,
    Bicycle2DInput,
    Bicycle2DNVersionVoter,
    Bicycle2DOutput,
    Bicycle2DTraceTick,
    export_bicycle2d_incident_bundle,
)


class GPAIError(Exception):
    """Base exception for all GPAI SDK errors."""


class BundleVerificationError(GPAIError):
    """Raised when an OIF-v1 incident bundle fails integrity, format, or trust verification."""

    def __init__(self, message: str, report: dict[str, Any]) -> None:
        super().__init__(message)
        self.report = report


class PolicyRegressionError(GPAIError):
    """Raised when a candidate policy introduces a non-compensatory safety regression."""

    def __init__(self, message: str, report: PolicyDiffReport) -> None:
        super().__init__(message)
        self.report = report


class EnvelopeBlockedError(GPAIError):
    """Raised when an operating envelope change invalidates safety claims."""

    def __init__(self, message: str, report: EnvelopeChangeReport) -> None:
        super().__init__(message)
        self.report = report


def _load_pubkey_pem(trusted_pubkey: str | Path | None) -> str | None:
    if trusted_pubkey is None:
        return None
    if isinstance(trusted_pubkey, Path):
        return trusted_pubkey.read_text(encoding="utf-8")
    p = Path(trusted_pubkey)
    if p.is_file():
        return p.read_text(encoding="utf-8")
    return trusted_pubkey


class GPAIClient:
    """Ergonomic, zero-dependency Python SDK client for OIF-v1 governance & safety shielding.

    All operations preserve ``physical_execution_authorized = False`` by design.
    """

    def __init__(self, trusted_pubkey: str | Path | None = None) -> None:
        self._default_pubkey_pem = _load_pubkey_pem(trusted_pubkey)

    def verify_bundle(
        self,
        bundle_path: str | Path,
        *,
        trusted_pubkey: str | Path | None = None,
        raise_on_failure: bool = False,
    ) -> dict[str, Any]:
        """Verify an OIF-v1 ``.tar.gz`` incident bundle's archive, hashes, and optional Ed25519 signature."""
        from dataclasses import asdict

        pem = _load_pubkey_pem(trusted_pubkey) or self._default_pubkey_pem
        raw = verify_incident_bundle(Path(bundle_path), trusted_public_key_pem=pem)
        report: dict[str, Any] = asdict(raw)
        if raise_on_failure and not report.get("verified", False):
            raise BundleVerificationError(
                f"OIF-v1 bundle verification failed: {report.get('reasons', [])}",
                report=report,
            )
        return report

    def export_1d_bundle(
        self,
        ticks: Sequence[TraceTick],
        output_path: str | Path,
        *,
        envelope: OperatingEnvelopeContract | None = None,
        private_key_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Export a signed or unsigned 1D OIF-v1 ``.tar.gz`` incident bundle."""
        return export_incident_bundle(
            ticks=list(ticks),
            envelope=envelope or OperatingEnvelopeContract(),
            output_path=Path(output_path),
            private_key_path=Path(private_key_path) if private_key_path is not None else None,
        )

    def export_2d_bundle(
        self,
        ticks: Sequence[Bicycle2DTraceTick],
        output_path: str | Path,
        *,
        config: Bicycle2DConfig | None = None,
        private_key_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Export a signed or unsigned 2D Kinematic Bicycle-Model OIF-v1 ``.tar.gz`` incident bundle."""
        return export_bicycle2d_incident_bundle(
            ticks=list(ticks),
            cfg=config or Bicycle2DConfig(),
            output_path=Path(output_path),
            private_key_path=Path(private_key_path) if private_key_path is not None else None,
        )

    def ingest(
        self,
        input_path: str | Path,
        output_path: str | Path,
        *,
        fmt: str = "auto",
        sign_key: str | Path | None = None,
        strict: bool = False,
    ) -> dict[str, Any]:
        """Convert CSV, NDJSON, LeRobot, 123D, or ROS 2 Twist telemetry into a verified OIF-v1 bundle."""
        src = Path(input_path)
        dst = Path(output_path)
        key = Path(sign_key) if sign_key is not None else None
        chosen = fmt.lower()
        if chosen == "auto":
            suf = src.suffix.lower()
            if suf == ".csv":
                chosen = "csv"
            elif src.name.endswith(".replay.zlib"):
                chosen = "opengigaflow"
            elif suf in (".jsonl", ".ndjson"):
                chosen = "ndjson"
            else:
                chosen = "ndjson"
        if chosen == "csv":
            return ingest_csv_to_oif(src, dst, private_key_path=key, strict=strict)
        if chosen == "ndjson":
            return ingest_ndjson_to_oif(src, dst, private_key_path=key, strict=strict)
        if chosen == "lerobot":
            return ingest_lerobot_to_oif(src, dst, private_key_path=key, strict=strict)
        if chosen == "123d":
            return ingest_123d_to_oif(src, dst, private_key_path=key, strict=strict)
        if chosen == "ros2_twist":
            return ingest_ros2_twist_to_oif(src, dst, private_key_path=key, strict=strict)
        if chosen == "opengigaflow":
            from gpai.release.trace_ingest import ingest_opengigaflow_to_oif

            return ingest_opengigaflow_to_oif(replay_path=src, output_path=dst, private_key_path=key, strict=strict)
        if chosen == "raceline":
            from gpai.release.trace_ingest import ingest_raceline_csv_to_oif

            return ingest_raceline_csv_to_oif(csv_path=src, output_path=dst, private_key_path=key)
        raise GPAIError(f"Unsupported ingest format: {fmt!r}")

    def diff_policy(
        self,
        bundle_path: str | Path,
        baseline_outputs: str | Path,
        candidate_outputs: str | Path,
        *,
        trusted_pubkey: str | Path | None = None,
        raise_on_regression: bool = False,
    ) -> PolicyDiffReport:
        """Auto-dispatched 1D/2D read-only offline policy-regression diff on an OIF-v1 bundle."""
        pem = _load_pubkey_pem(trusted_pubkey) or self._default_pubkey_pem
        report = diff_precomputed_outputs_on_bundle(
            bundle_path=Path(bundle_path),
            baseline_outputs_path=Path(baseline_outputs),
            candidate_outputs_path=Path(candidate_outputs),
            trusted_public_key_pem=pem,
        )
        if raise_on_regression and report.regression_detected:
            raise PolicyRegressionError(
                f"Policy regression detected: {report.new_candidate_interventions} new interventions, "
                f"{report.new_candidate_unachievable} new unachievable ticks",
                report=report,
            )
        return report

    def diff_envelope(
        self,
        old_envelope: OperatingEnvelopeContract,
        new_envelope: OperatingEnvelopeContract,
        *,
        raise_on_block: bool = False,
    ) -> EnvelopeChangeReport:
        """Evaluate machine-checkable Operating Envelope claim invalidation."""
        report = evaluate_envelope_change(old_envelope, new_envelope)
        if raise_on_block and report.promotion_blocked:
            raise EnvelopeBlockedError(
                f"Operating envelope change blocked promotion: {report.invalidated_claims}",
                report=report,
            )
        return report

    def shield_1d(
        self,
        policy: Callable[[dict[str, Any]], float],
        *,
        max_action: float = 1.0,
        max_velocity: float = 1.0,
        position_limit: float = 1.0,
    ) -> ShieldedPolicy:
        """Wrap any 1D Python policy callable with the fail-closed GPAI safety shield."""
        return shield_policy(
            policy,
            max_action=max_action,
            max_velocity=max_velocity,
            position_limit=position_limit,
        )

    def shield_2d(
        self,
        inp: Bicycle2DInput,
        cfg: Bicycle2DConfig | None = None,
    ) -> Bicycle2DOutput:
        """Evaluate the 2D Kinematic Bicycle-Model N-Version safety shield (Python==C99==Rust)."""
        voter = Bicycle2DNVersionVoter()
        _, out = voter.vote(cfg or Bicycle2DConfig(), inp)
        return out

    @staticmethod
    def native_capabilities(repo_root: Path | None = None) -> dict[str, Any]:
        """Inspect available native C99, Rust, and independent Go verifier binaries."""
        from gpai import __version__

        root = repo_root or Path(__file__).resolve().parents[3]
        c99_present = any(
            (root / "native" / "gpai_rt_core" / f"libgpai_rt{ext}").is_file()
            for ext in (".so", ".dylib", ".dll")
        )
        rust_present = any(
            (root / "native" / "gpai_rt_rust" / f"libgpai_rt_rust{ext}").is_file()
            for ext in (".so", ".dylib", ".dll")
        )
        go_bin = root / "native" / "gpai_oif_verifier" / "gpai-oif-verify"
        go_bin_exe = root / "native" / "gpai_oif_verifier" / "gpai-oif-verify.exe"
        return {
            "gpai_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "c99_native_present": c99_present,
            "rust_native_present": rust_present,
            "go_oif_verifier_present": go_bin.is_file() or go_bin_exe.is_file(),
            "physical_execution_authorized": False,
        }


__all__ = [
    "BundleVerificationError",
    "EnvelopeBlockedError",
    "GPAIClient",
    "GPAIError",
    "PolicyRegressionError",
]
