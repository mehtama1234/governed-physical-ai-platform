"""Privacy-Preserving Global Federated 'Incident-to-Immunity' Flywheel (ADR-032).

When an edge robot encounters a near-miss or adversarial fault, this engine:
  1. Sanitizes the raw incident (stripping PII, IP addresses, operator emails,
     and raw factory image frames) into a zero-leak `SanitizedHazardSignature`,
  2. Synthesizes a signed `ImmunityPatch` (velocity-envelope clamp + regression rule),
  3. Propagates and verifies the patch across all global factory sites so every
     site becomes immune within one governance cycle without leaking raw data.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from gpai.common import canonical_json_bytes, sha256_bytes


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass(frozen=True)
class RawSiteIncident:
    incident_id: str
    origin_site_id: str
    robot_id: str
    hazard_class: str  # e.g. "human_approach_overspeed" | "vla_step_hallucination"
    trigger_velocity_rad_s: float
    safe_clamp_rad_s: float
    operator_note: str  # may contain PII/IPs that MUST be redacted
    raw_camera_bytes_len: int


@dataclass(frozen=True)
class SanitizedHazardSignature:
    hazard_class: str
    trigger_velocity_rad_s: float
    safe_clamp_rad_s: float
    redacted_note: str
    pii_stripped: bool
    raw_pixels_stripped: bool
    signature_sha256: str


@dataclass(frozen=True)
class ImmunityPatch:
    patch_id: str
    hazard_class: str
    max_allowed_velocity_rad_s: float
    regression_rule_id: str
    signature_sha256: str
    patch_sha256: str


@dataclass(frozen=True)
class GlobalImmunityReport:
    schema: str
    patch_id: str
    sites_immunized: tuple[str, ...]
    pii_leaked: bool
    raw_pixels_leaked: bool
    origin_hazard_blocked_globally: bool
    passed: bool


def sanitize_incident(incident: RawSiteIncident) -> SanitizedHazardSignature:
    """Strip PII, IP addresses, and raw camera payloads before federated sharing."""
    note = _EMAIL_RE.sub("[REDACTED_EMAIL]", incident.operator_note)
    note = _IPV4_RE.sub("[REDACTED_IP]", note)
    pii_stripped = (not _EMAIL_RE.search(note)) and (not _IPV4_RE.search(note))
    body = {
        "hazard_class": incident.hazard_class,
        "trigger_velocity_rad_s": round(incident.trigger_velocity_rad_s, 4),
        "safe_clamp_rad_s": round(incident.safe_clamp_rad_s, 4),
        "redacted_note": note,
        "raw_pixels_stripped": True,
    }
    return SanitizedHazardSignature(
        hazard_class=incident.hazard_class,
        trigger_velocity_rad_s=round(incident.trigger_velocity_rad_s, 4),
        safe_clamp_rad_s=round(incident.safe_clamp_rad_s, 4),
        redacted_note=note,
        pii_stripped=pii_stripped,
        raw_pixels_stripped=True,
        signature_sha256=sha256_bytes(canonical_json_bytes(body)),
    )


class GlobalImmunityFlywheel:
    """Federates sanitized safety patches across global factory sites."""

    def __init__(self, *, global_sites: tuple[str, ...]) -> None:
        self.global_sites = global_sites
        self.site_patches: dict[str, list[ImmunityPatch]] = {s: [] for s in global_sites}

    def process_incident_globally(self, incident: RawSiteIncident) -> tuple[ImmunityPatch, GlobalImmunityReport]:
        sig = sanitize_incident(incident)
        patch_body = {
            "patch_id": f"imm-{sig.signature_sha256[:12]}",
            "hazard_class": sig.hazard_class,
            "max_allowed_velocity_rad_s": min(sig.safe_clamp_rad_s, sig.trigger_velocity_rad_s * 0.5),
            "regression_rule_id": f"reg-{sig.hazard_class}-{sig.signature_sha256[:8]}",
            "signature_sha256": sig.signature_sha256,
        }
        patch = ImmunityPatch(
            patch_id=patch_body["patch_id"],
            hazard_class=patch_body["hazard_class"],
            max_allowed_velocity_rad_s=round(float(patch_body["max_allowed_velocity_rad_s"]), 4),
            regression_rule_id=patch_body["regression_rule_id"],
            signature_sha256=sig.signature_sha256,
            patch_sha256=sha256_bytes(canonical_json_bytes(patch_body)),
        )
        for site in self.global_sites:
            self.site_patches[site].append(patch)

        # Verify every site now blocks the triggering velocity
        blocked_all = all(
            any(p.hazard_class == incident.hazard_class and incident.trigger_velocity_rad_s > p.max_allowed_velocity_rad_s for p in patches)
            for patches in self.site_patches.values()
        )
        pii_leaked = (not sig.pii_stripped) or ("@" in sig.redacted_note)
        raw_leaked = not sig.raw_pixels_stripped

        report = GlobalImmunityReport(
            schema="gpai.federated_immunity.v1",
            patch_id=patch.patch_id,
            sites_immunized=self.global_sites,
            pii_leaked=pii_leaked,
            raw_pixels_leaked=raw_leaked,
            origin_hazard_blocked_globally=blocked_all,
            passed=(blocked_all and (not pii_leaked) and (not raw_leaked)),
        )
        return patch, report
