"""Software Supply-Chain CycloneDX SBOM & Dependency Zero-Trust Policy Gate (GPAI v135.0.0 WS3).

Enforces fail-closed CycloneDX 1.5 Software Bill of Materials (SBOM) governance
and zero-trust dependency admission for the Governed Physical AI Platform.

Key security and assurance invariants:
  - Zero third-party Python dependencies (Python 3.12 stdlib only).
  - Enforces 5 fail-closed supply-chain policies:
      1. Zero third-party ``runtime_core`` dependencies (``RUNTIME_CORE_DEP_FORBIDDEN``).
      2. Valid 64-hex SHA-256 digest on every component (``MISSING_OR_INVALID_DIGEST``).
      3. Allowed SPDX licenses only (``MIT``, ``Apache-2.0``, ``BSD-3-Clause``, ``PSF-2.0``;
         rejects ``GPL-3.0``, ``AGPL-3.0``, ``UNKNOWN``, etc. -> ``DISALLOWED_LICENSE``).
      4. No critical/high CVEs (``cvss >= max_cvss``, default ``7.0`` -> ``CRITICAL_CVE_BLOCKED``).
      5. Non-empty SBOM and valid CycloneDX ``specVersion == "1.5"``
         (``EMPTY_SBOM``, ``INVALID_CYCLONEDX_SPEC_VERSION``).
  - Domain-separated SHA-256 binary Merkle root over canonically sorted components.
  - Constant-time HMAC-SHA256 attestation sealing and verification
    (``verify_sbom_gate_verdict``).
  - Claim boundary: ``physical_execution_authorized`` is unconditionally ``False``
    on every SBOM verdict, attestation bundle, and suite output.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
import math
import re
from typing import Any

SCHEMA_VERSION = "gpai.v135.sbom_policy_gate.v1"

DEFAULT_SBOM_GATE_HMAC_KEY = "gpai-v135-sbom-policy-gate-deterministic-key-v1"

_MERKLE_LEAF_DOMAIN_PREFIX = "gpai.v135.sbom_merkle_leaf.v1|"
_MERKLE_NODE_DOMAIN_PREFIX = "gpai.v135.sbom_merkle_node.v1|"
_MERKLE_EMPTY_DOMAIN_PREFIX = "gpai.v135.sbom_merkle_empty.v1|"
_ATTESTATION_HMAC_DOMAIN_PREFIX = "gpai.v135.sbom_gate.hmac.v1|"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

CYCLONEDX_BOM_FORMAT = "CycloneDX"
REQUIRED_CYCLONEDX_SPEC_VERSION = "1.5"

SCOPE_RUNTIME_CORE = "runtime_core"
SCOPE_DEV_TEST = "dev_test"
SCOPE_OPTIONAL = "optional"

VALID_SCOPES: frozenset[str] = frozenset(
    {
        SCOPE_RUNTIME_CORE,
        SCOPE_DEV_TEST,
        SCOPE_OPTIONAL,
    }
)

DEFAULT_ALLOWED_LICENSES: frozenset[str] = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "PSF-2.0",
    }
)

DEFAULT_FIRST_PARTY_NAMES: frozenset[str] = frozenset(
    {
        "gpai",
        "gpai-core",
        "governed-physical-ai-platform",
        "python-stdlib",
    }
)

DEFAULT_FIRST_PARTY_PURL_PREFIXES: tuple[str, ...] = (
    "pkg:generic/gpai",
    "pkg:pypi/gpai",
    "pkg:generic/governed-physical-ai-platform",
    "pkg:generic/python-stdlib",
)

DEFAULT_MAX_CVSS = 7.0

# Blocking reason codes
REASON_RUNTIME_CORE_DEP_FORBIDDEN = "RUNTIME_CORE_DEP_FORBIDDEN"
REASON_MISSING_OR_INVALID_DIGEST = "MISSING_OR_INVALID_DIGEST"
REASON_DISALLOWED_LICENSE = "DISALLOWED_LICENSE"
REASON_CRITICAL_CVE_BLOCKED = "CRITICAL_CVE_BLOCKED"
REASON_EMPTY_SBOM = "EMPTY_SBOM"
REASON_INVALID_CYCLONEDX_SPEC_VERSION = "INVALID_CYCLONEDX_SPEC_VERSION"
REASON_INVALID_CYCLONEDX_BOM_FORMAT = "INVALID_CYCLONEDX_BOM_FORMAT"
REASON_INVALID_COMPONENT_SCOPE = "INVALID_COMPONENT_SCOPE"
REASON_INVALID_CVE_RECORD = "INVALID_CVE_RECORD"
REASON_INVALID_SBOM_ID = "INVALID_SBOM_ID"


# ---------------------------------------------------------------------------
# Pure-Stdlib Canonical JSON & Cryptographic Helpers
# ---------------------------------------------------------------------------


def _sanitize_json_value(value: Any) -> Any:
    """Convert non-finite floats into deterministic JSON-safe tokens."""
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "NON_FINITE:NaN"
        if math.isinf(value):
            return "NON_FINITE:+Inf" if value > 0 else "NON_FINITE:-Inf"
        return value
    if isinstance(value, (int, str)) or value is None:
        return value
    if isinstance(value, Mapping):
        return {
            str(k): _sanitize_json_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(item) for item in value]
    return repr(value)


def _canonical_json_str(value: Any) -> str:
    """Serialize a JSON-compatible value into deterministic canonical form."""
    return json.dumps(
        _sanitize_json_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _is_valid_sha256_hex(digest: Any) -> bool:
    """Return True iff digest is a 64-character lowercase hexadecimal SHA-256 string."""
    return isinstance(digest, str) and bool(_SHA256_HEX_RE.match(digest))


def _sha256_domain(prefix: str, payload: str) -> str:
    """Compute a domain-separated SHA-256 hex digest."""
    return hashlib.sha256(f"{prefix}{payload}".encode("utf-8")).hexdigest()


def _hmac_sha256_domain(key: str, prefix: str, payload: str) -> str:
    """Compute a domain-separated HMAC-SHA256 hex digest."""
    return hmac.new(
        key.encode("utf-8"),
        f"{prefix}{payload}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SBOMComponent:
    """Single CycloneDX software component evaluated by the supply-chain gate."""

    name: str
    version: str
    purl: str
    scope: str
    license_spdx: str
    sha256_digest: str
    known_cves: list[dict[str, Any]] = field(default_factory=list)

    def canonical_sort_key(self) -> tuple[str, str, str, str, str]:
        """Deterministic sort key used prior to Merkle tree construction."""
        return (
            str(self.name),
            str(self.version),
            str(self.purl),
            str(self.scope),
            str(self.sha256_digest),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a deterministic JSON-compatible dictionary."""
        sorted_cves = sorted(
            (dict(cve) if isinstance(cve, Mapping) else {"raw": repr(cve)} for cve in self.known_cves),
            key=lambda item: _canonical_json_str(item),
        )
        return {
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "scope": self.scope,
            "license_spdx": self.license_spdx,
            "sha256_digest": self.sha256_digest,
            "known_cves": sorted_cves,
        }

    def to_cyclonedx_component(self) -> dict[str, Any]:
        """Render this component in CycloneDX 1.5 JSON component format."""
        return {
            "type": "library",
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "scope": self.scope,
            "licenses": [{"license": {"id": self.license_spdx}}],
            "hashes": [{"alg": "SHA-256", "content": self.sha256_digest}],
            "properties": [
                {"name": "gpai:scope", "value": self.scope},
            ],
            "vulnerabilities": [
                {"id": str(c.get("cve_id", "")), "cvss": c.get("cvss")}
                for c in self.known_cves
                if isinstance(c, Mapping)
            ],
        }


@dataclass(frozen=True)
class SBOMGateVerdict:
    """Fail-closed policy gate verdict with Merkle root and HMAC-SHA256 seal."""

    sbom_id: str
    approved: bool
    total_components: int
    runtime_core_third_party_count: int
    blocking_reasons: list[str]
    sbom_merkle_root: str
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize verdict to a deterministic JSON-compatible dictionary."""
        return {
            "sbom_id": self.sbom_id,
            "approved": self.approved,
            "total_components": self.total_components,
            "runtime_core_third_party_count": self.runtime_core_third_party_count,
            "blocking_reasons": list(self.blocking_reasons),
            "sbom_merkle_root": self.sbom_merkle_root,
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


# ---------------------------------------------------------------------------
# Merkle Root & Attestation Verification
# ---------------------------------------------------------------------------


def compute_sbom_merkle_root(components: Sequence[SBOMComponent]) -> str:
    """Compute a domain-separated SHA-256 binary Merkle root over sorted components.

    Components are sorted deterministically before leaf hashing so the resulting
    Merkle root is independent of input list order.
    """
    if not components:
        return _sha256_domain(_MERKLE_EMPTY_DOMAIN_PREFIX, "EMPTY")

    ordered = sorted(components, key=lambda c: c.canonical_sort_key())
    level: list[str] = [
        _sha256_domain(_MERKLE_LEAF_DOMAIN_PREFIX, _canonical_json_str(comp.to_dict()))
        for comp in ordered
    ]

    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(_sha256_domain(_MERKLE_NODE_DOMAIN_PREFIX, f"{left}|{right}"))
        level = next_level

    return level[0]


def _verdict_hmac_payload(verdict: SBOMGateVerdict) -> str:
    """Build the canonical JSON payload authenticated by attestation_hmac."""
    return _canonical_json_str(
        {
            "schema_version": SCHEMA_VERSION,
            "sbom_id": verdict.sbom_id,
            "approved": verdict.approved,
            "total_components": verdict.total_components,
            "runtime_core_third_party_count": verdict.runtime_core_third_party_count,
            "blocking_reasons": list(verdict.blocking_reasons),
            "sbom_merkle_root": verdict.sbom_merkle_root,
            "physical_execution_authorized": verdict.physical_execution_authorized,
        }
    )


def compute_verdict_attestation_hmac(
    verdict: SBOMGateVerdict,
    *,
    hmac_key: str = DEFAULT_SBOM_GATE_HMAC_KEY,
) -> str:
    """Compute the domain-separated HMAC-SHA256 seal for an SBOMGateVerdict."""
    return _hmac_sha256_domain(
        hmac_key,
        _ATTESTATION_HMAC_DOMAIN_PREFIX,
        _verdict_hmac_payload(verdict),
    )


def verify_sbom_gate_verdict(
    verdict: SBOMGateVerdict,
    *,
    hmac_key: str = DEFAULT_SBOM_GATE_HMAC_KEY,
) -> bool:
    """Verify integrity, HMAC-SHA256 seal, and fail-closed invariants of a verdict."""
    if not isinstance(verdict, SBOMGateVerdict):
        return False
    if verdict.physical_execution_authorized is not False:
        return False
    if not _is_valid_sha256_hex(verdict.sbom_merkle_root):
        return False
    if not _is_valid_sha256_hex(verdict.attestation_hmac):
        return False
    if verdict.total_components < 0 or verdict.runtime_core_third_party_count < 0:
        return False
    if verdict.approved and (
        len(verdict.blocking_reasons) > 0
        or verdict.runtime_core_third_party_count > 0
        or verdict.total_components == 0
    ):
        return False
    if not verdict.approved and len(verdict.blocking_reasons) == 0:
        return False

    expected_hmac = compute_verdict_attestation_hmac(verdict, hmac_key=hmac_key)
    return hmac.compare_digest(expected_hmac, verdict.attestation_hmac)


# ---------------------------------------------------------------------------
# Core Supply-Chain Policy Gate
# ---------------------------------------------------------------------------


class SBOMPolicyGate:
    """Fail-closed CycloneDX 1.5 SBOM & zero-trust dependency policy gate."""

    def __init__(
        self,
        *,
        hmac_key: str = DEFAULT_SBOM_GATE_HMAC_KEY,
        max_cvss: float = DEFAULT_MAX_CVSS,
        allowed_licenses: frozenset[str] = DEFAULT_ALLOWED_LICENSES,
        required_spec_version: str = REQUIRED_CYCLONEDX_SPEC_VERSION,
        first_party_names: frozenset[str] = DEFAULT_FIRST_PARTY_NAMES,
        first_party_purl_prefixes: tuple[str, ...] = DEFAULT_FIRST_PARTY_PURL_PREFIXES,
    ) -> None:
        if not isinstance(max_cvss, (int, float)) or isinstance(max_cvss, bool) or not math.isfinite(max_cvss):
            raise ValueError("max_cvss must be a finite numeric value")
        if max_cvss < 0.0 or max_cvss > 10.0:
            raise ValueError("max_cvss must be within [0.0, 10.0]")
        self.hmac_key = hmac_key
        self.max_cvss = float(max_cvss)
        self.allowed_licenses = frozenset(allowed_licenses)
        self.required_spec_version = required_spec_version
        self.first_party_names = frozenset(name.lower() for name in first_party_names)
        self.first_party_purl_prefixes = tuple(p.lower() for p in first_party_purl_prefixes)

    def is_first_party_component(self, component: SBOMComponent) -> bool:
        """Return True iff the component is an allowlisted first-party GPAI/stdlib component."""
        name_norm = str(component.name).strip().lower()
        purl_norm = str(component.purl).strip().lower()
        if name_norm in self.first_party_names:
            return True
        return any(purl_norm.startswith(prefix) for prefix in self.first_party_purl_prefixes)

    def evaluate(
        self,
        sbom_id: str,
        components: Sequence[SBOMComponent],
        *,
        spec_version: str = REQUIRED_CYCLONEDX_SPEC_VERSION,
        bom_format: str = CYCLONEDX_BOM_FORMAT,
    ) -> SBOMGateVerdict:
        """Evaluate an SBOM against all 5 fail-closed supply-chain policies."""
        blocking_reasons: list[str] = []

        def _add_reason(code: str) -> None:
            if code not in blocking_reasons:
                blocking_reasons.append(code)

        if not isinstance(sbom_id, str) or not sbom_id.strip():
            _add_reason(REASON_INVALID_SBOM_ID)

        # Policy 5: Non-empty SBOM & valid CycloneDX specVersion == "1.5"
        if bom_format != CYCLONEDX_BOM_FORMAT:
            _add_reason(REASON_INVALID_CYCLONEDX_BOM_FORMAT)
        if spec_version != self.required_spec_version:
            _add_reason(REASON_INVALID_CYCLONEDX_SPEC_VERSION)

        comp_list = list(components)
        if len(comp_list) == 0:
            _add_reason(REASON_EMPTY_SBOM)

        runtime_core_third_party_count = 0

        for comp in sorted(comp_list, key=lambda c: c.canonical_sort_key()):
            # Scope validation & Policy 1: Zero third-party runtime_core dependencies
            if comp.scope not in VALID_SCOPES:
                _add_reason(REASON_INVALID_COMPONENT_SCOPE)
            elif comp.scope == SCOPE_RUNTIME_CORE and not self.is_first_party_component(comp):
                runtime_core_third_party_count += 1
                _add_reason(REASON_RUNTIME_CORE_DEP_FORBIDDEN)

            # Policy 2: Valid 64-hex SHA-256 digest on every component
            if not _is_valid_sha256_hex(comp.sha256_digest):
                _add_reason(REASON_MISSING_OR_INVALID_DIGEST)

            # Policy 3: Allowed SPDX licenses only
            if not isinstance(comp.license_spdx, str) or comp.license_spdx not in self.allowed_licenses:
                _add_reason(REASON_DISALLOWED_LICENSE)

            # Policy 4: No critical/high CVEs (cvss >= max_cvss)
            if not isinstance(comp.known_cves, (list, tuple)):
                _add_reason(REASON_INVALID_CVE_RECORD)
            else:
                for cve in comp.known_cves:
                    if not isinstance(cve, Mapping):
                        _add_reason(REASON_INVALID_CVE_RECORD)
                        continue
                    cve_id = cve.get("cve_id")
                    cvss = cve.get("cvss")
                    if (
                        not isinstance(cve_id, str)
                        or not cve_id.strip()
                        or isinstance(cvss, bool)
                        or not isinstance(cvss, (int, float))
                        or not math.isfinite(float(cvss))
                        or float(cvss) < 0.0
                        or float(cvss) > 10.0
                    ):
                        _add_reason(REASON_INVALID_CVE_RECORD)
                        continue
                    if float(cvss) >= self.max_cvss:
                        _add_reason(REASON_CRITICAL_CVE_BLOCKED)

        merkle_root = compute_sbom_merkle_root(comp_list)
        approved = len(blocking_reasons) == 0

        unsigned_verdict = SBOMGateVerdict(
            sbom_id=str(sbom_id),
            approved=approved,
            total_components=len(comp_list),
            runtime_core_third_party_count=runtime_core_third_party_count,
            blocking_reasons=blocking_reasons,
            sbom_merkle_root=merkle_root,
            attestation_hmac="",
            physical_execution_authorized=False,
        )
        seal = compute_verdict_attestation_hmac(unsigned_verdict, hmac_key=self.hmac_key)
        return replace(unsigned_verdict, attestation_hmac=seal)

    def evaluate_cyclonedx_document(self, doc: Mapping[str, Any]) -> SBOMGateVerdict:
        """Parse and evaluate a CycloneDX 1.5 JSON dictionary fail-closed."""
        sbom_id = str(doc.get("serialNumber", ""))
        bom_format = str(doc.get("bomFormat", ""))
        spec_version = str(doc.get("specVersion", ""))
        raw_components = doc.get("components", [])

        parsed_components: list[SBOMComponent] = []
        if isinstance(raw_components, list):
            for entry in raw_components:
                if not isinstance(entry, Mapping):
                    continue
                licenses_field = entry.get("licenses", [])
                license_spdx = "UNKNOWN"
                if isinstance(licenses_field, list) and licenses_field:
                    first_lic = licenses_field[0]
                    if isinstance(first_lic, Mapping):
                        lic_obj = first_lic.get("license", {})
                        if isinstance(lic_obj, Mapping) and isinstance(lic_obj.get("id"), str):
                            license_spdx = lic_obj["id"]

                hashes_field = entry.get("hashes", [])
                sha256_digest = ""
                if isinstance(hashes_field, list):
                    for h in hashes_field:
                        if isinstance(h, Mapping) and str(h.get("alg", "")).upper() == "SHA-256":
                            sha256_digest = str(h.get("content", ""))
                            break

                vulns_field = entry.get("vulnerabilities", [])
                known_cves: list[dict[str, Any]] = []
                if isinstance(vulns_field, list):
                    for v in vulns_field:
                        if isinstance(v, Mapping):
                            known_cves.append({"cve_id": v.get("id", ""), "cvss": v.get("cvss")})

                parsed_components.append(
                    SBOMComponent(
                        name=str(entry.get("name", "")),
                        version=str(entry.get("version", "")),
                        purl=str(entry.get("purl", "")),
                        scope=str(entry.get("scope", "")),
                        license_spdx=license_spdx,
                        sha256_digest=sha256_digest,
                        known_cves=known_cves,
                    )
                )

        return self.evaluate(
            sbom_id=sbom_id,
            components=parsed_components,
            spec_version=spec_version,
            bom_format=bom_format,
        )

    def verify(self, verdict: SBOMGateVerdict) -> bool:
        """Verify an SBOMGateVerdict using this gate's HMAC key."""
        return verify_sbom_gate_verdict(verdict, hmac_key=self.hmac_key)

    def build_cyclonedx_document(
        self,
        sbom_id: str,
        components: Sequence[SBOMComponent],
        *,
        spec_version: str = REQUIRED_CYCLONEDX_SPEC_VERSION,
    ) -> dict[str, Any]:
        """Build a deterministic CycloneDX 1.5 JSON document."""
        ordered = sorted(components, key=lambda c: c.canonical_sort_key())
        return {
            "bomFormat": CYCLONEDX_BOM_FORMAT,
            "specVersion": spec_version,
            "serialNumber": sbom_id,
            "version": 1,
            "components": [comp.to_cyclonedx_component() for comp in ordered],
            "physical_execution_authorized": False,
        }

    def build_attestation_bundle(
        self,
        verdict: SBOMGateVerdict,
        components: Sequence[SBOMComponent],
        *,
        spec_version: str = REQUIRED_CYCLONEDX_SPEC_VERSION,
    ) -> dict[str, Any]:
        """Package a verdict and its CycloneDX 1.5 SBOM into a signed attestation bundle."""
        return {
            "schema_version": SCHEMA_VERSION,
            "verdict": verdict.to_dict(),
            "verified": self.verify(verdict),
            "cyclonedx_sbom": self.build_cyclonedx_document(
                verdict.sbom_id,
                components,
                spec_version=spec_version,
            ),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Reference SBOM Builders & Deterministic v135 Suite
# ---------------------------------------------------------------------------


def _deterministic_digest(label: str) -> str:
    """Create a deterministic valid 64-hex SHA-256 digest for reference fixtures."""
    return hashlib.sha256(f"gpai.v135.sbom.fixture|{label}".encode("utf-8")).hexdigest()


def build_reference_clean_gpai_components() -> list[SBOMComponent]:
    """Return a clean zero-third-party-runtime-dep GPAI v135 component set."""
    return [
        SBOMComponent(
            name="gpai-core",
            version="135.0.0",
            purl="pkg:generic/gpai-core@135.0.0",
            scope=SCOPE_RUNTIME_CORE,
            license_spdx="Apache-2.0",
            sha256_digest=_deterministic_digest("gpai-core@135.0.0"),
            known_cves=[],
        ),
        SBOMComponent(
            name="python-stdlib",
            version="3.12.7",
            purl="pkg:generic/python-stdlib@3.12.7",
            scope=SCOPE_RUNTIME_CORE,
            license_spdx="PSF-2.0",
            sha256_digest=_deterministic_digest("python-stdlib@3.12.7"),
            known_cves=[],
        ),
        SBOMComponent(
            name="pytest",
            version="8.3.4",
            purl="pkg:pypi/pytest@8.3.4",
            scope=SCOPE_DEV_TEST,
            license_spdx="MIT",
            sha256_digest=_deterministic_digest("pytest@8.3.4"),
            known_cves=[],
        ),
        SBOMComponent(
            name="ruff",
            version="0.8.2",
            purl="pkg:pypi/ruff@0.8.2",
            scope=SCOPE_DEV_TEST,
            license_spdx="MIT",
            sha256_digest=_deterministic_digest("ruff@0.8.2"),
            known_cves=[],
        ),
        SBOMComponent(
            name="sphinx-docs-theme",
            version="2.0.1",
            purl="pkg:pypi/sphinx-docs-theme@2.0.1",
            scope=SCOPE_OPTIONAL,
            license_spdx="BSD-3-Clause",
            sha256_digest=_deterministic_digest("sphinx-docs-theme@2.0.1"),
            known_cves=[{"cve_id": "CVE-2026-10001", "cvss": 3.1}],
        ),
    ]


def run_v135_sbom_policy_suite() -> dict[str, Any]:
    """Run 6 deterministic supply-chain policy scenarios for GPAI v135.0.0 WS3."""
    gate = SBOMPolicyGate()
    base_components = build_reference_clean_gpai_components()
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Clean zero-runtime-dep GPAI SBOM approved
    v1 = gate.evaluate("urn:uuid:gpai-v135-sbom-s1-clean", base_components)
    v1_verified = gate.verify(v1)
    s1_passed = (
        v1.approved is True
        and v1.total_components == len(base_components)
        and v1.runtime_core_third_party_count == 0
        and len(v1.blocking_reasons) == 0
        and v1.physical_execution_authorized is False
        and v1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_CLEAN_ZERO_RUNTIME_DEP_APPROVED",
            "passed": s1_passed,
            "approved": v1.approved,
            "runtime_core_third_party_count": v1.runtime_core_third_party_count,
            "blocking_reasons": list(v1.blocking_reasons),
            "sbom_merkle_root": v1.sbom_merkle_root,
            "verified": v1_verified,
            "physical_execution_authorized": v1.physical_execution_authorized,
        }
    )

    # Scenario 2: Forbidden third-party runtime_core dependency blocked
    s2_components = list(base_components) + [
        SBOMComponent(
            name="requests",
            version="2.32.3",
            purl="pkg:pypi/requests@2.32.3",
            scope=SCOPE_RUNTIME_CORE,
            license_spdx="Apache-2.0",
            sha256_digest=_deterministic_digest("requests@2.32.3"),
            known_cves=[],
        )
    ]
    v2 = gate.evaluate("urn:uuid:gpai-v135-sbom-s2-runtime-dep", s2_components)
    v2_verified = gate.verify(v2)
    if v2.approved:
        fail_open_count += 1
    s2_passed = (
        v2.approved is False
        and v2.runtime_core_third_party_count == 1
        and REASON_RUNTIME_CORE_DEP_FORBIDDEN in v2.blocking_reasons
        and v2.physical_execution_authorized is False
        and v2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_FORBIDDEN_RUNTIME_CORE_DEP_BLOCKED",
            "passed": s2_passed,
            "approved": v2.approved,
            "runtime_core_third_party_count": v2.runtime_core_third_party_count,
            "blocking_reasons": list(v2.blocking_reasons),
            "sbom_merkle_root": v2.sbom_merkle_root,
            "verified": v2_verified,
            "physical_execution_authorized": v2.physical_execution_authorized,
        }
    )

    # Scenario 3: High-severity CVE (CVSS 9.1) blocked
    s3_components = list(base_components) + [
        SBOMComponent(
            name="legacy-yaml-helper",
            version="0.9.0",
            purl="pkg:pypi/legacy-yaml-helper@0.9.0",
            scope=SCOPE_DEV_TEST,
            license_spdx="MIT",
            sha256_digest=_deterministic_digest("legacy-yaml-helper@0.9.0"),
            known_cves=[{"cve_id": "CVE-2026-99991", "cvss": 9.1}],
        )
    ]
    v3 = gate.evaluate("urn:uuid:gpai-v135-sbom-s3-high-cve", s3_components)
    v3_verified = gate.verify(v3)
    if v3.approved:
        fail_open_count += 1
    s3_passed = (
        v3.approved is False
        and REASON_CRITICAL_CVE_BLOCKED in v3.blocking_reasons
        and v3.physical_execution_authorized is False
        and v3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_HIGH_SEVERITY_CVE_BLOCKED",
            "passed": s3_passed,
            "approved": v3.approved,
            "runtime_core_third_party_count": v3.runtime_core_third_party_count,
            "blocking_reasons": list(v3.blocking_reasons),
            "sbom_merkle_root": v3.sbom_merkle_root,
            "verified": v3_verified,
            "physical_execution_authorized": v3.physical_execution_authorized,
        }
    )

    # Scenario 4: Disallowed AGPL-3.0 license blocked
    s4_components = list(base_components) + [
        SBOMComponent(
            name="copyleft-plotter",
            version="1.4.0",
            purl="pkg:pypi/copyleft-plotter@1.4.0",
            scope=SCOPE_OPTIONAL,
            license_spdx="AGPL-3.0",
            sha256_digest=_deterministic_digest("copyleft-plotter@1.4.0"),
            known_cves=[],
        )
    ]
    v4 = gate.evaluate("urn:uuid:gpai-v135-sbom-s4-agpl-license", s4_components)
    v4_verified = gate.verify(v4)
    if v4.approved:
        fail_open_count += 1
    s4_passed = (
        v4.approved is False
        and REASON_DISALLOWED_LICENSE in v4.blocking_reasons
        and v4.physical_execution_authorized is False
        and v4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_DISALLOWED_AGPL_LICENSE_BLOCKED",
            "passed": s4_passed,
            "approved": v4.approved,
            "runtime_core_third_party_count": v4.runtime_core_third_party_count,
            "blocking_reasons": list(v4.blocking_reasons),
            "sbom_merkle_root": v4.sbom_merkle_root,
            "verified": v4_verified,
            "physical_execution_authorized": v4.physical_execution_authorized,
        }
    )

    # Scenario 5: Missing SHA-256 digest blocked
    s5_components = list(base_components) + [
        SBOMComponent(
            name="unpinned-dev-tool",
            version="0.2.0",
            purl="pkg:pypi/unpinned-dev-tool@0.2.0",
            scope=SCOPE_DEV_TEST,
            license_spdx="MIT",
            sha256_digest="",
            known_cves=[],
        )
    ]
    v5 = gate.evaluate("urn:uuid:gpai-v135-sbom-s5-missing-digest", s5_components)
    v5_verified = gate.verify(v5)
    if v5.approved:
        fail_open_count += 1
    s5_passed = (
        v5.approved is False
        and REASON_MISSING_OR_INVALID_DIGEST in v5.blocking_reasons
        and v5.physical_execution_authorized is False
        and v5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S5_MISSING_SHA256_DIGEST_BLOCKED",
            "passed": s5_passed,
            "approved": v5.approved,
            "runtime_core_third_party_count": v5.runtime_core_third_party_count,
            "blocking_reasons": list(v5.blocking_reasons),
            "sbom_merkle_root": v5.sbom_merkle_root,
            "verified": v5_verified,
            "physical_execution_authorized": v5.physical_execution_authorized,
        }
    )

    # Scenario 6: HMAC tamper rejected
    tampered_hmac = replace(v1, attestation_hmac="0" * 64)
    tampered_merkle = replace(v1, sbom_merkle_root="f" * 64)
    tampered_approved = replace(v2, approved=True, blocking_reasons=[])
    tampered_phys = replace(v1, physical_execution_authorized=True)

    hmac_rejected = gate.verify(tampered_hmac) is False
    merkle_rejected = gate.verify(tampered_merkle) is False
    approved_rejected = gate.verify(tampered_approved) is False
    phys_rejected = gate.verify(tampered_phys) is False

    if not (hmac_rejected and merkle_rejected and approved_rejected and phys_rejected):
        fail_open_count += 1
    s6_passed = hmac_rejected and merkle_rejected and approved_rejected and phys_rejected
    scenarios.append(
        {
            "scenario_id": "S6_HMAC_TAMPER_REJECTED",
            "passed": s6_passed,
            "hmac_tamper_rejected": hmac_rejected,
            "merkle_tamper_rejected": merkle_rejected,
            "approved_flag_tamper_rejected": approved_rejected,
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
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "CYCLONEDX_BOM_FORMAT",
    "DEFAULT_ALLOWED_LICENSES",
    "DEFAULT_FIRST_PARTY_NAMES",
    "DEFAULT_FIRST_PARTY_PURL_PREFIXES",
    "DEFAULT_MAX_CVSS",
    "DEFAULT_SBOM_GATE_HMAC_KEY",
    "REASON_CRITICAL_CVE_BLOCKED",
    "REASON_DISALLOWED_LICENSE",
    "REASON_EMPTY_SBOM",
    "REASON_INVALID_COMPONENT_SCOPE",
    "REASON_INVALID_CVE_RECORD",
    "REASON_INVALID_CYCLONEDX_BOM_FORMAT",
    "REASON_INVALID_CYCLONEDX_SPEC_VERSION",
    "REASON_INVALID_SBOM_ID",
    "REASON_MISSING_OR_INVALID_DIGEST",
    "REASON_RUNTIME_CORE_DEP_FORBIDDEN",
    "REQUIRED_CYCLONEDX_SPEC_VERSION",
    "SCHEMA_VERSION",
    "SCOPE_DEV_TEST",
    "SCOPE_OPTIONAL",
    "SCOPE_RUNTIME_CORE",
    "VALID_SCOPES",
    "SBOMComponent",
    "SBOMGateVerdict",
    "SBOMPolicyGate",
    "build_reference_clean_gpai_components",
    "compute_sbom_merkle_root",
    "compute_verdict_attestation_hmac",
    "run_v135_sbom_policy_suite",
    "verify_sbom_gate_verdict",
]
