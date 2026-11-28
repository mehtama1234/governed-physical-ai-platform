"""Stream 49: Deterministic CycloneDX 1.5 SBOM & Supply-Chain Compliance Gate."""

from .sbom import (
    CYCLONEDX_BOM_FORMAT,
    CYCLONEDX_SPEC_VERSION,
    ComplianceFinding,
    DependencySpec,
    SourceModuleRecord,
    SupplyChainAuditReport,
    audit_supply_chain,
    detect_spdx_license,
    generate_cyclonedx_sbom,
    parse_dependency_spec,
    serialize_sbom,
)

__all__ = [
    "CYCLONEDX_BOM_FORMAT",
    "CYCLONEDX_SPEC_VERSION",
    "ComplianceFinding",
    "DependencySpec",
    "SourceModuleRecord",
    "SupplyChainAuditReport",
    "audit_supply_chain",
    "detect_spdx_license",
    "generate_cyclonedx_sbom",
    "parse_dependency_spec",
    "serialize_sbom",
]
