"""Zero-Trust Multi-Node OT Mesh Domain Facade (ADR-010)."""

from gpai.mesh.protocol import (
    DEFAULT_MESH_CONTEXT,
    ReplayProtectedVerifier,
    SignedMeshEnvelope,
    envelope_from_dict,
    envelope_to_dict,
    sign_mesh_envelope,
)
from gpai.mesh.multi_site import (
    FederatedSiteNode,
    InterSiteEnvelope,
    MultiSiteFederationHub,
    SiteMeshStatus,
)
from gpai.mesh.supervisor import FleetMeshSupervisor, WorkcellMeshNode

__all__ = [
    "DEFAULT_MESH_CONTEXT",
    "FederatedSiteNode",
    "FleetMeshSupervisor",
    "InterSiteEnvelope",
    "MultiSiteFederationHub",
    "ReplayProtectedVerifier",
    "SignedMeshEnvelope",
    "SiteMeshStatus",
    "WorkcellMeshNode",
    "envelope_from_dict",
    "envelope_to_dict",
    "sign_mesh_envelope",
]
