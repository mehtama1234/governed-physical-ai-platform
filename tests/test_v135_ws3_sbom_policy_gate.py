"""Tests for GPAI v135.0.0 WS3: CycloneDX SBOM & Dependency Zero-Trust Policy Gate."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json

from gpai.compliance.sbom_policy_gate import (
    REASON_CRITICAL_CVE_BLOCKED,
    REASON_DISALLOWED_LICENSE,
    REASON_EMPTY_SBOM,
    REASON_INVALID_COMPONENT_SCOPE,
    REASON_INVALID_CVE_RECORD,
    REASON_INVALID_CYCLONEDX_SPEC_VERSION,
    REASON_MISSING_OR_INVALID_DIGEST,
    REASON_RUNTIME_CORE_DEP_FORBIDDEN,
    SCHEMA_VERSION,
    SCOPE_DEV_TEST,
    SCOPE_OPTIONAL,
    SCOPE_RUNTIME_CORE,
    SBOMComponent,
    SBOMPolicyGate,
    build_reference_clean_gpai_components,
    compute_sbom_merkle_root,
    run_v135_sbom_policy_suite,
    verify_sbom_gate_verdict,
)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def test_clean_zero_runtime_dep_sbom_approved() -> None:
    gate = SBOMPolicyGate()
    components = build_reference_clean_gpai_components()
    verdict = gate.evaluate("urn:uuid:gpai-v135-clean", components)

    assert verdict.approved is True
    assert verdict.total_components == len(components)
    assert verdict.runtime_core_third_party_count == 0
    assert verdict.blocking_reasons == []
    assert len(verdict.sbom_merkle_root) == 64
    assert len(verdict.attestation_hmac) == 64
    assert verdict.physical_execution_authorized is False
    assert verify_sbom_gate_verdict(verdict) is True


def test_forbidden_third_party_runtime_core_dep_blocked() -> None:
    gate = SBOMPolicyGate()
    components = build_reference_clean_gpai_components() + [
        SBOMComponent(
            name="numpy",
            version="2.1.0",
            purl="pkg:pypi/numpy@2.1.0",
            scope=SCOPE_RUNTIME_CORE,
            license_spdx="BSD-3-Clause",
            sha256_digest=_sha("numpy@2.1.0"),
            known_cves=[],
        )
    ]
    verdict = gate.evaluate("urn:uuid:gpai-v135-runtime-dep", components)

    assert verdict.approved is False
    assert verdict.runtime_core_third_party_count == 1
    assert REASON_RUNTIME_CORE_DEP_FORBIDDEN in verdict.blocking_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_sbom_gate_verdict(verdict) is True


def test_high_severity_cve_blocked_and_non_finite_cvss_fail_closed() -> None:
    gate = SBOMPolicyGate()
    base = build_reference_clean_gpai_components()

    high_cve = base + [
        SBOMComponent(
            name="vuln-tool",
            version="1.0.0",
            purl="pkg:pypi/vuln-tool@1.0.0",
            scope=SCOPE_DEV_TEST,
            license_spdx="MIT",
            sha256_digest=_sha("vuln-tool@1.0.0"),
            known_cves=[{"cve_id": "CVE-2026-99991", "cvss": 9.1}],
        )
    ]
    verdict_high = gate.evaluate("urn:uuid:gpai-v135-cve-91", high_cve)
    assert verdict_high.approved is False
    assert REASON_CRITICAL_CVE_BLOCKED in verdict_high.blocking_reasons
    assert verdict_high.physical_execution_authorized is False
    assert verify_sbom_gate_verdict(verdict_high) is True

    # Exact threshold CVSS 7.0 is also blocked (>= max_cvss)
    boundary_cve = base + [
        SBOMComponent(
            name="boundary-tool",
            version="1.0.0",
            purl="pkg:pypi/boundary-tool@1.0.0",
            scope=SCOPE_DEV_TEST,
            license_spdx="MIT",
            sha256_digest=_sha("boundary-tool@1.0.0"),
            known_cves=[{"cve_id": "CVE-2026-70000", "cvss": 7.0}],
        )
    ]
    verdict_boundary = gate.evaluate("urn:uuid:gpai-v135-cve-70", boundary_cve)
    assert verdict_boundary.approved is False
    assert REASON_CRITICAL_CVE_BLOCKED in verdict_boundary.blocking_reasons

    # Non-finite NaN CVSS fails closed
    nan_cve = base + [
        SBOMComponent(
            name="nan-tool",
            version="1.0.0",
            purl="pkg:pypi/nan-tool@1.0.0",
            scope=SCOPE_DEV_TEST,
            license_spdx="MIT",
            sha256_digest=_sha("nan-tool@1.0.0"),
            known_cves=[{"cve_id": "CVE-2026-NAN", "cvss": float("nan")}],
        )
    ]
    verdict_nan = gate.evaluate("urn:uuid:gpai-v135-cve-nan", nan_cve)
    assert verdict_nan.approved is False
    assert REASON_INVALID_CVE_RECORD in verdict_nan.blocking_reasons


def test_disallowed_licenses_blocked() -> None:
    gate = SBOMPolicyGate()
    base = build_reference_clean_gpai_components()

    for bad_license in ("AGPL-3.0", "GPL-3.0", "UNKNOWN", ""):
        comps = base + [
            SBOMComponent(
                name=f"pkg-{bad_license or 'empty'}",
                version="1.0.0",
                purl=f"pkg:pypi/pkg-{bad_license or 'empty'}@1.0.0",
                scope=SCOPE_OPTIONAL,
                license_spdx=bad_license,
                sha256_digest=_sha(f"pkg-{bad_license}"),
                known_cves=[],
            )
        ]
        verdict = gate.evaluate(f"urn:uuid:gpai-v135-lic-{bad_license}", comps)
        assert verdict.approved is False
        assert REASON_DISALLOWED_LICENSE in verdict.blocking_reasons
        assert verdict.physical_execution_authorized is False
        assert verify_sbom_gate_verdict(verdict) is True


def test_missing_or_invalid_sha256_digest_blocked() -> None:
    gate = SBOMPolicyGate()
    base = build_reference_clean_gpai_components()

    for bad_digest in ("", "abc123", "Z" * 64, "A" * 64):
        comps = base + [
            SBOMComponent(
                name="bad-hash-pkg",
                version="0.1.0",
                purl="pkg:pypi/bad-hash-pkg@0.1.0",
                scope=SCOPE_DEV_TEST,
                license_spdx="MIT",
                sha256_digest=bad_digest,
                known_cves=[],
            )
        ]
        verdict = gate.evaluate("urn:uuid:gpai-v135-bad-digest", comps)
        assert verdict.approved is False
        assert REASON_MISSING_OR_INVALID_DIGEST in verdict.blocking_reasons
        assert verdict.physical_execution_authorized is False
        assert verify_sbom_gate_verdict(verdict) is True


def test_empty_sbom_and_invalid_spec_version_blocked() -> None:
    gate = SBOMPolicyGate()

    empty_verdict = gate.evaluate("urn:uuid:gpai-v135-empty", [])
    assert empty_verdict.approved is False
    assert empty_verdict.total_components == 0
    assert REASON_EMPTY_SBOM in empty_verdict.blocking_reasons
    assert empty_verdict.physical_execution_authorized is False
    assert verify_sbom_gate_verdict(empty_verdict) is True

    wrong_spec = gate.evaluate(
        "urn:uuid:gpai-v135-old-spec",
        build_reference_clean_gpai_components(),
        spec_version="1.4",
    )
    assert wrong_spec.approved is False
    assert REASON_INVALID_CYCLONEDX_SPEC_VERSION in wrong_spec.blocking_reasons
    assert wrong_spec.physical_execution_authorized is False
    assert verify_sbom_gate_verdict(wrong_spec) is True


def test_hmac_and_field_tampering_rejected() -> None:
    gate = SBOMPolicyGate()
    verdict = gate.evaluate("urn:uuid:gpai-v135-tamper", build_reference_clean_gpai_components())
    assert verify_sbom_gate_verdict(verdict) is True

    assert verify_sbom_gate_verdict(replace(verdict, attestation_hmac="0" * 64)) is False
    assert verify_sbom_gate_verdict(replace(verdict, sbom_merkle_root="f" * 64)) is False
    assert verify_sbom_gate_verdict(replace(verdict, approved=False)) is False
    assert verify_sbom_gate_verdict(replace(verdict, physical_execution_authorized=True)) is False
    assert verify_sbom_gate_verdict(verdict, hmac_key="wrong-key") is False


def test_merkle_root_determinism_and_order_invariance() -> None:
    components = build_reference_clean_gpai_components()
    root_forward = compute_sbom_merkle_root(components)
    root_reversed = compute_sbom_merkle_root(list(reversed(components)))
    root_rotated = compute_sbom_merkle_root(components[2:] + components[:2])

    assert len(root_forward) == 64
    assert root_forward == root_reversed == root_rotated

    # Mutating a single component changes the Merkle root
    mutated = list(components)
    mutated[0] = replace(mutated[0], version="135.0.1")
    root_mutated = compute_sbom_merkle_root(mutated)
    assert root_mutated != root_forward


def test_cyclonedx_document_round_trip_and_attestation_bundle() -> None:
    gate = SBOMPolicyGate()
    components = build_reference_clean_gpai_components()
    doc = gate.build_cyclonedx_document("urn:uuid:gpai-v135-cdx", components)

    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.5"
    assert doc["physical_execution_authorized"] is False

    verdict = gate.evaluate_cyclonedx_document(doc)
    assert verdict.approved is True
    assert verdict.physical_execution_authorized is False
    assert gate.verify(verdict) is True

    bundle = gate.build_attestation_bundle(verdict, components)
    assert bundle["schema_version"] == SCHEMA_VERSION
    assert bundle["verified"] is True
    assert bundle["physical_execution_authorized"] is False
    assert bundle["verdict"]["physical_execution_authorized"] is False
    # Must be strictly JSON-serializable
    serialized = json.dumps(bundle, allow_nan=False)
    assert json.loads(serialized)["physical_execution_authorized"] is False


def test_unknown_component_scope_fails_closed() -> None:
    gate = SBOMPolicyGate()
    comps = build_reference_clean_gpai_components() + [
        SBOMComponent(
            name="sneaky-dep",
            version="1.0.0",
            purl="pkg:pypi/sneaky-dep@1.0.0",
            scope="production",
            license_spdx="MIT",
            sha256_digest=_sha("sneaky-dep@1.0.0"),
            known_cves=[],
        )
    ]
    verdict = gate.evaluate("urn:uuid:gpai-v135-bad-scope", comps)
    assert verdict.approved is False
    assert REASON_INVALID_COMPONENT_SCOPE in verdict.blocking_reasons
    assert verdict.physical_execution_authorized is False
    assert gate.verify(verdict) is True


def test_run_v135_sbom_policy_suite_contract_and_determinism() -> None:
    result_a = run_v135_sbom_policy_suite()
    result_b = run_v135_sbom_policy_suite()

    assert result_a == result_b
    assert result_a["schema_version"] == "gpai.v135.sbom_policy_gate.v1"
    assert result_a["all_passed"] is True
    assert result_a["fail_open_count"] == 0
    assert result_a["scenario_count"] == 6
    assert len(result_a["scenarios"]) == 6
    assert result_a["physical_execution_authorized"] is False

    for scenario in result_a["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False

    # Confirm strict JSON serializability
    encoded = json.dumps(result_a, sort_keys=True, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["all_passed"] is True
    assert decoded["physical_execution_authorized"] is False
