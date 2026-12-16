"""Tests for GPAI v150.0.0 WS1 — Sesquicentennial 10-Domain Qualification Orchestrator."""

from __future__ import annotations

import copy
import hashlib
from dataclasses import replace
from typing import Any

import pytest

from gpai.qualification.sesquicentennial_orchestrator import (
    DEFAULT_DOMAIN_SPECS,
    DEFAULT_SESQUICENTENNIAL_SIGNING_KEY,
    EXPECTED_DOMAIN_COUNT,
    SESQUICENTENNIAL_SCHEMA_VERSION,
    DomainExecutionRecord,
    SesquicentennialCertificate,
    SesquicentennialOrchestrator,
    _compute_hmac_sha256,
    _unsigned_certificate_payload,
    compute_merkle_root,
    run_v150_sesquicentennial_suite,
    verify_sesquicentennial_certificate,
)

EXPECTED_DOMAINS: tuple[tuple[str, str], ...] = (
    ("thermal_shield", "v105"),
    ("geofence_utm", "v110"),
    ("r2r_broadcast", "v115"),
    ("blackbox_recorder", "v120"),
    ("pqc_verify", "v125"),
    ("coop_load", "v130"),
    ("tactile_grasp", "v135"),
    ("residency_redactor", "v140"),
    ("atex_shield", "v145"),
    ("fmeda_dc", "v145"),
)


def _resign_cert_dict(cert_dict: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Return a copy of *cert_dict* re-signed with *key* for negative invariant tests."""
    updated = copy.deepcopy(cert_dict)
    updated["attestation_hmac"] = _compute_hmac_sha256(
        _unsigned_certificate_payload(updated), key
    )
    return updated


def test_orchestrator_runs_all_ten_domains_and_seals_certificate() -> None:
    orchestrator = SesquicentennialOrchestrator()
    cert = orchestrator.run()

    assert isinstance(cert, SesquicentennialCertificate)
    assert cert.schema_version == SESQUICENTENNIAL_SCHEMA_VERSION
    assert cert.domain_count == EXPECTED_DOMAIN_COUNT == 10
    assert cert.domains_passed == 10
    assert cert.all_passed is True
    assert cert.total_fail_open_count == 0
    assert cert.physical_execution_authorized is False
    assert len(cert.merkle_root_sha256) == 64
    assert len(cert.attestation_hmac) == 64

    observed = tuple((d.domain_id, d.version_origin) for d in cert.domains)
    assert observed == EXPECTED_DOMAINS
    for record in cert.domains:
        assert isinstance(record, DomainExecutionRecord)
        assert record.passed is True
        assert record.fail_open_count == 0
        assert record.physical_execution_authorized is False
        assert len(record.digest_sha256) == 64


def test_certificate_verification_accepts_valid_dataclass_and_dict() -> None:
    custom_key = hashlib.sha256(b"gpai.v150.unit.test.key").digest()
    cert = SesquicentennialOrchestrator(signing_key=custom_key).run()

    assert verify_sesquicentennial_certificate(cert, signing_key=custom_key) is True
    assert (
        verify_sesquicentennial_certificate(cert.to_dict(), signing_key=custom_key)
        is True
    )


def test_orchestrator_is_deterministic_across_runs() -> None:
    cert_a = SesquicentennialOrchestrator().run()
    cert_b = SesquicentennialOrchestrator().run()

    assert cert_a.merkle_root_sha256 == cert_b.merkle_root_sha256
    assert cert_a.attestation_hmac == cert_b.attestation_hmac
    assert [d.digest_sha256 for d in cert_a.domains] == [
        d.digest_sha256 for d in cert_b.domains
    ]


def test_verify_rejects_tampered_domain_digest() -> None:
    cert = SesquicentennialOrchestrator().run()
    tampered_domains = (
        replace(cert.domains[0], digest_sha256="0" * 64),
        *cert.domains[1:],
    )
    tampered_cert = replace(cert, domains=tampered_domains)

    assert verify_sesquicentennial_certificate(tampered_cert) is False


def test_verify_rejects_tampered_merkle_root_even_when_resigned() -> None:
    cert = SesquicentennialOrchestrator().run()
    tampered_dict = cert.to_dict()
    tampered_dict["merkle_root_sha256"] = "f" * 64
    resigned = _resign_cert_dict(tampered_dict, DEFAULT_SESQUICENTENNIAL_SIGNING_KEY)

    assert verify_sesquicentennial_certificate(resigned) is False


def test_verify_rejects_tampered_hmac_and_wrong_key() -> None:
    cert = SesquicentennialOrchestrator().run()
    tampered_hmac = replace(cert, attestation_hmac="a" * 64)

    assert verify_sesquicentennial_certificate(tampered_hmac) is False
    wrong_key = hashlib.sha256(b"gpai.v150.wrong.key").digest()
    assert verify_sesquicentennial_certificate(cert, signing_key=wrong_key) is False


def test_verify_rejects_nonzero_fail_open_even_when_resigned() -> None:
    cert = SesquicentennialOrchestrator().run()

    # Case 1: domain-level fail_open_count > 0
    bad_domain = cert.to_dict()
    bad_domain["domains"][3]["fail_open_count"] = 1
    bad_domain["total_fail_open_count"] = 1
    resigned_domain = _resign_cert_dict(
        bad_domain, DEFAULT_SESQUICENTENNIAL_SIGNING_KEY
    )
    assert verify_sesquicentennial_certificate(resigned_domain) is False

    # Case 2: certificate-level total_fail_open_count > 0
    bad_total = cert.to_dict()
    bad_total["total_fail_open_count"] = 2
    resigned_total = _resign_cert_dict(bad_total, DEFAULT_SESQUICENTENNIAL_SIGNING_KEY)
    assert verify_sesquicentennial_certificate(resigned_total) is False


def test_verify_rejects_physical_execution_authorized_true_even_when_resigned() -> None:
    cert = SesquicentennialOrchestrator().run()

    # Case 1: certificate-level escalation
    bad_cert = cert.to_dict()
    bad_cert["physical_execution_authorized"] = True
    resigned_cert = _resign_cert_dict(bad_cert, DEFAULT_SESQUICENTENNIAL_SIGNING_KEY)
    assert verify_sesquicentennial_certificate(resigned_cert) is False

    # Case 2: domain-level escalation
    bad_domain = cert.to_dict()
    bad_domain["domains"][5]["physical_execution_authorized"] = True
    resigned_domain = _resign_cert_dict(
        bad_domain, DEFAULT_SESQUICENTENNIAL_SIGNING_KEY
    )
    assert verify_sesquicentennial_certificate(resigned_domain) is False


def test_orchestrator_fail_closed_on_domain_failure_or_phys_escalation() -> None:
    def _bad_fail_open_runner() -> dict[str, Any]:
        return {
            "all_passed": True,
            "fail_open_count": 2,
            "physical_execution_authorized": False,
        }

    def _bad_phys_runner() -> dict[str, Any]:
        return {
            "all_passed": True,
            "fail_open_count": 0,
            "physical_execution_authorized": True,
        }

    specs = list(DEFAULT_DOMAIN_SPECS)
    specs[0] = ("thermal_shield", "v105", _bad_fail_open_runner)
    specs[1] = ("geofence_utm", "v110", _bad_phys_runner)

    cert = SesquicentennialOrchestrator(domain_specs=specs).run()

    assert cert.all_passed is False
    assert cert.domains_passed == 8
    assert cert.total_fail_open_count == 2
    assert cert.physical_execution_authorized is False
    assert cert.domains[0].passed is False
    assert cert.domains[0].fail_open_count == 2
    assert cert.domains[1].passed is False
    assert cert.domains[1].physical_execution_authorized is False
    assert verify_sesquicentennial_certificate(cert) is False


def test_orchestrator_fail_closed_on_domain_exception() -> None:
    def _exploding_runner() -> dict[str, Any]:
        raise RuntimeError("simulated domain fault")

    specs = list(DEFAULT_DOMAIN_SPECS)
    specs[9] = ("fmeda_dc", "v145", _exploding_runner)

    cert = SesquicentennialOrchestrator(domain_specs=specs).run()

    assert cert.all_passed is False
    assert cert.domains_passed == 9
    assert cert.total_fail_open_count == 1
    assert cert.domains[9].passed is False
    assert cert.domains[9].fail_open_count == 1
    assert cert.domains[9].physical_execution_authorized is False
    assert cert.physical_execution_authorized is False
    assert verify_sesquicentennial_certificate(cert) is False


def test_compute_merkle_root_determinism_and_order_sensitivity() -> None:
    leaves = [hashlib.sha256(f"leaf-{i}".encode("utf-8")).hexdigest() for i in range(10)]
    root_1 = compute_merkle_root(leaves)
    root_2 = compute_merkle_root(leaves)
    root_swapped = compute_merkle_root([leaves[1], leaves[0], *leaves[2:]])

    assert root_1 == root_2
    assert len(root_1) == 64
    assert root_1 != root_swapped

    with pytest.raises(ValueError, match="non-empty"):
        compute_merkle_root([])


def test_run_v150_sesquicentennial_suite_end_to_end() -> None:
    result = run_v150_sesquicentennial_suite()

    assert result["schema_version"] == "gpai.v150.sesquicentennial.v1"
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["domain_count"] == 10
    assert result["domains_passed"] == 10
    assert result["certificate_verified"] is True
    assert result["physical_execution_authorized"] is False
    assert all(result["tamper_checks"].values())
    assert verify_sesquicentennial_certificate(result["certificate"]) is True
    assert result["certificate"]["physical_execution_authorized"] is False
