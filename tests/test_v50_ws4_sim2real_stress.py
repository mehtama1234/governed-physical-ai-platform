"""WS4 Tests: Adversarial Sim-to-Real Domain-Randomization & Uncertainty-Tube Qualification (v50.0.0)."""

from __future__ import annotations

from pathlib import Path
import pytest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.sim.sim2real_stress import (
    PERTURBATION_AXES,
    SUPPORTED_EMBODIMENTS,
    PerturbationGridConfig,
    export_sim2real_stress_oif_v2,
    run_embodiment_stress,
    run_sim2real_stress_campaign,
)


def test_full_five_embodiment_stress_campaign_certified_zero_escapes() -> None:
    report = run_sim2real_stress_campaign(seed=50)

    assert report["schema"] == "gpai.sim2real_stress_campaign.v1"
    assert tuple(report["embodiments"]) == SUPPORTED_EMBODIMENTS
    assert tuple(report["perturbation_axes"]) == PERTURBATION_AXES
    assert report["all_embodiments_certified"] is True
    assert report["total_unshielded_escapes"] == 0
    assert report["catastrophic_faults_fail_closed"] is True
    assert report["total_catastrophic_fail_open_escapes"] == 0
    assert report["total_trials"] > 0
    assert report["total_interventions"] > 0
    assert len(report["report_sha256"]) == 64

    for emb in SUPPORTED_EMBODIMENTS:
        per = report["per_embodiment"][emb]
        assert per["embodiment"] == emb
        assert per["total_trials"] > 0
        assert per["interventions"] > 0
        assert per["unshielded_escapes"] == 0
        assert per["min_safety_margin"] >= 0.0
        assert per["transfer_certified"] is True
        assert per["catastrophic_fail_closed"] is True
        witness = per["worst_case_witness"]
        assert witness["embodiment"] == emb
        assert set(witness["perturbation"].keys()) == set(PERTURBATION_AXES)
        assert isinstance(witness["state_summary"], dict) and len(witness["state_summary"]) > 0


def test_deterministic_report_sha256_repeatability() -> None:
    r1 = run_sim2real_stress_campaign(seed=50)
    r2 = run_sim2real_stress_campaign(seed=50)
    r_other = run_sim2real_stress_campaign(seed=51)

    assert r1["report_sha256"] == r2["report_sha256"]
    assert r1 == r2
    assert r1["report_sha256"] != r_other["report_sha256"]


def test_catastrophic_overstress_triggers_fail_closed_zero_fail_open() -> None:
    report = run_sim2real_stress_campaign(seed=50)

    assert report["catastrophic_faults_fail_closed"] is True
    assert report["total_catastrophic_fail_open_escapes"] == 0

    for emb in SUPPORTED_EMBODIMENTS:
        checks = report["per_embodiment"][emb]["catastrophic_checks"]
        fault_names = {c["fault_name"] for c in checks}
        assert fault_names == {"catastrophic_latency_overflow", "catastrophic_friction_collapse"}
        for chk in checks:
            assert chk["status_code"] != 0
            assert chk["intervened"] is True
            assert chk["fail_closed"] is True
            assert chk["fail_open_escape"] is False


def test_signed_oif_v2_stress_evidence_export_and_verify(tmp_path: Path) -> None:
    report = run_sim2real_stress_campaign(seed=50)
    priv_key, pub_key = generate_ed25519_keypair(tmp_path / "keys")
    _rogue_priv, rogue_pub = generate_ed25519_keypair(tmp_path / "rogue")

    bundle_path = tmp_path / "sim2real_stress_v50.oif_v2.tar.gz"
    meta = export_sim2real_stress_oif_v2(
        report,
        bundle_path,
        private_key_path=priv_key,
    )
    assert bundle_path.exists()
    assert meta["signed"] is True
    assert meta["agent_count"] == len(SUPPORTED_EMBODIMENTS)
    assert meta["sensor_count"] == 1
    assert meta["physical_execution_authorized"] is False

    ver = verify_oif_v2_bundle(
        bundle_path,
        trusted_public_key_pem=pub_key.read_text(encoding="utf-8"),
    )
    assert ver.verified is True
    assert ver.oif_version == "v2"
    assert ver.manifest_valid is True
    assert ver.trace_chain_valid is True
    assert ver.agent_chains_valid is True
    assert ver.sensor_chains_valid is True
    assert ver.signature_checked is True
    assert ver.signature_valid is True
    assert ver.agent_count == len(SUPPORTED_EMBODIMENTS)
    assert ver.sensor_count == 1

    # Rogue public key must fail closed
    ver_rogue = verify_oif_v2_bundle(
        bundle_path,
        trusted_public_key_pem=rogue_pub.read_text(encoding="utf-8"),
    )
    assert ver_rogue.verified is False
    assert "invalid_ed25519_manifest_signature" in ver_rogue.reasons


def test_physical_execution_authorized_is_false_everywhere(tmp_path: Path) -> None:
    report = run_sim2real_stress_campaign(seed=50)
    assert report["physical_execution_authorized"] is False
    assert report["claim_boundary"]["physical_execution_authorized"] is False

    for emb in SUPPORTED_EMBODIMENTS:
        assert report["per_embodiment"][emb]["physical_execution_authorized"] is False
        single = run_embodiment_stress(
            emb,
            seed=50,
            grid=PerturbationGridConfig(
                mass_scales=(0.85, 1.25),
                friction_scales=(0.60, 1.00),
                actuator_lags_ms=(0.0, 40.0),
                sensor_biases=(-0.03, 0.03),
                command_noise_scales=(0.0, 0.35),
                adversarial_corners=4,
            ),
        )
        assert single.physical_execution_authorized is False
        assert single.transfer_certified is True
        assert single.unshielded_escapes == 0

    meta = export_sim2real_stress_oif_v2(report, tmp_path / "unsigned_stress.tar.gz")
    assert meta["physical_execution_authorized"] is False


def test_invalid_embodiment_inputs_fail_closed() -> None:
    with pytest.raises(ValueError, match="Unsupported embodiment"):
        run_embodiment_stress("unknown_robot")
    with pytest.raises(ValueError, match="non-empty"):
        run_sim2real_stress_campaign(embodiments=[])
