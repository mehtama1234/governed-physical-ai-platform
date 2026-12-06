"""Tests for WS3 (v55.0.0): Split-Conformal Prediction & Adaptive Conformal Inference Calibrator."""

from __future__ import annotations

import json
import math
import random
import pytest

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.formal.conformal_calibrator import (
    ACI_REPORT_SCHEMA,
    CONFORMAL_DEMO_SCHEMA,
    SPLIT_CONFORMAL_SCHEMA,
    ACIReport,
    AdaptiveConformalTracker,
    SplitConformalCalibrator,
    SplitConformalReport,
    run_conformal_calibration_demo,
)


class TestSplitConformalCalibrator:
    def test_exact_finite_sample_quantile_formula(self) -> None:
        # 20 distinct calibration scores: 0.05, 0.10, ..., 1.00
        scores = [round(0.05 * i, 6) for i in range(1, 21)]
        shuffled = list(reversed(scores))

        # n=20, alpha=0.10 -> raw_k = ceil(21 * 0.90) = ceil(18.9) = 19 -> scores[18] = 0.95
        cal = SplitConformalCalibrator(shuffled, alpha=0.10)
        assert cal.calibration_size == 20
        assert cal.quantile_index == math.ceil((20 + 1) * (1.0 - 0.10)) == 19
        assert cal.q_hat == pytest.approx(0.95)
        assert cal.finite_sample_guarantee_valid is True
        assert cal.inflate_margin(0.25) == pytest.approx(1.20)
        assert cal.is_covered(0.95) is True
        assert cal.is_covered(0.950001) is False

    def test_quantile_clamps_to_n_when_alpha_below_one_over_n_plus_1(self) -> None:
        # n=10, alpha=0.05 -> raw_k = ceil(11 * 0.95) = ceil(10.45) = 11 -> clamped to 10
        scores = [float(i) for i in range(1, 11)]
        cal = SplitConformalCalibrator(scores, alpha=0.05)
        assert cal.raw_quantile_index == 11
        assert cal.quantile_index == 10
        assert cal.q_hat == pytest.approx(10.0)
        assert cal.finite_sample_guarantee_valid is False

        report = cal.evaluate_coverage([1.0, 2.0, 5.0, 10.0])
        assert report.empirical_coverage == pytest.approx(1.0)
        # Fail-closed: finite-sample guarantee does not hold when raw_k > n
        assert report.coverage_guaranteed is False
        assert report.physical_execution_authorized is False

    def test_empirical_coverage_exceeds_target_on_exchangeable_residuals(self) -> None:
        rng = random.Random(2026)
        cal_scores = [abs(rng.gauss(0.0, 0.15)) for _ in range(500)]
        test_scores = [abs(rng.gauss(0.0, 0.15)) for _ in range(500)]

        alpha = 0.05
        cal = SplitConformalCalibrator(cal_scores, alpha=alpha)
        report = cal.evaluate_coverage(test_scores)

        assert isinstance(report, SplitConformalReport)
        assert report.schema == SPLIT_CONFORMAL_SCHEMA
        assert report.target_coverage == pytest.approx(1.0 - alpha)
        assert report.calibration_size == 500
        assert report.test_size == 500
        assert report.covered_count + report.miscovered_count == 500
        assert report.empirical_coverage >= 1.0 - alpha
        assert report.coverage_guaranteed is True
        assert report.physical_execution_authorized is False
        assert len(report.certificate_sha256) == 64

    def test_split_conformal_certificate_determinism_and_rfc8785_digest(self) -> None:
        scores = [0.01 * i for i in range(1, 31)]
        test_scores = [0.02, 0.10, 0.25, 0.28, 0.30]

        rep1 = SplitConformalCalibrator(scores, alpha=0.10).evaluate_coverage(test_scores)
        rep2 = SplitConformalCalibrator(list(reversed(scores)), alpha=0.10).evaluate_coverage(
            test_scores
        )
        assert rep1.certificate_sha256 == rep2.certificate_sha256

        body = rep1.to_dict()
        digest = body.pop("certificate_sha256")
        assert digest == sha256_bytes(canonical_json_bytes(body))
        assert rep1.physical_execution_authorized is False


class TestAdaptiveConformalTracker:
    def test_exact_gibbs_candes_alpha_update_equation(self) -> None:
        cal_scores = [0.05 * i for i in range(1, 21)]  # max=1.0, q_hat(0.10)=0.95
        tracker = AdaptiveConformalTracker(
            cal_scores,
            alpha_target=0.10,
            gamma=0.02,
            explosion_threshold=5.0,
            rolling_window=5,
        )
        # Step 1: covered residual (0.50 <= 0.95) -> err_t = 0
        rec1 = tracker.update(0.50)
        assert rec1.err_t == 0
        assert rec1.alpha_before == pytest.approx(0.10)
        assert rec1.alpha_after == pytest.approx(0.10 + 0.02 * (0.10 - 0.0))
        assert rec1.fail_closed_triggered is False
        assert rec1.safe_fallback_active is False

        # Step 2: miscovered residual (1.50 > q_t) -> err_t = 1
        alpha_before_2 = rec1.alpha_after
        rec2 = tracker.update(1.50)
        assert rec2.err_t == 1
        assert rec2.alpha_after == pytest.approx(alpha_before_2 + 0.02 * (0.10 - 1.0))
        assert rec2.fail_closed_triggered is False

    def test_aci_adapts_under_gradual_distribution_shift(self) -> None:
        rng = random.Random(55)
        cal_scores = [abs(rng.gauss(0.0, 0.12)) for _ in range(200)]
        tracker = AdaptiveConformalTracker(
            cal_scores,
            alpha_target=0.05,
            gamma=0.005,
            explosion_threshold=1.5,
            rolling_window=10,
        )
        for t in range(150):
            drift = 0.18 * (t / 149.0)
            tracker.update(abs(rng.gauss(0.0, 0.12)) + drift)

        report = tracker.report()
        assert isinstance(report, ACIReport)
        assert report.schema == ACI_REPORT_SCHEMA
        assert report.final_q_hat > report.initial_q_hat
        assert report.empirical_coverage >= 0.87
        assert report.fail_closed_triggered is False
        assert report.safe_fallback_active is False
        assert report.fail_open_count == 0
        assert report.physical_execution_authorized is False

    def test_aci_fail_closed_on_catastrophic_shift_explosion(self) -> None:
        cal_scores = [0.02 * i for i in range(1, 26)]  # max=0.50
        tracker = AdaptiveConformalTracker(
            cal_scores,
            alpha_target=0.05,
            gamma=0.005,
            explosion_threshold=1.0,
            rolling_window=4,
            max_conservative_margin=2.5,
        )
        # Nominal steps
        for _ in range(5):
            rec = tracker.update(0.15)
            assert rec.fail_closed_triggered is False

        # Catastrophic explosion
        triggered_rec = None
        for _ in range(10):
            rec = tracker.update(3.0)
            if rec.fail_closed_triggered and triggered_rec is None:
                triggered_rec = rec
            if triggered_rec is not None:
                assert rec.fail_closed_triggered is True
                assert rec.safe_fallback_active is True
                assert rec.safety_margin == pytest.approx(2.5)

        assert triggered_rec is not None
        assert "rolling_residual_explosion" in (triggered_rec.fail_closed_reason or "")

        # Latched fail-closed: even if residuals drop back to 0.05, stays fail-closed (0 fail-open)
        post_rec = tracker.update(0.05)
        assert post_rec.fail_closed_triggered is True
        assert post_rec.safe_fallback_active is True
        assert post_rec.safety_margin == pytest.approx(2.5)

        report = tracker.report()
        assert report.fail_closed_triggered is True
        assert report.safe_fallback_active is True
        assert report.fail_open_count == 0
        assert report.final_q_hat == pytest.approx(2.5)
        assert report.physical_execution_authorized is False

    def test_aci_fail_closed_when_alpha_depletes_to_zero_or_below(self) -> None:
        cal_scores = [0.01 * i for i in range(1, 21)]  # max=0.20
        tracker = AdaptiveConformalTracker(
            cal_scores,
            alpha_target=0.05,
            gamma=0.03,
            explosion_threshold=10.0,  # high threshold so alpha_t <= 0 triggers first
            rolling_window=5,
            max_conservative_margin=5.0,
        )
        # Consecutive misses (0.50 > 0.20, then 0.80 > 0.50) deplete alpha_t: 0.05 -> 0.0215 -> -0.007 <= 0
        rec1 = tracker.update(0.50)
        assert rec1.fail_closed_triggered is False
        rec2 = tracker.update(0.80)
        assert rec2.alpha_after <= 0.0
        assert rec2.fail_closed_triggered is True
        assert rec2.safe_fallback_active is True
        assert rec2.safety_margin == pytest.approx(5.0)
        assert "alpha_depleted" in (rec2.fail_closed_reason or "")


class TestFailClosedInputValidation:
    @pytest.mark.parametrize(
        "bad_scores",
        [
            [0.1] * 9,  # insufficient samples (< 10)
            [0.1] * 9 + [float("nan")],
            [0.1] * 9 + [float("inf")],
            [0.1] * 9 + [float("-inf")],
            [0.1] * 9 + [-0.001],
            [0.1] * 9 + [True],
            "not-a-score-list",
        ],
    )
    def test_split_conformal_rejects_invalid_calibration_scores(self, bad_scores: object) -> None:
        with pytest.raises(ValueError):
            SplitConformalCalibrator(bad_scores, alpha=0.05)  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad_alpha", [0.0, -0.05, 0.5, 0.75, 1.0, float("nan"), float("inf"), True])
    def test_split_conformal_rejects_invalid_alpha(self, bad_alpha: object) -> None:
        scores = [0.1 * i for i in range(1, 15)]
        with pytest.raises(ValueError):
            SplitConformalCalibrator(scores, alpha=bad_alpha)  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad_test", [[], [float("nan")], [float("inf")], [-0.1]])
    def test_split_conformal_rejects_invalid_test_scores(self, bad_test: list[float]) -> None:
        cal = SplitConformalCalibrator([0.1 * i for i in range(1, 15)], alpha=0.10)
        with pytest.raises(ValueError):
            cal.evaluate_coverage(bad_test)

    @pytest.mark.parametrize("bad_residual", [float("nan"), float("inf"), float("-inf"), -0.01, False])
    def test_aci_update_rejects_nonfinite_or_negative_residual(self, bad_residual: object) -> None:
        tracker = AdaptiveConformalTracker([0.1 * i for i in range(1, 15)], alpha_target=0.10)
        with pytest.raises(ValueError):
            tracker.update(bad_residual)  # type: ignore[arg-type]


class TestConformalCalibrationDemo:
    def test_demo_suite_passes_and_is_deterministic(self) -> None:
        r1 = run_conformal_calibration_demo(alpha=0.05, seed=55)
        r2 = run_conformal_calibration_demo(alpha=0.05, seed=55)

        assert r1 == r2
        assert r1["schema"] == CONFORMAL_DEMO_SCHEMA
        assert r1["split_conformal_passed"] is True
        assert r1["aci_shift_adapted"] is True
        assert r1["catastrophic_shift_fail_closed"] is True
        assert r1["fail_open_count"] == 0
        assert r1["physical_execution_authorized"] is False
        assert r1["split_conformal"]["empirical_coverage"] >= 1.0 - 0.05 - 0.02
        assert r1["split_conformal"]["physical_execution_authorized"] is False
        assert r1["aci_gradual_shift"]["physical_execution_authorized"] is False
        assert r1["aci_catastrophic_shift"]["fail_closed_triggered"] is True
        assert r1["aci_catastrophic_shift"]["safe_fallback_active"] is True
        assert r1["aci_catastrophic_shift"]["physical_execution_authorized"] is False

        # JSON-serializable and RFC-8785 digest matches body
        encoded = json.dumps(r1, sort_keys=True)
        assert isinstance(encoded, str) and len(encoded) > 100
        body = dict(r1)
        cert_sha = body.pop("certificate_sha256")
        assert len(cert_sha) == 64
        assert cert_sha == sha256_bytes(canonical_json_bytes(body))
