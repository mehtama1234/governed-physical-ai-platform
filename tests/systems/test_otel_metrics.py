"""Unit tests for Stream 46 (sys-structured-otel-metrics)."""

from __future__ import annotations

import json
import math
import threading
import unittest

from gpai.systems.streams.otel_metrics import (
    AGGREGATION_TEMPORALITY_CUMULATIVE,
    Counter,
    Gauge,
    Histogram,
    MetricRegistry,
    export_otlp_json,
    export_prometheus_text,
    register_physical_ai_metrics,
)


class TestPrometheusTextExport(unittest.TestCase):
    """Verify exact Prometheus text exposition format (0.0.4)."""

    def test_exact_prometheus_format_counter_gauge_histogram(self) -> None:
        registry = MetricRegistry(service_name="robot-ctrl")
        fallbacks = registry.counter(
            "gateway_fallback_total",
            description="Gateway fallback activations",
            unit="1",
        )
        residual = registry.gauge(
            "physics_residual_norm",
            description="Physics residual L2 norm",
            unit="1",
        )
        latency = registry.histogram(
            "control_loop_latency_seconds",
            description="Control loop latency",
            unit="s",
            buckets=(0.001, 0.005, 0.01),
        )

        fallbacks.inc(2, labels={"reason": "timeout", "gateway": "gw-1"})
        fallbacks.inc(1, labels={"gateway": "gw-1", "reason": "timeout"})
        residual.set(0.025, labels={"joint": "arm_0"})
        latency.observe(0.0005, labels={"loop": "fast"})
        latency.observe(0.003, labels={"loop": "fast"})
        latency.observe(0.015, labels={"loop": "fast"})

        text = export_prometheus_text(registry)
        expected = "\n".join(
            [
                "# HELP control_loop_latency_seconds Control loop latency",
                "# TYPE control_loop_latency_seconds histogram",
                'control_loop_latency_seconds_bucket{loop="fast",le="0.001"} 1',
                'control_loop_latency_seconds_bucket{loop="fast",le="0.005"} 2',
                'control_loop_latency_seconds_bucket{loop="fast",le="0.01"} 2',
                'control_loop_latency_seconds_bucket{loop="fast",le="+Inf"} 3',
                'control_loop_latency_seconds_sum{loop="fast"} 0.0185',
                'control_loop_latency_seconds_count{loop="fast"} 3',
                "# HELP gateway_fallback_total Gateway fallback activations",
                "# TYPE gateway_fallback_total counter",
                'gateway_fallback_total{gateway="gw-1",reason="timeout"} 3',
                "# HELP physics_residual_norm Physics residual L2 norm",
                "# TYPE physics_residual_norm gauge",
                'physics_residual_norm{joint="arm_0"} 0.025',
            ]
        ) + "\n"
        self.assertEqual(text, expected)

    def test_unlabeled_histogram_and_escaping(self) -> None:
        registry = MetricRegistry()
        h = registry.histogram(
            "loop_dt_s",
            description='Line 1\nLine 2 \\ slash',
            buckets=(0.5, 1.0),
        )
        h.observe(0.5)  # exact boundary -> <= 0.5
        h.observe(1.0)  # exact boundary -> <= 1.0

        c = registry.counter("events_total", description="Events")
        c.inc(1, labels={"msg": 'say "hi"\nnow\\then'})

        text = export_prometheus_text(registry)
        self.assertIn(r"# HELP loop_dt_s Line 1\nLine 2 \\ slash", text)
        self.assertIn("# TYPE loop_dt_s histogram", text)
        self.assertIn('loop_dt_s_bucket{le="0.5"} 1', text)
        self.assertIn('loop_dt_s_bucket{le="1"} 2', text)
        self.assertIn('loop_dt_s_bucket{le="+Inf"} 2', text)
        self.assertIn("loop_dt_s_sum 1.5", text)
        self.assertIn("loop_dt_s_count 2", text)
        self.assertIn(r'events_total{msg="say \"hi\"\nnow\\then"} 1', text)


class TestOtlpJsonExport(unittest.TestCase):
    """Verify OpenTelemetry OTLP/JSON resourceMetrics schema structure."""

    def test_otlp_resource_metrics_schema_and_values(self) -> None:
        registry = MetricRegistry(
            service_name="gpai-controller",
            resource_attributes={"deployment.environment": "lab"},
        )
        suite = register_physical_ai_metrics(registry)
        suite.control_loop_latency.observe(0.0004, labels={"loop": "torque"})
        suite.control_loop_latency.observe(0.0015, labels={"loop": "torque"})
        suite.control_loop_latency.observe(0.0018, labels={"loop": "torque"})
        suite.control_loop_latency.observe(0.2, labels={"loop": "torque"})

        suite.gateway_fallbacks.inc(4, labels={"route": "local_safe"})
        suite.safety_filter_intervention_rate.set(0.125, labels={"filter": "cbf"})
        suite.physics_residual.set(0.0042, labels={"model": "rigid_body"})

        fixed_ts = 1_700_000_000_000_000_000
        raw_json = export_otlp_json(
            registry,
            resource_attributes={"host.arch": "arm64"},
            timestamp_ns=fixed_ts,
        )
        payload = json.loads(raw_json)

        self.assertIn("resourceMetrics", payload)
        self.assertEqual(len(payload["resourceMetrics"]), 1)
        rm = payload["resourceMetrics"][0]

        # Resource attributes
        res_attrs = {a["key"]: a["value"]["stringValue"] for a in rm["resource"]["attributes"]}
        self.assertEqual(res_attrs["service.name"], "gpai-controller")
        self.assertEqual(res_attrs["deployment.environment"], "lab")
        self.assertEqual(res_attrs["host.arch"], "arm64")

        # Scope metrics
        self.assertEqual(len(rm["scopeMetrics"]), 1)
        sm = rm["scopeMetrics"][0]
        self.assertEqual(sm["scope"]["name"], "gpai.systems.streams.otel_metrics")
        self.assertIn("version", sm["scope"])

        metrics_by_name = {m["name"]: m for m in sm["metrics"]}
        self.assertSetEqual(
            set(metrics_by_name.keys()),
            {
                "control_loop_latency_seconds",
                "gateway_fallback_total",
                "safety_filter_intervention_rate",
                "physics_residual_norm",
            },
        )

        # Counter -> OTLP sum
        gw = metrics_by_name["gateway_fallback_total"]
        self.assertEqual(gw["unit"], "1")
        self.assertIn("sum", gw)
        self.assertTrue(gw["sum"]["isMonotonic"])
        self.assertEqual(
            gw["sum"]["aggregationTemporality"],
            AGGREGATION_TEMPORALITY_CUMULATIVE,
        )
        gw_dp = gw["sum"]["dataPoints"][0]
        self.assertEqual(gw_dp["asDouble"], 4.0)
        self.assertEqual(gw_dp["timeUnixNano"], str(fixed_ts))
        self.assertEqual(
            gw_dp["attributes"],
            [{"key": "route", "value": {"stringValue": "local_safe"}}],
        )

        # Gauge -> OTLP gauge
        sf = metrics_by_name["safety_filter_intervention_rate"]
        self.assertIn("gauge", sf)
        sf_dp = sf["gauge"]["dataPoints"][0]
        self.assertAlmostEqual(sf_dp["asDouble"], 0.125)
        self.assertEqual(sf_dp["timeUnixNano"], str(fixed_ts))

        phys = metrics_by_name["physics_residual_norm"]
        self.assertAlmostEqual(phys["gauge"]["dataPoints"][0]["asDouble"], 0.0042)

        # Histogram -> OTLP histogram (non-cumulative bucketCounts)
        lat = metrics_by_name["control_loop_latency_seconds"]
        self.assertEqual(lat["unit"], "s")
        self.assertIn("histogram", lat)
        self.assertEqual(
            lat["histogram"]["aggregationTemporality"],
            AGGREGATION_TEMPORALITY_CUMULATIVE,
        )
        lat_dp = lat["histogram"]["dataPoints"][0]
        self.assertEqual(lat_dp["count"], "4")
        self.assertAlmostEqual(lat_dp["sum"], 0.0004 + 0.0015 + 0.0018 + 0.2)
        self.assertAlmostEqual(lat_dp["min"], 0.0004)
        self.assertAlmostEqual(lat_dp["max"], 0.2)
        self.assertEqual(
            lat_dp["explicitBounds"],
            [0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1],
        )
        # Bucket counts: <=0.0005 (1), (0.0005,0.001] (0), (0.001,0.002] (2), ..., >0.1 (1)
        self.assertEqual(
            lat_dp["bucketCounts"],
            ["1", "0", "2", "0", "0", "0", "0", "0", "1"],
        )


class TestThreadSafety(unittest.TestCase):
    """Verify thread-safe concurrent increments, observations, and snapshot exports."""

    def test_concurrent_counter_gauge_histogram_and_exports(self) -> None:
        registry = MetricRegistry()
        counter = registry.counter("concurrent_fallbacks_total", description="Fallbacks")
        gauge = registry.gauge("concurrent_residual", description="Residual")
        hist = registry.histogram(
            "concurrent_latency_s",
            description="Latency",
            buckets=(0.001, 0.005, 0.01),
        )

        num_threads = 8
        iters_per_thread = 500
        errors: list[BaseException] = []
        barrier = threading.Barrier(num_threads + 1)

        def worker(tid: int) -> None:
            try:
                barrier.wait()
                for i in range(iters_per_thread):
                    counter.inc(1.0, labels={"worker": "shared"})
                    gauge.inc(1.0, labels={"worker": "shared"})
                    gauge.dec(1.0, labels={"worker": "shared"})
                    hist.observe(0.0005 if (i + tid) % 2 == 0 else 0.008, labels={"loop": "fast"})
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def exporter() -> None:
            try:
                barrier.wait()
                for _ in range(40):
                    prom = export_prometheus_text(registry)
                    otlp = json.loads(export_otlp_json(registry))
                    self.assertIn("resourceMetrics", otlp)
                    self.assertIn("# TYPE concurrent_fallbacks_total counter", prom)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(num_threads)]
        exp_thread = threading.Thread(target=exporter)
        for t in threads:
            t.start()
        exp_thread.start()

        for t in threads:
            t.join()
        exp_thread.join()

        self.assertEqual(errors, [])

        expected_total = num_threads * iters_per_thread
        self.assertEqual(counter.get(labels={"worker": "shared"}), float(expected_total))
        self.assertEqual(gauge.get(labels={"worker": "shared"}), 0.0)

        snaps = hist.snapshot()
        self.assertEqual(len(snaps), 1)
        s = snaps[0]
        self.assertEqual(s.count, expected_total)
        # Half observations are 0.0005 (bucket 0), half are 0.008 (bucket 2)
        self.assertEqual(s.bucket_counts, (expected_total // 2, 0, expected_total // 2, 0))
        self.assertAlmostEqual(
            s.total_sum,
            (expected_total // 2) * (0.0005 + 0.008),
            places=6,
        )


class TestValidationAndRejection(unittest.TestCase):
    """Verify non-finite/negative counter increments and invalid inputs are rejected cleanly."""

    def test_counter_rejects_negative_and_non_finite_increments(self) -> None:
        counter = Counter("safety_interventions_total", description="Interventions")
        counter.inc(2.0)

        for bad_value in (-1.0, -0.0001, float("nan"), float("inf"), float("-inf"), True, False):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(ValueError):
                    counter.inc(bad_value)  # type: ignore[arg-type]

        # Counter state must remain untouched after rejected calls
        self.assertEqual(counter.get(), 2.0)

        # Zero increment is allowed (non-negative finite)
        self.assertEqual(counter.inc(0.0), 2.0)

    def test_gauge_and_histogram_reject_non_finite_values(self) -> None:
        gauge = Gauge("physics_residual_norm")
        hist = Histogram("control_loop_latency_seconds", buckets=(0.001, 0.01))

        for bad_value in (float("nan"), float("inf"), float("-inf"), math.nan, True):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(ValueError):
                    gauge.set(bad_value)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    gauge.inc(bad_value)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    gauge.dec(bad_value)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    hist.observe(bad_value)  # type: ignore[arg-type]

        # Gauges allow negative finite values
        self.assertEqual(gauge.set(-0.5), -0.5)
        self.assertEqual(gauge.dec(0.25), -0.75)

    def test_invalid_buckets_names_and_registry_conflicts(self) -> None:
        with self.assertRaises(ValueError):
            Histogram("bad_empty", buckets=())
        with self.assertRaises(ValueError):
            Histogram("bad_unsorted", buckets=(0.01, 0.005))
        with self.assertRaises(ValueError):
            Histogram("bad_dup", buckets=(0.01, 0.01))
        with self.assertRaises(ValueError):
            Histogram("bad_inf", buckets=(0.01, float("inf")))
        with self.assertRaises(ValueError):
            Counter("123invalid")
        with self.assertRaises(ValueError):
            Counter("valid_name").inc(1.0, labels={"bad-key": "v"})

        registry = MetricRegistry()
        registry.counter("shared_name")
        with self.assertRaises(TypeError):
            registry.gauge("shared_name")
        with self.assertRaises(ValueError):
            registry.register(Counter("shared_name"))


if __name__ == "__main__":
    unittest.main()
