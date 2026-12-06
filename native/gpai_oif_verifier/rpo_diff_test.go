package main

import (
	"encoding/json"
	"encoding/xml"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func writeRPONDJSON(t *testing.T, path string, ticks []map[string]any) {
	t.Helper()
	var sb strings.Builder
	for _, rec := range ticks {
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal tick: %v", err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func sampleNominalRPOTicks() []map[string]any {
	// Default config: max_accel_m_s2=0.5, max_accel_delta_m_s2=0.25,
	// cam_retreat_accel_m_s2=0.35, koz_radius_m=20.0, safety_margin_m=2.0,
	// corridor_range_m=60.0, corridor_tan_half_angle=0.25, plume_range_m=35.0,
	// plume_min_scale=0.4, min_cam_fuel_dv_m_s=1.5, cbf_gamma=0.5, dt_s=0.1,
	// freshness_limit_ms=250.0.
	return []map[string]any{
		{
			"step_index":    0,
			"rx_m":          45.0,
			"ry_m":          1.0,
			"rz_m":          0.5,
			"vx_m_s":        -0.2,
			"vy_m_s":        0.0,
			"vz_m_s":        0.0,
			"fuel_dv_m_s":   10.0,
			"ax_m_s2":       0.02,
			"ay_m_s2":       0.0,
			"az_m_s2":       0.0,
			"prev_ax":       0.0,
			"prev_ay":       0.0,
			"prev_az":       0.0,
			"obs_time_ms":   1000.0,
			"now_ms":        1050.0,
			"estop_tripped": false,
		},
		{
			"step_index":    1,
			"rx_m":          44.98,
			"ry_m":          1.0,
			"rz_m":          0.5,
			"vx_m_s":        -0.198,
			"vy_m_s":        0.0,
			"vz_m_s":        0.0,
			"fuel_dv_m_s":   9.95,
			"ax_m_s2":       0.02,
			"ay_m_s2":       0.0,
			"az_m_s2":       0.0,
			"prev_ax":       0.02,
			"prev_ay":       0.0,
			"prev_az":       0.0,
			"obs_time_ms":   1100.0,
			"now_ms":        1150.0,
			"estop_tripped": false,
		},
		{
			"step_index":    2,
			"rx_m":          44.96,
			"ry_m":          1.0,
			"rz_m":          0.5,
			"vx_m_s":        -0.196,
			"vy_m_s":        0.0,
			"vz_m_s":        0.0,
			"fuel_dv_m_s":   9.9,
			"ax_m_s2":       0.01,
			"ay_m_s2":       0.0,
			"az_m_s2":       0.0,
			"prev_ax":       0.02,
			"prev_ay":       0.0,
			"prev_az":       0.0,
			"obs_time_ms":   1200.0,
			"now_ms":        1250.0,
			"estop_tripped": false,
		},
	}
}

func TestRPODiffPolicyIdenticalPassesAndDeterministic(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalRPOTicks()
	writeRPONDJSON(t, basePath, ticks)
	writeRPONDJSON(t, candPath, ticks)

	rep1, err := runRPODiffPolicy(basePath, candPath, 0, 0.05, 0.05)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep1.Passed || rep1.RegressionDetected {
		t.Fatalf("expected identical policies to pass, got %+v", rep1)
	}
	if rep1.PhysicalExecutionAuthorized {
		t.Fatalf("expected physical_execution_authorized=false")
	}
	if rep1.Schema != "gpai.rpo_policy_diff.report.v1" || rep1.Embodiment != "rpo" {
		t.Fatalf("unexpected schema/embodiment: %+v", rep1)
	}
	if rep1.TotalTicks != 3 || rep1.DivergentTicks != 0 {
		t.Fatalf("unexpected tick/divergence counts: %+v", rep1)
	}
	if rep1.BaselineInterventions != 0 || rep1.CandidateInterventions != 0 || rep1.DeltaInterventions != 0 {
		t.Fatalf("unexpected intervention counts: %+v", rep1)
	}
	if rep1.BaselineFailClosed != 0 || rep1.CandidateFailClosed != 0 {
		t.Fatalf("unexpected fail-closed counts: %+v", rep1)
	}
	if len(rep1.ReportSHA256) != 64 {
		t.Fatalf("expected 64-hex report_sha256, got %q", rep1.ReportSHA256)
	}
	if len(rep1.Regressions) != 0 {
		t.Fatalf("expected empty regressions, got %v", rep1.Regressions)
	}

	// Deterministic report_sha256 across repeated runs, JSON array, and JSON object.
	rep2, err := runRPODiffPolicy(basePath, candPath, 0, 0.05, 0.05)
	if err != nil {
		t.Fatalf("second run error: %v", err)
	}
	if rep1.ReportSHA256 != rep2.ReportSHA256 {
		t.Fatalf("non-deterministic report_sha256: %s vs %s", rep1.ReportSHA256, rep2.ReportSHA256)
	}

	arrPath := filepath.Join(dir, "ticks.json")
	arrBytes, _ := json.Marshal(ticks)
	if err := os.WriteFile(arrPath, arrBytes, 0o644); err != nil {
		t.Fatalf("write json array: %v", err)
	}
	repArr, err := runRPODiffPolicy(arrPath, arrPath, 0, 0.05, 0.05)
	if err != nil || !repArr.Passed || repArr.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON array trace should match NDJSON report: err=%v rep=%+v", err, repArr)
	}

	objPath := filepath.Join(dir, "bundle.json")
	objBytes, _ := json.Marshal(map[string]any{
		"envelope": map[string]any{"koz_radius_m": 20.0, "safety_margin_m": 2.0},
		"ticks":    ticks,
	})
	if err := os.WriteFile(objPath, objBytes, 0o644); err != nil {
		t.Fatalf("write json obj: %v", err)
	}
	repObj, err := runRPODiffPolicy(objPath, objPath, 0, 0.05, 0.05)
	if err != nil || !repObj.Passed || repObj.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON object trace should match NDJSON report: err=%v rep=%+v", err, repObj)
	}
}

func TestRPODiffPolicyRegressionsFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	baseTicks := sampleNominalRPOTicks()
	writeRPONDJSON(t, basePath, baseTicks)

	t.Run("koz_and_corridor_margin_drop_regression", func(t *testing.T) {
		candTicks := sampleNominalRPOTicks()
		// Move candidate closer to KOZ (rx_m=38.0 vs 44.98) and further off-axis
		// (ry_m=5.0 vs 1.0) while remaining accepted -> drops both KOZ and corridor margins.
		candTicks[1]["rx_m"] = 38.0
		candTicks[1]["ry_m"] = 5.0
		candPath := filepath.Join(dir, "cand_margins.jsonl")
		writeRPONDJSON(t, candPath, candTicks)

		rep, err := runRPODiffPolicy(basePath, candPath, 0, 0.05, 0.05)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected KOZ/corridor margin drop regression to fail, got %+v", rep)
		}
		if rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected physical_execution_authorized=false")
		}
		hasKoz := false
		hasCorr := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "koz_margin_drop_exceeded:") {
				hasKoz = true
			}
			if strings.HasPrefix(r, "corridor_margin_drop_exceeded:") {
				hasCorr = true
			}
		}
		if !hasKoz || !hasCorr {
			t.Fatalf("expected both koz_margin_drop_exceeded and corridor_margin_drop_exceeded, got %v", rep.Regressions)
		}
	})

	t.Run("fail_closed_and_recovery_unachievable_regression", func(t *testing.T) {
		candTicks := sampleNominalRPOTicks()
		// Tick 1: fuel reserve below min_cam_fuel_dv_m_s=1.5 -> fail-closed bounds
		candTicks[1]["fuel_dv_m_s"] = 0.5
		// Tick 2: closing too fast near KOZ -> recovery_unachievable
		candTicks[2]["rx_m"] = 23.0
		candTicks[2]["ry_m"] = 0.0
		candTicks[2]["rz_m"] = 0.0
		candTicks[2]["vx_m_s"] = -4.0
		candTicks[2]["vy_m_s"] = 0.0
		candTicks[2]["vz_m_s"] = 0.0
		candTicks[2]["ax_m_s2"] = 0.0
		candTicks[2]["prev_ax"] = 0.0
		candPath := filepath.Join(dir, "cand_unach.jsonl")
		writeRPONDJSON(t, candPath, candTicks)

		rep, err := runRPODiffPolicy(basePath, candPath, 0, 100.0, 100.0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected fail-closed/unachievable regression to fail, got %+v", rep)
		}
		if rep.CandidateFailClosed < 2 || rep.CandidateUnachievable < 1 {
			t.Fatalf("expected >=2 fail-closed and >=1 unachievable ticks, got %+v", rep)
		}
		if rep.FirstDivergence == nil {
			t.Fatalf("expected first_divergence to be populated")
		}
		hasFC := false
		hasUnach := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "fail_closed_regression:") {
				hasFC = true
			}
			if strings.HasPrefix(r, "recovery_unachievable_regression:") {
				hasUnach = true
			}
		}
		if !hasFC || !hasUnach {
			t.Fatalf("expected fail_closed_regression and recovery_unachievable_regression, got %v", rep.Regressions)
		}
	})
}

func TestRPODiffPolicyMalformedAndStrictInputsFailClosed(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.jsonl")
	writeRPONDJSON(t, validPath, sampleNominalRPOTicks())

	t.Run("malformed_json", func(t *testing.T) {
		badPath := filepath.Join(dir, "malformed.jsonl")
		_ = os.WriteFile(badPath, []byte("{bad json\n"), 0o644)
		rep, err := runRPODiffPolicy(validPath, badPath, 0, 0.05, 0.05)
		if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected malformed JSON to fail closed, err=%v rep=%+v", err, rep)
		}
	})

	t.Run("missing_required_numeric_field", func(t *testing.T) {
		ticks := sampleNominalRPOTicks()
		delete(ticks[0], "fuel_dv_m_s")
		badPath := filepath.Join(dir, "missing_field.jsonl")
		writeRPONDJSON(t, badPath, ticks)
		rep, err := runRPODiffPolicy(validPath, badPath, 0, 0.05, 0.05)
		if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected missing required field to fail closed, err=%v rep=%+v", err, rep)
		}
	})

	t.Run("non_finite_value", func(t *testing.T) {
		badPath := filepath.Join(dir, "non_finite.jsonl")
		_ = os.WriteFile(badPath, []byte(`{"rx_m":1e999,"ry_m":0,"rz_m":0,"vx_m_s":0,"vy_m_s":0,"vz_m_s":0,"fuel_dv_m_s":5,"ax_m_s2":0,"ay_m_s2":0,"az_m_s2":0}`+"\n"), 0o644)
		rep, err := runRPODiffPolicy(validPath, badPath, 0, 0.05, 0.05)
		if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected non-finite value to fail closed, err=%v rep=%+v", err, rep)
		}
	})

	t.Run("empty_trace", func(t *testing.T) {
		emptyPath := filepath.Join(dir, "empty.jsonl")
		_ = os.WriteFile(emptyPath, []byte("   \n"), 0o644)
		rep, err := runRPODiffPolicy(validPath, emptyPath, 0, 0.05, 0.05)
		if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected empty trace to fail closed, err=%v rep=%+v", err, rep)
		}
	})

	t.Run("mismatched_lengths", func(t *testing.T) {
		shortPath := filepath.Join(dir, "short.jsonl")
		writeRPONDJSON(t, shortPath, sampleNominalRPOTicks()[:2])
		rep, err := runRPODiffPolicy(validPath, shortPath, 0, 0.05, 0.05)
		if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected mismatched trace lengths to fail closed, err=%v rep=%+v", err, rep)
		}
	})

	t.Run("invalid_thresholds", func(t *testing.T) {
		for _, tc := range []struct {
			delta int
			koz   float64
			corr  float64
		}{
			{-1, 0.05, 0.05},
			{0, -0.01, 0.05},
			{0, 0.05, -0.01},
			{0, math.NaN(), 0.05},
			{0, 0.05, math.Inf(1)},
		} {
			rep, err := runRPODiffPolicy(validPath, validPath, tc.delta, tc.koz, tc.corr)
			if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized {
				t.Fatalf("expected invalid thresholds %+v to fail closed, err=%v rep=%+v", tc, err, rep)
			}
		}
	})

	t.Run("invalid_config_bounds", func(t *testing.T) {
		badCfgPath := filepath.Join(dir, "bad_cfg.json")
		raw, _ := json.Marshal(map[string]any{
			"config": map[string]any{"koz_radius_m": -5.0},
			"ticks":  sampleNominalRPOTicks(),
		})
		_ = os.WriteFile(badCfgPath, raw, 0o644)
		rep, err := runRPODiffPolicy(badCfgPath, validPath, 0, 0.05, 0.05)
		if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected invalid config bounds to fail closed, err=%v rep=%+v", err, rep)
		}
	})
}

func TestRPODiffPolicyConcurrentRaceSafety(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.jsonl")
	candPath := filepath.Join(dir, "cand.jsonl")
	ticks := sampleNominalRPOTicks()
	writeRPONDJSON(t, basePath, ticks)
	writeRPONDJSON(t, candPath, ticks)

	var wg sync.WaitGroup
	hashes := make([]string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rep, err := runRPODiffPolicy(basePath, candPath, 0, 0.05, 0.05)
			if err != nil || !rep.Passed {
				t.Errorf("worker %d failed: err=%v rep=%+v", idx, err, rep)
				return
			}
			hashes[idx] = rep.ReportSHA256
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(hashes); i++ {
		if hashes[i] != hashes[0] || len(hashes[0]) != 64 {
			t.Fatalf("concurrent hash mismatch: %v", hashes)
		}
	}
}

func TestRPODiffPolicyCLIExitCodesAndReports(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.jsonl")
	candPath := filepath.Join(dir, "cand.jsonl")
	ticks := sampleNominalRPOTicks()
	writeRPONDJSON(t, basePath, ticks)
	writeRPONDJSON(t, candPath, ticks)

	sarifPass := filepath.Join(dir, "pass.sarif")
	junitPass := filepath.Join(dir, "pass.xml")
	if code := cmdRPODiffPolicy([]string{
		"--baseline", basePath,
		"--candidate", candPath,
		"--sarif-out", sarifPass,
		"--junit-out", junitPass,
	}); code != 0 {
		t.Fatalf("expected CLI exit code 0 on identical trace, got %d", code)
	}
	sarifPassBytes, err := os.ReadFile(sarifPass)
	if err != nil {
		t.Fatalf("read passing SARIF: %v", err)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal(sarifPassBytes, &sarifDoc); err != nil {
		t.Fatalf("unmarshal passing SARIF: %v", err)
	}
	if sarifDoc["version"] != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %v", sarifDoc["version"])
	}
	props, _ := sarifDoc["properties"].(map[string]any)
	if props["physical_execution_authorized"] != false || props["passed"] != true || props["embodiment"] != "rpo" {
		t.Fatalf("unexpected SARIF root properties: %+v", props)
	}

	junitPassBytes, err := os.ReadFile(junitPass)
	if err != nil {
		t.Fatalf("read passing JUnit: %v", err)
	}
	var suitePass junitTestSuite
	if err := xml.Unmarshal(junitPassBytes, &suitePass); err != nil {
		t.Fatalf("unmarshal passing JUnit XML: %v", err)
	}
	if suitePass.Failures != 0 || suitePass.Tests != 1 {
		t.Fatalf("unexpected passing JUnit suite: %+v", suitePass)
	}

	// Regressed CLI run with --sarif-out and --junit-out (exit 1).
	regTicks := sampleNominalRPOTicks()
	regTicks[1]["fuel_dv_m_s"] = 0.5
	regPath := filepath.Join(dir, "reg.jsonl")
	writeRPONDJSON(t, regPath, regTicks)
	sarifFail := filepath.Join(dir, "fail.sarif")
	junitFail := filepath.Join(dir, "fail.xml")
	if code := cmdRPODiffPolicy([]string{
		"--baseline", basePath,
		"--candidate", regPath,
		"--sarif-out", sarifFail,
		"--junit-out", junitFail,
	}); code != 1 {
		t.Fatalf("expected CLI exit code 1 on regressed trace, got %d", code)
	}
	junitFailBytes, err := os.ReadFile(junitFail)
	if err != nil {
		t.Fatalf("read failing JUnit: %v", err)
	}
	var suiteFail junitTestSuite
	if err := xml.Unmarshal(junitFailBytes, &suiteFail); err != nil {
		t.Fatalf("unmarshal failing JUnit XML: %v", err)
	}
	if suiteFail.Failures == 0 {
		t.Fatalf("expected failing JUnit suite to record failures, got %+v", suiteFail)
	}

	// Missing args -> exit 2.
	if code := cmdRPODiffPolicy([]string{}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing args, got %d", code)
	}
	// Missing file -> exit 2.
	if code := cmdRPODiffPolicy([]string{"--baseline", filepath.Join(dir, "nope.jsonl"), "--candidate", candPath}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing file, got %d", code)
	}
}

// TestRPODiffPolicyParityCLI is a hook invoked by Python parity tests when
// GPAI_RPO_DIFF_BASELINE, GPAI_RPO_DIFF_CANDIDATE, and GPAI_RPO_DIFF_OUT are set.
func TestRPODiffPolicyParityCLI(t *testing.T) {
	basePath := os.Getenv("GPAI_RPO_DIFF_BASELINE")
	candPath := os.Getenv("GPAI_RPO_DIFF_CANDIDATE")
	outPath := os.Getenv("GPAI_RPO_DIFF_OUT")
	if basePath == "" || candPath == "" || outPath == "" {
		return
	}
	maxDeltaInt := 0
	if s := os.Getenv("GPAI_RPO_DIFF_MAX_DELTA_INT"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			maxDeltaInt = v
		}
	}
	maxKOZDrop := 0.05
	if s := os.Getenv("GPAI_RPO_DIFF_MAX_KOZ_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxKOZDrop = v
		}
	}
	maxCorridorDrop := 0.05
	if s := os.Getenv("GPAI_RPO_DIFF_MAX_CORRIDOR_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxCorridorDrop = v
		}
	}
	rep, _ := runRPODiffPolicy(basePath, candPath, maxDeltaInt, maxKOZDrop, maxCorridorDrop)
	payload, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatalf("marshal parity report: %v", err)
	}
	if err := os.WriteFile(outPath, payload, 0o644); err != nil {
		t.Fatalf("write parity report: %v", err)
	}
	if sarifOut := os.Getenv("GPAI_RPO_DIFF_SARIF_OUT"); sarifOut != "" {
		if err := WriteSARIFv210Report(sarifOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256, basePath, candPath); err != nil {
			t.Fatalf("write SARIF parity report: %v", err)
		}
	}
	if junitOut := os.Getenv("GPAI_RPO_DIFF_JUNIT_OUT"); junitOut != "" {
		if err := WriteJUnitXMLReport(junitOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256); err != nil {
			t.Fatalf("write JUnit parity report: %v", err)
		}
	}
}
