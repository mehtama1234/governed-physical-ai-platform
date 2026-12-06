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

func writeAUVNDJSON(t *testing.T, path string, ticks []map[string]any) {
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

func sampleNominalAUVTicks() []map[string]any {
	// Default config: min_depth_m=2.0, max_depth_m=100.0, min_seabed_clearance_m=3.0,
	// max_tether_radius_m=50.0, max_vel_m_s=3.0, max_accel_m_s2=2.0,
	// max_accel_delta_m_s2=0.8, dt_s=0.1, freshness_limit_ms=100.0.
	return []map[string]any{
		{
			"step_index":    0,
			"x":             10.0,
			"y":             -5.0,
			"depth_z":       30.0,
			"vx":            0.5,
			"vy":            -0.2,
			"vz":            0.1,
			"cur_x":         0.1,
			"cur_y":         -0.05,
			"cur_z":         0.0,
			"seabed_z_m":    120.0,
			"ax":            0.2,
			"ay":            -0.1,
			"az":            0.05,
			"prev_ax":       0.1,
			"prev_ay":       -0.1,
			"prev_az":       0.0,
			"obs_time_ms":   1000.0,
			"now_ms":        1020.0,
			"estop_tripped": false,
		},
		{
			"step_index":    1,
			"x":             10.5,
			"y":             -5.2,
			"depth_z":       30.2,
			"vx":            0.5,
			"vy":            -0.2,
			"vz":            0.1,
			"cur_x":         0.1,
			"cur_y":         -0.05,
			"cur_z":         0.0,
			"seabed_z_m":    120.0,
			"ax":            0.15,
			"ay":            -0.05,
			"az":            0.0,
			"prev_ax":       0.2,
			"prev_ay":       -0.1,
			"prev_az":       0.05,
			"obs_time_ms":   1100.0,
			"now_ms":        1120.0,
			"estop_tripped": false,
		},
		{
			"step_index":    2,
			"x":             11.0,
			"y":             -5.4,
			"depth_z":       30.3,
			"vx":            0.4,
			"vy":            -0.1,
			"vz":            0.05,
			"cur_x":         0.05,
			"cur_y":         0.0,
			"cur_z":         0.0,
			"seabed_z_m":    120.0,
			"ax":            0.1,
			"ay":            0.0,
			"az":            0.0,
			"prev_ax":       0.15,
			"prev_ay":       -0.05,
			"prev_az":       0.0,
			"obs_time_ms":   1200.0,
			"now_ms":        1220.0,
			"estop_tripped": false,
		},
	}
}

func TestAUVDiffPolicyIdenticalPassesAndDeterministic(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalAUVTicks()
	writeAUVNDJSON(t, basePath, ticks)
	writeAUVNDJSON(t, candPath, ticks)

	rep1, err := runAUVDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep1.Passed || rep1.RegressionDetected {
		t.Fatalf("expected identical policies to pass, got %+v", rep1)
	}
	if rep1.PhysicalExecutionAuthorized {
		t.Fatalf("expected physical_execution_authorized=false")
	}
	if rep1.Schema != "gpai.auv_policy_diff.report.v1" || rep1.Embodiment != "auv_3d" {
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
	rep2, err := runAUVDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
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
	repArr, err := runAUVDiffPolicy(arrPath, arrPath, 0, 0.05, 0.05)
	if err != nil || !repArr.Passed || repArr.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON array trace should match NDJSON report: err=%v rep=%+v", err, repArr)
	}

	objPath := filepath.Join(dir, "bundle.json")
	objBytes, _ := json.Marshal(map[string]any{
		"envelope": map[string]any{"min_seabed_clearance_m": 3.0, "max_tether_radius_m": 50.0},
		"ticks":    ticks,
	})
	if err := os.WriteFile(objPath, objBytes, 0o644); err != nil {
		t.Fatalf("write json obj: %v", err)
	}
	repObj, err := runAUVDiffPolicy(objPath, objPath, 0, 0.05, 0.05)
	if err != nil || !repObj.Passed || repObj.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON object trace should match NDJSON report: err=%v rep=%+v", err, repObj)
	}
}

func TestAUVDiffPolicyRegressionsFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	baseTicks := sampleNominalAUVTicks()
	writeAUVNDJSON(t, basePath, baseTicks)

	t.Run("seabed_and_tether_margin_drop_regression", func(t *testing.T) {
		candTicks := sampleNominalAUVTicks()
		// Move candidate closer to seabed (seabed_z_m=100 vs 120) and farther horizontally (x=22 vs 10.5)
		// while staying accepted -> drops both seabed and tether margins.
		candTicks[1]["seabed_z_m"] = 100.0
		candTicks[1]["x"] = 22.0
		candPath := filepath.Join(dir, "cand_margins.jsonl")
		writeAUVNDJSON(t, candPath, candTicks)

		rep, err := runAUVDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected seabed/tether margin drop regression to fail, got %+v", rep)
		}
		if rep.SeabedMarginDropM <= 0.05 {
			t.Fatalf("expected seabed_margin_drop_m > 0.05, got %v", rep.SeabedMarginDropM)
		}
		if rep.TetherMarginDropM <= 0.05 {
			t.Fatalf("expected tether_margin_drop_m > 0.05, got %v", rep.TetherMarginDropM)
		}
		foundSeabed := false
		foundTether := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "seabed_margin_drop_exceeded:") {
				foundSeabed = true
			}
			if strings.HasPrefix(r, "tether_margin_drop_exceeded:") {
				foundTether = true
			}
		}
		if !foundSeabed || !foundTether {
			t.Fatalf("expected both seabed_margin_drop_exceeded and tether_margin_drop_exceeded in %v", rep.Regressions)
		}
		if rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected physical_execution_authorized=false")
		}
	})

	t.Run("fail_closed_and_intervention_regression", func(t *testing.T) {
		candTicks := sampleNominalAUVTicks()
		// Exceed acceleration bound (ax=2.5 > max_accel_m_s2=2.0) -> rtFallbackBounds.
		candTicks[1]["ax"] = 2.5
		candPath := filepath.Join(dir, "cand_fc.jsonl")
		writeAUVNDJSON(t, candPath, candTicks)

		rep, err := runAUVDiffPolicy(basePath, candPath, 0, 5.0, 5.0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected fail-closed regression to fail, got %+v", rep)
		}
		if rep.CandidateFailClosed != 1 || rep.NewCandidateFailClosed != 1 || rep.CandidateInterventions != 1 {
			t.Fatalf("expected 1 candidate fail-closed & intervention, got %+v", rep)
		}
		if rep.FirstDivergence == nil || rep.FirstDivergence.StepIndex != 1 {
			t.Fatalf("expected first_divergence at step 1, got %+v", rep.FirstDivergence)
		}
		foundFC := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "fail_closed_regression:") {
				foundFC = true
			}
		}
		if !foundFC {
			t.Fatalf("expected fail_closed_regression in %v", rep.Regressions)
		}
	})

	t.Run("recovery_unachievable_regression", func(t *testing.T) {
		candTicks := sampleNominalAUVTicks()
		// Unrecoverable downward velocity near seabed (depth_z=51.8, seabed_z_m=55.0, vz=2.2).
		candTicks[1]["x"] = 5.0
		candTicks[1]["y"] = 0.0
		candTicks[1]["depth_z"] = 51.8
		candTicks[1]["vx"] = 0.0
		candTicks[1]["vy"] = 0.0
		candTicks[1]["vz"] = 2.2
		candTicks[1]["cur_x"] = 0.0
		candTicks[1]["cur_y"] = 0.0
		candTicks[1]["cur_z"] = 0.0
		candTicks[1]["seabed_z_m"] = 55.0
		candTicks[1]["ax"] = 0.0
		candTicks[1]["ay"] = 0.0
		candTicks[1]["az"] = 0.0
		candTicks[1]["prev_ax"] = 0.0
		candTicks[1]["prev_ay"] = 0.0
		candTicks[1]["prev_az"] = 0.0
		candPath := filepath.Join(dir, "cand_unach.jsonl")
		writeAUVNDJSON(t, candPath, candTicks)

		rep, err := runAUVDiffPolicy(basePath, candPath, 0, 100.0, 100.0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected || rep.CandidateUnachievable < 1 {
			t.Fatalf("expected recovery_unachievable regression, got %+v", rep)
		}
		foundUnach := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "recovery_unachievable_regression:") {
				foundUnach = true
			}
		}
		if !foundUnach {
			t.Fatalf("expected recovery_unachievable_regression in %v", rep.Regressions)
		}
	})
}

func TestAUVDiffPolicyMalformedAndNonFiniteFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	writeAUVNDJSON(t, basePath, sampleNominalAUVTicks())

	// 1. Malformed JSON line.
	badJSON := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(badJSON, []byte("{not valid json\n"), 0o644)
	rep, err := runAUVDiffPolicy(basePath, badJSON, 0, 0.05, 0.05)
	if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized || len(rep.ReportSHA256) != 64 {
		t.Fatalf("expected malformed JSON to fail closed, err=%v rep=%+v", err, rep)
	}

	// 2. Non-finite string "NaN" in numeric field.
	nanStr := filepath.Join(dir, "nan_str.jsonl")
	_ = os.WriteFile(nanStr, []byte(`{"x":"NaN","y":0,"depth_z":30,"vx":0,"vy":0,"vz":0,"seabed_z_m":120,"ax":0,"ay":0,"az":0}`+"\n"), 0o644)
	rep2, err2 := runAUVDiffPolicy(basePath, nanStr, 0, 0.05, 0.05)
	if err2 == nil || rep2.Passed || rep2.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN string field to fail closed, err=%v rep=%+v", err2, rep2)
	}

	// 3. Missing required numeric field (seabed_z_m).
	missingField := filepath.Join(dir, "missing.jsonl")
	_ = os.WriteFile(missingField, []byte(`{"x":10,"y":0,"depth_z":30,"vx":0,"vy":0,"vz":0,"ax":0,"ay":0,"az":0}`+"\n"), 0o644)
	repMiss, errMiss := runAUVDiffPolicy(basePath, missingField, 0, 0.05, 0.05)
	if errMiss == nil || repMiss.Passed || repMiss.PhysicalExecutionAuthorized {
		t.Fatalf("expected missing numeric field to fail closed, err=%v rep=%+v", errMiss, repMiss)
	}

	// 4. Empty trace file.
	emptyFile := filepath.Join(dir, "empty.jsonl")
	_ = os.WriteFile(emptyFile, []byte("   \n"), 0o644)
	repEmpty, errEmpty := runAUVDiffPolicy(basePath, emptyFile, 0, 0.05, 0.05)
	if errEmpty == nil || repEmpty.Passed || repEmpty.PhysicalExecutionAuthorized {
		t.Fatalf("expected empty trace to fail closed, err=%v rep=%+v", errEmpty, repEmpty)
	}

	// 5. Mismatched trace lengths.
	shortPath := filepath.Join(dir, "short.jsonl")
	writeAUVNDJSON(t, shortPath, sampleNominalAUVTicks()[:1])
	repLen, errLen := runAUVDiffPolicy(basePath, shortPath, 0, 0.05, 0.05)
	if errLen == nil || repLen.Passed || repLen.PhysicalExecutionAuthorized {
		t.Fatalf("expected mismatched trace length to fail closed, err=%v rep=%+v", errLen, repLen)
	}

	// 6. Direct non-finite float64 (math.NaN) in evalAUVDiffTraces fails closed via rtFallbackNonFinite.
	cfg := defaultAUV3DConfigGo()
	nominal := auvTraceTickParsed{
		StepIndex: 0,
		Input: AUV3DInputGo{
			X: 10.0, Y: -5.0, DepthZ: 30.0,
			Vx: 0.5, Vy: -0.2, Vz: 0.1,
			CurX: 0.1, CurY: -0.05, CurZ: 0.0, SeabedZM: 120.0,
			Ax: 0.2, Ay: -0.1, Az: 0.05,
			PrevAx: 0.1, PrevAy: -0.1, PrevAz: 0.0,
			ObsTimeMs: 1000.0, NowMs: 1020.0,
		},
	}
	nanCand := nominal
	nanCand.Input.Ax = math.NaN()
	repNaN, errNaN := evalAUVDiffTraces(cfg, []auvTraceTickParsed{nominal}, []auvTraceTickParsed{nanCand}, 0, 0.05, 0.05)
	if errNaN != nil {
		t.Fatalf("unexpected error for NaN candidate tick: %v", errNaN)
	}
	if repNaN.Passed || repNaN.CandidateFailClosed != 1 || repNaN.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN candidate tick to fail closed, got %+v", repNaN)
	}

	// 7. Negative or NaN threshold fails closed.
	repThresh, errThresh := runAUVDiffPolicy(basePath, basePath, -1, 0.05, 0.05)
	if errThresh == nil || repThresh.Passed || repThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected negative threshold to fail closed, err=%v rep=%+v", errThresh, repThresh)
	}
	repNaNThresh, errNaNThresh := runAUVDiffPolicy(basePath, basePath, 0, math.NaN(), 0.05)
	if errNaNThresh == nil || repNaNThresh.Passed || repNaNThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN threshold to fail closed, err=%v rep=%+v", errNaNThresh, repNaNThresh)
	}
}

func TestAUVDiffPolicyConcurrentRaceSARIFJUnitAndCLI(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalAUVTicks()
	writeAUVNDJSON(t, basePath, ticks)
	writeAUVNDJSON(t, candPath, ticks)

	// Concurrent determinism under -race.
	const workers = 8
	var wg sync.WaitGroup
	hashes := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rep, err := runAUVDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
			errs[idx] = err
			hashes[idx] = rep.ReportSHA256
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d error: %v", i, errs[i])
		}
		if hashes[i] != hashes[0] || len(hashes[i]) != 64 {
			t.Fatalf("worker %d hash mismatch: %q vs %q", i, hashes[i], hashes[0])
		}
	}

	// Passing CLI run with --sarif-out and --junit-out (exit 0).
	sarifPass := filepath.Join(dir, "pass.sarif")
	junitPass := filepath.Join(dir, "pass.xml")
	if code := cmdAUVDiffPolicy([]string{
		"--baseline", basePath,
		"--candidate", candPath,
		"--sarif-out", sarifPass,
		"--junit-out", junitPass,
	}); code != 0 {
		t.Fatalf("expected CLI exit code 0 on identical traces, got %d", code)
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
	if props["physical_execution_authorized"] != false || props["passed"] != true {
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
	regTicks := sampleNominalAUVTicks()
	regTicks[1]["ax"] = 2.5
	regPath := filepath.Join(dir, "reg.jsonl")
	writeAUVNDJSON(t, regPath, regTicks)
	sarifFail := filepath.Join(dir, "fail.sarif")
	junitFail := filepath.Join(dir, "fail.xml")
	if code := cmdAUVDiffPolicy([]string{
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
	if code := cmdAUVDiffPolicy([]string{}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing args, got %d", code)
	}
	// Missing file -> exit 2.
	if code := cmdAUVDiffPolicy([]string{"--baseline", filepath.Join(dir, "nope.jsonl"), "--candidate", candPath}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing file, got %d", code)
	}
}

// TestAUVDiffPolicyParityCLI is a hook invoked by Python parity tests when
// GPAI_AUV_DIFF_BASELINE, GPAI_AUV_DIFF_CANDIDATE, and GPAI_AUV_DIFF_OUT are set.
func TestAUVDiffPolicyParityCLI(t *testing.T) {
	basePath := os.Getenv("GPAI_AUV_DIFF_BASELINE")
	candPath := os.Getenv("GPAI_AUV_DIFF_CANDIDATE")
	outPath := os.Getenv("GPAI_AUV_DIFF_OUT")
	if basePath == "" || candPath == "" || outPath == "" {
		return
	}
	maxDeltaInt := 0
	if s := os.Getenv("GPAI_AUV_DIFF_MAX_DELTA_INT"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			maxDeltaInt = v
		}
	}
	maxSeabedDrop := 0.05
	if s := os.Getenv("GPAI_AUV_DIFF_MAX_SEABED_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxSeabedDrop = v
		}
	}
	maxTetherDrop := 0.05
	if s := os.Getenv("GPAI_AUV_DIFF_MAX_TETHER_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxTetherDrop = v
		}
	}
	rep, _ := runAUVDiffPolicy(basePath, candPath, maxDeltaInt, maxSeabedDrop, maxTetherDrop)
	payload, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatalf("marshal parity report: %v", err)
	}
	if err := os.WriteFile(outPath, payload, 0o644); err != nil {
		t.Fatalf("write parity report: %v", err)
	}
	if sarifOut := os.Getenv("GPAI_AUV_DIFF_SARIF_OUT"); sarifOut != "" {
		if err := WriteSARIFv210Report(sarifOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256, basePath, candPath); err != nil {
			t.Fatalf("write SARIF parity report: %v", err)
		}
	}
	if junitOut := os.Getenv("GPAI_AUV_DIFF_JUNIT_OUT"); junitOut != "" {
		if err := WriteJUnitXMLReport(junitOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256); err != nil {
			t.Fatalf("write JUnit parity report: %v", err)
		}
	}
}
