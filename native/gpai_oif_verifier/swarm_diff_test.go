package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func writeSwarmNDJSON(t *testing.T, path string, ticks []map[string]any) {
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

func sampleNominalSwarmTicks() []map[string]any {
	// Default config: min_separation_m=1.0, max_speed=2.0, max_accel=4.0,
	// max_vel_delta=0.5, dt=0.05, freshness_limit_ms=50.0.
	// Keep ego safely separated from two alive neighbors.
	return []map[string]any{
		{
			"step_index":     0,
			"px":             0.0,
			"py":             0.0,
			"vx":             0.5,
			"vy":             0.1,
			"cmd_vx":         0.55,
			"cmd_vy":         0.12,
			"prev_vx":        0.5,
			"prev_vy":        0.1,
			"neighbor_px":    []float64{3.5, -2.5, 0.0, 0.0},
			"neighbor_py":    []float64{0.5, 2.0, 0.0, 0.0},
			"neighbor_vx":    []float64{-0.2, 0.3, 0.0, 0.0},
			"neighbor_vy":    []float64{0.0, -0.1, 0.0, 0.0},
			"neighbor_alive": []int{1, 1, 1, 1},
			"num_neighbors":  2,
			"obs_time_ms":    1000.0,
			"now_ms":         1010.0,
			"estop_tripped":  false,
		},
		{
			"step_index":     1,
			"px":             0.05,
			"py":             0.01,
			"vx":             0.55,
			"vy":             0.12,
			"cmd_vx":         0.58,
			"cmd_vy":         0.10,
			"prev_vx":        0.55,
			"prev_vy":        0.12,
			"neighbor_px":    []float64{3.45, -2.45, 0.0, 0.0},
			"neighbor_py":    []float64{0.5, 1.98, 0.0, 0.0},
			"neighbor_vx":    []float64{-0.2, 0.3, 0.0, 0.0},
			"neighbor_vy":    []float64{0.0, -0.1, 0.0, 0.0},
			"neighbor_alive": []int{1, 1, 1, 1},
			"num_neighbors":  2,
			"obs_time_ms":    1050.0,
			"now_ms":         1060.0,
			"estop_tripped":  false,
		},
		{
			"step_index":     2,
			"px":             0.10,
			"py":             0.02,
			"vx":             0.58,
			"vy":             0.10,
			"cmd_vx":         0.56,
			"cmd_vy":         0.08,
			"prev_vx":        0.58,
			"prev_vy":        0.10,
			"neighbor_px":    []float64{3.40, -2.40, 0.0, 0.0},
			"neighbor_py":    []float64{0.5, 1.96, 0.0, 0.0},
			"neighbor_vx":    []float64{-0.2, 0.3, 0.0, 0.0},
			"neighbor_vy":    []float64{0.0, -0.1, 0.0, 0.0},
			"neighbor_alive": []int{1, 1, 1, 1},
			"num_neighbors":  2,
			"obs_time_ms":    1100.0,
			"now_ms":         1110.0,
			"estop_tripped":  false,
		},
	}
}

func TestSwarmDiffPolicyIdenticalPassesAndDeterministic(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalSwarmTicks()
	writeSwarmNDJSON(t, basePath, ticks)
	writeSwarmNDJSON(t, candPath, ticks)

	rep1, err := runSwarmDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep1.Passed || rep1.RegressionDetected {
		t.Fatalf("expected identical policies to pass, got %+v", rep1)
	}
	if rep1.PhysicalExecutionAuthorized {
		t.Fatalf("expected physical_execution_authorized=false")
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
	rep2, err := runSwarmDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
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
	repArr, err := runSwarmDiffPolicy(arrPath, arrPath, 0, 0.05, 0.05)
	if err != nil || !repArr.Passed || repArr.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON array trace should match NDJSON report: err=%v rep=%+v", err, repArr)
	}

	objPath := filepath.Join(dir, "bundle.json")
	objBytes, _ := json.Marshal(map[string]any{
		"envelope": map[string]any{"min_separation_m": 1.0, "max_speed_m_s": 2.0},
		"ticks":    ticks,
	})
	if err := os.WriteFile(objPath, objBytes, 0o644); err != nil {
		t.Fatalf("write json obj: %v", err)
	}
	repObj, err := runSwarmDiffPolicy(objPath, objPath, 0, 0.05, 0.05)
	if err != nil || !repObj.Passed || repObj.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON object trace should match NDJSON report: err=%v rep=%+v", err, repObj)
	}
}

func TestSwarmDiffPolicyRegressionsFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	baseTicks := sampleNominalSwarmTicks()
	writeSwarmNDJSON(t, basePath, baseTicks)

	t.Run("separation_and_braking_margin_drop_regression", func(t *testing.T) {
		candTicks := sampleNominalSwarmTicks()
		// Move neighbor 0 closer to ego while staying accepted -> drops min separation and braking margins.
		candTicks[1]["neighbor_px"] = []float64{2.1, -2.45, 0.0, 0.0}
		candTicks[1]["neighbor_py"] = []float64{0.0, 1.98, 0.0, 0.0}
		candPath := filepath.Join(dir, "cand_sep.jsonl")
		writeSwarmNDJSON(t, candPath, candTicks)

		rep, err := runSwarmDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected separation/braking margin drop regression to fail, got %+v", rep)
		}
		if rep.MinSepMarginDropM <= 0.05 {
			t.Fatalf("expected min_sep_margin_drop_m > 0.05, got %v", rep.MinSepMarginDropM)
		}
		if rep.BrakingMarginDropM <= 0.05 {
			t.Fatalf("expected braking_margin_drop_m > 0.05, got %v", rep.BrakingMarginDropM)
		}
		foundSep := false
		foundBrake := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "min_sep_margin_drop_exceeded:") {
				foundSep = true
			}
			if strings.HasPrefix(r, "braking_margin_drop_exceeded:") {
				foundBrake = true
			}
		}
		if !foundSep || !foundBrake {
			t.Fatalf("expected both min_sep_margin_drop_exceeded and braking_margin_drop_exceeded in %v", rep.Regressions)
		}
		if rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected physical_execution_authorized=false")
		}
	})

	t.Run("fail_closed_and_intervention_regression", func(t *testing.T) {
		candTicks := sampleNominalSwarmTicks()
		// Exceed speed bound (cmd_vx=2.5 > max_speed=2.0) -> rtFallbackBounds (fail-closed + intervention).
		candTicks[1]["cmd_vx"] = 2.5
		candPath := filepath.Join(dir, "cand_fc.jsonl")
		writeSwarmNDJSON(t, candPath, candTicks)

		rep, err := runSwarmDiffPolicy(basePath, candPath, 0, 5.0, 5.0)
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
		candTicks := sampleNominalSwarmTicks()
		// Place neighbor at 1.15m ahead with high closing speed (ego vx=1.6, neighbor vx=-1.0 -> v_close=2.6, d_brake=0.845 > clear=0.15).
		candTicks[1]["px"] = 0.0
		candTicks[1]["py"] = 0.0
		candTicks[1]["vx"] = 1.6
		candTicks[1]["vy"] = 0.0
		candTicks[1]["cmd_vx"] = 1.6
		candTicks[1]["cmd_vy"] = 0.0
		candTicks[1]["prev_vx"] = 1.6
		candTicks[1]["prev_vy"] = 0.0
		candTicks[1]["neighbor_px"] = []float64{1.15, -2.45, 0.0, 0.0}
		candTicks[1]["neighbor_py"] = []float64{0.0, 1.98, 0.0, 0.0}
		candTicks[1]["neighbor_vx"] = []float64{-1.0, 0.3, 0.0, 0.0}
		candTicks[1]["neighbor_vy"] = []float64{0.0, -0.1, 0.0, 0.0}
		candPath := filepath.Join(dir, "cand_unach.jsonl")
		writeSwarmNDJSON(t, candPath, candTicks)

		rep, err := runSwarmDiffPolicy(basePath, candPath, 0, 10.0, 10.0)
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

func TestSwarmDiffPolicyMalformedAndNonFiniteFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	writeSwarmNDJSON(t, basePath, sampleNominalSwarmTicks())

	// 1. Malformed JSON line.
	badJSON := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(badJSON, []byte("{not valid json\n"), 0o644)
	rep, err := runSwarmDiffPolicy(basePath, badJSON, 0, 0.05, 0.05)
	if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized || len(rep.ReportSHA256) != 64 {
		t.Fatalf("expected malformed JSON to fail closed, err=%v rep=%+v", err, rep)
	}

	// 2. Non-finite string "NaN" in numeric field.
	nanStr := filepath.Join(dir, "nan_str.jsonl")
	_ = os.WriteFile(nanStr, []byte(`{"px":"NaN","py":0,"vx":0,"vy":0,"cmd_vx":0,"cmd_vy":0}`+"\n"), 0o644)
	rep2, err2 := runSwarmDiffPolicy(basePath, nanStr, 0, 0.05, 0.05)
	if err2 == nil || rep2.Passed || rep2.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN string field to fail closed, err=%v rep=%+v", err2, rep2)
	}

	// 3. Missing required numeric field (cmd_vy).
	missingField := filepath.Join(dir, "missing.jsonl")
	_ = os.WriteFile(missingField, []byte(`{"px":0,"py":0,"vx":0,"vy":0,"cmd_vx":0}`+"\n"), 0o644)
	repMiss, errMiss := runSwarmDiffPolicy(basePath, missingField, 0, 0.05, 0.05)
	if errMiss == nil || repMiss.Passed || repMiss.PhysicalExecutionAuthorized {
		t.Fatalf("expected missing numeric field to fail closed, err=%v rep=%+v", errMiss, repMiss)
	}

	// 4. Empty trace file.
	emptyFile := filepath.Join(dir, "empty.jsonl")
	_ = os.WriteFile(emptyFile, []byte("   \n"), 0o644)
	repEmpty, errEmpty := runSwarmDiffPolicy(basePath, emptyFile, 0, 0.05, 0.05)
	if errEmpty == nil || repEmpty.Passed || repEmpty.PhysicalExecutionAuthorized {
		t.Fatalf("expected empty trace to fail closed, err=%v rep=%+v", errEmpty, repEmpty)
	}

	// 5. Mismatched trace lengths.
	shortPath := filepath.Join(dir, "short.jsonl")
	writeSwarmNDJSON(t, shortPath, sampleNominalSwarmTicks()[:1])
	repLen, errLen := runSwarmDiffPolicy(basePath, shortPath, 0, 0.05, 0.05)
	if errLen == nil || repLen.Passed || repLen.PhysicalExecutionAuthorized {
		t.Fatalf("expected mismatched trace length to fail closed, err=%v rep=%+v", errLen, repLen)
	}

	// 6. Direct non-finite float64 (math.NaN) in evalSwarmDiffTraces fails closed via rtFallbackNonFinite.
	cfg := defaultSwarmConfigGo()
	nominal := swarmTraceTickParsed{
		StepIndex: 0,
		Input: SwarmInputGo{
			Px: 0.0, Py: 0.0, Vx: 0.5, Vy: 0.0,
			CmdVx: 0.5, CmdVy: 0.0, PrevVx: 0.5, PrevVy: 0.0,
			NeighborPx:    [4]float64{3.5, 0, 0, 0},
			NeighborPy:    [4]float64{0.0, 0, 0, 0},
			NeighborAlive: [4]int32{1, 1, 1, 1},
			NumNeighbors:  1,
			ObsTimeMs:     1000.0, NowMs: 1010.0,
		},
	}
	nanCand := nominal
	nanCand.Input.CmdVx = math.NaN()
	repNaN, errNaN := evalSwarmDiffTraces(cfg, []swarmTraceTickParsed{nominal}, []swarmTraceTickParsed{nanCand}, 0, 0.05, 0.05)
	if errNaN != nil {
		t.Fatalf("unexpected error for NaN candidate tick: %v", errNaN)
	}
	if repNaN.Passed || repNaN.CandidateFailClosed != 1 || repNaN.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN candidate tick to fail closed, got %+v", repNaN)
	}

	// 7. Negative or NaN threshold fails closed.
	repThresh, errThresh := runSwarmDiffPolicy(basePath, basePath, -1, 0.05, 0.05)
	if errThresh == nil || repThresh.Passed || repThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected negative threshold to fail closed, err=%v rep=%+v", errThresh, repThresh)
	}
	repNaNThresh, errNaNThresh := runSwarmDiffPolicy(basePath, basePath, 0, math.NaN(), 0.05)
	if errNaNThresh == nil || repNaNThresh.Passed || repNaNThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN threshold to fail closed, err=%v rep=%+v", errNaNThresh, repNaNThresh)
	}
}

func TestSwarmDiffPolicyConcurrentRaceAndCLI(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalSwarmTicks()
	writeSwarmNDJSON(t, basePath, ticks)
	writeSwarmNDJSON(t, candPath, ticks)

	const workers = 8
	var wg sync.WaitGroup
	hashes := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rep, err := runSwarmDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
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

	sarifPass := filepath.Join(dir, "pass.sarif")
	junitPass := filepath.Join(dir, "pass.xml")
	if code := cmdSwarmDiffPolicy([]string{
		"--baseline", basePath,
		"--candidate", candPath,
		"--sarif-out", sarifPass,
		"--junit-out", junitPass,
	}); code != 0 {
		t.Fatalf("expected CLI exit code 0 on identical traces, got %d", code)
	}
	if _, err := os.Stat(sarifPass); err != nil {
		t.Fatalf("expected SARIF output to exist: %v", err)
	}
	if _, err := os.Stat(junitPass); err != nil {
		t.Fatalf("expected JUnit output to exist: %v", err)
	}

	regTicks := sampleNominalSwarmTicks()
	regTicks[1]["cmd_vx"] = 2.5
	regPath := filepath.Join(dir, "reg.jsonl")
	writeSwarmNDJSON(t, regPath, regTicks)
	if code := cmdSwarmDiffPolicy([]string{"--baseline", basePath, "--candidate", regPath}); code != 1 {
		t.Fatalf("expected CLI exit code 1 on regressed trace, got %d", code)
	}
	if code := cmdSwarmDiffPolicy([]string{}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing args, got %d", code)
	}
}

// TestSwarmDiffPolicyParityCLI is a hook invoked by Python parity tests when
// GPAI_SWARM_DIFF_BASELINE, GPAI_SWARM_DIFF_CANDIDATE, and GPAI_SWARM_DIFF_OUT are set.
func TestSwarmDiffPolicyParityCLI(t *testing.T) {
	basePath := os.Getenv("GPAI_SWARM_DIFF_BASELINE")
	candPath := os.Getenv("GPAI_SWARM_DIFF_CANDIDATE")
	outPath := os.Getenv("GPAI_SWARM_DIFF_OUT")
	if basePath == "" || candPath == "" || outPath == "" {
		return
	}
	maxDeltaInt := 0
	if s := os.Getenv("GPAI_SWARM_DIFF_MAX_DELTA_INT"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			maxDeltaInt = v
		}
	}
	maxSepDrop := 0.05
	if s := os.Getenv("GPAI_SWARM_DIFF_MAX_SEP_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxSepDrop = v
		}
	}
	maxBrakeDrop := 0.05
	if s := os.Getenv("GPAI_SWARM_DIFF_MAX_BRAKE_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxBrakeDrop = v
		}
	}
	rep, _ := runSwarmDiffPolicy(basePath, candPath, maxDeltaInt, maxSepDrop, maxBrakeDrop)
	payload, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatalf("marshal parity report: %v", err)
	}
	if err := os.WriteFile(outPath, payload, 0o644); err != nil {
		t.Fatalf("write parity report: %v", err)
	}
	if sarifOut := os.Getenv("GPAI_SWARM_DIFF_SARIF_OUT"); sarifOut != "" {
		if err := WriteSARIFv210Report(sarifOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256, basePath, candPath); err != nil {
			t.Fatalf("write SARIF parity report: %v", err)
		}
	}
	if junitOut := os.Getenv("GPAI_SWARM_DIFF_JUNIT_OUT"); junitOut != "" {
		if err := WriteJUnitXMLReport(junitOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256); err != nil {
			t.Fatalf("write JUnit parity report: %v", err)
		}
	}
}
