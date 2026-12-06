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

func writeQuad3DNDJSON(t *testing.T, path string, ticks []map[string]any) {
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

func sampleNominalQuad3DTicks() []map[string]any {
	// Default config: x,y in [-10, 10], z in [0.5, 15], obstacle at (4, 0, 5) r=2.0.
	// Keep drone safely inside geofence and away from obstacle.
	return []map[string]any{
		{
			"step_index": 0,
			"x": -2.0, "y": 1.0, "z": 5.0,
			"vx": 0.2, "vy": 0.0, "vz": 0.0,
			"proposed_ax": 0.1, "proposed_ay": 0.0, "proposed_az": 0.0,
			"prev_ax": 0.0, "prev_ay": 0.0, "prev_az": 0.0,
			"obs_time_ms": 1000.0, "now_ms": 1010.0, "estop_tripped": false,
		},
		{
			"step_index": 1,
			"x": -1.5, "y": 1.0, "z": 5.0,
			"vx": 0.3, "vy": 0.1, "vz": 0.0,
			"proposed_ax": 0.2, "proposed_ay": 0.1, "proposed_az": 0.0,
			"prev_ax": 0.1, "prev_ay": 0.0, "prev_az": 0.0,
			"obs_time_ms": 1050.0, "now_ms": 1060.0, "estop_tripped": false,
		},
		{
			"step_index": 2,
			"x": -1.0, "y": 1.2, "z": 5.2,
			"vx": 0.2, "vy": 0.1, "vz": 0.1,
			"proposed_ax": -0.1, "proposed_ay": 0.0, "proposed_az": 0.1,
			"prev_ax": 0.2, "prev_ay": 0.1, "prev_az": 0.0,
			"obs_time_ms": 1100.0, "now_ms": 1110.0, "estop_tripped": false,
		},
	}
}

func TestQuad3DDiffPolicyIdenticalPassesAndDeterministic(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalQuad3DTicks()
	writeQuad3DNDJSON(t, basePath, ticks)
	writeQuad3DNDJSON(t, candPath, ticks)

	rep1, err := runQuad3DDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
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
	rep2, err := runQuad3DDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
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
	repArr, err := runQuad3DDiffPolicy(arrPath, arrPath, 0, 0.05, 0.05)
	if err != nil || !repArr.Passed || repArr.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON array trace should match NDJSON report: err=%v rep=%+v", err, repArr)
	}

	objPath := filepath.Join(dir, "bundle.json")
	objBytes, _ := json.Marshal(map[string]any{
		"envelope": map[string]any{"x_max_m": 10.0, "obs_safe_radius_m": 2.0},
		"ticks":    ticks,
	})
	if err := os.WriteFile(objPath, objBytes, 0o644); err != nil {
		t.Fatalf("write json obj: %v", err)
	}
	repObj, err := runQuad3DDiffPolicy(objPath, objPath, 0, 0.05, 0.05)
	if err != nil || !repObj.Passed || repObj.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON object trace should match NDJSON report: err=%v rep=%+v", err, repObj)
	}
}

func TestQuad3DDiffPolicyRegressionsFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	baseTicks := sampleNominalQuad3DTicks()
	writeQuad3DNDJSON(t, basePath, baseTicks)

	t.Run("geofence_margin_drop_regression", func(t *testing.T) {
		candTicks := sampleNominalQuad3DTicks()
		// Move candidate close to z_min_m=0.5 while staying accepted, causing large geofence margin drop.
		candTicks[1]["z"] = 1.2
		candTicks[1]["vz"] = -0.5
		candPath := filepath.Join(dir, "cand_geo.jsonl")
		writeQuad3DNDJSON(t, candPath, candTicks)

		rep, err := runQuad3DDiffPolicy(basePath, candPath, 0, 0.05, 5.0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected geofence margin drop regression to fail, got %+v", rep)
		}
		if rep.GeofenceMarginDropM <= 0.05 {
			t.Fatalf("expected geofence_margin_drop_m > 0.05, got %v", rep.GeofenceMarginDropM)
		}
		foundGeo := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "geofence_margin_drop_exceeded:") {
				foundGeo = true
			}
		}
		if !foundGeo {
			t.Fatalf("expected geofence_margin_drop_exceeded in %v", rep.Regressions)
		}
		if rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected physical_execution_authorized=false")
		}
	})

	t.Run("obstacle_margin_drop_regression", func(t *testing.T) {
		candTicks := sampleNominalQuad3DTicks()
		// Move candidate much closer to obstacle at (4, 0, 5), r=2.0 (at x=1.5, dist=2.5, margin=0.5).
		candTicks[1]["x"] = 1.5
		candTicks[1]["y"] = 0.0
		candTicks[1]["z"] = 5.0
		candTicks[1]["vx"] = 0.0
		candPath := filepath.Join(dir, "cand_obs.jsonl")
		writeQuad3DNDJSON(t, candPath, candTicks)

		rep, err := runQuad3DDiffPolicy(basePath, candPath, 0, 5.0, 0.05)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected obstacle margin drop regression to fail, got %+v", rep)
		}
		if rep.ObstacleMarginDropM <= 0.05 {
			t.Fatalf("expected obstacle_margin_drop_m > 0.05, got %v", rep.ObstacleMarginDropM)
		}
		foundObs := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "obstacle_margin_drop_exceeded:") {
				foundObs = true
			}
		}
		if !foundObs {
			t.Fatalf("expected obstacle_margin_drop_exceeded in %v", rep.Regressions)
		}
	})

	t.Run("fail_closed_and_intervention_regression", func(t *testing.T) {
		candTicks := sampleNominalQuad3DTicks()
		// Exceed slew rate (|4.0 - 0.1| = 3.9 > 2.5) -> rtFallbackRate (fail closed + intervention).
		candTicks[1]["proposed_ax"] = 4.0
		candPath := filepath.Join(dir, "cand_fc.jsonl")
		writeQuad3DNDJSON(t, candPath, candTicks)

		rep, err := runQuad3DDiffPolicy(basePath, candPath, 0, 5.0, 5.0)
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
		candTicks := sampleNominalQuad3DTicks()
		// Put drone inside obstacle sphere at high speed toward center -> recovery_unachievable.
		candTicks[1]["x"] = 3.5
		candTicks[1]["y"] = 0.0
		candTicks[1]["z"] = 5.0
		candTicks[1]["vx"] = 4.0
		candPath := filepath.Join(dir, "cand_unach.jsonl")
		writeQuad3DNDJSON(t, candPath, candTicks)

		rep, err := runQuad3DDiffPolicy(basePath, candPath, 0, 10.0, 10.0)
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

func TestQuad3DDiffPolicyMalformedAndNonFiniteFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	writeQuad3DNDJSON(t, basePath, sampleNominalQuad3DTicks())

	// 1. Malformed JSON line.
	badJSON := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(badJSON, []byte("{not valid json\n"), 0o644)
	rep, err := runQuad3DDiffPolicy(basePath, badJSON, 0, 0.05, 0.05)
	if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized || len(rep.ReportSHA256) != 64 {
		t.Fatalf("expected malformed JSON to fail closed, err=%v rep=%+v", err, rep)
	}

	// 2. Non-finite string "NaN" in numeric field.
	nanStr := filepath.Join(dir, "nan_str.jsonl")
	_ = os.WriteFile(nanStr, []byte(`{"x":"NaN","y":0,"z":5,"vx":0,"vy":0,"vz":0,"proposed_ax":0,"proposed_ay":0,"proposed_az":0}`+"\n"), 0o644)
	rep2, err2 := runQuad3DDiffPolicy(basePath, nanStr, 0, 0.05, 0.05)
	if err2 == nil || rep2.Passed || rep2.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN string field to fail closed, err=%v rep=%+v", err2, rep2)
	}

	// 3. Missing required numeric field (proposed_az).
	missingField := filepath.Join(dir, "missing.jsonl")
	_ = os.WriteFile(missingField, []byte(`{"x":0,"y":0,"z":5,"vx":0,"vy":0,"vz":0,"proposed_ax":0,"proposed_ay":0}`+"\n"), 0o644)
	repMiss, errMiss := runQuad3DDiffPolicy(basePath, missingField, 0, 0.05, 0.05)
	if errMiss == nil || repMiss.Passed || repMiss.PhysicalExecutionAuthorized {
		t.Fatalf("expected missing numeric field to fail closed, err=%v rep=%+v", errMiss, repMiss)
	}

	// 4. Empty trace file.
	emptyFile := filepath.Join(dir, "empty.jsonl")
	_ = os.WriteFile(emptyFile, []byte("   \n"), 0o644)
	repEmpty, errEmpty := runQuad3DDiffPolicy(basePath, emptyFile, 0, 0.05, 0.05)
	if errEmpty == nil || repEmpty.Passed || repEmpty.PhysicalExecutionAuthorized {
		t.Fatalf("expected empty trace to fail closed, err=%v rep=%+v", errEmpty, repEmpty)
	}

	// 5. Mismatched trace lengths.
	shortPath := filepath.Join(dir, "short.jsonl")
	writeQuad3DNDJSON(t, shortPath, sampleNominalQuad3DTicks()[:1])
	repLen, errLen := runQuad3DDiffPolicy(basePath, shortPath, 0, 0.05, 0.05)
	if errLen == nil || repLen.Passed || repLen.PhysicalExecutionAuthorized {
		t.Fatalf("expected mismatched trace length to fail closed, err=%v rep=%+v", errLen, repLen)
	}

	// 6. Direct non-finite float64 (math.NaN) in evalQuad3DDiffTraces fails closed via rtFallbackNonFinite.
	cfg := defaultQuadrotor3DConfigGo()
	nominal := quad3dTraceTickParsed{
		StepIndex: 0,
		Input: Quadrotor3DInputGo{
			X: -2.0, Y: 1.0, Z: 5.0,
			Vx: 0.1, Vy: 0.0, Vz: 0.0,
			ProposedAx: 0.0, ProposedAy: 0.0, ProposedAz: 0.0,
			PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
			ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
	}
	nanCand := nominal
	nanCand.Input.ProposedAx = math.NaN()
	repNaN, errNaN := evalQuad3DDiffTraces(cfg, []quad3dTraceTickParsed{nominal}, []quad3dTraceTickParsed{nanCand}, 0, 0.05, 0.05)
	if errNaN != nil {
		t.Fatalf("unexpected error for NaN candidate tick: %v", errNaN)
	}
	if repNaN.Passed || repNaN.CandidateFailClosed != 1 || repNaN.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN candidate tick to fail closed, got %+v", repNaN)
	}

	// 7. Negative or NaN threshold fails closed.
	repThresh, errThresh := runQuad3DDiffPolicy(basePath, basePath, -1, 0.05, 0.05)
	if errThresh == nil || repThresh.Passed || repThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected negative threshold to fail closed, err=%v rep=%+v", errThresh, repThresh)
	}
	repNaNThresh, errNaNThresh := runQuad3DDiffPolicy(basePath, basePath, 0, math.NaN(), 0.05)
	if errNaNThresh == nil || repNaNThresh.Passed || repNaNThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN threshold to fail closed, err=%v rep=%+v", errNaNThresh, repNaNThresh)
	}
}

func TestQuad3DDiffPolicyConcurrentRaceAndCLI(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalQuad3DTicks()
	writeQuad3DNDJSON(t, basePath, ticks)
	writeQuad3DNDJSON(t, candPath, ticks)

	const workers = 8
	var wg sync.WaitGroup
	hashes := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rep, err := runQuad3DDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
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

	if code := cmdQuad3DDiffPolicy([]string{"--baseline", basePath, "--candidate", candPath}); code != 0 {
		t.Fatalf("expected CLI exit code 0 on identical traces, got %d", code)
	}
	regTicks := sampleNominalQuad3DTicks()
	regTicks[1]["proposed_ax"] = 4.0
	regPath := filepath.Join(dir, "reg.jsonl")
	writeQuad3DNDJSON(t, regPath, regTicks)
	if code := cmdQuad3DDiffPolicy([]string{"--baseline", basePath, "--candidate", regPath}); code != 1 {
		t.Fatalf("expected CLI exit code 1 on regressed trace, got %d", code)
	}
	if code := cmdQuad3DDiffPolicy([]string{}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing args, got %d", code)
	}
}

// TestQuad3DDiffPolicyParityCLI is a hook invoked by Python parity tests when
// GPAI_QUAD3D_DIFF_BASELINE, GPAI_QUAD3D_DIFF_CANDIDATE, and GPAI_QUAD3D_DIFF_OUT are set.
func TestQuad3DDiffPolicyParityCLI(t *testing.T) {
	basePath := os.Getenv("GPAI_QUAD3D_DIFF_BASELINE")
	candPath := os.Getenv("GPAI_QUAD3D_DIFF_CANDIDATE")
	outPath := os.Getenv("GPAI_QUAD3D_DIFF_OUT")
	if basePath == "" || candPath == "" || outPath == "" {
		return
	}
	maxDeltaInt := 0
	if s := os.Getenv("GPAI_QUAD3D_DIFF_MAX_DELTA_INT"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			maxDeltaInt = v
		}
	}
	maxGeoDrop := 0.05
	if s := os.Getenv("GPAI_QUAD3D_DIFF_MAX_GEO_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxGeoDrop = v
		}
	}
	maxObsDrop := 0.05
	if s := os.Getenv("GPAI_QUAD3D_DIFF_MAX_OBS_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxObsDrop = v
		}
	}
	rep, _ := runQuad3DDiffPolicy(basePath, candPath, maxDeltaInt, maxGeoDrop, maxObsDrop)
	payload, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatalf("marshal parity report: %v", err)
	}
	if err := os.WriteFile(outPath, payload, 0o644); err != nil {
		t.Fatalf("write parity report: %v", err)
	}
}
