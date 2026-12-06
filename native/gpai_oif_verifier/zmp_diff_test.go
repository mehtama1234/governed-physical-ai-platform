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

func writeZMPNDJSON(t *testing.T, path string, ticks []map[string]any) {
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

func sampleNominalZMPTicks() []map[string]any {
	return []map[string]any{
		{
			"step_index": 0, "com_x": 0.01, "com_y": 0.0, "com_vx": 0.05, "com_vy": 0.0,
			"proposed_fx": 5.0, "proposed_fy": 0.0, "proposed_fz": 640.0,
			"prev_fx": 0.0, "prev_fy": 0.0, "prev_fz": 637.65,
			"obs_time_ms": 1000.0, "now_ms": 1010.0, "estop_tripped": false,
		},
		{
			"step_index": 1, "com_x": 0.02, "com_y": -0.01, "com_vx": 0.10, "com_vy": -0.05,
			"proposed_fx": 10.0, "proposed_fy": -5.0, "proposed_fz": 640.0,
			"prev_fx": 5.0, "prev_fy": 0.0, "prev_fz": 640.0,
			"obs_time_ms": 1020.0, "now_ms": 1030.0, "estop_tripped": false,
		},
		{
			"step_index": 2, "com_x": 0.015, "com_y": 0.005, "com_vx": 0.02, "com_vy": 0.02,
			"proposed_fx": -8.0, "proposed_fy": 4.0, "proposed_fz": 638.0,
			"prev_fx": 10.0, "prev_fy": -5.0, "prev_fz": 640.0,
			"obs_time_ms": 1040.0, "now_ms": 1050.0, "estop_tripped": false,
		},
	}
}

func TestZMPDiffPolicyIdenticalPassesAndDeterministic(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalZMPTicks()
	writeZMPNDJSON(t, basePath, ticks)
	writeZMPNDJSON(t, candPath, ticks)

	rep1, err := runZMPDiffPolicy(basePath, candPath, 0, 0.005, 5.0)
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

	// Deterministic report_sha256 across repeated runs and JSON array format.
	rep2, err := runZMPDiffPolicy(basePath, candPath, 0, 0.005, 5.0)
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
	repArr, err := runZMPDiffPolicy(arrPath, arrPath, 0, 0.005, 5.0)
	if err != nil || !repArr.Passed || repArr.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON array trace should match NDJSON report: err=%v rep=%+v", err, repArr)
	}
}

func TestZMPDiffPolicyRegressionsFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	baseTicks := sampleNominalZMPTicks()
	writeZMPNDJSON(t, basePath, baseTicks)

	t.Run("zmp_margin_drop_regression", func(t *testing.T) {
		candTicks := sampleNominalZMPTicks()
		// Push lateral force harder so ZMP approaches foot_half_wid_m without necessarily failing closed.
		candTicks[1]["proposed_fy"] = -50.0
		candPath := filepath.Join(dir, "cand_zmp.jsonl")
		writeZMPNDJSON(t, candPath, candTicks)

		rep, err := runZMPDiffPolicy(basePath, candPath, 0, 0.005, 50.0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected ZMP margin drop regression to fail, got %+v", rep)
		}
		if rep.ZmpMarginDropM <= 0.005 {
			t.Fatalf("expected zmp_margin_drop_m > 0.005, got %v", rep.ZmpMarginDropM)
		}
		foundZmp := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "zmp_margin_drop_exceeded:") {
				foundZmp = true
			}
		}
		if !foundZmp {
			t.Fatalf("expected zmp_margin_drop_exceeded in %v", rep.Regressions)
		}
		if rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected physical_execution_authorized=false")
		}
	})

	t.Run("friction_margin_drop_regression", func(t *testing.T) {
		candTicks := sampleNominalZMPTicks()
		// Reduce normal force fz within bounds/slew to shrink friction margin significantly.
		candTicks[1]["proposed_fz"] = 530.0
		candPath := filepath.Join(dir, "cand_fric.jsonl")
		writeZMPNDJSON(t, candPath, candTicks)

		rep, err := runZMPDiffPolicy(basePath, candPath, 0, 0.05, 5.0)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected friction margin drop regression to fail, got %+v", rep)
		}
		foundFric := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "friction_margin_drop_exceeded:") {
				foundFric = true
			}
		}
		if !foundFric {
			t.Fatalf("expected friction_margin_drop_exceeded in %v", rep.Regressions)
		}
	})

	t.Run("fail_closed_and_intervention_regression", func(t *testing.T) {
		candTicks := sampleNominalZMPTicks()
		// Exceed slew rate (|250 - 5| = 245 > 120) -> rtFallbackRate (fail closed + intervention).
		candTicks[1]["proposed_fx"] = 250.0
		candPath := filepath.Join(dir, "cand_fc.jsonl")
		writeZMPNDJSON(t, candPath, candTicks)

		rep, err := runZMPDiffPolicy(basePath, candPath, 0, 0.5, 500.0)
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
}

func TestZMPDiffPolicyMalformedAndNonFiniteFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	writeZMPNDJSON(t, basePath, sampleNominalZMPTicks())

	// 1. Malformed JSON line.
	badJSON := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(badJSON, []byte("{not valid json\n"), 0o644)
	rep, err := runZMPDiffPolicy(basePath, badJSON, 0, 0.005, 5.0)
	if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized || len(rep.ReportSHA256) != 64 {
		t.Fatalf("expected malformed JSON to fail closed, err=%v rep=%+v", err, rep)
	}

	// 2. Non-finite string "NaN" in numeric field.
	nanStr := filepath.Join(dir, "nan_str.jsonl")
	_ = os.WriteFile(nanStr, []byte(`{"com_x":"NaN","com_y":0,"com_vx":0,"com_vy":0,"proposed_fx":0,"proposed_fy":0,"proposed_fz":640}`+"\n"), 0o644)
	rep2, err2 := runZMPDiffPolicy(basePath, nanStr, 0, 0.005, 5.0)
	if err2 == nil || rep2.Passed || rep2.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN string field to fail closed, err=%v rep=%+v", err2, rep2)
	}

	// 3. Direct non-finite float64 (math.NaN) in evalZMPDiffTraces fails closed via rtFallbackNonFinite.
	cfg := defaultHumanoidZMPConfigGo()
	nominal := zmpTraceTickParsed{
		StepIndex: 0,
		Input: HumanoidZMPInputGo{
			ComX: 0.01, ComY: 0.0, ComVx: 0.0, ComVy: 0.0,
			ProposedFx: 0.0, ProposedFy: 0.0, ProposedFz: 637.65,
			PrevFx: 0.0, PrevFy: 0.0, PrevFz: 637.65,
			ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
	}
	nanCand := nominal
	nanCand.Input.ProposedFx = math.NaN()
	repNaN, errNaN := evalZMPDiffTraces(cfg, []zmpTraceTickParsed{nominal}, []zmpTraceTickParsed{nanCand}, 0, 0.005, 5.0)
	if errNaN != nil {
		t.Fatalf("unexpected error for NaN candidate tick: %v", errNaN)
	}
	if repNaN.Passed || repNaN.CandidateFailClosed != 1 || repNaN.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN candidate tick to fail closed, got %+v", repNaN)
	}

	// 4. Negative or NaN threshold fails closed.
	repThresh, errThresh := runZMPDiffPolicy(basePath, basePath, -1, 0.005, 5.0)
	if errThresh == nil || repThresh.Passed || repThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected negative threshold to fail closed, err=%v rep=%+v", errThresh, repThresh)
	}
	repNaNThresh, errNaNThresh := runZMPDiffPolicy(basePath, basePath, 0, math.NaN(), 5.0)
	if errNaNThresh == nil || repNaNThresh.Passed || repNaNThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN threshold to fail closed, err=%v rep=%+v", errNaNThresh, repNaNThresh)
	}
}

func TestZMPDiffPolicyConcurrentRaceAndCLI(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalZMPTicks()
	writeZMPNDJSON(t, basePath, ticks)
	writeZMPNDJSON(t, candPath, ticks)

	const workers = 8
	var wg sync.WaitGroup
	hashes := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rep, err := runZMPDiffPolicy(basePath, candPath, 0, 0.005, 5.0)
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

	if code := cmdZMPDiffPolicy([]string{"--baseline", basePath, "--candidate", candPath}); code != 0 {
		t.Fatalf("expected CLI exit code 0 on identical traces, got %d", code)
	}
	if code := cmdZMPDiffPolicy([]string{}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing args, got %d", code)
	}
}

// TestZMPDiffPolicyParityCLI is a hook invoked by Python parity tests when
// GPAI_ZMP_DIFF_BASELINE, GPAI_ZMP_DIFF_CANDIDATE, and GPAI_ZMP_DIFF_OUT are set.
func TestZMPDiffPolicyParityCLI(t *testing.T) {
	basePath := os.Getenv("GPAI_ZMP_DIFF_BASELINE")
	candPath := os.Getenv("GPAI_ZMP_DIFF_CANDIDATE")
	outPath := os.Getenv("GPAI_ZMP_DIFF_OUT")
	if basePath == "" || candPath == "" || outPath == "" {
		return
	}
	maxDeltaInt := 0
	if s := os.Getenv("GPAI_ZMP_DIFF_MAX_DELTA_INT"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			maxDeltaInt = v
		}
	}
	maxZmpDrop := 0.005
	if s := os.Getenv("GPAI_ZMP_DIFF_MAX_ZMP_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxZmpDrop = v
		}
	}
	maxFricDrop := 5.0
	if s := os.Getenv("GPAI_ZMP_DIFF_MAX_FRIC_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxFricDrop = v
		}
	}
	rep, _ := runZMPDiffPolicy(basePath, candPath, maxDeltaInt, maxZmpDrop, maxFricDrop)
	payload, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatalf("marshal parity report: %v", err)
	}
	if err := os.WriteFile(outPath, payload, 0o644); err != nil {
		t.Fatalf("write parity report: %v", err)
	}
}
