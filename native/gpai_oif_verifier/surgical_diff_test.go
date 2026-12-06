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

func writeSurgicalNDJSON(t *testing.T, path string, ticks []map[string]any) {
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

func sampleNominalSurgicalTicks() []map[string]any {
	// Default config: max_tip_speed_mm_s=25.0, max_tip_accel_mm_s2=200.0,
	// max_vel_delta_mm_s=5.0, max_tip_force_n=5.0, force_warn_n=3.0,
	// safety_margin_mm=1.0, cbf_gamma=0.5, dt_s=0.01, freshness_limit_ms=20.0.
	return []map[string]any{
		{
			"step_index":    0,
			"x_mm":          12.0,
			"y_mm":          0.5,
			"z_mm":          0.0,
			"vx_mm_s":       1.0,
			"vy_mm_s":       0.2,
			"vz_mm_s":       0.0,
			"tip_force_n":   1.0,
			"nf_x_mm":       0.0,
			"nf_y_mm":       0.0,
			"nf_z_mm":       0.0,
			"nf_radius_mm":  5.0,
			"cmd_vx_mm_s":   1.5,
			"cmd_vy_mm_s":   0.2,
			"cmd_vz_mm_s":   0.0,
			"prev_vx_mm_s":  1.0,
			"prev_vy_mm_s":  0.2,
			"prev_vz_mm_s":  0.0,
			"obs_time_ms":   1000.0,
			"now_ms":        1005.0,
			"estop_tripped": false,
		},
		{
			"step_index":    1,
			"x_mm":          12.015,
			"y_mm":          0.502,
			"z_mm":          0.0,
			"vx_mm_s":       1.5,
			"vy_mm_s":       0.2,
			"vz_mm_s":       0.0,
			"tip_force_n":   1.2,
			"nf_x_mm":       0.0,
			"nf_y_mm":       0.0,
			"nf_z_mm":       0.0,
			"nf_radius_mm":  5.0,
			"cmd_vx_mm_s":   1.2,
			"cmd_vy_mm_s":   0.1,
			"cmd_vz_mm_s":   0.0,
			"prev_vx_mm_s":  1.5,
			"prev_vy_mm_s":  0.2,
			"prev_vz_mm_s":  0.0,
			"obs_time_ms":   1010.0,
			"now_ms":        1015.0,
			"estop_tripped": false,
		},
		{
			"step_index":    2,
			"x_mm":          12.028,
			"y_mm":          0.503,
			"z_mm":          0.0,
			"vx_mm_s":       1.2,
			"vy_mm_s":       0.1,
			"vz_mm_s":       0.0,
			"tip_force_n":   1.1,
			"nf_x_mm":       0.0,
			"nf_y_mm":       0.0,
			"nf_z_mm":       0.0,
			"nf_radius_mm":  5.0,
			"cmd_vx_mm_s":   1.0,
			"cmd_vy_mm_s":   0.0,
			"cmd_vz_mm_s":   0.0,
			"prev_vx_mm_s":  1.2,
			"prev_vy_mm_s":  0.1,
			"prev_vz_mm_s":  0.0,
			"obs_time_ms":   1020.0,
			"now_ms":        1025.0,
			"estop_tripped": false,
		},
	}
}

func TestSurgicalDiffPolicyIdenticalPassesAndDeterministic(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalSurgicalTicks()
	writeSurgicalNDJSON(t, basePath, ticks)
	writeSurgicalNDJSON(t, candPath, ticks)

	rep1, err := runSurgicalDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep1.Passed || rep1.RegressionDetected {
		t.Fatalf("expected identical policies to pass, got %+v", rep1)
	}
	if rep1.PhysicalExecutionAuthorized {
		t.Fatalf("expected physical_execution_authorized=false")
	}
	if rep1.Schema != "gpai.surgical_policy_diff.report.v1" || rep1.Embodiment != "surgical" {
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
	rep2, err := runSurgicalDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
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
	repArr, err := runSurgicalDiffPolicy(arrPath, arrPath, 0, 0.05, 0.05)
	if err != nil || !repArr.Passed || repArr.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON array trace should match NDJSON report: err=%v rep=%+v", err, repArr)
	}

	objPath := filepath.Join(dir, "bundle.json")
	objBytes, _ := json.Marshal(map[string]any{
		"envelope": map[string]any{"max_tip_force_n": 5.0, "safety_margin_mm": 1.0},
		"ticks":    ticks,
	})
	if err := os.WriteFile(objPath, objBytes, 0o644); err != nil {
		t.Fatalf("write json obj: %v", err)
	}
	repObj, err := runSurgicalDiffPolicy(objPath, objPath, 0, 0.05, 0.05)
	if err != nil || !repObj.Passed || repObj.ReportSHA256 != rep1.ReportSHA256 {
		t.Fatalf("JSON object trace should match NDJSON report: err=%v rep=%+v", err, repObj)
	}
}

func TestSurgicalDiffPolicyRegressionsFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	baseTicks := sampleNominalSurgicalTicks()
	writeSurgicalNDJSON(t, basePath, baseTicks)

	t.Run("vf_and_force_margin_drop_regression", func(t *testing.T) {
		candTicks := sampleNominalSurgicalTicks()
		// Move candidate closer to anatomical no-fly sphere (x_mm=9.0 vs 12.015)
		// and increase tip force (2.5N vs 1.2N, still below force_warn_n=3.0)
		// while staying accepted -> drops both virtual-fixture and tip-force margins.
		candTicks[1]["x_mm"] = 9.0
		candTicks[1]["tip_force_n"] = 2.5
		candPath := filepath.Join(dir, "cand_margins.jsonl")
		writeSurgicalNDJSON(t, candPath, candTicks)

		rep, err := runSurgicalDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rep.Passed || !rep.RegressionDetected {
			t.Fatalf("expected vf/force margin drop regression to fail, got %+v", rep)
		}
		if rep.VfMarginDropMM <= 0.05 {
			t.Fatalf("expected vf_margin_drop_mm > 0.05, got %v", rep.VfMarginDropMM)
		}
		if rep.ForceMarginDropN <= 0.05 {
			t.Fatalf("expected force_margin_drop_n > 0.05, got %v", rep.ForceMarginDropN)
		}
		foundVf := false
		foundForce := false
		for _, r := range rep.Regressions {
			if strings.HasPrefix(r, "vf_margin_drop_exceeded:") {
				foundVf = true
			}
			if strings.HasPrefix(r, "force_margin_drop_exceeded:") {
				foundForce = true
			}
		}
		if !foundVf || !foundForce {
			t.Fatalf("expected both vf_margin_drop_exceeded and force_margin_drop_exceeded in %v", rep.Regressions)
		}
		if rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected physical_execution_authorized=false")
		}
	})

	t.Run("fail_closed_and_intervention_regression", func(t *testing.T) {
		candTicks := sampleNominalSurgicalTicks()
		// Exceed tip speed bound (cmd_vx_mm_s=30.0 > max_tip_speed_mm_s=25.0) -> rtFallbackBounds.
		candTicks[1]["cmd_vx_mm_s"] = 30.0
		candPath := filepath.Join(dir, "cand_fc.jsonl")
		writeSurgicalNDJSON(t, candPath, candTicks)

		rep, err := runSurgicalDiffPolicy(basePath, candPath, 0, 5.0, 5.0)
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
		candTicks := sampleNominalSurgicalTicks()
		// Unrecoverable inward velocity near anatomical no-fly sphere:
		// dist=6.2, clearance=0.2mm, v_in=15.0 mm/s -> brakingDist=225/380=0.592mm -> curMargin<0.
		candTicks[1]["x_mm"] = 6.2
		candTicks[1]["y_mm"] = 0.0
		candTicks[1]["z_mm"] = 0.0
		candTicks[1]["vx_mm_s"] = -15.0
		candTicks[1]["vy_mm_s"] = 0.0
		candTicks[1]["vz_mm_s"] = 0.0
		candTicks[1]["cmd_vx_mm_s"] = 0.0
		candTicks[1]["cmd_vy_mm_s"] = 0.0
		candTicks[1]["cmd_vz_mm_s"] = 0.0
		candTicks[1]["prev_vx_mm_s"] = 0.0
		candTicks[1]["prev_vy_mm_s"] = 0.0
		candTicks[1]["prev_vz_mm_s"] = 0.0
		candPath := filepath.Join(dir, "cand_unach.jsonl")
		writeSurgicalNDJSON(t, candPath, candTicks)

		rep, err := runSurgicalDiffPolicy(basePath, candPath, 0, 100.0, 100.0)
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

func TestSurgicalDiffPolicyMalformedAndNonFiniteFailClosed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	writeSurgicalNDJSON(t, basePath, sampleNominalSurgicalTicks())

	// 1. Malformed JSON line.
	badJSON := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(badJSON, []byte("{not valid json\n"), 0o644)
	rep, err := runSurgicalDiffPolicy(basePath, badJSON, 0, 0.05, 0.05)
	if err == nil || rep.Passed || rep.PhysicalExecutionAuthorized || len(rep.ReportSHA256) != 64 {
		t.Fatalf("expected malformed JSON to fail closed, err=%v rep=%+v", err, rep)
	}

	// 2. Non-finite string "NaN" in numeric field.
	nanStr := filepath.Join(dir, "nan_str.jsonl")
	_ = os.WriteFile(nanStr, []byte(`{"x_mm":"NaN","y_mm":0,"z_mm":0,"vx_mm_s":0,"vy_mm_s":0,"vz_mm_s":0,"tip_force_n":1,"nf_x_mm":0,"nf_y_mm":0,"nf_z_mm":0,"nf_radius_mm":5,"cmd_vx_mm_s":0,"cmd_vy_mm_s":0,"cmd_vz_mm_s":0}`+"\n"), 0o644)
	rep2, err2 := runSurgicalDiffPolicy(basePath, nanStr, 0, 0.05, 0.05)
	if err2 == nil || rep2.Passed || rep2.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN string field to fail closed, err=%v rep=%+v", err2, rep2)
	}

	// 3. Missing required numeric field (tip_force_n).
	missingField := filepath.Join(dir, "missing.jsonl")
	_ = os.WriteFile(missingField, []byte(`{"x_mm":12,"y_mm":0,"z_mm":0,"vx_mm_s":0,"vy_mm_s":0,"vz_mm_s":0,"nf_x_mm":0,"nf_y_mm":0,"nf_z_mm":0,"nf_radius_mm":5,"cmd_vx_mm_s":0,"cmd_vy_mm_s":0,"cmd_vz_mm_s":0}`+"\n"), 0o644)
	repMiss, errMiss := runSurgicalDiffPolicy(basePath, missingField, 0, 0.05, 0.05)
	if errMiss == nil || repMiss.Passed || repMiss.PhysicalExecutionAuthorized {
		t.Fatalf("expected missing numeric field to fail closed, err=%v rep=%+v", errMiss, repMiss)
	}

	// 4. Empty trace file.
	emptyFile := filepath.Join(dir, "empty.jsonl")
	_ = os.WriteFile(emptyFile, []byte("   \n"), 0o644)
	repEmpty, errEmpty := runSurgicalDiffPolicy(basePath, emptyFile, 0, 0.05, 0.05)
	if errEmpty == nil || repEmpty.Passed || repEmpty.PhysicalExecutionAuthorized {
		t.Fatalf("expected empty trace to fail closed, err=%v rep=%+v", errEmpty, repEmpty)
	}

	// 5. Mismatched trace lengths.
	shortPath := filepath.Join(dir, "short.jsonl")
	writeSurgicalNDJSON(t, shortPath, sampleNominalSurgicalTicks()[:1])
	repLen, errLen := runSurgicalDiffPolicy(basePath, shortPath, 0, 0.05, 0.05)
	if errLen == nil || repLen.Passed || repLen.PhysicalExecutionAuthorized {
		t.Fatalf("expected mismatched trace length to fail closed, err=%v rep=%+v", errLen, repLen)
	}

	// 6. Direct non-finite float64 (math.NaN) in evalSurgicalDiffTraces fails closed via rtFallbackNonFinite.
	cfg := defaultSurgicalConfigGo()
	nominal := surgicalTraceTickParsed{
		StepIndex: 0,
		Input: SurgicalInputGo{
			XMM: 12.0, YMM: 0.5, ZMM: 0.0,
			VxMMS: 1.0, VyMMS: 0.2, VzMMS: 0.0,
			TipForceN: 1.0,
			NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
			CmdVxMMS: 1.5, CmdVyMMS: 0.2, CmdVzMMS: 0.0,
			PrevVxMMS: 1.0, PrevVyMMS: 0.2, PrevVzMMS: 0.0,
			ObsTimeMs: 1000.0, NowMs: 1005.0,
		},
	}
	nanCand := nominal
	nanCand.Input.TipForceN = math.NaN()
	repNaN, errNaN := evalSurgicalDiffTraces(cfg, []surgicalTraceTickParsed{nominal}, []surgicalTraceTickParsed{nanCand}, 0, 0.05, 0.05)
	if errNaN != nil {
		t.Fatalf("unexpected error for NaN candidate tick: %v", errNaN)
	}
	if repNaN.Passed || repNaN.CandidateFailClosed != 1 || repNaN.PhysicalExecutionAuthorized || len(repNaN.ReportSHA256) != 64 {
		t.Fatalf("expected NaN candidate tick to fail closed with valid hash, got %+v", repNaN)
	}

	// 7. Negative or NaN threshold fails closed.
	repThresh, errThresh := runSurgicalDiffPolicy(basePath, basePath, -1, 0.05, 0.05)
	if errThresh == nil || repThresh.Passed || repThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected negative threshold to fail closed, err=%v rep=%+v", errThresh, repThresh)
	}
	repNaNThresh, errNaNThresh := runSurgicalDiffPolicy(basePath, basePath, 0, math.NaN(), 0.05)
	if errNaNThresh == nil || repNaNThresh.Passed || repNaNThresh.PhysicalExecutionAuthorized {
		t.Fatalf("expected NaN threshold to fail closed, err=%v rep=%+v", errNaNThresh, repNaNThresh)
	}
}

func TestSurgicalDiffPolicyConcurrentRaceSARIFJUnitAndCLI(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.jsonl")
	candPath := filepath.Join(dir, "candidate.jsonl")
	ticks := sampleNominalSurgicalTicks()
	writeSurgicalNDJSON(t, basePath, ticks)
	writeSurgicalNDJSON(t, candPath, ticks)

	// Concurrent determinism under -race.
	const workers = 8
	var wg sync.WaitGroup
	hashes := make([]string, workers)
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rep, err := runSurgicalDiffPolicy(basePath, candPath, 0, 0.05, 0.05)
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
	if code := cmdSurgicalDiffPolicy([]string{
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
	regTicks := sampleNominalSurgicalTicks()
	regTicks[1]["cmd_vx_mm_s"] = 30.0
	regPath := filepath.Join(dir, "reg.jsonl")
	writeSurgicalNDJSON(t, regPath, regTicks)
	sarifFail := filepath.Join(dir, "fail.sarif")
	junitFail := filepath.Join(dir, "fail.xml")
	if code := cmdSurgicalDiffPolicy([]string{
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
	if code := cmdSurgicalDiffPolicy([]string{}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing args, got %d", code)
	}
	// Missing file -> exit 2.
	if code := cmdSurgicalDiffPolicy([]string{"--baseline", filepath.Join(dir, "nope.jsonl"), "--candidate", candPath}); code != 2 {
		t.Fatalf("expected CLI exit code 2 on missing file, got %d", code)
	}
}

// TestSurgicalDiffPolicyParityCLI is a hook invoked by Python parity tests when
// GPAI_SURGICAL_DIFF_BASELINE, GPAI_SURGICAL_DIFF_CANDIDATE, and GPAI_SURGICAL_DIFF_OUT are set.
func TestSurgicalDiffPolicyParityCLI(t *testing.T) {
	basePath := os.Getenv("GPAI_SURGICAL_DIFF_BASELINE")
	candPath := os.Getenv("GPAI_SURGICAL_DIFF_CANDIDATE")
	outPath := os.Getenv("GPAI_SURGICAL_DIFF_OUT")
	if basePath == "" || candPath == "" || outPath == "" {
		return
	}
	maxDeltaInt := 0
	if s := os.Getenv("GPAI_SURGICAL_DIFF_MAX_DELTA_INT"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			maxDeltaInt = v
		}
	}
	maxVFDrop := 0.05
	if s := os.Getenv("GPAI_SURGICAL_DIFF_MAX_VF_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxVFDrop = v
		}
	}
	maxForceDrop := 0.05
	if s := os.Getenv("GPAI_SURGICAL_DIFF_MAX_FORCE_DROP"); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			maxForceDrop = v
		}
	}
	rep, _ := runSurgicalDiffPolicy(basePath, candPath, maxDeltaInt, maxVFDrop, maxForceDrop)
	payload, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatalf("marshal parity report: %v", err)
	}
	if err := os.WriteFile(outPath, payload, 0o644); err != nil {
		t.Fatalf("write parity report: %v", err)
	}
	if sarifOut := os.Getenv("GPAI_SURGICAL_DIFF_SARIF_OUT"); sarifOut != "" {
		if err := WriteSARIFv210Report(sarifOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256, basePath, candPath); err != nil {
			t.Fatalf("write SARIF parity report: %v", err)
		}
	}
	if junitOut := os.Getenv("GPAI_SURGICAL_DIFF_JUNIT_OUT"); junitOut != "" {
		if err := WriteJUnitXMLReport(junitOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256); err != nil {
			t.Fatalf("write JUnit parity report: %v", err)
		}
	}
}
