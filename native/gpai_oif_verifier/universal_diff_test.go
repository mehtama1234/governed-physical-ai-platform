package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func sampleNominalArm6DOFTicks() []map[string]any {
	return []map[string]any{
		{
			"step_index":      0,
			"q_pos":           []float64{0.0, 0.1, -0.1, 0.0, 0.0, 0.0},
			"q_dot":           []float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
			"proposed_torque": []float64{1.0, 0.5, -0.5, 0.0, 0.0, 0.0},
			"prev_torque":     []float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
			"human_xyz":       []float64{2.5, 0.0, 1.0},
			"human_vel_xyz":   []float64{0.0, 0.0, 0.0},
			"obs_time_ms":     1000.0,
			"now_ms":          1010.0,
			"estop_tripped":   false,
		},
		{
			"step_index":      1,
			"q_pos":           []float64{0.05, 0.12, -0.08, 0.0, 0.0, 0.0},
			"q_dot":           []float64{0.05, 0.02, 0.02, 0.0, 0.0, 0.0},
			"proposed_torque": []float64{1.5, 0.8, -0.3, 0.1, 0.0, 0.0},
			"prev_torque":     []float64{1.0, 0.5, -0.5, 0.0, 0.0, 0.0},
			"human_xyz":       []float64{2.5, 0.0, 1.0},
			"human_vel_xyz":   []float64{0.0, 0.0, 0.0},
			"obs_time_ms":     1050.0,
			"now_ms":          1060.0,
			"estop_tripped":   false,
		},
	}
}

func TestUniversalDiffPolicyAutoDetectAllEmbodiments(t *testing.T) {
	dir := t.TempDir()

	// 1. 6-DOF manipulator (q_pos / q_dot)
	armPath := filepath.Join(dir, "arm6dof.jsonl")
	writeQuad3DNDJSON(t, armPath, sampleNominalArm6DOFTicks())
	optsArm := defaultUniversalDiffOptions()
	optsArm.Embodiment = "auto"
	optsArm.BaselinePath = armPath
	optsArm.CandidatePath = armPath
	repArm, err := runUniversalDiffPolicy(optsArm)
	if err != nil {
		t.Fatalf("6dof auto-detect error: %v", err)
	}
	if repArm.Schema != "gpai.universal_diff.report.v1" || repArm.Embodiment != "6dof" || !repArm.AutoDetected || !repArm.Passed || repArm.PhysicalExecutionAuthorized || len(repArm.ReportSHA256) != 64 {
		t.Fatalf("unexpected 6dof report: %+v", repArm)
	}

	// 2. Humanoid ZMP (com_x / proposed_fz)
	zmpPath := filepath.Join(dir, "zmp.jsonl")
	writeZMPNDJSON(t, zmpPath, sampleNominalZMPTicks())
	optsZmp := defaultUniversalDiffOptions()
	optsZmp.Embodiment = "auto"
	optsZmp.BaselinePath = zmpPath
	optsZmp.CandidatePath = zmpPath
	repZmp, err := runUniversalDiffPolicy(optsZmp)
	if err != nil {
		t.Fatalf("zmp auto-detect error: %v", err)
	}
	if repZmp.Schema != "gpai.universal_diff.report.v1" || repZmp.Embodiment != "zmp" || !repZmp.AutoDetected || !repZmp.Passed || repZmp.PhysicalExecutionAuthorized || len(repZmp.ReportSHA256) != 64 {
		t.Fatalf("unexpected zmp report: %+v", repZmp)
	}

	// 3. Quadrotor 3D (x/y/z / proposed_ax / proposed_az)
	quadPath := filepath.Join(dir, "quad3d.jsonl")
	writeQuad3DNDJSON(t, quadPath, sampleNominalQuad3DTicks())
	optsQuad := defaultUniversalDiffOptions()
	optsQuad.Embodiment = "auto"
	optsQuad.BaselinePath = quadPath
	optsQuad.CandidatePath = quadPath
	repQuad, err := runUniversalDiffPolicy(optsQuad)
	if err != nil {
		t.Fatalf("quad3d auto-detect error: %v", err)
	}
	if repQuad.Schema != "gpai.universal_diff.report.v1" || repQuad.Embodiment != "quad3d" || !repQuad.AutoDetected || !repQuad.Passed || repQuad.PhysicalExecutionAuthorized || len(repQuad.ReportSHA256) != 64 {
		t.Fatalf("unexpected quad3d report: %+v", repQuad)
	}

	// Verify obs_x alone also classifies as quad3d.
	embObs, err := detectEmbodimentFromTick(map[string]any{"obs_x": 4.0})
	if err != nil || embObs != "quad3d" {
		t.Fatalf("expected obs_x to detect quad3d, got emb=%q err=%v", embObs, err)
	}
}

func TestUniversalDiffPolicyMarkdownAndRegressions(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "quad_base.jsonl")
	candPath := filepath.Join(dir, "quad_cand.jsonl")
	mdPassPath := filepath.Join(dir, "pr_pass.md")
	mdFailPath := filepath.Join(dir, "pr_fail.md")

	baseTicks := sampleNominalQuad3DTicks()
	writeQuad3DNDJSON(t, basePath, baseTicks)

	// Passing CLI run with --markdown-out
	code := cmdUniversalDiffPolicy([]string{
		"--embodiment", "auto",
		"--baseline", basePath,
		"--candidate", basePath,
		"--markdown-out", mdPassPath,
	})
	if code != 0 {
		t.Fatalf("expected exit 0 on passing quad3d diff, got %d", code)
	}
	mdPassBytes, err := os.ReadFile(mdPassPath)
	if err != nil {
		t.Fatalf("read pass markdown: %v", err)
	}
	mdPass := string(mdPassBytes)
	for _, want := range []string{
		"## GPAI Universal Policy-Diff Review",
		"**PASS**",
		"`quad3d (auto-detected)`",
		"`geofence_margin_drop_m`",
		"`obstacle_margin_drop_m`",
		"| **Physical Execution Authorized** | `false` |",
		"| **Report SHA-256** |",
		"- None detected.",
	} {
		if !strings.Contains(mdPass, want) {
			t.Fatalf("pass markdown missing %q:\n%s", want, mdPass)
		}
	}

	// Regressed CLI run with --markdown-out
	candTicks := sampleNominalQuad3DTicks()
	candTicks[1]["proposed_ax"] = 4.0 // slew-rate fail-closed regression
	writeQuad3DNDJSON(t, candPath, candTicks)

	codeFail := cmdUniversalDiffPolicy([]string{
		"--embodiment", "quad3d",
		"--baseline", basePath,
		"--candidate", candPath,
		"--markdown-out", mdFailPath,
	})
	if codeFail != 1 {
		t.Fatalf("expected exit 1 on regressed quad3d diff, got %d", codeFail)
	}
	mdFailBytes, err := os.ReadFile(mdFailPath)
	if err != nil {
		t.Fatalf("read fail markdown: %v", err)
	}
	mdFail := string(mdFailBytes)
	for _, want := range []string{
		"**FAIL (REGRESSION DETECTED)**",
		"`quad3d`",
		"fail_closed_regression:",
		"| **Physical Execution Authorized** | `false` |",
	} {
		if !strings.Contains(mdFail, want) {
			t.Fatalf("fail markdown missing %q:\n%s", want, mdFail)
		}
	}

	// 6-DOF regression (slew-rate / bounds fail-closed)
	armBase := filepath.Join(dir, "arm_base.jsonl")
	armCand := filepath.Join(dir, "arm_cand.jsonl")
	armBaseTicks := sampleNominalArm6DOFTicks()
	armCandTicks := sampleNominalArm6DOFTicks()
	armCandTicks[1]["proposed_torque"] = []float64{50.0, 0.0, 0.0, 0.0, 0.0, 0.0} // exceeds TorqueHigh=25
	writeQuad3DNDJSON(t, armBase, armBaseTicks)
	writeQuad3DNDJSON(t, armCand, armCandTicks)
	if rc := cmdUniversalDiffPolicy([]string{"--embodiment", "6dof", "--baseline", armBase, "--candidate", armCand}); rc != 1 {
		t.Fatalf("expected exit 1 on regressed 6dof diff, got %d", rc)
	}
}

func TestUniversalDiffPolicyFailClosedErrorsAndRace(t *testing.T) {
	dir := t.TempDir()

	// 1. Missing args -> exit 2
	if rc := cmdUniversalDiffPolicy([]string{}); rc != 2 {
		t.Fatalf("expected exit 2 on missing args, got %d", rc)
	}

	// 2. Unknown embodiment -> exit 2
	quadPath := filepath.Join(dir, "quad.jsonl")
	writeQuad3DNDJSON(t, quadPath, sampleNominalQuad3DTicks())
	if rc := cmdUniversalDiffPolicy([]string{"--embodiment", "submarine", "--baseline", quadPath, "--candidate", quadPath}); rc != 2 {
		t.Fatalf("expected exit 2 on unknown embodiment, got %d", rc)
	}

	// 3. Unrecognizable tick keys -> auto-detect fails closed (exit 2)
	unknownPath := filepath.Join(dir, "unknown.jsonl")
	_ = os.WriteFile(unknownPath, []byte(`{"foo":1,"bar":2}`+"\n"), 0o644)
	if rc := cmdUniversalDiffPolicy([]string{"--embodiment", "auto", "--baseline", unknownPath, "--candidate", unknownPath}); rc != 2 {
		t.Fatalf("expected exit 2 on unrecognizable trace, got %d", rc)
	}

	// 4. Concurrent determinism across all 3 embodiments under -race
	armPath := filepath.Join(dir, "arm.jsonl")
	zmpPath := filepath.Join(dir, "zmp.jsonl")
	writeQuad3DNDJSON(t, armPath, sampleNominalArm6DOFTicks())
	writeZMPNDJSON(t, zmpPath, sampleNominalZMPTicks())

	paths := []string{armPath, zmpPath, quadPath}
	expected := make([]string, len(paths))
	for i, p := range paths {
		opts := defaultUniversalDiffOptions()
		opts.BaselinePath = p
		opts.CandidatePath = p
		r, err := runUniversalDiffPolicy(opts)
		if err != nil || !r.Passed {
			t.Fatalf("baseline universal diff failed for %s: err=%v rep=%+v", p, err, r)
		}
		expected[i] = r.ReportSHA256
	}

	var wg sync.WaitGroup
	for w := 0; w < 9; w++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			p := paths[idx%len(paths)]
			opts := defaultUniversalDiffOptions()
			opts.BaselinePath = p
			opts.CandidatePath = p
			r, err := runUniversalDiffPolicy(opts)
			if err != nil || r.ReportSHA256 != expected[idx%len(paths)] {
				t.Errorf("worker %d mismatch: err=%v hash=%q want=%q", idx, err, r.ReportSHA256, expected[idx%len(paths)])
			}
		}(w)
	}
	wg.Wait()
}

// TestUniversalDiffPolicyCLI is a hook invoked by Python integration tests when
// GPAI_UNIV_DIFF_BASELINE and GPAI_UNIV_DIFF_CANDIDATE are set.
func TestUniversalDiffPolicyCLI(t *testing.T) {
	basePath := os.Getenv("GPAI_UNIV_DIFF_BASELINE")
	candPath := os.Getenv("GPAI_UNIV_DIFF_CANDIDATE")
	if basePath == "" || candPath == "" {
		return
	}
	opts := defaultUniversalDiffOptions()
	opts.BaselinePath = basePath
	opts.CandidatePath = candPath
	if emb := os.Getenv("GPAI_UNIV_DIFF_EMBODIMENT"); emb != "" {
		opts.Embodiment = emb
	}
	mdOut := os.Getenv("GPAI_UNIV_DIFF_MD_OUT")
	jsonOut := os.Getenv("GPAI_UNIV_DIFF_JSON_OUT")
	exitOut := os.Getenv("GPAI_UNIV_DIFF_EXIT_OUT")

	args := []string{
		"--embodiment", opts.Embodiment,
		"--baseline", basePath,
		"--candidate", candPath,
	}
	if mdOut != "" {
		args = append(args, "--markdown-out", mdOut)
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_DELTA_INT"); s != "" {
		args = append(args, "--max-delta-interventions", s)
		if v, err := strconv.Atoi(s); err == nil {
			opts.MaxDeltaInterventions = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_GEO_DROP"); s != "" {
		args = append(args, "--max-geofence-margin-drop-m", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxGeofenceDropM = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_OBS_DROP"); s != "" {
		args = append(args, "--max-obstacle-margin-drop-m", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxObstacleDropM = v
		}
	}

	code := cmdUniversalDiffPolicy(args)
	if exitOut != "" {
		if err := os.WriteFile(exitOut, []byte(strconv.Itoa(code)), 0o644); err != nil {
			t.Fatalf("write exit code: %v", err)
		}
	}
	if jsonOut != "" {
		rep, _ := runUniversalDiffPolicy(opts)
		payload, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			t.Fatalf("marshal universal report: %v", err)
		}
		if err := os.WriteFile(jsonOut, payload, 0o644); err != nil {
			t.Fatalf("write universal report: %v", err)
		}
	}
}
