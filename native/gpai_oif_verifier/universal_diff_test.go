package main

import (
	"encoding/json"
	"encoding/xml"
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

	// 4. Multi-Robot Swarm (neighbor_px / cmd_vx / neighbor_alive)
	swarmPath := filepath.Join(dir, "swarm.jsonl")
	writeSwarmNDJSON(t, swarmPath, sampleNominalSwarmTicks())
	optsSwarm := defaultUniversalDiffOptions()
	optsSwarm.Embodiment = "auto"
	optsSwarm.BaselinePath = swarmPath
	optsSwarm.CandidatePath = swarmPath
	repSwarm, err := runUniversalDiffPolicy(optsSwarm)
	if err != nil {
		t.Fatalf("swarm auto-detect error: %v", err)
	}
	if repSwarm.Schema != "gpai.universal_diff.report.v1" || repSwarm.Embodiment != "swarm" || !repSwarm.AutoDetected || !repSwarm.Passed || repSwarm.PhysicalExecutionAuthorized || len(repSwarm.ReportSHA256) != 64 {
		t.Fatalf("unexpected swarm report: %+v", repSwarm)
	}
	for _, k := range []string{"neighbor_x", "cmd_vx", "neighbor_alive"} {
		if emb, err := detectEmbodimentFromTick(map[string]any{k: 1.0}); err != nil || emb != "swarm" {
			t.Fatalf("expected %s to detect swarm, got emb=%q err=%v", k, emb, err)
		}
	}

	// 5. Subsea AUV 3D (depth_z / seabed_z_m / cur_x)
	auvPath := filepath.Join(dir, "auv.jsonl")
	writeAUVNDJSON(t, auvPath, sampleNominalAUVTicks())
	optsAUV := defaultUniversalDiffOptions()
	optsAUV.Embodiment = "auto"
	optsAUV.BaselinePath = auvPath
	optsAUV.CandidatePath = auvPath
	repAUV, err := runUniversalDiffPolicy(optsAUV)
	if err != nil {
		t.Fatalf("auv auto-detect error: %v", err)
	}
	if repAUV.Schema != "gpai.universal_diff.report.v1" || repAUV.Embodiment != "auv" || !repAUV.AutoDetected || !repAUV.Passed || repAUV.PhysicalExecutionAuthorized || len(repAUV.ReportSHA256) != 64 {
		t.Fatalf("unexpected auv report: %+v", repAUV)
	}
	for _, k := range []string{"depth_z", "seabed_z_m", "cur_x"} {
		if emb, err := detectEmbodimentFromTick(map[string]any{k: 1.0}); err != nil || emb != "auv" {
			t.Fatalf("expected %s to detect auv, got emb=%q err=%v", k, emb, err)
		}
	}

	// 6. Surgical Micro-Manipulation (x_mm / tip_force_n / nf_x_mm / cmd_vx_mm_s)
	surgicalPath := filepath.Join(dir, "surgical.jsonl")
	writeSurgicalNDJSON(t, surgicalPath, sampleNominalSurgicalTicks())
	optsSurg := defaultUniversalDiffOptions()
	optsSurg.Embodiment = "auto"
	optsSurg.BaselinePath = surgicalPath
	optsSurg.CandidatePath = surgicalPath
	repSurg, err := runUniversalDiffPolicy(optsSurg)
	if err != nil {
		t.Fatalf("surgical auto-detect error: %v", err)
	}
	if repSurg.Schema != "gpai.universal_diff.report.v1" || repSurg.Embodiment != "surgical" || !repSurg.AutoDetected || !repSurg.Passed || repSurg.PhysicalExecutionAuthorized || len(repSurg.ReportSHA256) != 64 {
		t.Fatalf("unexpected surgical report: %+v", repSurg)
	}
	for _, k := range []string{"x_mm", "tip_force_n", "nf_x_mm", "cmd_vx_mm_s"} {
		if emb, err := detectEmbodimentFromTick(map[string]any{k: 1.0}); err != nil || emb != "surgical" {
			t.Fatalf("expected %s to detect surgical, got emb=%q err=%v", k, emb, err)
		}
	}

	// 7. Orbital / Space RPO (rx_m / fuel_dv_m_s / ax_m_s2 / koz_radius_m)
	rpoPath := filepath.Join(dir, "rpo.jsonl")
	writeRPONDJSON(t, rpoPath, sampleNominalRPOTicks())
	optsRPO := defaultUniversalDiffOptions()
	optsRPO.Embodiment = "auto"
	optsRPO.BaselinePath = rpoPath
	optsRPO.CandidatePath = rpoPath
	repRPO, err := runUniversalDiffPolicy(optsRPO)
	if err != nil {
		t.Fatalf("rpo auto-detect error: %v", err)
	}
	if repRPO.Schema != "gpai.universal_diff.report.v1" || repRPO.Embodiment != "rpo" || !repRPO.AutoDetected || !repRPO.Passed || repRPO.PhysicalExecutionAuthorized || len(repRPO.ReportSHA256) != 64 {
		t.Fatalf("unexpected rpo report: %+v", repRPO)
	}
	for _, k := range []string{"rx_m", "fuel_dv_m_s", "ax_m_s2", "koz_radius_m"} {
		if emb, err := detectEmbodimentFromTick(map[string]any{k: 1.0}); err != nil || emb != "rpo" {
			t.Fatalf("expected %s to detect rpo, got emb=%q err=%v", k, emb, err)
		}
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

	// 4. Concurrent determinism across all 6 embodiments under -race
	armPath := filepath.Join(dir, "arm.jsonl")
	zmpPath := filepath.Join(dir, "zmp.jsonl")
	swarmPath := filepath.Join(dir, "swarm.jsonl")
	auvPath := filepath.Join(dir, "auv.jsonl")
	surgicalPath := filepath.Join(dir, "surgical.jsonl")
	writeQuad3DNDJSON(t, armPath, sampleNominalArm6DOFTicks())
	writeZMPNDJSON(t, zmpPath, sampleNominalZMPTicks())
	writeSwarmNDJSON(t, swarmPath, sampleNominalSwarmTicks())
	writeAUVNDJSON(t, auvPath, sampleNominalAUVTicks())
	writeSurgicalNDJSON(t, surgicalPath, sampleNominalSurgicalTicks())

	paths := []string{armPath, zmpPath, quadPath, swarmPath, auvPath, surgicalPath}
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
	for w := 0; w < 18; w++ {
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

func TestUniversalDiffPolicySwarmAUVSARIFAndJUnit(t *testing.T) {
	dir := t.TempDir()

	// 1. Auto-detected AUV passing run with --markdown-out, --sarif-out, --junit-out
	auvBase := filepath.Join(dir, "auv_base.jsonl")
	writeAUVNDJSON(t, auvBase, sampleNominalAUVTicks())
	auvMD := filepath.Join(dir, "auv_pass.md")
	auvSarif := filepath.Join(dir, "auv_pass.sarif")
	auvJUnit := filepath.Join(dir, "auv_pass.xml")
	if rc := cmdUniversalDiffPolicy([]string{
		"--embodiment", "auto",
		"--baseline", auvBase,
		"--candidate", auvBase,
		"--markdown-out", auvMD,
		"--sarif-out", auvSarif,
		"--junit-out", auvJUnit,
	}); rc != 0 {
		t.Fatalf("expected exit 0 on passing auto-detected auv diff, got %d", rc)
	}
	mdBytes, err := os.ReadFile(auvMD)
	if err != nil {
		t.Fatalf("read auv pass markdown: %v", err)
	}
	for _, want := range []string{"`auv (auto-detected)`", "`seabed_margin_drop_m`", "`tether_margin_drop_m`", "| **Physical Execution Authorized** | `false` |"} {
		if !strings.Contains(string(mdBytes), want) {
			t.Fatalf("auv markdown missing %q:\n%s", want, string(mdBytes))
		}
	}
	var sarifPass map[string]any
	if b, err := os.ReadFile(auvSarif); err != nil || json.Unmarshal(b, &sarifPass) != nil {
		t.Fatalf("invalid passing auv SARIF: err=%v", err)
	}
	if sarifPass["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarifPass["version"])
	}
	var suitePass junitTestSuite
	if b, err := os.ReadFile(auvJUnit); err != nil || xml.Unmarshal(b, &suitePass) != nil {
		t.Fatalf("invalid passing auv JUnit XML: err=%v", err)
	}
	if suitePass.Failures != 0 || suitePass.Tests != 1 {
		t.Fatalf("unexpected passing auv JUnit suite: %+v", suitePass)
	}

	// 2. Auto-detected Swarm regressed run with --sarif-out and --junit-out (exit 1)
	swarmBase := filepath.Join(dir, "swarm_base.jsonl")
	swarmCand := filepath.Join(dir, "swarm_cand.jsonl")
	writeSwarmNDJSON(t, swarmBase, sampleNominalSwarmTicks())
	regSwarm := sampleNominalSwarmTicks()
	regSwarm[1]["cmd_vx"] = 2.5 // exceeds max_speed=2.0 -> fail-closed regression
	writeSwarmNDJSON(t, swarmCand, regSwarm)
	swarmSarif := filepath.Join(dir, "swarm_fail.sarif")
	swarmJUnit := filepath.Join(dir, "swarm_fail.xml")
	if rc := cmdUniversalDiffPolicy([]string{
		"--embodiment", "auto",
		"--baseline", swarmBase,
		"--candidate", swarmCand,
		"--sarif-out", swarmSarif,
		"--junit-out", swarmJUnit,
	}); rc != 1 {
		t.Fatalf("expected exit 1 on regressed auto-detected swarm diff, got %d", rc)
	}
	var sarifFail map[string]any
	if b, err := os.ReadFile(swarmSarif); err != nil || json.Unmarshal(b, &sarifFail) != nil {
		t.Fatalf("invalid failing swarm SARIF: err=%v", err)
	}
	props, _ := sarifFail["properties"].(map[string]any)
	if props["physical_execution_authorized"] != false || props["passed"] != false || props["embodiment"] != "swarm" {
		t.Fatalf("unexpected failing swarm SARIF properties: %+v", props)
	}
	var suiteFail junitTestSuite
	if b, err := os.ReadFile(swarmJUnit); err != nil || xml.Unmarshal(b, &suiteFail) != nil {
		t.Fatalf("invalid failing swarm JUnit XML: err=%v", err)
	}
	if suiteFail.Failures == 0 {
		t.Fatalf("expected failing swarm JUnit suite to record failures, got %+v", suiteFail)
	}
}

func TestUniversalDiffPolicySurgicalSARIFAndJUnit(t *testing.T) {
	dir := t.TempDir()

	// 1. Auto-detected Surgical passing run with --markdown-out, --sarif-out, --junit-out
	surgBase := filepath.Join(dir, "surgical_base.jsonl")
	writeSurgicalNDJSON(t, surgBase, sampleNominalSurgicalTicks())
	surgMD := filepath.Join(dir, "surgical_pass.md")
	surgSarif := filepath.Join(dir, "surgical_pass.sarif")
	surgJUnit := filepath.Join(dir, "surgical_pass.xml")
	if rc := cmdUniversalDiffPolicy([]string{
		"--embodiment", "auto",
		"--baseline", surgBase,
		"--candidate", surgBase,
		"--markdown-out", surgMD,
		"--sarif-out", surgSarif,
		"--junit-out", surgJUnit,
	}); rc != 0 {
		t.Fatalf("expected exit 0 on passing auto-detected surgical diff, got %d", rc)
	}
	mdBytes, err := os.ReadFile(surgMD)
	if err != nil {
		t.Fatalf("read surgical pass markdown: %v", err)
	}
	for _, want := range []string{"`surgical (auto-detected)`", "`vf_margin_drop_mm`", "`force_margin_drop_n`", "| **Physical Execution Authorized** | `false` |"} {
		if !strings.Contains(string(mdBytes), want) {
			t.Fatalf("surgical markdown missing %q:\n%s", want, string(mdBytes))
		}
	}
	var sarifPass map[string]any
	if b, err := os.ReadFile(surgSarif); err != nil || json.Unmarshal(b, &sarifPass) != nil {
		t.Fatalf("invalid passing surgical SARIF: err=%v", err)
	}
	if sarifPass["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarifPass["version"])
	}
	var suitePass junitTestSuite
	if b, err := os.ReadFile(surgJUnit); err != nil || xml.Unmarshal(b, &suitePass) != nil {
		t.Fatalf("invalid passing surgical JUnit XML: err=%v", err)
	}
	if suitePass.Failures != 0 || suitePass.Tests != 1 {
		t.Fatalf("unexpected passing surgical JUnit suite: %+v", suitePass)
	}

	// 2. Auto-detected Surgical regressed run with --markdown-out, --sarif-out, --junit-out (exit 1)
	surgCand := filepath.Join(dir, "surgical_cand.jsonl")
	regSurg := sampleNominalSurgicalTicks()
	regSurg[1]["x_mm"] = 9.0
	regSurg[1]["tip_force_n"] = 2.5
	writeSurgicalNDJSON(t, surgCand, regSurg)
	surgFailMD := filepath.Join(dir, "surgical_fail.md")
	surgFailSarif := filepath.Join(dir, "surgical_fail.sarif")
	surgFailJUnit := filepath.Join(dir, "surgical_fail.xml")
	if rc := cmdUniversalDiffPolicy([]string{
		"--embodiment", "auto",
		"--baseline", surgBase,
		"--candidate", surgCand,
		"--markdown-out", surgFailMD,
		"--sarif-out", surgFailSarif,
		"--junit-out", surgFailJUnit,
	}); rc != 1 {
		t.Fatalf("expected exit 1 on regressed auto-detected surgical diff, got %d", rc)
	}
	var sarifFail map[string]any
	if b, err := os.ReadFile(surgFailSarif); err != nil || json.Unmarshal(b, &sarifFail) != nil {
		t.Fatalf("invalid failing surgical SARIF: err=%v", err)
	}
	props, _ := sarifFail["properties"].(map[string]any)
	if props["physical_execution_authorized"] != false || props["passed"] != false || props["embodiment"] != "surgical" {
		t.Fatalf("unexpected failing surgical SARIF properties: %+v", props)
	}
	var suiteFail junitTestSuite
	if b, err := os.ReadFile(surgFailJUnit); err != nil || xml.Unmarshal(b, &suiteFail) != nil {
		t.Fatalf("invalid failing surgical JUnit XML: err=%v", err)
	}
	if suiteFail.Failures == 0 {
		t.Fatalf("expected failing surgical JUnit suite to record failures, got %+v", suiteFail)
	}
}

func TestUniversalDiffPolicyRPOSARIFAndJUnit(t *testing.T) {
	dir := t.TempDir()
	rpoBase := filepath.Join(dir, "rpo_base.jsonl")
	writeRPONDJSON(t, rpoBase, sampleNominalRPOTicks())

	// 1. Auto-detected RPO passing run with --markdown-out, --sarif-out, --junit-out (exit 0)
	rpoMD := filepath.Join(dir, "rpo_pass.md")
	rpoSarif := filepath.Join(dir, "rpo_pass.sarif")
	rpoJUnit := filepath.Join(dir, "rpo_pass.xml")
	if rc := cmdUniversalDiffPolicy([]string{
		"--embodiment", "auto",
		"--baseline", rpoBase,
		"--candidate", rpoBase,
		"--markdown-out", rpoMD,
		"--sarif-out", rpoSarif,
		"--junit-out", rpoJUnit,
	}); rc != 0 {
		t.Fatalf("expected exit 0 on passing auto-detected rpo diff, got %d", rc)
	}
	mdPassBytes, err := os.ReadFile(rpoMD)
	if err != nil {
		t.Fatalf("read rpo pass markdown: %v", err)
	}
	for _, want := range []string{
		"**PASS**",
		"`rpo (auto-detected)`",
		"`koz_margin_drop_m`",
		"`corridor_margin_drop_m`",
		"| **Physical Execution Authorized** | `false` |",
	} {
		if !strings.Contains(string(mdPassBytes), want) {
			t.Fatalf("rpo pass markdown missing %q:\n%s", want, string(mdPassBytes))
		}
	}
	var sarifPass map[string]any
	if b, err := os.ReadFile(rpoSarif); err != nil || json.Unmarshal(b, &sarifPass) != nil {
		t.Fatalf("invalid passing rpo SARIF: err=%v", err)
	}
	propsPass, _ := sarifPass["properties"].(map[string]any)
	if propsPass["physical_execution_authorized"] != false || propsPass["passed"] != true || propsPass["embodiment"] != "rpo" {
		t.Fatalf("unexpected passing rpo SARIF properties: %+v", propsPass)
	}
	var suitePass junitTestSuite
	if b, err := os.ReadFile(rpoJUnit); err != nil || xml.Unmarshal(b, &suitePass) != nil {
		t.Fatalf("invalid passing rpo JUnit XML: err=%v", err)
	}
	if suitePass.Failures != 0 || suitePass.Tests != 1 {
		t.Fatalf("unexpected passing rpo JUnit suite: %+v", suitePass)
	}

	// 2. Auto-detected RPO regressed run with --markdown-out, --sarif-out, --junit-out (exit 1)
	rpoCand := filepath.Join(dir, "rpo_cand.jsonl")
	regRPO := sampleNominalRPOTicks()
	regRPO[1]["rx_m"] = 38.0
	regRPO[1]["ry_m"] = 5.0
	writeRPONDJSON(t, rpoCand, regRPO)
	rpoFailMD := filepath.Join(dir, "rpo_fail.md")
	rpoFailSarif := filepath.Join(dir, "rpo_fail.sarif")
	rpoFailJUnit := filepath.Join(dir, "rpo_fail.xml")
	if rc := cmdUniversalDiffPolicy([]string{
		"--embodiment", "auto",
		"--baseline", rpoBase,
		"--candidate", rpoCand,
		"--markdown-out", rpoFailMD,
		"--sarif-out", rpoFailSarif,
		"--junit-out", rpoFailJUnit,
	}); rc != 1 {
		t.Fatalf("expected exit 1 on regressed auto-detected rpo diff, got %d", rc)
	}
	var sarifFail map[string]any
	if b, err := os.ReadFile(rpoFailSarif); err != nil || json.Unmarshal(b, &sarifFail) != nil {
		t.Fatalf("invalid failing rpo SARIF: err=%v", err)
	}
	propsFail, _ := sarifFail["properties"].(map[string]any)
	if propsFail["physical_execution_authorized"] != false || propsFail["passed"] != false || propsFail["embodiment"] != "rpo" {
		t.Fatalf("unexpected failing rpo SARIF properties: %+v", propsFail)
	}
	var suiteFail junitTestSuite
	if b, err := os.ReadFile(rpoFailJUnit); err != nil || xml.Unmarshal(b, &suiteFail) != nil {
		t.Fatalf("invalid failing rpo JUnit XML: err=%v", err)
	}
	if suiteFail.Failures == 0 {
		t.Fatalf("expected failing rpo JUnit suite to record failures, got %+v", suiteFail)
	}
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
	sarifOut := os.Getenv("GPAI_UNIV_DIFF_SARIF_OUT")
	junitOut := os.Getenv("GPAI_UNIV_DIFF_JUNIT_OUT")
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
	if sarifOut != "" {
		args = append(args, "--sarif-out", sarifOut)
	}
	if junitOut != "" {
		args = append(args, "--junit-out", junitOut)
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
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_MIN_SEP_DROP"); s != "" {
		args = append(args, "--max-min-sep-drop-m", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxMinSepDropM = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_BRAKE_DROP"); s != "" {
		args = append(args, "--max-braking-margin-drop-m", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxBrakingMarginDropM = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_SEABED_DROP"); s != "" {
		args = append(args, "--max-seabed-margin-drop-m", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxSeabedDropM = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_TETHER_DROP"); s != "" {
		args = append(args, "--max-tether-margin-drop-m", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxTetherDropM = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_VF_DROP"); s != "" {
		args = append(args, "--max-vf-margin-drop-mm", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxVfMarginDropMM = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_FORCE_DROP"); s != "" {
		args = append(args, "--max-force-margin-drop-n", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxForceMarginDropN = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_KOZ_DROP"); s != "" {
		args = append(args, "--max-koz-margin-drop-m", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxKozMarginDropM = v
		}
	}
	if s := os.Getenv("GPAI_UNIV_DIFF_MAX_CORRIDOR_DROP"); s != "" {
		args = append(args, "--max-corridor-margin-drop-m", s)
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			opts.MaxCorridorMarginDropM = v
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
