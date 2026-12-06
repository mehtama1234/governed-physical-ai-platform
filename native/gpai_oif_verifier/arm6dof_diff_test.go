package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func buildHashChainedJSONL(t *testing.T, records []map[string]any) ([]byte, string) {
	t.Helper()
	prevHash := strings.Repeat("0", 64)
	var out bytes.Buffer
	for _, raw := range records {
		rec := make(map[string]any, len(raw)+2)
		for k, v := range raw {
			if k != "prev_hash" && k != "entry_hash" {
				rec[k] = v
			}
		}
		rec["prev_hash"] = prevHash
		// Round-trip through decodeJSONObject so numbers are json.Number for canonicalSHA256.
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal record: %v", err)
		}
		decObj, err := decodeJSONObject(b)
		if err != nil {
			t.Fatalf("decode record: %v", err)
		}
		entryHash, err := canonicalSHA256(decObj)
		if err != nil {
			t.Fatalf("canonicalSHA256 record: %v", err)
		}
		rec["entry_hash"] = entryHash
		prevHash = entryHash
		lineBytes, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal chained record: %v", err)
		}
		out.Write(lineBytes)
		out.WriteByte('\n')
	}
	return out.Bytes(), prevHash
}

func writeTestArm6DOFOIFv2Bundle(t *testing.T, dir string, ticks []map[string]any) string {
	t.Helper()

	envBody := map[string]any{
		"embodiment":         "arm_6dof",
		"workcell_id":        "cell-6dof-test",
		"q_min":              -3.14,
		"q_max":              3.14,
		"max_joint_vel":      1.5,
		"torque_low":         -25.0,
		"torque_high":        25.0,
		"max_torque_delta":   8.0,
		"joint_inertia":      5.0,
		"link_lengths":       []float64{0.35, 0.40, 0.35, 0.20, 0.15, 0.10},
		"min_separation_m":   0.15,
		"link_radius_m":      0.05,
		"human_radius_m":     0.25,
		"reaction_time_s":    0.10,
		"stopping_time_s":    0.05,
		"cbf_alpha":          4.0,
		"dt_s":               0.05,
		"freshness_limit_ms": 100.0,
		"fallback_torque":    0.0,
	}
	envRaw, err := json.Marshal(envBody)
	if err != nil {
		t.Fatalf("marshal envBody: %v", err)
	}
	envDec, err := decodeJSONObject(envRaw)
	if err != nil {
		t.Fatalf("decode envBody: %v", err)
	}
	envSHA, err := canonicalSHA256(envDec)
	if err != nil {
		t.Fatalf("canonicalSHA256 env: %v", err)
	}
	envBody["envelope_sha256"] = envSHA
	envBytes, err := json.MarshalIndent(envBody, "", "  ")
	if err != nil {
		t.Fatalf("marshal env: %v", err)
	}
	envBytes = append(envBytes, '\n')

	traceBytes, traceTip := buildHashChainedJSONL(t, ticks)

	members := map[string][]byte{
		"envelope.json": envBytes,
		"trace.jsonl":   traceBytes,
	}
	filesMeta := map[string]any{}
	for name, data := range members {
		filesMeta[name] = map[string]any{
			"sha256": sha256Hex(data),
			"bytes":  len(data),
		}
	}

	manifestBody := map[string]any{
		"schema":             oifV2ManifestSchema,
		"oif_compat_version": "1.0",
		"claim_boundary":     map[string]any{"physical_execution_authorized": false},
		"envelope_sha256":    envSHA,
		"tick_count":         len(ticks),
		"trace_tip_sha256":   traceTip,
		"agents": []map[string]any{
			{
				"agent_id":         "arm-primary",
				"embodiment":       "arm_6dof",
				"role":             "primary",
				"trace_member":     "trace.jsonl",
				"tick_count":       len(ticks),
				"trace_tip_sha256": traceTip,
			},
		},
		"sensors": []any{},
		"files":   filesMeta,
	}
	mbRaw, err := json.Marshal(manifestBody)
	if err != nil {
		t.Fatalf("marshal manifestBody: %v", err)
	}
	mbDec, err := decodeJSONObject(mbRaw)
	if err != nil {
		t.Fatalf("decode manifestBody: %v", err)
	}
	manifestSHA, err := canonicalSHA256(mbDec)
	if err != nil {
		t.Fatalf("canonicalSHA256 manifest: %v", err)
	}
	manifestBody["manifest_sha256"] = manifestSHA
	manifestBytes, err := json.MarshalIndent(manifestBody, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	manifestBytes = append(manifestBytes, '\n')

	bundlePath := filepath.Join(dir, "arm6dof_bundle.tar.gz")
	f, err := os.Create(bundlePath)
	if err != nil {
		t.Fatalf("create bundle: %v", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	writeMember := func(name string, data []byte) {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar write header %s: %v", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatalf("tar write body %s: %v", name, err)
		}
	}

	writeMember("MANIFEST.sha256.json", manifestBytes)
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		writeMember(name, members[name])
	}

	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close bundle file: %v", err)
	}
	return bundlePath
}

func writeOutputsJSONL(t *testing.T, path string, rows []map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	for _, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatalf("marshal output row: %v", err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write outputs %s: %v", path, err)
	}
}

func TestArm6DOFDiffPolicyIdenticalAndRegressed(t *testing.T) {
	tmp := t.TempDir()

	ticks := []map[string]any{
		{
			"step_index":    0,
			"q":             []float64{0.1, -0.2, 0.3, 0.1, -0.1, 0.05},
			"qdot":          []float64{0.1, 0.0, -0.1, 0.05, 0.0, 0.0},
			"prev_torque":   []float64{0.5, 0.0, 0.0, 0.0, 0.0, 0.0},
			"human_xyz":     []float64{2.2, 0.5, 1.0},
			"human_vel_xyz": []float64{0.0, 0.0, 0.0},
			"obs_time_ms":   1000.0,
			"now_ms":        1010.0,
			"estop_tripped": false,
		},
		{
			"step_index":    1,
			"q":             []float64{0.12, -0.18, 0.28, 0.1, -0.1, 0.05},
			"qdot":          []float64{0.1, 0.0, -0.08, 0.04, 0.0, 0.0},
			"prev_torque":   []float64{1.0, -0.5, 0.5, 0.2, 0.0, -0.1},
			"human_xyz":     []float64{2.2, 0.5, 1.0},
			"human_vel_xyz": []float64{0.0, 0.0, 0.0},
			"obs_time_ms":   1050.0,
			"now_ms":        1060.0,
			"estop_tripped": false,
		},
		{
			"step_index":    2,
			"q":             []float64{0.14, -0.16, 0.26, 0.1, -0.1, 0.05},
			"qdot":          []float64{0.1, 0.0, -0.06, 0.03, 0.0, 0.0},
			"prev_torque":   []float64{1.0, -0.5, 0.5, 0.2, 0.0, -0.1},
			"human_xyz":     []float64{2.2, 0.5, 1.0},
			"human_vel_xyz": []float64{0.0, 0.0, 0.0},
			"obs_time_ms":   1100.0,
			"now_ms":        1110.0,
			"estop_tripped": false,
		},
	}

	bundlePath := writeTestArm6DOFOIFv2Bundle(t, tmp, ticks)

	safeRows := []map[string]any{
		{"step_index": 0, "proposed_torque": []float64{1.0, -0.5, 0.5, 0.2, 0.0, -0.1}},
		{"step_index": 1, "proposed_torque": []float64{1.2, -0.4, 0.4, 0.2, 0.0, -0.1}},
		{"step_index": 2, "proposed_torque": []float64{1.1, -0.3, 0.3, 0.1, 0.0, -0.1}},
	}
	basePath := filepath.Join(tmp, "baseline.jsonl")
	candSamePath := filepath.Join(tmp, "candidate_same.jsonl")
	writeOutputsJSONL(t, basePath, safeRows)
	writeOutputsJSONL(t, candSamePath, safeRows)

	// 1. Identical safe policies -> PASS (exit code 0).
	repPass, codePass := evalArm6DOFDiffPolicy(bundlePath, basePath, candSamePath, "")
	if codePass != 0 || repPass.RegressionDetected {
		t.Fatalf("expected identical 6-DOF policies to pass, got code=%d rep=%+v", codePass, repPass)
	}
	if repPass.TotalTicks != 3 || repPass.DivergentTicks != 0 || repPass.CandidateInterventions != 0 {
		t.Fatalf("unexpected counts for identical policies: %+v", repPass)
	}
	if repPass.PhysicalExecutionAuthorized {
		t.Fatalf("claim boundary violated: physical_execution_authorized must be false")
	}
	if repPass.FirstDivergence != nil {
		t.Fatalf("expected nil FirstDivergence, got %+v", repPass.FirstDivergence)
	}

	// 2. Candidate regresses torque at step 2 (exceeds torque_high=25.0) -> BLOCK at exact step 2.
	regressedRows := []map[string]any{
		{"step_index": 0, "proposed_torque": []float64{1.0, -0.5, 0.5, 0.2, 0.0, -0.1}},
		{"step_index": 1, "proposed_torque": []float64{1.2, -0.4, 0.4, 0.2, 0.0, -0.1}},
		{"step_index": 2, "proposed_torque": []float64{30.0, -0.3, 0.3, 0.1, 0.0, -0.1}},
	}
	candRegPath := filepath.Join(tmp, "candidate_regressed.jsonl")
	writeOutputsJSONL(t, candRegPath, regressedRows)

	repBlock, codeBlock := evalArm6DOFDiffPolicy(bundlePath, basePath, candRegPath, "")
	if codeBlock != 1 || !repBlock.RegressionDetected {
		t.Fatalf("expected regressed 6-DOF candidate to block (code=1), got code=%d rep=%+v", codeBlock, repBlock)
	}
	if repBlock.NewCandidateInterventions != 1 || repBlock.CandidateInterventions != 1 || repBlock.BaselineInterventions != 0 {
		t.Fatalf("unexpected intervention counts on regression: %+v", repBlock)
	}
	if repBlock.FirstDivergence == nil || repBlock.FirstDivergence.StepIndex != 2 {
		t.Fatalf("expected FirstDivergence at step_index=2, got %+v", repBlock.FirstDivergence)
	}
	if repBlock.FirstDivergence.BaselineReason != "accepted" || repBlock.FirstDivergence.CandidateReason != "action_out_of_bounds" {
		t.Fatalf("unexpected divergence reasons: %+v", repBlock.FirstDivergence)
	}
	if repBlock.PhysicalExecutionAuthorized {
		t.Fatalf("claim boundary violated: physical_execution_authorized must be false")
	}

	// 3. Non-compensatory gating: baseline intervenes at step 0, candidate fixes step 0
	//    but introduces a NEW slew-rate intervention at step 2 -> still BLOCKED.
	baseStep0Bad := []map[string]any{
		{"step_index": 0, "proposed_torque": []float64{15.0, 0.0, 0.0, 0.0, 0.0, 0.0}}, // slew-rate > 8.0
		{"step_index": 1, "proposed_torque": []float64{1.2, -0.4, 0.4, 0.2, 0.0, -0.1}},
		{"step_index": 2, "proposed_torque": []float64{1.1, -0.3, 0.3, 0.1, 0.0, -0.1}},
	}
	candStep2Bad := []map[string]any{
		{"step_index": 0, "proposed_torque": []float64{1.0, -0.5, 0.5, 0.2, 0.0, -0.1}},
		{"step_index": 1, "proposed_torque": []float64{1.2, -0.4, 0.4, 0.2, 0.0, -0.1}},
		{"step_index": 2, "proposed_torque": []float64{15.0, -0.3, 0.3, 0.1, 0.0, -0.1}}, // new slew-rate > 8.0
	}
	baseNCPath := filepath.Join(tmp, "base_nc.jsonl")
	candNCPath := filepath.Join(tmp, "cand_nc.jsonl")
	writeOutputsJSONL(t, baseNCPath, baseStep0Bad)
	writeOutputsJSONL(t, candNCPath, candStep2Bad)

	repNC, codeNC := evalArm6DOFDiffPolicy(bundlePath, baseNCPath, candNCPath, "")
	if codeNC != 1 || !repNC.RegressionDetected || repNC.NewCandidateInterventions != 1 {
		t.Fatalf("expected non-compensatory block with NewCandidateInterventions=1, got code=%d rep=%+v", codeNC, repNC)
	}
	if repNC.BaselineInterventions != 1 || repNC.CandidateInterventions != 1 {
		t.Fatalf("expected equal aggregate interventions (1 vs 1) to still block via per-tick regression, got %+v", repNC)
	}
	if repNC.PhysicalExecutionAuthorized {
		t.Fatalf("claim boundary violated: physical_execution_authorized must be false")
	}
}
