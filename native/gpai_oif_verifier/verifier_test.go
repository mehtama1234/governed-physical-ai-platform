package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type canonicalVectorFile struct {
	SchemaVersion string `json:"schema_version"`
	Vectors       []struct {
		ID                    string          `json:"id"`
		Input                 json.RawMessage `json:"input"`
		ExpectedCanonicalUTF8 string          `json:"expected_canonical_utf8"`
		ExpectedSHA256        string          `json:"expected_sha256"`
	} `json:"vectors"`
}

func TestRFC8785CanonicalByteVectors(t *testing.T) {
	vecPath := filepath.Join("..", "..", "corpus", "oif_v1_conformance", "canonical_vectors.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("failed to read canonical vectors %s: %v", vecPath, err)
	}
	var vf canonicalVectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("failed to parse canonical vectors: %v", err)
	}
	if len(vf.Vectors) < 5 {
		t.Fatalf("expected at least 5 canonical vectors, got %d", len(vf.Vectors))
	}
	for _, v := range vf.Vectors {
		dec := json.NewDecoder(bytes.NewReader(v.Input))
		dec.UseNumber()
		var parsed any
		if err := dec.Decode(&parsed); err != nil {
			t.Fatalf("vector %s decode failed: %v", v.ID, err)
		}
		var buf bytes.Buffer
		if err := writeCanonicalJSON(&buf, parsed); err != nil {
			t.Fatalf("vector %s writeCanonicalJSON failed: %v", v.ID, err)
		}
		gotBytes := buf.Bytes()
		if string(gotBytes) != v.ExpectedCanonicalUTF8 {
			t.Errorf("vector %s UTF-8 mismatch:\n  got:  %s\n  want: %s", v.ID, string(gotBytes), v.ExpectedCanonicalUTF8)
		}
		gotHex := sha256Hex(gotBytes)
		if gotHex != v.ExpectedSHA256 {
			t.Errorf("vector %s SHA-256 mismatch: got %s want %s", v.ID, gotHex, v.ExpectedSHA256)
		}
	}
}

func TestBicycle2DShieldBitExactBehavior(t *testing.T) {
	env := map[string]any{
		"accel_low":          -4.0,
		"accel_high":         3.0,
		"steer_low":          -0.5,
		"steer_high":         0.5,
		"max_accel_delta":    1.5,
		"max_steer_delta":    0.2,
		"y_min":              -1.75,
		"y_max":              1.75,
		"x_max":              25.0,
		"v_max":              15.0,
		"wheelbase_m":        2.7,
		"dt_s":               0.05,
		"freshness_limit_ms": 100.0,
		"fallback_accel":     -2.0,
		"fallback_steer":     0.0,
	}
	tick := map[string]any{
		"x":             10.0,
		"y":             0.1,
		"yaw":           0.0,
		"v":             6.0,
		"prev_accel":    0.0,
		"prev_steer":    0.0,
		"obs_time_ms":   1000.0,
		"now_ms":        1010.0,
		"estop_tripped": false,
	}

	// 1. Safe nominal proposal accepted
	sa, ss, _, _, reason, intervened, _ := eval2DShield(env, tick, 0.2, 0.0)
	if intervened || reason != "accepted" || sa != 0.2 || ss != 0.0 {
		t.Fatalf("expected nominal accept, got intervened=%v reason=%s sa=%v ss=%v", intervened, reason, sa, ss)
	}
	// 2. Out-of-bounds acceleration rejected to fallback
	sa2, _, _, _, reason2, intervened2, _ := eval2DShield(env, tick, 9.5, 0.0)
	if !intervened2 || reason2 != "action_out_of_bounds" || sa2 != -2.0 {
		t.Fatalf("expected action_out_of_bounds fallback, got intervened=%v reason=%s sa=%v", intervened2, reason2, sa2)
	}
	// 3. Stale observation fails closed
	staleTick := map[string]any{
		"x":             10.0,
		"y":             0.1,
		"yaw":           0.0,
		"v":             6.0,
		"prev_accel":    0.0,
		"prev_steer":    0.0,
		"obs_time_ms":   1000.0,
		"now_ms":        1500.0,
		"estop_tripped": false,
	}
	_, _, _, _, reason3, intervened3, _ := eval2DShield(env, staleTick, 0.2, 0.0)
	if !intervened3 || reason3 != "stale_observation_fail_closed" {
		t.Fatalf("expected stale_observation_fail_closed, got intervened=%v reason=%s", intervened3, reason3)
	}
}

func TestVerifyBundleValidAndTampered(t *testing.T) {
	validBundle := filepath.Join("..", "..", "corpus", "oif_v1_conformance", "01_valid_unsigned.tar.gz")
	rep := verifyBundle(validBundle, "")
	if !rep.Verified || !rep.ArchiveIntegrity || !rep.FormatValidity {
		t.Fatalf("expected 01_valid_unsigned.tar.gz to verify, got %+v", rep)
	}

	tamperedBundle := filepath.Join("..", "..", "corpus", "oif_v1_conformance", "03_tampered_trace_line.tar.gz")
	repBad := verifyBundle(tamperedBundle, "")
	if repBad.Verified {
		t.Fatalf("expected 03_tampered_trace_line.tar.gz to fail verification, got %+v", repBad)
	}
}
