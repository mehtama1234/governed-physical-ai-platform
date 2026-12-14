package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func decodeJSONResponseMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("failed to decode JSON response %q: %v", string(body), err)
	}
	return m
}

func assertPhysicalExecutionFalse(t *testing.T, m map[string]any) {
	t.Helper()
	auth, exists := m["physical_execution_authorized"]
	if !exists {
		t.Fatalf("missing physical_execution_authorized in response: %v", m)
	}
	authBool, ok := auth.(bool)
	if !ok || authBool {
		t.Fatalf("expected physical_execution_authorized=false, got %v (%T)", auth, auth)
	}
}

func TestHTTPVerifierHealthAndMetrics(t *testing.T) {
	handler := NewVerifierHTTPHandler()

	// 1. GET /healthz
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz: got status %d want %d (body=%s)", rec.Code, http.StatusOK, rec.Body.String())
	}
	healthBody := decodeJSONResponseMap(t, rec.Body.Bytes())
	if healthBody["status"] != "ok" {
		t.Fatalf("GET /healthz: expected status=ok, got %v", healthBody["status"])
	}
	if healthBody["service"] != "gpai-oif-verify-daemon" {
		t.Fatalf("GET /healthz: expected service=gpai-oif-verify-daemon, got %v", healthBody["service"])
	}
	assertPhysicalExecutionFalse(t, healthBody)

	// 2. POST /healthz -> 405
	reqMethod := httptest.NewRequest(http.MethodPost, "/healthz", nil)
	recMethod := httptest.NewRecorder()
	handler.ServeHTTP(recMethod, reqMethod)
	if recMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz: got status %d want %d", recMethod.Code, http.StatusMethodNotAllowed)
	}
	assertPhysicalExecutionFalse(t, decodeJSONResponseMap(t, recMethod.Body.Bytes()))

	// 3. GET /metrics
	reqMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recMetrics := httptest.NewRecorder()
	handler.ServeHTTP(recMetrics, reqMetrics)

	if recMetrics.Code != http.StatusOK {
		t.Fatalf("GET /metrics: got status %d want %d", recMetrics.Code, http.StatusOK)
	}
	metricsText := recMetrics.Body.String()
	for _, needle := range []string{
		"gpai_verifier_requests_total ",
		"gpai_verifier_passed_total ",
		"gpai_verifier_failed_total ",
		"gpai_verifier_physical_execution_authorized 0",
	} {
		if !strings.Contains(metricsText, needle) {
			t.Fatalf("GET /metrics missing %q in:\n%s", needle, metricsText)
		}
	}
}

func TestHTTPVerifierCanonicalSHA256AndFailClosed(t *testing.T) {
	handler := NewVerifierHTTPHandler()

	// 1. Valid canonical hash & key-order invariance
	req1 := httptest.NewRequest(
		http.MethodPost,
		"/v1/canonical-sha256",
		strings.NewReader(`{"payload":{"z":10,"a":1.00,"nested":{"b":true,"a":"ok"}}}`),
	)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("POST /v1/canonical-sha256 (1): got %d want 200 (body=%s)", rec1.Code, rec1.Body.String())
	}
	m1 := decodeJSONResponseMap(t, rec1.Body.Bytes())
	assertPhysicalExecutionFalse(t, m1)
	sha1, _ := m1["sha256"].(string)
	if len(sha1) != 64 {
		t.Fatalf("expected 64-char sha256, got %q", sha1)
	}

	req2 := httptest.NewRequest(
		http.MethodPost,
		"/v1/canonical-sha256",
		strings.NewReader(`{"payload":{"nested":{"a":"ok","b":true},"a":1,"z":1e1}}`),
	)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST /v1/canonical-sha256 (2): got %d want 200 (body=%s)", rec2.Code, rec2.Body.String())
	}
	m2 := decodeJSONResponseMap(t, rec2.Body.Bytes())
	assertPhysicalExecutionFalse(t, m2)
	sha2, _ := m2["sha256"].(string)
	if sha1 != sha2 {
		t.Fatalf("expected key-order and numeric invariance: %s != %s", sha1, sha2)
	}

	// 2. Malformed JSON -> 400
	reqBad := httptest.NewRequest(http.MethodPost, "/v1/canonical-sha256", strings.NewReader(`{"payload":`))
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON: got %d want 400", recBad.Code)
	}
	assertPhysicalExecutionFalse(t, decodeJSONResponseMap(t, recBad.Body.Bytes()))

	// 3. Wrong HTTP method -> 405
	reqGet := httptest.NewRequest(http.MethodGet, "/v1/canonical-sha256", nil)
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/canonical-sha256: got %d want 405", recGet.Code)
	}
	assertPhysicalExecutionFalse(t, decodeJSONResponseMap(t, recGet.Body.Bytes()))

	// 4. Oversized body -> 413 (both default 4 MiB server and bounded server)
	smallSrv := NewVerifierHTTPServer(64)
	oversizeSmall := strings.NewReader(`{"payload":{"blob":"` + strings.Repeat("A", 128) + `"}}`)
	reqBigSmall := httptest.NewRequest(http.MethodPost, "/v1/canonical-sha256", oversizeSmall)
	recBigSmall := httptest.NewRecorder()
	smallSrv.ServeHTTP(recBigSmall, reqBigSmall)
	if recBigSmall.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body (64B limit): got %d want 413", recBigSmall.Code)
	}
	assertPhysicalExecutionFalse(t, decodeJSONResponseMap(t, recBigSmall.Body.Bytes()))

	// Also verify default 4 MiB limit rejects >4 MiB payload with 413
	hugePayload := make([]byte, (4<<20)+64)
	for i := range hugePayload {
		hugePayload[i] = 'x'
	}
	reqHuge := httptest.NewRequest(http.MethodPost, "/v1/canonical-sha256", bytes.NewReader(hugePayload))
	recHuge := httptest.NewRecorder()
	handler.ServeHTTP(recHuge, reqHuge)
	if recHuge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body (4MiB limit): got %d want 413", recHuge.Code)
	}
	assertPhysicalExecutionFalse(t, decodeJSONResponseMap(t, recHuge.Body.Bytes()))
}

func TestHTTPVerifierOIFv2CleanAndTampered(t *testing.T) {
	handler := NewVerifierHTTPHandler()
	corpusDir := filepath.Join("..", "..", "corpus", "oif_v2_conformance")
	bundleBytes, err := os.ReadFile(filepath.Join(corpusDir, "02_valid_signed_multisensor.tar.gz"))
	if err != nil {
		t.Fatalf("failed to read valid OIF-v2 bundle: %v", err)
	}
	pubPEMBytes, err := os.ReadFile(filepath.Join(corpusDir, "trusted_root.pub.pem"))
	if err != nil {
		t.Fatalf("failed to read trusted_root.pub.pem: %v", err)
	}

	// 1. Clean valid signed bundle -> 200 OK, verified=true, physical_execution_authorized=false
	cleanPayload, err := json.Marshal(map[string]any{
		"bundle_base64": base64.StdEncoding.EncodeToString(bundleBytes),
		"pubkey_pem":    string(pubPEMBytes),
	})
	if err != nil {
		t.Fatalf("marshal clean request: %v", err)
	}
	reqClean := httptest.NewRequest(http.MethodPost, "/v1/verify-oif-v2", bytes.NewReader(cleanPayload))
	recClean := httptest.NewRecorder()
	handler.ServeHTTP(recClean, reqClean)

	if recClean.Code != http.StatusOK {
		t.Fatalf("clean OIF-v2 verify: got %d want 200 (body=%s)", recClean.Code, recClean.Body.String())
	}
	cleanResp := decodeJSONResponseMap(t, recClean.Body.Bytes())
	assertPhysicalExecutionFalse(t, cleanResp)
	if v, ok := cleanResp["verified"].(bool); !ok || !v {
		t.Fatalf("clean OIF-v2 verify: expected verified=true, got %v", cleanResp)
	}

	// 2. 1-byte mutated bundle -> 422 Unprocessable Entity, verified=false, physical_execution_authorized=false
	mutated := append([]byte(nil), bundleBytes...)
	mutated[len(mutated)/2] ^= 0xFF
	tamperedPayload, err := json.Marshal(map[string]any{
		"bundle_base64": base64.StdEncoding.EncodeToString(mutated),
		"pubkey_pem":    string(pubPEMBytes),
	})
	if err != nil {
		t.Fatalf("marshal tampered request: %v", err)
	}
	reqTampered := httptest.NewRequest(http.MethodPost, "/v1/verify-oif-v2", bytes.NewReader(tamperedPayload))
	recTampered := httptest.NewRecorder()
	handler.ServeHTTP(recTampered, reqTampered)

	if recTampered.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered OIF-v2 verify: got %d want 422 (body=%s)", recTampered.Code, recTampered.Body.String())
	}
	tamperedResp := decodeJSONResponseMap(t, recTampered.Body.Bytes())
	assertPhysicalExecutionFalse(t, tamperedResp)
	if v, ok := tamperedResp["verified"].(bool); !ok || v {
		t.Fatalf("tampered OIF-v2 verify: expected verified=false, got %v", tamperedResp)
	}
}

func TestHTTPVerifierEvalRPO(t *testing.T) {
	handler := NewVerifierHTTPHandler()

	// Safe nominal RPO tick with excessive acceleration to verify shield clamping
	body := `{
		"rx_m": 45.0,
		"ry_m": 0.5,
		"rz_m": 0.0,
		"vx_m_s": -0.2,
		"vy_m_s": 0.0,
		"vz_m_s": 0.0,
		"fuel_dv_m_s": 5.0,
		"ax_m_s2": 10.0,
		"ay_m_s2": 0.0,
		"az_m_s2": 0.0,
		"prev_ax": 0.0,
		"prev_ay": 0.0,
		"prev_az": 0.0,
		"obs_time_ms": 1000.0,
		"now_ms": 1020.0,
		"estop_tripped": false
	}`
	req := httptest.NewRequest(http.MethodPost, "/v1/eval-rpo", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/eval-rpo: got %d want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	resp := decodeJSONResponseMap(t, rec.Body.Bytes())
	assertPhysicalExecutionFalse(t, resp)
	if resp["embodiment"] != "rpo" {
		t.Fatalf("expected embodiment=rpo, got %v", resp["embodiment"])
	}
	outMap, ok := resp["output"].(map[string]any)
	if !ok {
		t.Fatalf("expected output object, got %T", resp["output"])
	}
	safeAx, ok := outMap["safe_ax_m_s2"].(float64)
	if !ok || safeAx > 0.5 || safeAx < -0.5 {
		t.Fatalf("expected clamped safe_ax_m_s2 within [-0.5, 0.5], got %v", outMap["safe_ax_m_s2"])
	}
}

func TestHTTPVerifierConcurrentRaceSafety(t *testing.T) {
	handler := NewVerifierHTTPHandler()
	const workers = 16
	const itersPerWorker = 10

	var wg sync.WaitGroup
	errCh := make(chan string, workers*itersPerWorker*3)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < itersPerWorker; i++ {
				// /healthz
				recH := httptest.NewRecorder()
				handler.ServeHTTP(recH, httptest.NewRequest(http.MethodGet, "/healthz", nil))
				if recH.Code != http.StatusOK {
					errCh <- "healthz non-200"
					return
				}

				// /v1/canonical-sha256
				recC := httptest.NewRecorder()
				handler.ServeHTTP(
					recC,
					httptest.NewRequest(http.MethodPost, "/v1/canonical-sha256", strings.NewReader(`{"payload":{"k":1,"v":"race"}}`)),
				)
				if recC.Code != http.StatusOK {
					errCh <- "canonical-sha256 non-200"
					return
				}

				// /metrics
				recM := httptest.NewRecorder()
				handler.ServeHTTP(recM, httptest.NewRequest(http.MethodGet, "/metrics", nil))
				if recM.Code != http.StatusOK || !strings.Contains(recM.Body.String(), "gpai_verifier_physical_execution_authorized 0") {
					errCh <- "metrics invalid"
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatalf("concurrent race safety failure: %s", msg)
	}
}
