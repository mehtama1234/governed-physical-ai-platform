// Native Go Zero-Dependency OIF-v2 HTTP/JSON-RPC Verification Daemon (GPAI v90.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces "physical_execution_authorized": false on every response.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
)

const (
	defaultMaxHTTPBodyBytes int64 = 4 << 20 // 4 MiB
	httpDaemonServiceName         = "gpai-oif-verify-daemon"
)

// VerifierHTTPServer serves offline fail-closed verification endpoints over HTTP
// using only the Go standard library and atomic counters for lock-free metrics.
type VerifierHTTPServer struct {
	requestsTotal    atomic.Int64
	verifyPassed     atomic.Int64
	verifyFailed     atomic.Int64
	rejectedOversize atomic.Int64
	maxBodyBytes     int64
	mux              *http.ServeMux
}

type httpOIFv2VerifyResponse struct {
	VerifyResult
	PhysicalExecutionAuthorized bool `json:"physical_execution_authorized"`
}

// NewVerifierHTTPServer constructs a VerifierHTTPServer with a bounded request
// body size (defaults to 4 MiB when maxBodyBytes <= 0).
func NewVerifierHTTPServer(maxBodyBytes int64) *VerifierHTTPServer {
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultMaxHTTPBodyBytes
	}
	s := &VerifierHTTPServer{
		maxBodyBytes: maxBodyBytes,
		mux:          http.NewServeMux(),
	}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
	s.mux.HandleFunc("/v1/canonical-sha256", s.handleCanonicalSHA256)
	s.mux.HandleFunc("/v1/verify-oif-v2", s.handleVerifyOIFv2)
	s.mux.HandleFunc("/v1/eval-rpo", s.handleEvalRPO)
	return s
}

// NewVerifierHTTPHandler returns an http.Handler backed by a default 4 MiB
// VerifierHTTPServer.
func NewVerifierHTTPHandler() http.Handler {
	return NewVerifierHTTPServer(defaultMaxHTTPBodyBytes)
}

// ServeHTTP dispatches HTTP requests while atomically tracking request totals.
func (s *VerifierHTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.requestsTotal.Add(1)
	s.mux.ServeHTTP(w, r)
}

func writeJSONResponse(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeJSONError(w http.ResponseWriter, statusCode int, errCode string, detail string) {
	body := map[string]any{
		"error":                         errCode,
		"physical_execution_authorized": false,
	}
	if detail != "" {
		body["detail"] = detail
	}
	writeJSONResponse(w, statusCode, body)
}

func (s *VerifierHTTPServer) readBoundedBody(w http.ResponseWriter, r *http.Request) ([]byte, int, string) {
	if r.Body == nil {
		return nil, http.StatusBadRequest, "empty_request_body"
	}
	limited := http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	defer limited.Close()

	raw, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.rejectedOversize.Add(1)
			s.verifyFailed.Add(1)
			return nil, http.StatusRequestEntityTooLarge, "request_body_too_large"
		}
		s.verifyFailed.Add(1)
		return nil, http.StatusBadRequest, fmt.Sprintf("body_read_error:%v", err)
	}
	return raw, 0, ""
}

func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty JSON payload")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, fmt.Errorf("expected JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON content")
	}
	return obj, nil
}

func writeTempFileClosed(pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (s *VerifierHTTPServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "expected GET")
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status":                        "ok",
		"service":                       httpDaemonServiceName,
		"physical_execution_authorized": false,
	})
}

func (s *VerifierHTTPServer) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "expected GET")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(
		w,
		"# HELP gpai_verifier_requests_total Total HTTP requests handled by the GPAI OIF verifier daemon.\n"+
			"# TYPE gpai_verifier_requests_total counter\n"+
			"gpai_verifier_requests_total %d\n"+
			"# HELP gpai_verifier_passed_total Total verification requests that passed.\n"+
			"# TYPE gpai_verifier_passed_total counter\n"+
			"gpai_verifier_passed_total %d\n"+
			"# HELP gpai_verifier_failed_total Total verification requests that failed or were rejected.\n"+
			"# TYPE gpai_verifier_failed_total counter\n"+
			"gpai_verifier_failed_total %d\n"+
			"# HELP gpai_verifier_rejected_oversize_total Total HTTP requests rejected for exceeding max body bytes.\n"+
			"# TYPE gpai_verifier_rejected_oversize_total counter\n"+
			"gpai_verifier_rejected_oversize_total %d\n"+
			"# HELP gpai_verifier_physical_execution_authorized Non-actuation safety invariant (always 0).\n"+
			"# TYPE gpai_verifier_physical_execution_authorized gauge\n"+
			"gpai_verifier_physical_execution_authorized 0\n",
		s.requestsTotal.Load(),
		s.verifyPassed.Load(),
		s.verifyFailed.Load(),
		s.rejectedOversize.Load(),
	)
}

func (s *VerifierHTTPServer) handleCanonicalSHA256(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.verifyFailed.Add(1)
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "expected POST")
		return
	}
	raw, errStatus, errCode := s.readBoundedBody(w, r)
	if errStatus != 0 {
		writeJSONError(w, errStatus, errCode, "")
		return
	}
	reqObj, err := decodeStrictJSONObject(raw)
	if err != nil {
		s.verifyFailed.Add(1)
		writeJSONError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	payloadVal, hasPayload := reqObj["payload"]
	if !hasPayload {
		s.verifyFailed.Add(1)
		writeJSONError(w, http.StatusBadRequest, "missing_payload", "JSON object must contain a 'payload' key")
		return
	}

	var digest string
	if payloadMap, ok := payloadVal.(map[string]any); ok {
		digest, err = canonicalSHA256(payloadMap)
	} else {
		var buf bytes.Buffer
		err = writeCanonicalJSON(&buf, payloadVal)
		if err == nil {
			digest = sha256Hex(buf.Bytes())
		}
	}
	if err != nil {
		s.verifyFailed.Add(1)
		writeJSONError(w, http.StatusBadRequest, "canonical_hash_error", err.Error())
		return
	}

	s.verifyPassed.Add(1)
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"sha256":                        digest,
		"physical_execution_authorized": false,
	})
}

func (s *VerifierHTTPServer) handleVerifyOIFv2(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.verifyFailed.Add(1)
		w.Header().Set("Allow", http.MethodPost)
		writeJSONResponse(w, http.StatusMethodNotAllowed, map[string]any{
			"verified":                      false,
			"error":                         "method_not_allowed",
			"physical_execution_authorized": false,
		})
		return
	}
	raw, errStatus, errCode := s.readBoundedBody(w, r)
	if errStatus != 0 {
		writeJSONResponse(w, errStatus, map[string]any{
			"verified":                      false,
			"error":                         errCode,
			"physical_execution_authorized": false,
		})
		return
	}
	reqObj, err := decodeStrictJSONObject(raw)
	if err != nil {
		s.verifyFailed.Add(1)
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"verified":                      false,
			"error":                         "invalid_json",
			"detail":                        err.Error(),
			"physical_execution_authorized": false,
		})
		return
	}

	bundleB64, ok := reqObj["bundle_base64"].(string)
	if !ok || strings.TrimSpace(bundleB64) == "" {
		s.verifyFailed.Add(1)
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"verified":                      false,
			"error":                         "missing_bundle_base64",
			"physical_execution_authorized": false,
		})
		return
	}

	bundleBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(bundleB64))
	if err != nil {
		s.verifyFailed.Add(1)
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"verified":                      false,
			"error":                         "invalid_bundle_base64",
			"detail":                        err.Error(),
			"physical_execution_authorized": false,
		})
		return
	}

	bundleTmpPath, err := writeTempFileClosed("gpai-oif-v2-*.tar.gz", bundleBytes)
	if err != nil {
		s.verifyFailed.Add(1)
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"verified":                      false,
			"error":                         "temp_bundle_write_failed",
			"detail":                        err.Error(),
			"physical_execution_authorized": false,
		})
		return
	}
	defer os.Remove(bundleTmpPath)

	pubTmpPath := ""
	if pubRaw, exists := reqObj["pubkey_pem"]; exists && pubRaw != nil {
		pubPEM, isStr := pubRaw.(string)
		if !isStr {
			s.verifyFailed.Add(1)
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"verified":                      false,
				"error":                         "invalid_pubkey_pem",
				"physical_execution_authorized": false,
			})
			return
		}
		if strings.TrimSpace(pubPEM) != "" {
			pubTmpPath, err = writeTempFileClosed("gpai-oif-v2-pub-*.pem", []byte(pubPEM))
			if err != nil {
				s.verifyFailed.Add(1)
				writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
					"verified":                      false,
					"error":                         "temp_pubkey_write_failed",
					"detail":                        err.Error(),
					"physical_execution_authorized": false,
				})
				return
			}
			defer os.Remove(pubTmpPath)
		}
	}

	res := verifyOIFv2Bundle(bundleTmpPath, pubTmpPath)
	resp := httpOIFv2VerifyResponse{
		VerifyResult:                res,
		PhysicalExecutionAuthorized: false,
	}
	if res.Verified {
		s.verifyPassed.Add(1)
		writeJSONResponse(w, http.StatusOK, resp)
		return
	}
	s.verifyFailed.Add(1)
	writeJSONResponse(w, http.StatusUnprocessableEntity, resp)
}

func (s *VerifierHTTPServer) handleEvalRPO(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.verifyFailed.Add(1)
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "expected POST")
		return
	}
	raw, errStatus, errCode := s.readBoundedBody(w, r)
	if errStatus != 0 {
		writeJSONError(w, errStatus, errCode, "")
		return
	}
	root, err := decodeStrictJSONObject(raw)
	if err != nil {
		s.verifyFailed.Add(1)
		writeJSONError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	cfg := defaultSpaceRPOConfigGo()
	if rawCfg, ok := root["config"].(map[string]any); ok {
		cfg, err = rpoConfigFromJSONStrict(rawCfg)
		if err != nil {
			s.verifyFailed.Add(1)
			writeJSONError(w, http.StatusBadRequest, "invalid_rpo_config", err.Error())
			return
		}
	} else if rawEnv, ok := root["envelope"].(map[string]any); ok {
		cfg, err = rpoConfigFromJSONStrict(rawEnv)
		if err != nil {
			s.verifyFailed.Add(1)
			writeJSONError(w, http.StatusBadRequest, "invalid_rpo_envelope", err.Error())
			return
		}
	}

	tickObj := root
	if rawIn, ok := root["input"].(map[string]any); ok {
		tickObj = rawIn
	}
	parsed, err := parseRPOTickObject(tickObj, 0)
	if err != nil {
		s.verifyFailed.Add(1)
		writeJSONError(w, http.StatusBadRequest, "invalid_rpo_tick", err.Error())
		return
	}

	out := evalSpaceRPOShield(cfg, parsed.Input)
	s.verifyPassed.Add(1)
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"verifier":                      httpDaemonServiceName,
		"embodiment":                    "rpo",
		"reason":                        rtStatusReason(out.StatusCode),
		"output":                        out,
		"physical_execution_authorized": false,
	})
}
