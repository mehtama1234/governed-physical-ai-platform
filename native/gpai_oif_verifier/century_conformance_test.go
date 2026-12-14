// Native Go Century Unified Conformance Suite (GPAI v100.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies).
// Safe for Linux, macOS (amd64/arm64), and Windows under `go test -race ./...`.
// Always enforces physical_execution_authorized: false.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var centuryRequiredCoreFiles = []string{
	"diff_policy.go",
	"arm6dof.go",
	"zmp.go",
	"quad3d.go",
	"swarm.go",
	"auv.go",
	"surgical.go",
	"rpo.go",
	"universal_diff.go",
	"wasm_entry.go",
	"http_verifier.go",
	"ndjson_stream.go",
}

var centuryWASMMagicHeader = []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}

// TestCenturyZeroExternalDependencies parses go.mod and verifies zero require
// directives so the native Go verifier remains strictly pure Go stdlib.
func TestCenturyZeroExternalDependencies(t *testing.T) {
	raw, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatalf("failed to read go.mod: %v", err)
	}

	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(content, "\n")

	var (
		hasModuleDirective bool
		hasGoDirective     bool
		requireDirectives  []string
		inRequireBlock     bool
	)

	for idx, line := range lines {
		code := line
		if commentIdx := strings.Index(code, "//"); commentIdx >= 0 {
			code = code[:commentIdx]
		}
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}

		if inRequireBlock {
			if trimmed == ")" {
				inRequireBlock = false
				continue
			}
			requireDirectives = append(requireDirectives, fmt.Sprintf("line %d: %s", idx+1, trimmed))
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}

		switch fields[0] {
		case "module":
			if len(fields) >= 2 && fields[1] == "gpai_oif_verifier" {
				hasModuleDirective = true
			}
		case "go":
			if len(fields) >= 2 {
				hasGoDirective = true
			}
		case "require":
			if len(fields) >= 2 && fields[1] == "(" {
				inRequireBlock = true
			}
			requireDirectives = append(requireDirectives, fmt.Sprintf("line %d: %s", idx+1, trimmed))
		}
	}

	if !hasModuleDirective {
		t.Fatalf("go.mod missing expected 'module gpai_oif_verifier' directive")
	}
	if !hasGoDirective {
		t.Fatalf("go.mod missing 'go <version>' directive")
	}
	if len(requireDirectives) > 0 {
		t.Fatalf("go.mod must have zero require directives (pure stdlib); found: %v", requireDirectives)
	}
}

// TestCenturyNineEmbodimentSourceCoverage verifies that all 12 core Go
// embodiment implementation, universal diff, WASM, HTTP, and NDJSON files exist,
// parse cleanly, belong to package main, and import only Go stdlib packages.
func TestCenturyNineEmbodimentSourceCoverage(t *testing.T) {
	if len(centuryRequiredCoreFiles) != 12 {
		t.Fatalf("expected 12 core Go files in century manifest, got %d", len(centuryRequiredCoreFiles))
	}

	fset := token.NewFileSet()
	for _, filename := range centuryRequiredCoreFiles {
		info, err := os.Stat(filename)
		if err != nil {
			t.Fatalf("required century Go file %q missing or unreadable: %v", filename, err)
		}
		if info.IsDir() || info.Size() == 0 {
			t.Fatalf("required century Go file %q must be a non-empty regular file (dir=%v, size=%d)", filename, info.IsDir(), info.Size())
		}

		srcBytes, err := os.ReadFile(filename)
		if err != nil {
			t.Fatalf("failed to read %q: %v", filename, err)
		}

		fileAST, err := parser.ParseFile(fset, filename, srcBytes, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("failed to parse Go AST for %q: %v", filename, err)
		}
		if fileAST.Name == nil || fileAST.Name.Name != "main" {
			t.Fatalf("file %q must belong to package main, got %v", filename, fileAST.Name)
		}

		for _, imp := range fileAST.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			firstSeg := strings.SplitN(importPath, "/", 2)[0]
			if strings.Contains(firstSeg, ".") {
				t.Fatalf("file %q imports non-stdlib package %q", filename, importPath)
			}
		}
	}
}

// TestCenturyEndToEndHTTPAndNDJSONAndWASM exercises the unified native Go
// surface end-to-end:
//  1. HTTP verification daemon (/healthz, /v1/canonical-sha256, /metrics)
//     enforcing physical_execution_authorized: false.
//  2. Streaming NDJSON verifier over a 250-record hash-chained telemetry stream
//     spanning all 9 embodiments.
//  3. Cross-compilation of GOOS=js GOARCH=wasm binary with WASM magic header validation.
func TestCenturyEndToEndHTTPAndNDJSONAndWASM(t *testing.T) {
	t.Run("HTTPDaemonEndpoints", func(t *testing.T) {
		handler := NewVerifierHTTPHandler()

		// 1. GET /healthz
		recHealth := httptest.NewRecorder()
		reqHealth := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		handler.ServeHTTP(recHealth, reqHealth)
		if recHealth.Code != http.StatusOK {
			t.Fatalf("GET /healthz expected 200, got %d: %s", recHealth.Code, recHealth.Body.String())
		}
		var healthResp map[string]any
		if err := json.Unmarshal(recHealth.Body.Bytes(), &healthResp); err != nil {
			t.Fatalf("failed to decode /healthz JSON: %v", err)
		}
		if healthResp["status"] != "ok" {
			t.Fatalf("expected /healthz status=ok, got %v", healthResp["status"])
		}
		if physAuth, ok := healthResp["physical_execution_authorized"].(bool); !ok || physAuth {
			t.Fatalf("expected /healthz physical_execution_authorized=false, got %v", healthResp["physical_execution_authorized"])
		}

		// 2. POST /v1/canonical-sha256 (deterministic across key orderings)
		bodyA := `{"payload":{"milestone":"v100.0.0","embodiments":9,"actuation":false}}`
		bodyB := `{"payload":{"actuation":false,"embodiments":9,"milestone":"v100.0.0"}}`

		callCanonical := func(body string) string {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/v1/canonical-sha256", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /v1/canonical-sha256 expected 200, got %d: %s", rec.Code, rec.Body.String())
			}
			var resp map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("failed to decode /v1/canonical-sha256 JSON: %v", err)
			}
			if physAuth, ok := resp["physical_execution_authorized"].(bool); !ok || physAuth {
				t.Fatalf("expected /v1/canonical-sha256 physical_execution_authorized=false, got %v", resp["physical_execution_authorized"])
			}
			digest, ok := resp["sha256"].(string)
			if !ok || len(digest) != 64 {
				t.Fatalf("expected 64-char sha256 hex digest, got %v", resp["sha256"])
			}
			return digest
		}

		digestA := callCanonical(bodyA)
		digestB := callCanonical(bodyB)
		if digestA != digestB {
			t.Fatalf("canonical-sha256 must be invariant to key order: %s != %s", digestA, digestB)
		}

		// 3. GET /metrics
		recMetrics := httptest.NewRecorder()
		reqMetrics := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		handler.ServeHTTP(recMetrics, reqMetrics)
		if recMetrics.Code != http.StatusOK {
			t.Fatalf("GET /metrics expected 200, got %d: %s", recMetrics.Code, recMetrics.Body.String())
		}
		metricsBody := recMetrics.Body.String()
		for _, want := range []string{
			"gpai_verifier_requests_total",
			"gpai_verifier_passed_total",
			"gpai_verifier_physical_execution_authorized 0",
		} {
			if !strings.Contains(metricsBody, want) {
				t.Fatalf("/metrics output missing %q:\n%s", want, metricsBody)
			}
		}
	})

	t.Run("NDJSONStream250Records", func(t *testing.T) {
		embodiments := []string{
			"diff_drive",
			"arm6dof",
			"biped_zmp",
			"quad3d",
			"swarm",
			"auv",
			"surgical",
			"space_rpo",
			"universal",
		}

		const recordCount = 250
		var streamBuf bytes.Buffer
		prevHash := NDJSONGenesisHash

		for i := 1; i <= recordCount; i++ {
			emb := embodiments[(i-1)%len(embodiments)]
			robotID := fmt.Sprintf("century-%s-%03d", emb, i)
			payloadSum := sha256.Sum256([]byte(fmt.Sprintf("gpai-v100-frame-%d-%s", i, emb)))
			payloadHex := hex.EncodeToString(payloadSum[:])
			recHash := ComputeNDJSONRecordHash(int64(i), robotID, emb, prevHash, payloadHex, false)

			rec := NDJSONTelemetryRecord{
				Seq:                         int64(i),
				RobotID:                     robotID,
				Embodiment:                  emb,
				PrevHash:                    prevHash,
				PayloadSHA256:               payloadHex,
				RecordHash:                  recHash,
				PhysicalExecutionAuthorized: false,
			}
			encoded, err := json.Marshal(rec)
			if err != nil {
				t.Fatalf("failed to marshal telemetry record %d: %v", i, err)
			}
			streamBuf.Write(encoded)
			streamBuf.WriteByte('\n')
			prevHash = recHash
		}

		summary := VerifyNDJSONStream(&streamBuf)
		if !summary.Valid {
			t.Fatalf("expected 250-record stream to be valid, failed at line %d (%s)", summary.FailClosedAtLine, summary.FailureReason)
		}
		if summary.TotalRecords != recordCount || summary.VerifiedRecords != recordCount {
			t.Fatalf("expected %d total/verified records, got total=%d verified=%d", recordCount, summary.TotalRecords, summary.VerifiedRecords)
		}
		if summary.FailClosedAtLine != 0 || summary.FailureReason != "" {
			t.Fatalf("expected clean verdict, got fail_closed_at_line=%d reason=%q", summary.FailClosedAtLine, summary.FailureReason)
		}
		if summary.FinalChainHash != prevHash {
			t.Fatalf("final chain hash mismatch: got %q, want %q", summary.FinalChainHash, prevHash)
		}
		if summary.PhysicalExecutionAuthorized {
			t.Fatalf("VerifyNDJSONStream must always enforce PhysicalExecutionAuthorized=false")
		}
	})

	t.Run("WASMBuildAndMagicHeader", func(t *testing.T) {
		wasmPath := filepath.Join(t.TempDir(), "century.wasm")
		cmd := exec.Command("go", "build", "-o", wasmPath, ".")
		cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("GOOS=js GOARCH=wasm go build failed: %v\noutput:\n%s", err, string(output))
		}

		wasmBytes, err := os.ReadFile(wasmPath)
		if err != nil {
			t.Fatalf("failed to read compiled century.wasm: %v", err)
		}
		if len(wasmBytes) < 1024 {
			t.Fatalf("compiled century.wasm unexpectedly small: %d bytes", len(wasmBytes))
		}
		if !bytes.HasPrefix(wasmBytes, centuryWASMMagicHeader) {
			t.Fatalf("century.wasm invalid magic header: got %x, want %x", wasmBytes[:8], centuryWASMMagicHeader)
		}
	})
}
