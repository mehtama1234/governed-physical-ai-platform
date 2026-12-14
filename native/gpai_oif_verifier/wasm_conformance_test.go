package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var expectedWASMMagicHeader = []byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}

// TestWASMEntryASTAndBuildTagConformance parses wasm_entry.go using Go's stdlib
// go/parser + go/token without requiring js/wasm compilation, ensuring the
// build guard, syscall/js import, JS-exported callbacks, and fail-closed
// physical_execution_authorized=false invariant remain intact.
func TestWASMEntryASTAndBuildTagConformance(t *testing.T) {
	srcBytes, err := os.ReadFile("wasm_entry.go")
	if err != nil {
		t.Fatalf("failed to read wasm_entry.go: %v", err)
	}
	src := string(srcBytes)

	// 1. Verify strict //go:build js && wasm guard near top of file.
	firstLines := strings.Split(src, "\n")
	if len(firstLines) == 0 || strings.TrimSpace(firstLines[0]) != "//go:build js && wasm" {
		t.Fatalf("wasm_entry.go must begin with //go:build js && wasm, got %q", firstLines[0])
	}

	// 2. Parse AST using go/token + go/parser.
	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, "wasm_entry.go", srcBytes, parser.ParseComments)
	if err != nil {
		t.Fatalf("failed to parse wasm_entry.go AST: %v", err)
	}
	if fileAST.Name == nil || fileAST.Name.Name != "main" {
		t.Fatalf("expected package main in wasm_entry.go, got %v", fileAST.Name)
	}

	// 3. Verify syscall/js import is present and no third-party imports exist.
	hasSyscallJS := false
	for _, imp := range fileAST.Imports {
		importPath := strings.Trim(imp.Path.Value, `"`)
		if importPath == "syscall/js" {
			hasSyscallJS = true
		}
		// Stdlib packages never contain a domain dot in the first path segment.
		firstSeg := strings.SplitN(importPath, "/", 2)[0]
		if strings.Contains(firstSeg, ".") {
			t.Fatalf("wasm_entry.go must be zero-dependency stdlib only; found third-party import %q", importPath)
		}
	}
	if !hasSyscallJS {
		t.Fatalf("wasm_entry.go must import syscall/js")
	}

	// 4. Verify required Go functions exist in AST.
	declaredFuncs := make(map[string]bool)
	for _, decl := range fileAST.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name != nil {
			declaredFuncs[fn.Name.Name] = true
		}
	}
	requiredFuncs := []string{
		"verifyOIFv2BytesInMemory",
		"jsVerifyOIFv2Bytes",
		"jsEvalSpaceRPOJSON",
		"jsCanonicalSHA256",
		"init",
	}
	for _, fnName := range requiredFuncs {
		if !declaredFuncs[fnName] {
			t.Fatalf("wasm_entry.go missing required function %q", fnName)
		}
	}

	// 5. Verify init() registers all expected JS global verifier entrypoints.
	registeredJSGlobals := make(map[string]bool)
	ast.Inspect(fileAST, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel == nil || sel.Sel.Name != "Set" || len(call.Args) < 2 {
			return true
		}
		if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			registeredJSGlobals[strings.Trim(lit.Value, `"`)] = true
		}
		return true
	})

	expectedJSGlobals := []string{
		"gpaiVerifyOIFv2Bytes",
		"gpaiEvalSpaceRPOJSON",
		"gpaiCanonicalSHA256",
	}
	for _, g := range expectedJSGlobals {
		if !registeredJSGlobals[g] {
			t.Fatalf("wasm_entry.go init() missing JS global registration %q (found: %v)", g, registeredJSGlobals)
		}
	}

	// 6. Verify physical_execution_authorized is never set to true in wasm_entry.go.
	if strings.Contains(src, "PhysicalExecutionAuthorized: true") ||
		strings.Contains(src, `"physical_execution_authorized": true`) ||
		strings.Contains(src, `"physical_execution_authorized":true`) {
		t.Fatalf("wasm_entry.go must never set physical_execution_authorized to true")
	}
	if !strings.Contains(src, `"physical_execution_authorized": false`) {
		t.Fatalf("wasm_entry.go must explicitly enforce physical_execution_authorized: false")
	}
}

// TestWASMUnderlyingVerifierAndDiffRouterConformance exercises the exact native
// Go verification, RFC-8785 canonical hashing, RPO shield, and multi-embodiment
// universal diff router functions that back the WASM verifier, confirming clean
// round-trip passes, tampered fail-closed rejections, and
// physical_execution_authorized == false across all cases.
func TestWASMUnderlyingVerifierAndDiffRouterConformance(t *testing.T) {
	// 1. Canonical RFC-8785 SHA-256 determinism & tamper sensitivity (backs gpaiCanonicalSHA256).
	cleanObj, err := decodeJSONObject([]byte(`{"b":2,"a":1,"physical_execution_authorized":false}`))
	if err != nil {
		t.Fatalf("decodeJSONObject(cleanObj) failed: %v", err)
	}
	reorderedObj, err := decodeJSONObject([]byte(`{"physical_execution_authorized":false,"a":1,"b":2}`))
	if err != nil {
		t.Fatalf("decodeJSONObject(reorderedObj) failed: %v", err)
	}
	tamperedObj, err := decodeJSONObject([]byte(`{"b":3,"a":1,"physical_execution_authorized":false}`))
	if err != nil {
		t.Fatalf("decodeJSONObject(tamperedObj) failed: %v", err)
	}
	h1, err := canonicalSHA256(cleanObj)
	if err != nil {
		t.Fatalf("canonicalSHA256(cleanObj) failed: %v", err)
	}
	h2, err := canonicalSHA256(reorderedObj)
	if err != nil {
		t.Fatalf("canonicalSHA256(reorderedObj) failed: %v", err)
	}
	hTampered, err := canonicalSHA256(tamperedObj)
	if err != nil {
		t.Fatalf("canonicalSHA256(tamperedObj) failed: %v", err)
	}
	if len(h1) != 64 || h1 != h2 {
		t.Fatalf("expected deterministic 64-hex RFC-8785 digest, got h1=%q h2=%q", h1, h2)
	}
	if h1 == hTampered {
		t.Fatalf("tampered payload must produce distinct canonical SHA-256")
	}

	// 2. Orbital RPO shield evaluation (backs gpaiEvalSpaceRPOJSON).
	rpoCfg := defaultSpaceRPOConfigGo()
	nominalTicks := sampleNominalRPOTicks()
	nominalJSON, err := json.Marshal(nominalTicks[0])
	if err != nil {
		t.Fatalf("marshal nominal RPO tick failed: %v", err)
	}
	nominalDecoded, err := decodeJSONObject(nominalJSON)
	if err != nil {
		t.Fatalf("decodeJSONObject nominal RPO tick failed: %v", err)
	}
	parsedNominal, err := parseRPOTickObject(nominalDecoded, 0)
	if err != nil {
		t.Fatalf("parseRPOTickObject nominal failed: %v", err)
	}
	outNominal := evalSpaceRPOShield(rpoCfg, parsedNominal.Input)
	if outNominal.StatusCode >= rtFallbackEstop {
		t.Fatalf("expected nominal RPO tick not to fail-closed, got status=%d (%s)", outNominal.StatusCode, rtStatusReason(outNominal.StatusCode))
	}

	// Tampered / E-stop RPO tick must fail closed.
	estopTick := make(map[string]any, len(nominalTicks[0]))
	for k, v := range nominalTicks[0] {
		estopTick[k] = v
	}
	estopTick["estop_tripped"] = true
	estopJSON, err := json.Marshal(estopTick)
	if err != nil {
		t.Fatalf("marshal estop RPO tick failed: %v", err)
	}
	estopDecoded, err := decodeJSONObject(estopJSON)
	if err != nil {
		t.Fatalf("decodeJSONObject estop RPO tick failed: %v", err)
	}
	parsedEstop, err := parseRPOTickObject(estopDecoded, 1)
	if err != nil {
		t.Fatalf("parseRPOTickObject estop failed: %v", err)
	}
	outEstop := evalSpaceRPOShield(rpoCfg, parsedEstop.Input)
	if outEstop.StatusCode != rtFallbackEstop {
		t.Fatalf("expected estop RPO tick to trigger rtFallbackEstop, got status=%d (%s)", outEstop.StatusCode, rtStatusReason(outEstop.StatusCode))
	}

	// 3. OIF-v2 verification clean vs tampered bundle (backs gpaiVerifyOIFv2Bytes).
	corpusDir := filepath.Join("..", "..", "corpus", "oif_v2_conformance")
	cleanBundle := filepath.Join(corpusDir, "01_valid_unsigned_multisensor.tar.gz")
	resClean := verifyOIFv2Bundle(cleanBundle, "")
	if !resClean.Verified || !resClean.ManifestValid || !resClean.ArchiveIntegrity || !resClean.TraceChainValid {
		t.Fatalf("expected clean OIF-v2 bundle to verify, got %+v", resClean)
	}

	// Mutate a byte in a copy of the clean bundle and verify fail-closed rejection.
	rawClean, err := os.ReadFile(cleanBundle)
	if err != nil {
		t.Fatalf("read clean OIF-v2 bundle failed: %v", err)
	}
	tamperedBytes := append([]byte(nil), rawClean...)
	tamperedBytes[len(tamperedBytes)/2] ^= 0xFF
	tamperedPath := filepath.Join(t.TempDir(), "tampered_oif_v2.tar.gz")
	if err := os.WriteFile(tamperedPath, tamperedBytes, 0o644); err != nil {
		t.Fatalf("write tampered bundle failed: %v", err)
	}
	resTampered := verifyOIFv2Bundle(tamperedPath, "")
	if resTampered.Verified {
		t.Fatalf("expected tampered OIF-v2 bundle to be rejected fail-closed, got %+v", resTampered)
	}

	// 4. Universal diff router across all 7 trace-routed embodiments (clean + tampered/regression).
	dir := t.TempDir()
	cases := []struct {
		emb   string
		write func(path string)
	}{
		{"6dof", func(p string) { writeQuad3DNDJSON(t, p, sampleNominalArm6DOFTicks()) }},
		{"zmp", func(p string) { writeZMPNDJSON(t, p, sampleNominalZMPTicks()) }},
		{"quad3d", func(p string) { writeQuad3DNDJSON(t, p, sampleNominalQuad3DTicks()) }},
		{"swarm", func(p string) { writeSwarmNDJSON(t, p, sampleNominalSwarmTicks()) }},
		{"auv", func(p string) { writeAUVNDJSON(t, p, sampleNominalAUVTicks()) }},
		{"surgical", func(p string) { writeSurgicalNDJSON(t, p, sampleNominalSurgicalTicks()) }},
		{"rpo", func(p string) { writeRPONDJSON(t, p, sampleNominalRPOTicks()) }},
	}

	for _, tc := range cases {
		t.Run("universal_diff_"+tc.emb, func(t *testing.T) {
			tracePath := filepath.Join(dir, tc.emb+"_clean.jsonl")
			tc.write(tracePath)

			opts := defaultUniversalDiffOptions()
			opts.Embodiment = "auto"
			opts.BaselinePath = tracePath
			opts.CandidatePath = tracePath

			rep1, err := runUniversalDiffPolicy(opts)
			if err != nil {
				t.Fatalf("runUniversalDiffPolicy(%s) error: %v", tc.emb, err)
			}
			rep2, err := runUniversalDiffPolicy(opts)
			if err != nil {
				t.Fatalf("runUniversalDiffPolicy(%s) second run error: %v", tc.emb, err)
			}
			if rep1.Embodiment != tc.emb || !rep1.AutoDetected || !rep1.Passed {
				t.Fatalf("unexpected clean universal diff report for %s: %+v", tc.emb, rep1)
			}
			if rep1.PhysicalExecutionAuthorized {
				t.Fatalf("physical_execution_authorized must be false for %s", tc.emb)
			}
			if len(rep1.ReportSHA256) != 64 || rep1.ReportSHA256 != rep2.ReportSHA256 {
				t.Fatalf("expected deterministic 64-hex report_sha256 for %s, got %q vs %q", tc.emb, rep1.ReportSHA256, rep2.ReportSHA256)
			}
		})
	}

	// Tampered candidate trace (corrupted JSON) must fail closed with physical_execution_authorized == false.
	basePath := filepath.Join(dir, "rpo_clean.jsonl")
	badCandPath := filepath.Join(dir, "rpo_corrupt.jsonl")
	if err := os.WriteFile(badCandPath, []byte("{not-valid-json\n"), 0o644); err != nil {
		t.Fatalf("write corrupt candidate failed: %v", err)
	}
	badOpts := defaultUniversalDiffOptions()
	badOpts.Embodiment = "rpo"
	badOpts.BaselinePath = basePath
	badOpts.CandidatePath = badCandPath
	badRep, badErr := runUniversalDiffPolicy(badOpts)
	if badErr == nil || badRep.Passed || badRep.PhysicalExecutionAuthorized {
		t.Fatalf("expected corrupt candidate trace to fail closed, got err=%v rep=%+v", badErr, badRep)
	}
}

// TestGOOSjsGOARCHwasmBuildAndMagicHeader compiles the package with
// GOOS=js GOARCH=wasm into t.TempDir() and validates the resulting WebAssembly
// binary magic header (\x00asm\x01\x00\x00\x00) and SHA-256 digest.
func TestGOOSjsGOARCHwasmBuildAndMagicHeader(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go binary not found on PATH: %v", err)
	}

	outPath := filepath.Join(t.TempDir(), "gpai_oif_verifier.wasm")
	cmd := exec.Command(goBin, "build", "-o", outPath, ".")

	// Preserve existing environment (PATH, GOCACHE, SYSTEMROOT on Windows, etc.)
	// while overriding GOOS and GOARCH cleanly.
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GOOS=") || strings.HasPrefix(kv, "GOARCH=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GOOS=js", "GOARCH=wasm")
	cmd.Env = env

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GOOS=js GOARCH=wasm go build failed: %v\noutput:\n%s", err, string(out))
	}

	wasmBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read compiled wasm binary %s: %v", outPath, err)
	}
	if len(wasmBytes) < 1024 {
		t.Fatalf("compiled wasm binary unexpectedly small: %d bytes", len(wasmBytes))
	}
	if !bytes.HasPrefix(wasmBytes, expectedWASMMagicHeader) {
		t.Fatalf("invalid WASM magic header: got %x want %x", wasmBytes[:8], expectedWASMMagicHeader)
	}

	digest := sha256.Sum256(wasmBytes)
	digestHex := hex.EncodeToString(digest[:])
	if len(digestHex) != 64 {
		t.Fatalf("unexpected SHA-256 digest length: %q", digestHex)
	}
}
