package main

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

func TestSesquicentennialConformanceMatrixAndRace(t *testing.T) {
	report := RunSesquicentennialConformanceMatrix()

	if report.SchemaVersion != sesquiConformanceSchemaVersion {
		t.Fatalf("expected SchemaVersion %q, got %q", sesquiConformanceSchemaVersion, report.SchemaVersion)
	}
	if report.SubsystemCount != 4 {
		t.Fatalf("expected SubsystemCount == 4, got %d", report.SubsystemCount)
	}
	if report.PassedCount != 4 {
		t.Fatalf("expected PassedCount == 4, got %d", report.PassedCount)
	}
	if !report.AllPassed {
		t.Fatalf("expected AllPassed == true, got false (checks=%+v)", report.Checks)
	}
	if report.TotalFailOpen != 0 {
		t.Fatalf("expected TotalFailOpen == 0, got %d", report.TotalFailOpen)
	}
	if report.PhysicalExecutionAuthorized {
		t.Fatalf("PhysicalExecutionAuthorized must always be false")
	}
	if len(report.MatrixSHA256) != 64 {
		t.Fatalf("expected 64-hex MatrixSHA256, got %q", report.MatrixSHA256)
	}
	if len(report.Checks) != 4 {
		t.Fatalf("expected 4 subsystem checks, got %d", len(report.Checks))
	}

	expectedNames := []string{
		"go_residency_scanner",
		"go_envelope_verifier",
		"go_bundle_diff",
		"go_quorum_receipt",
	}
	for i, wantName := range expectedNames {
		chk := report.Checks[i]
		if chk.Name != wantName {
			t.Fatalf("check[%d] expected Name %q, got %q", i, wantName, chk.Name)
		}
		if !chk.Passed {
			t.Fatalf("check %q failed: %+v", chk.Name, chk)
		}
		if chk.FailOpenCount != 0 {
			t.Fatalf("check %q expected FailOpenCount == 0, got %d", chk.Name, chk.FailOpenCount)
		}
		if len(chk.DigestSHA256) != 64 {
			t.Fatalf("check %q expected 64-hex DigestSHA256, got %q", chk.Name, chk.DigestSHA256)
		}
		if chk.PhysicalExecutionAuthorized {
			t.Fatalf("check %q PhysicalExecutionAuthorized must always be false", chk.Name)
		}
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("failed to marshal SesquiConformanceReport: %v", err)
	}
	encodedStr := string(encoded)
	if !strings.Contains(encodedStr, `"physical_execution_authorized":false`) {
		t.Fatalf("expected physical_execution_authorized:false in JSON output: %s", encodedStr)
	}
	if strings.Contains(encodedStr, `"physical_execution_authorized":true`) {
		t.Fatalf("forbidden physical_execution_authorized:true found in JSON output: %s", encodedStr)
	}

	// Verify 8-goroutine concurrent -race determinism.
	const workers = 8
	var wg sync.WaitGroup
	digests := make([]string, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := RunSesquicentennialConformanceMatrix()
			if r.SubsystemCount != 4 || r.PassedCount != 4 || !r.AllPassed || r.TotalFailOpen != 0 || r.PhysicalExecutionAuthorized {
				t.Errorf("worker %d unexpected matrix verdict: %+v", idx, r)
				return
			}
			for j, chk := range r.Checks {
				if chk.DigestSHA256 != report.Checks[j].DigestSHA256 {
					t.Errorf("worker %d check %q non-deterministic digest: %q vs %q", idx, chk.Name, chk.DigestSHA256, report.Checks[j].DigestSHA256)
					return
				}
			}
			digests[idx] = r.MatrixSHA256
		}(i)
	}
	wg.Wait()

	for i := 0; i < workers; i++ {
		if digests[i] != report.MatrixSHA256 {
			t.Fatalf("non-deterministic MatrixSHA256 across goroutines: worker %d got %q, want %q", i, digests[i], report.MatrixSHA256)
		}
	}
}
