package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSARIFv210PassingReport(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "reports", "pass.sarif")
	sha := strings.Repeat("a", 64)

	if err := WriteSARIFv210Report(
		outPath,
		"swarm_cbf",
		true,
		nil,
		sha,
		"traces/baseline.jsonl",
		"traces/candidate.jsonl",
	); err != nil {
		t.Fatalf("WriteSARIFv210Report passing failed: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read sarif: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal sarif JSON: %v", err)
	}
	if doc["$schema"] != sarifSchemaURI {
		t.Fatalf("unexpected $schema: %v", doc["$schema"])
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("unexpected version: %v", doc["version"])
	}
	rootProps, ok := doc["properties"].(map[string]any)
	if !ok {
		t.Fatalf("missing root properties")
	}
	if pea, ok := rootProps["physical_execution_authorized"].(bool); !ok || pea {
		t.Fatalf("expected root physical_execution_authorized=false, got %v", rootProps["physical_execution_authorized"])
	}
	if rootProps["report_sha256"] != sha {
		t.Fatalf("unexpected root report_sha256: %v", rootProps["report_sha256"])
	}

	runs, ok := doc["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("expected 1 run, got %v", doc["runs"])
	}
	run0 := runs[0].(map[string]any)
	tool := run0["tool"].(map[string]any)
	driver := tool["driver"].(map[string]any)
	if driver["name"] != "gpai-oif-verify" {
		t.Fatalf("expected driver name gpai-oif-verify, got %v", driver["name"])
	}
	results, ok := run0["results"].([]any)
	if !ok || len(results) != 0 {
		t.Fatalf("expected 0 results on pass, got %v", run0["results"])
	}
	runProps := run0["properties"].(map[string]any)
	if pea, ok := runProps["physical_execution_authorized"].(bool); !ok || pea {
		t.Fatalf("expected run physical_execution_authorized=false, got %v", runProps["physical_execution_authorized"])
	}
	if runProps["report_sha256"] != sha {
		t.Fatalf("unexpected run report_sha256: %v", runProps["report_sha256"])
	}
	if passedVal, ok := runProps["passed"].(bool); !ok || !passedVal {
		t.Fatalf("expected run passed=true, got %v", runProps["passed"])
	}
}

func TestSARIFv210RegressedReportAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "regressed.sarif")
	sha := strings.Repeat("b", 64)
	regs := []string{
		"fail_closed_regression:baseline=0,candidate=1,new=1",
		"min_sep_margin_drop_exceeded:0.420000>0.050000",
		"braking_margin_drop_exceeded:0.510000>0.050000",
	}

	if err := WriteSARIFv210Report(
		outPath,
		"swarm_cbf",
		false,
		regs,
		sha,
		"base.jsonl",
		"cand.jsonl",
	); err != nil {
		t.Fatalf("WriteSARIFv210Report regressed failed: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read sarif: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal sarif JSON: %v", err)
	}
	runs := doc["runs"].([]any)
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	if len(results) != len(regs) {
		t.Fatalf("expected %d error results, got %d", len(regs), len(results))
	}
	for i, item := range results {
		res := item.(map[string]any)
		if res["level"] != "error" {
			t.Fatalf("result %d expected level=error, got %v", i, res["level"])
		}
		props := res["properties"].(map[string]any)
		if pea, ok := props["physical_execution_authorized"].(bool); !ok || pea {
			t.Fatalf("result %d expected physical_execution_authorized=false, got %v", i, props["physical_execution_authorized"])
		}
		if props["report_sha256"] != sha {
			t.Fatalf("result %d unexpected report_sha256: %v", i, props["report_sha256"])
		}
		locs, ok := res["locations"].([]any)
		if !ok || len(locs) != 1 {
			t.Fatalf("result %d expected 1 physical location, got %v", i, res["locations"])
		}
	}

	// Fail closed on empty path.
	if err := WriteSARIFv210Report("", "swarm_cbf", true, nil, sha, "b", "c"); err == nil {
		t.Fatalf("expected error on empty outPath")
	}

	// Fail closed: passed=false with empty regressions synthesizes 1 error result.
	synthPath := filepath.Join(dir, "synth.sarif")
	if err := WriteSARIFv210Report(synthPath, "swarm_cbf", false, nil, sha, "b", "c"); err != nil {
		t.Fatalf("WriteSARIFv210Report synth failed: %v", err)
	}
	synthRaw, _ := os.ReadFile(synthPath)
	var synthDoc map[string]any
	if err := json.Unmarshal(synthRaw, &synthDoc); err != nil {
		t.Fatalf("unmarshal synth sarif: %v", err)
	}
	synthResults := synthDoc["runs"].([]any)[0].(map[string]any)["results"].([]any)
	if len(synthResults) != 1 {
		t.Fatalf("expected 1 synthesized error result on passed=false with empty regressions, got %d", len(synthResults))
	}
}

func TestJUnitXMLPassingAndRegressedReports(t *testing.T) {
	dir := t.TempDir()
	sha := strings.Repeat("c", 64)

	t.Run("passing_zero_failures", func(t *testing.T) {
		outPath := filepath.Join(dir, "junit_pass.xml")
		if err := WriteJUnitXMLReport(outPath, "swarm_cbf", true, nil, sha); err != nil {
			t.Fatalf("WriteJUnitXMLReport pass failed: %v", err)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read junit pass: %v", err)
		}
		var suite junitTestSuite
		if err := xml.Unmarshal(raw, &suite); err != nil {
			t.Fatalf("unmarshal junit pass XML: %v", err)
		}
		if suite.Tests != 1 || suite.Failures != 0 || suite.Errors != 0 {
			t.Fatalf("unexpected passing suite counts: %+v", suite)
		}
		if len(suite.TestCases) != 1 || suite.TestCases[0].Failure != nil {
			t.Fatalf("expected 1 passing testcase with nil failure, got %+v", suite.TestCases)
		}
		foundPEA := false
		foundSHA := false
		for _, p := range suite.Properties.Items {
			if p.Name == "physical_execution_authorized" && p.Value == "false" {
				foundPEA = true
			}
			if p.Name == "report_sha256" && p.Value == sha {
				foundSHA = true
			}
		}
		if !foundPEA || !foundSHA {
			t.Fatalf("missing required JUnit properties: %+v", suite.Properties.Items)
		}
	})

	t.Run("regressed_n_failures", func(t *testing.T) {
		outPath := filepath.Join(dir, "junit_fail.xml")
		regs := []string{
			"recovery_unachievable_regression:baseline=0,candidate=1",
			"min_sep_margin_drop_exceeded:0.300000>0.050000",
		}
		if err := WriteJUnitXMLReport(outPath, "swarm_cbf", false, regs, sha); err != nil {
			t.Fatalf("WriteJUnitXMLReport fail failed: %v", err)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read junit fail: %v", err)
		}
		var suite junitTestSuite
		if err := xml.Unmarshal(raw, &suite); err != nil {
			t.Fatalf("unmarshal junit fail XML: %v", err)
		}
		if suite.Tests != len(regs) || suite.Failures != len(regs) || suite.Errors != 0 {
			t.Fatalf("unexpected failing suite counts: %+v", suite)
		}
		for i, tc := range suite.TestCases {
			if tc.Failure == nil {
				t.Fatalf("testcase %d expected failure element", i)
			}
			if tc.Failure.Message != regs[i] {
				t.Fatalf("testcase %d message mismatch: %q vs %q", i, tc.Failure.Message, regs[i])
			}
			if !strings.Contains(tc.Failure.Body, "physical_execution_authorized=false") {
				t.Fatalf("testcase %d failure body missing physical_execution_authorized=false: %q", i, tc.Failure.Body)
			}
		}
	})

	if err := WriteJUnitXMLReport("", "swarm_cbf", true, nil, sha); err == nil {
		t.Fatalf("expected error on empty outPath")
	}
}

func TestSARIFAndJUnitConcurrentRace(t *testing.T) {
	dir := t.TempDir()
	sha := strings.Repeat("d", 64)
	regs := []string{"fail_closed_regression:baseline=0,candidate=1,new=1"}

	const workers = 8
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sPath := filepath.Join(dir, fmt.Sprintf("w%d.sarif", idx))
			jPath := filepath.Join(dir, fmt.Sprintf("w%d.xml", idx))
			if err := WriteSARIFv210Report(sPath, "swarm_cbf", idx%2 == 0, regsIfOdd(idx, regs), sha, "b.jsonl", "c.jsonl"); err != nil {
				errs[idx] = err
				return
			}
			if err := WriteJUnitXMLReport(jPath, "swarm_cbf", idx%2 == 0, regsIfOdd(idx, regs), sha); err != nil {
				errs[idx] = err
				return
			}
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d failed: %v", i, err)
		}
	}
}

func regsIfOdd(idx int, regs []string) []string {
	if idx%2 == 0 {
		return nil
	}
	return regs
}
