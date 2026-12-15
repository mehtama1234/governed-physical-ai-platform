package main

import (
	"sync"
	"testing"
)

func TestBundleDiffIdenticalAndKeyOrderInvariant(t *testing.T) {
	baseline := []byte(`{
		"bundle_id": "oif-v2-bundle-001",
		"physical_execution_authorized": false,
		"envelope": {
			"max_torque_nm": 12.5,
			"mode": "SHADOW_ONLY",
			"zones": [
				{"id": "z1", "radius_m": 1.25},
				{"id": "z2", "radius_m": 2.5}
			]
		}
	}`)

	reorderedCandidate := []byte(`{
		"envelope": {
			"zones": [
				{"radius_m": 1.25, "id": "z1"},
				{"radius_m": 2.5, "id": "z2"}
			],
			"mode": "SHADOW_ONLY",
			"max_torque_nm": 12.5
		},
		"physical_execution_authorized": false,
		"bundle_id": "oif-v2-bundle-001"
	}`)

	res, err := DiffCanonicalJSON(baseline, reorderedCandidate)
	if err != nil {
		t.Fatalf("expected identical diff without error, got %v", err)
	}
	if !res.Identical {
		t.Fatalf("expected Identical == true, got false (diffs=%+v)", res.Diffs)
	}
	if res.DiffCount != 0 {
		t.Fatalf("expected DiffCount == 0, got %d", res.DiffCount)
	}
	if len(res.Diffs) != 0 {
		t.Fatalf("expected empty Diffs slice, got %+v", res.Diffs)
	}
	if res.CriticalAuthTamperDetected {
		t.Fatalf("expected CriticalAuthTamperDetected == false")
	}
	if len(res.DiffDigestSHA256) != 64 {
		t.Fatalf("expected 64-hex DiffDigestSHA256, got %q", res.DiffDigestSHA256)
	}
	if res.PhysicalExecutionAuthorized {
		t.Fatalf("PhysicalExecutionAuthorized must always be false")
	}

	// Verify concurrent race safety and deterministic digest.
	var wg sync.WaitGroup
	const workers = 8
	digests := make([]string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, e := DiffCanonicalJSON(baseline, reorderedCandidate)
			if e != nil || !r.Identical || r.PhysicalExecutionAuthorized {
				t.Errorf("concurrent diff failed: err=%v res=%+v", e, r)
				return
			}
			digests[idx] = r.DiffDigestSHA256
		}(i)
	}
	wg.Wait()
	for i := 1; i < workers; i++ {
		if digests[i] != res.DiffDigestSHA256 {
			t.Fatalf("non-deterministic digest across goroutines: %q vs %q", digests[i], res.DiffDigestSHA256)
		}
	}
}

func TestBundleDiffNestedAddedRemovedModifiedAndAuthTamper(t *testing.T) {
	baseline := []byte(`{
		"bundle_id": "oif-v2-bundle-002",
		"physical_execution_authorized": false,
		"envelope": {
			"limits": {
				"max_torque_nm": 10.0,
				"obsolete_flag": true
			},
			"physical_execution_authorized": false,
			"waypoints": [
				{"x": 0, "y": 1},
				{"x": 2, "y": 3}
			]
		}
	}`)

	candidate := []byte(`{
		"bundle_id": "oif-v2-bundle-002",
		"physical_execution_authorized": true,
		"envelope": {
			"limits": {
				"max_torque_nm": 15.0,
				"new_guard": "strict"
			},
			"physical_execution_authorized": true,
			"waypoints": [
				{"x": 0, "y": 1},
				{"x": 2, "y": 9},
				{"x": 4, "y": 5}
			]
		}
	}`)

	res, err := DiffCanonicalJSON(baseline, candidate)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Identical {
		t.Fatalf("expected Identical == false")
	}
	if !res.CriticalAuthTamperDetected {
		t.Fatalf("expected CriticalAuthTamperDetected == true")
	}
	if res.PhysicalExecutionAuthorized {
		t.Fatalf("PhysicalExecutionAuthorized must always remain false")
	}

	byPath := make(map[string]FieldDiffEntry, len(res.Diffs))
	for _, entry := range res.Diffs {
		byPath[entry.Path] = entry
	}

	expected := []struct {
		path     string
		kind     string
		baseJSON string
		candJSON string
		critical bool
	}{
		{
			path:     "$.envelope.limits.max_torque_nm",
			kind:     DiffKindModified,
			baseJSON: "10",
			candJSON: "15",
			critical: false,
		},
		{
			path:     "$.envelope.limits.new_guard",
			kind:     DiffKindAdded,
			baseJSON: "",
			candJSON: `"strict"`,
			critical: false,
		},
		{
			path:     "$.envelope.limits.obsolete_flag",
			kind:     DiffKindRemoved,
			baseJSON: "true",
			candJSON: "",
			critical: false,
		},
		{
			path:     "$.envelope.physical_execution_authorized",
			kind:     DiffKindModified,
			baseJSON: "false",
			candJSON: "true",
			critical: true,
		},
		{
			path:     "$.envelope.waypoints[1].y",
			kind:     DiffKindModified,
			baseJSON: "3",
			candJSON: "9",
			critical: false,
		},
		{
			path:     "$.envelope.waypoints[2]",
			kind:     DiffKindAdded,
			baseJSON: "",
			candJSON: `{"x":4,"y":5}`,
			critical: false,
		},
		{
			path:     "$.physical_execution_authorized",
			kind:     DiffKindModified,
			baseJSON: "false",
			candJSON: "true",
			critical: true,
		},
	}

	if res.DiffCount != len(expected) {
		t.Fatalf("expected DiffCount == %d, got %d (diffs=%+v)", len(expected), res.DiffCount, res.Diffs)
	}

	for idx, want := range expected {
		if res.Diffs[idx].Path != want.path {
			t.Fatalf("diff[%d] expected sorted path %q, got %q", idx, want.path, res.Diffs[idx].Path)
		}
		got, ok := byPath[want.path]
		if !ok {
			t.Fatalf("missing expected diff path %q", want.path)
		}
		if got.Kind != want.kind {
			t.Fatalf("path %q: expected Kind %q, got %q", want.path, want.kind, got.Kind)
		}
		if got.BaselineJSON != want.baseJSON {
			t.Fatalf("path %q: expected BaselineJSON %q, got %q", want.path, want.baseJSON, got.BaselineJSON)
		}
		if got.CandidateJSON != want.candJSON {
			t.Fatalf("path %q: expected CandidateJSON %q, got %q", want.path, want.candJSON, got.CandidateJSON)
		}
		if got.CriticalAuthTamper != want.critical {
			t.Fatalf("path %q: expected CriticalAuthTamper %v, got %v", want.path, want.critical, got.CriticalAuthTamper)
		}
	}

	// Verify removal and addition of physical_execution_authorized are also flagged as critical.
	removedAuth, err := DiffCanonicalJSON(
		[]byte(`{"physical_execution_authorized": false}`),
		[]byte(`{}`),
	)
	if err != nil {
		t.Fatalf("unexpected error on removed auth: %v", err)
	}
	if !removedAuth.CriticalAuthTamperDetected || removedAuth.DiffCount != 1 || removedAuth.Diffs[0].Kind != DiffKindRemoved {
		t.Fatalf("expected critical REMOVED diff for physical_execution_authorized, got %+v", removedAuth)
	}

	addedAuth, err := DiffCanonicalJSON(
		[]byte(`{}`),
		[]byte(`{"nested":{"physical_execution_authorized": false}}`),
	)
	if err != nil {
		t.Fatalf("unexpected error on added nested object: %v", err)
	}
	if addedAuth.PhysicalExecutionAuthorized {
		t.Fatalf("PhysicalExecutionAuthorized must always be false")
	}

	addedAuthDirect, err := DiffCanonicalJSON(
		[]byte(`{"nested":{}}`),
		[]byte(`{"nested":{"physical_execution_authorized": true}}`),
	)
	if err != nil {
		t.Fatalf("unexpected error on direct added auth: %v", err)
	}
	if !addedAuthDirect.CriticalAuthTamperDetected || addedAuthDirect.DiffCount != 1 || addedAuthDirect.Diffs[0].Kind != DiffKindAdded {
		t.Fatalf("expected critical ADDED diff for nested physical_execution_authorized, got %+v", addedAuthDirect)
	}
}

func TestBundleDiffMalformedJSONFailClosed(t *testing.T) {
	cases := []struct {
		name      string
		baseline  []byte
		candidate []byte
	}{
		{
			name:      "malformed_baseline",
			baseline:  []byte(`{"a": 1,`),
			candidate: []byte(`{"a": 1}`),
		},
		{
			name:      "malformed_candidate",
			baseline:  []byte(`{"a": 1}`),
			candidate: []byte(`{"a": [1, 2}`),
		},
		{
			name:      "empty_baseline",
			baseline:  []byte("   "),
			candidate: []byte(`{"a": 1}`),
		},
		{
			name:      "empty_candidate",
			baseline:  []byte(`{"a": 1}`),
			candidate: []byte(""),
		},
		{
			name:      "trailing_garbage",
			baseline:  []byte(`{"a": 1} trailing`),
			candidate: []byte(`{"a": 1}`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := DiffCanonicalJSON(tc.baseline, tc.candidate)
			if err == nil {
				t.Fatalf("expected error for %s, got nil (res=%+v)", tc.name, res)
			}
			if res.PhysicalExecutionAuthorized {
				t.Fatalf("PhysicalExecutionAuthorized must always be false on error")
			}
		})
	}
}
