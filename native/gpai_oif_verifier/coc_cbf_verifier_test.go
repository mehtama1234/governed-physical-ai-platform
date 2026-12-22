package main

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func assertCoCCBFResultJSONBoundary(t *testing.T, label string, res CoCCBFResult) {
	t.Helper()
	if res.PhysicalExecutionAuthorized {
		t.Fatalf("%s PhysicalExecutionAuthorized must always be false", label)
	}
	if len(res.DigestSHA256) != 64 {
		t.Fatalf("%s expected 64-hex DigestSHA256, got %q", label, res.DigestSHA256)
	}
	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("%s failed to marshal CoCCBFResult: %v", label, err)
	}
	encodedStr := string(encoded)
	if !strings.Contains(encodedStr, `"physical_execution_authorized":false`) {
		t.Fatalf("%s expected physical_execution_authorized:false in JSON: %s", label, encodedStr)
	}
	if strings.Contains(encodedStr, `"physical_execution_authorized":true`) {
		t.Fatalf("%s forbidden physical_execution_authorized:true in JSON: %s", label, encodedStr)
	}
}

func makeValidCoCChain(baseTS int64, stepMS int64) []CoCLinkRecord {
	return []CoCLinkRecord{
		{
			Stage:                       "SENSOR_FRAME",
			Seq:                         1,
			TimestampMS:                 baseTS,
			ParentHash:                  "genesis",
			PayloadHash:                 "hash-sensor-001",
			PhysicalExecutionAuthorized: false,
		},
		{
			Stage:                       "PERCEPTION_STATE",
			Seq:                         2,
			TimestampMS:                 baseTS + stepMS,
			ParentHash:                  "hash-sensor-001",
			PayloadHash:                 "hash-perception-002",
			PhysicalExecutionAuthorized: false,
		},
		{
			Stage:                       "PLANNER_INTENT",
			Seq:                         3,
			TimestampMS:                 baseTS + 2*stepMS,
			ParentHash:                  "hash-perception-002",
			PayloadHash:                 "hash-planner-003",
			PhysicalExecutionAuthorized: false,
		},
		{
			Stage:                       "SHIELD_VERDICT",
			Seq:                         4,
			TimestampMS:                 baseTS + 3*stepMS,
			ParentHash:                  "hash-planner-003",
			PayloadHash:                 "hash-shield-004",
			PhysicalExecutionAuthorized: false,
		},
	}
}

func TestCoCAndCBFVerifierRace(t *testing.T) {
	validExact50 := makeValidCoCChain(1000, 10)
	validExact50[3].TimestampMS = 1050

	latencyExceeded := makeValidCoCChain(1000, 20) // 60 ms > 50 ms

	brokenParentHash := makeValidCoCChain(2000, 10)
	brokenParentHash[2].ParentHash = "hash-tampered-999"

	wrongStageOrder := makeValidCoCChain(3000, 10)
	wrongStageOrder[1].Stage = "PLANNER_INTENT"
	wrongStageOrder[2].Stage = "PERCEPTION_STATE"

	physicalAuthTrue := makeValidCoCChain(4000, 10)
	physicalAuthTrue[3].PhysicalExecutionAuthorized = true

	nonMonotonicSeqAndTS := makeValidCoCChain(5000, 10)
	nonMonotonicSeqAndTS[2].Seq = 2
	nonMonotonicSeqAndTS[2].TimestampMS = 5005

	shortChain := makeValidCoCChain(6000, 10)[:3]

	cocCases := []struct {
		name           string
		chainID        string
		links          []CoCLinkRecord
		wantApproved   bool
		wantViolations []string
	}{
		{
			name:           "valid_coc_chain_30ms",
			chainID:        "coc-valid-001",
			links:          makeValidCoCChain(1000, 10),
			wantApproved:   true,
			wantViolations: []string{},
		},
		{
			name:           "valid_coc_chain_exact_50ms_boundary",
			chainID:        "coc-boundary-002",
			links:          validExact50,
			wantApproved:   true,
			wantViolations: []string{},
		},
		{
			name:           "fail_closed_latency_exceeded_60ms",
			chainID:        "coc-latency-003",
			links:          latencyExceeded,
			wantApproved:   false,
			wantViolations: []string{"LATENCY_BUDGET_EXCEEDED"},
		},
		{
			name:           "fail_closed_broken_parent_hash",
			chainID:        "coc-hash-004",
			links:          brokenParentHash,
			wantApproved:   false,
			wantViolations: []string{"BROKEN_PARENT_HASH"},
		},
		{
			name:           "fail_closed_wrong_stage_order",
			chainID:        "coc-order-005",
			links:          wrongStageOrder,
			wantApproved:   false,
			wantViolations: []string{"INVALID_STAGE_ORDER"},
		},
		{
			name:           "fail_closed_physical_auth_true",
			chainID:        "coc-auth-006",
			links:          physicalAuthTrue,
			wantApproved:   false,
			wantViolations: []string{"PHYSICAL_AUTH_FORBIDDEN"},
		},
		{
			name:           "fail_closed_non_monotonic_seq_and_ts",
			chainID:        "coc-mono-007",
			links:          nonMonotonicSeqAndTS,
			wantApproved:   false,
			wantViolations: []string{"NON_MONOTONIC_SEQ", "NON_MONOTONIC_TIMESTAMP"},
		},
		{
			name:           "fail_closed_incomplete_stage_count",
			chainID:        "coc-short-008",
			links:          shortChain,
			wantApproved:   false,
			wantViolations: []string{"INVALID_STAGE_ORDER"},
		},
	}

	cbfCases := []struct {
		name           string
		scenarioID     string
		agents         []AgentState2D
		safeRadius     float64
		alpha          float64
		wantApproved   bool
		wantViolations []string
	}{
		{
			name:       "valid_cbf_safe_separation_diverging",
			scenarioID: "cbf-safe-001",
			agents: []AgentState2D{
				{AgentID: "ag-1", X: 0.0, Y: 0.0, VX: -0.5, VY: 0.0},
				{AgentID: "ag-2", X: 5.0, Y: 0.0, VX: 0.5, VY: 0.0},
				{AgentID: "ag-3", X: 2.5, Y: 4.5, VX: 0.0, VY: 0.2},
			},
			safeRadius:     2.0,
			alpha:          1.0,
			wantApproved:   true,
			wantViolations: []string{},
		},
		{
			name:       "fail_closed_cbf_closing_margin_violated",
			scenarioID: "cbf-closing-002",
			agents: []AgentState2D{
				{AgentID: "ag-1", X: 0.0, Y: 0.0, VX: 3.0, VY: 0.0},
				{AgentID: "ag-2", X: 2.2, Y: 0.0, VX: -3.0, VY: 0.0},
			},
			safeRadius:     2.0,
			alpha:          1.0,
			wantApproved:   false,
			wantViolations: []string{"CBF_MARGIN_VIOLATED"},
		},
		{
			name:       "fail_closed_cbf_safety_radius_breached",
			scenarioID: "cbf-breach-003",
			agents: []AgentState2D{
				{AgentID: "ag-1", X: 0.0, Y: 0.0, VX: 0.0, VY: 0.0},
				{AgentID: "ag-2", X: 1.0, Y: 0.0, VX: 0.0, VY: 0.0},
			},
			safeRadius:     2.0,
			alpha:          1.0,
			wantApproved:   false,
			wantViolations: []string{"CBF_MARGIN_VIOLATED", "SAFETY_RADIUS_BREACHED"},
		},
		{
			name:       "fail_closed_cbf_nan_agent_state",
			scenarioID: "cbf-nan-004",
			agents: []AgentState2D{
				{AgentID: "ag-1", X: math.NaN(), Y: 0.0, VX: 0.0, VY: 0.0},
				{AgentID: "ag-2", X: 5.0, Y: 0.0, VX: 0.0, VY: 0.0},
			},
			safeRadius:     2.0,
			alpha:          1.0,
			wantApproved:   false,
			wantViolations: []string{"NON_FINITE_STATE"},
		},
		{
			name:       "fail_closed_cbf_insufficient_agents",
			scenarioID: "cbf-single-005",
			agents: []AgentState2D{
				{AgentID: "ag-only", X: 0.0, Y: 0.0, VX: 0.0, VY: 0.0},
			},
			safeRadius:     2.0,
			alpha:          1.0,
			wantApproved:   false,
			wantViolations: []string{"INSUFFICIENT_AGENTS"},
		},
	}

	baselineCoC := make([]CoCCBFResult, len(cocCases))
	for i, tc := range cocCases {
		res := VerifySensorActuatorCoC(tc.chainID, tc.links)
		baselineCoC[i] = res

		if res.SubjectID != tc.chainID {
			t.Fatalf("%s SubjectID mismatch: got %q, want %q", tc.name, res.SubjectID, tc.chainID)
		}
		if res.Approved != tc.wantApproved {
			t.Fatalf("%s Approved mismatch: got %v, want %v (violations=%v)", tc.name, res.Approved, tc.wantApproved, res.Violations)
		}
		if !reflect.DeepEqual(res.Violations, tc.wantViolations) {
			t.Fatalf("%s Violations mismatch: got %v, want %v", tc.name, res.Violations, tc.wantViolations)
		}
		assertCoCCBFResultJSONBoundary(t, tc.name, res)
	}

	baselineCBF := make([]CoCCBFResult, len(cbfCases))
	for i, tc := range cbfCases {
		res := VerifyPairwiseCBF(tc.scenarioID, tc.agents, tc.safeRadius, tc.alpha)
		baselineCBF[i] = res

		if res.SubjectID != tc.scenarioID {
			t.Fatalf("%s SubjectID mismatch: got %q, want %q", tc.name, res.SubjectID, tc.scenarioID)
		}
		if res.Approved != tc.wantApproved {
			t.Fatalf("%s Approved mismatch: got %v, want %v (violations=%v)", tc.name, res.Approved, tc.wantApproved, res.Violations)
		}
		if !reflect.DeepEqual(res.Violations, tc.wantViolations) {
			t.Fatalf("%s Violations mismatch: got %v, want %v", tc.name, res.Violations, tc.wantViolations)
		}
		assertCoCCBFResultJSONBoundary(t, tc.name, res)
	}

	// 8-goroutine concurrent -race determinism check across all CoC and CBF cases.
	const workers = 8
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i, tc := range cocCases {
				got := VerifySensorActuatorCoC(tc.chainID, tc.links)
				if !reflect.DeepEqual(got, baselineCoC[i]) {
					t.Errorf("worker %d coc[%d] mismatch: got %+v, want %+v", workerID, i, got, baselineCoC[i])
					return
				}
			}
			for i, tc := range cbfCases {
				got := VerifyPairwiseCBF(tc.scenarioID, tc.agents, tc.safeRadius, tc.alpha)
				if !reflect.DeepEqual(got, baselineCBF[i]) {
					t.Errorf("worker %d cbf[%d] mismatch: got %+v, want %+v", workerID, i, got, baselineCBF[i])
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
