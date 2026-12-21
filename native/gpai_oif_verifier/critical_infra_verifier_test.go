package main

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func assertContainsViolation(t *testing.T, violations []string, want string) {
	t.Helper()
	for _, v := range violations {
		if v == want {
			return
		}
	}
	t.Fatalf("expected violation %q in %v", want, violations)
}

func TestCriticalInfraVerifierAllDomainsAndRace(t *testing.T) {
	nominalCases := []CriticalInfraCheckInput{
		{
			Domain:                      "AGRI",
			AssetID:                     "tractor-agri-01",
			ClearanceM:                  6.5,
			HazardLevel:                 12.0,
			InterlockOK:                 true,
			PhysicalExecutionAuthorized: false,
		},
		{
			Domain:                      "GRID_HV",
			AssetID:                     "substation-hv-01",
			ClearanceM:                  2.4,
			HazardLevel:                 3.5,
			InterlockOK:                 true,
			PhysicalExecutionAuthorized: false,
		},
		{
			Domain:                      "MINING",
			AssetID:                     "haultruck-mine-01",
			ClearanceM:                  12.0,
			HazardLevel:                 180.0,
			InterlockOK:                 true,
			PhysicalExecutionAuthorized: false,
		},
		{
			Domain:                      "MARITIME",
			AssetID:                     "vessel-usv-01",
			ClearanceM:                  75.0,
			HazardLevel:                 11.0,
			InterlockOK:                 true,
			PhysicalExecutionAuthorized: false,
		},
	}

	baselineNominal := make([]CriticalInfraResult, len(nominalCases))
	for i, tc := range nominalCases {
		res := VerifyCriticalInfraEnvelope(tc)
		baselineNominal[i] = res

		if res.Domain != tc.Domain || res.AssetID != tc.AssetID {
			t.Fatalf("case %d metadata mismatch: got %+v", i, res)
		}
		if !res.Approved {
			t.Fatalf("nominal domain %s expected Approved=true, got violations=%v", tc.Domain, res.Violations)
		}
		if len(res.Violations) != 0 {
			t.Fatalf("nominal domain %s expected empty Violations, got %v", tc.Domain, res.Violations)
		}
		if len(res.DigestSHA256) != 64 {
			t.Fatalf("nominal domain %s expected 64-hex DigestSHA256, got %q", tc.Domain, res.DigestSHA256)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("nominal domain %s PhysicalExecutionAuthorized must always be false", tc.Domain)
		}

		encoded, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("failed to marshal CriticalInfraResult: %v", err)
		}
		encodedStr := string(encoded)
		if !strings.Contains(encodedStr, `"physical_execution_authorized":false`) {
			t.Fatalf("expected physical_execution_authorized:false in JSON: %s", encodedStr)
		}
		if strings.Contains(encodedStr, `"physical_execution_authorized":true`) {
			t.Fatalf("forbidden physical_execution_authorized:true in JSON: %s", encodedStr)
		}
	}

	breachCases := []struct {
		name           string
		input          CriticalInfraCheckInput
		wantViolations []string
	}{
		{
			name: "AGRI_breach",
			input: CriticalInfraCheckInput{
				Domain:                      "AGRI",
				AssetID:                     "tractor-agri-breach",
				ClearanceM:                  4.9,
				HazardLevel:                 22.0,
				InterlockOK:                 false,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"AGRI_PEDESTRIAN_BREACH",
				"AGRI_SLOPE_ROLLOVER",
				"INTERLOCK_OPEN",
			},
		},
		{
			name: "GRID_HV_breach",
			input: CriticalInfraCheckInput{
				Domain:                      "GRID_HV",
				AssetID:                     "substation-hv-breach",
				ClearanceM:                  1.7,
				HazardLevel:                 8.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"GRID_ARC_FLASH_TRIP",
				"GRID_MAD_BREACH",
			},
		},
		{
			name: "MINING_breach",
			input: CriticalInfraCheckInput{
				Domain:                      "MINING",
				AssetID:                     "haultruck-mine-breach",
				ClearanceM:                  7.9,
				HazardLevel:                 260.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"MINING_BRAKE_THERMAL_TRIP",
				"MINING_UWB_PROXIMITY_BREACH",
			},
		},
		{
			name: "MARITIME_breach",
			input: CriticalInfraCheckInput{
				Domain:                      "MARITIME",
				AssetID:                     "vessel-usv-breach",
				ClearanceM:                  49.5,
				HazardLevel:                 20.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"MARITIME_CPA_BREACH",
				"MARITIME_STORM_GUST_LOCKOUT",
			},
		},
		{
			name: "UNKNOWN_domain",
			input: CriticalInfraCheckInput{
				Domain:                      "ORBITAL_UNKNOWN",
				AssetID:                     "unknown-01",
				ClearanceM:                  100.0,
				HazardLevel:                 1.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"UNKNOWN_INFRA_DOMAIN",
			},
		},
		{
			name: "NaN_metric",
			input: CriticalInfraCheckInput{
				Domain:                      "AGRI",
				AssetID:                     "tractor-nan",
				ClearanceM:                  math.NaN(),
				HazardLevel:                 5.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"NON_FINITE_OR_NEGATIVE_METRIC",
			},
		},
		{
			name: "Inf_and_negative_metric",
			input: CriticalInfraCheckInput{
				Domain:                      "GRID_HV",
				AssetID:                     "substation-inf",
				ClearanceM:                  -0.5,
				HazardLevel:                 math.Inf(1),
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"NON_FINITE_OR_NEGATIVE_METRIC",
			},
		},
		{
			name: "PhysicalExecutionAuthorized_true_rejected",
			input: CriticalInfraCheckInput{
				Domain:                      "MARITIME",
				AssetID:                     "vessel-auth-tamper",
				ClearanceM:                  100.0,
				HazardLevel:                 5.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: true,
			},
			wantViolations: []string{
				"PHYSICAL_AUTH_FORBIDDEN",
			},
		},
	}

	baselineBreach := make([]CriticalInfraResult, len(breachCases))
	for i, tc := range breachCases {
		res := VerifyCriticalInfraEnvelope(tc.input)
		baselineBreach[i] = res

		if res.Approved {
			t.Fatalf("%s expected Approved=false, got true", tc.name)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("%s PhysicalExecutionAuthorized must always be false", tc.name)
		}
		if len(res.DigestSHA256) != 64 {
			t.Fatalf("%s expected 64-hex DigestSHA256, got %q", tc.name, res.DigestSHA256)
		}
		if !reflect.DeepEqual(res.Violations, tc.wantViolations) {
			t.Fatalf("%s expected sorted Violations %v, got %v", tc.name, tc.wantViolations, res.Violations)
		}
		for _, want := range tc.wantViolations {
			assertContainsViolation(t, res.Violations, want)
		}
	}

	// Verify 8-goroutine concurrent -race determinism across all nominal and breach cases.
	const workers = 8
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i, tc := range nominalCases {
				got := VerifyCriticalInfraEnvelope(tc)
				if !reflect.DeepEqual(got, baselineNominal[i]) {
					t.Errorf("worker %d nominal[%d] mismatch: got %+v, want %+v", workerID, i, got, baselineNominal[i])
					return
				}
			}
			for i, tc := range breachCases {
				got := VerifyCriticalInfraEnvelope(tc.input)
				if !reflect.DeepEqual(got, baselineBreach[i]) {
					t.Errorf("worker %d breach[%d] mismatch: got %+v, want %+v", workerID, i, got, baselineBreach[i])
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
