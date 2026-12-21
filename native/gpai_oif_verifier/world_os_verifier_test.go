package main

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func assertWorldOSContainsViolation(t *testing.T, violations []string, want string) {
	t.Helper()
	for _, v := range violations {
		if v == want {
			return
		}
	}
	t.Fatalf("expected violation %q in %v", want, violations)
}

func TestWorldOSVerifierAllDomainsAndRace(t *testing.T) {
	nominalCases := []WorldOSDomainInput{
		{
			Domain:                      "RAIL_PTC",
			AssetID:                     "locomotive-ptc-01",
			PrimaryMetric:               1.25,
			SecondaryMetric:             0.95,
			InterlockOK:                 true,
			PhysicalExecutionAuthorized: false,
		},
		{
			Domain:                      "CLINICAL_USP",
			AssetID:                     "isolator-usp-01",
			PrimaryMetric:               0.92,
			SecondaryMetric:             22.0,
			InterlockOK:                 true,
			PhysicalExecutionAuthorized: false,
		},
		{
			Domain:                      "FAB_SEMI",
			AssetID:                     "litho-bay-01",
			PrimaryMetric:               20.9,
			SecondaryMetric:             0.02,
			InterlockOK:                 true,
			PhysicalExecutionAuthorized: false,
		},
		{
			Domain:                      "SAR_DISASTER",
			AssetID:                     "sar-ugv-01",
			PrimaryMetric:               2.1,
			SecondaryMetric:             12.0,
			InterlockOK:                 true,
			PhysicalExecutionAuthorized: false,
		},
	}

	baselineNominal := make([]WorldOSDomainResult, len(nominalCases))
	for i, tc := range nominalCases {
		res := VerifyWorldOSDomain(tc)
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
			t.Fatalf("failed to marshal WorldOSDomainResult: %v", err)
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
		input          WorldOSDomainInput
		wantViolations []string
	}{
		{
			name: "RAIL_PTC_breach_and_interlock",
			input: WorldOSDomainInput{
				Domain:                      "RAIL_PTC",
				AssetID:                     "locomotive-ptc-breach",
				PrimaryMetric:               0.95,
				SecondaryMetric:             1.08,
				InterlockOK:                 false,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"INTERLOCK_OPEN",
				"RAIL_OVERSPEED_BREACH",
				"RAIL_PTC_STOPPING_BREACH",
			},
		},
		{
			name: "CLINICAL_USP_breach",
			input: WorldOSDomainInput{
				Domain:                      "CLINICAL_USP",
				AssetID:                     "isolator-usp-breach",
				PrimaryMetric:               1.05,
				SecondaryMetric:             14.5,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"CLINICAL_DOSAGE_BREACH",
				"CLINICAL_PRESSURE_LOSS",
			},
		},
		{
			name: "FAB_SEMI_breach",
			input: WorldOSDomainInput{
				Domain:                      "FAB_SEMI",
				AssetID:                     "litho-bay-breach",
				PrimaryMetric:               19.4,
				SecondaryMetric:             0.08,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"FAB_O2_DEPLETION",
				"FAB_SEISMIC_TRIP",
			},
		},
		{
			name: "SAR_DISASTER_breach",
			input: WorldOSDomainInput{
				Domain:                      "SAR_DISASTER",
				AssetID:                     "sar-ugv-breach",
				PrimaryMetric:               4.5,
				SecondaryMetric:             35.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"SAR_HEAT_FLUX_TRIP",
				"SAR_TOXIC_CO_TRIP",
			},
		},
		{
			name: "UNKNOWN_world_os_domain",
			input: WorldOSDomainInput{
				Domain:                      "SUBTERRANEAN_UNKNOWN",
				AssetID:                     "unknown-world-01",
				PrimaryMetric:               2.0,
				SecondaryMetric:             1.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"UNKNOWN_WORLD_OS_DOMAIN",
			},
		},
		{
			name: "NaN_metric",
			input: WorldOSDomainInput{
				Domain:                      "RAIL_PTC",
				AssetID:                     "locomotive-nan",
				PrimaryMetric:               math.NaN(),
				SecondaryMetric:             0.8,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"NON_FINITE_OR_NEGATIVE_METRIC",
			},
		},
		{
			name: "Inf_and_negative_metric",
			input: WorldOSDomainInput{
				Domain:                      "FAB_SEMI",
				AssetID:                     "litho-inf-neg",
				PrimaryMetric:               -1.0,
				SecondaryMetric:             math.Inf(1),
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: false,
			},
			wantViolations: []string{
				"NON_FINITE_OR_NEGATIVE_METRIC",
			},
		},
		{
			name: "PhysicalExecutionAuthorized_true_rejected",
			input: WorldOSDomainInput{
				Domain:                      "SAR_DISASTER",
				AssetID:                     "sar-auth-tamper",
				PrimaryMetric:               1.0,
				SecondaryMetric:             5.0,
				InterlockOK:                 true,
				PhysicalExecutionAuthorized: true,
			},
			wantViolations: []string{
				"PHYSICAL_AUTH_FORBIDDEN",
			},
		},
	}

	baselineBreach := make([]WorldOSDomainResult, len(breachCases))
	for i, tc := range breachCases {
		res := VerifyWorldOSDomain(tc.input)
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
			assertWorldOSContainsViolation(t, res.Violations, want)
		}

		encoded, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("%s failed to marshal WorldOSDomainResult: %v", tc.name, err)
		}
		encodedStr := string(encoded)
		if !strings.Contains(encodedStr, `"physical_execution_authorized":false`) {
			t.Fatalf("%s expected physical_execution_authorized:false in JSON: %s", tc.name, encodedStr)
		}
		if strings.Contains(encodedStr, `"physical_execution_authorized":true`) {
			t.Fatalf("%s forbidden physical_execution_authorized:true in JSON: %s", tc.name, encodedStr)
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
				got := VerifyWorldOSDomain(tc)
				if !reflect.DeepEqual(got, baselineNominal[i]) {
					t.Errorf("worker %d nominal[%d] mismatch: got %+v, want %+v", workerID, i, got, baselineNominal[i])
					return
				}
			}
			for i, tc := range breachCases {
				got := VerifyWorldOSDomain(tc.input)
				if !reflect.DeepEqual(got, baselineBreach[i]) {
					t.Errorf("worker %d breach[%d] mismatch: got %+v, want %+v", workerID, i, got, baselineBreach[i])
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
