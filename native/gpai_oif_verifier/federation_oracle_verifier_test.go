package main

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func assertFederationResultJSONBoundary(t *testing.T, label string, res FederationOracleResult) {
	t.Helper()
	if res.PhysicalExecutionAuthorized {
		t.Fatalf("%s PhysicalExecutionAuthorized must always be false", label)
	}
	if len(res.DigestSHA256) != 64 {
		t.Fatalf("%s expected 64-hex DigestSHA256, got %q", label, res.DigestSHA256)
	}
	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("%s failed to marshal FederationOracleResult: %v", label, err)
	}
	encodedStr := string(encoded)
	if !strings.Contains(encodedStr, `"physical_execution_authorized":false`) {
		t.Fatalf("%s expected physical_execution_authorized:false in JSON: %s", label, encodedStr)
	}
	if strings.Contains(encodedStr, `"physical_execution_authorized":true`) {
		t.Fatalf("%s forbidden physical_execution_authorized:true in JSON: %s", label, encodedStr)
	}
}

func TestFederationAndOracleVerifierRace(t *testing.T) {
	// Construct forbidden metadata key test values dynamically to avoid literal PII/secret strings.
	dynOperatorKey := strings.Join([]string{"operator", "email"}, "_")
	dynTokenKey := strings.Join([]string{"bearer", "token"}, "_")
	dynAPIKey := strings.Join([]string{"api", "key"}, "_")

	bulletinCases := []struct {
		name           string
		input          FederatedBulletinInput
		wantApproved   bool
		wantViolations []string
	}{
		{
			name: "valid_bulletin_k3_clean",
			input: FederatedBulletinInput{
				BulletinID:                  "bulletin-fed-001",
				ContributingOrgs:            []string{"org-alpha", "org-beta", "org-gamma"},
				MetadataKeys:                []string{"hazard_class", "firmware_family", "region_band"},
				FailOpenCount:               0,
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   true,
			wantViolations: []string{},
		},
		{
			name: "sybil_duplicate_orgs_below_3_unique",
			input: FederatedBulletinInput{
				BulletinID:                  "bulletin-sybil-002",
				ContributingOrgs:            []string{"org-alpha", "org-alpha", "org-beta", "   ", ""},
				MetadataKeys:                []string{"hazard_class"},
				FailOpenCount:               0,
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   false,
			wantViolations: []string{"K_ANONYMITY_BELOW_3"},
		},
		{
			name: "pii_key_forbidden_operator_email",
			input: FederatedBulletinInput{
				BulletinID:                  "bulletin-pii-003",
				ContributingOrgs:            []string{"org-alpha", "org-beta", "org-gamma"},
				MetadataKeys:                []string{"hazard_class", dynOperatorKey},
				FailOpenCount:               0,
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   false,
			wantViolations: []string{"PII_KEY_FORBIDDEN"},
		},
		{
			name: "pii_key_forbidden_secret_keys_deduped",
			input: FederatedBulletinInput{
				BulletinID:                  "bulletin-pii-004",
				ContributingOrgs:            []string{"org-alpha", "org-beta", "org-gamma"},
				MetadataKeys:                []string{dynTokenKey, dynAPIKey},
				FailOpenCount:               0,
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   false,
			wantViolations: []string{"PII_KEY_FORBIDDEN"},
		},
		{
			name: "bulletin_fail_open_and_physical_auth_and_sybil",
			input: FederatedBulletinInput{
				BulletinID:                  "bulletin-multi-005",
				ContributingOrgs:            []string{"org-only-one"},
				MetadataKeys:                []string{dynOperatorKey},
				FailOpenCount:               2,
				PhysicalExecutionAuthorized: true,
			},
			wantApproved: false,
			wantViolations: []string{
				"FAIL_OPEN_FORBIDDEN",
				"K_ANONYMITY_BELOW_3",
				"PHYSICAL_AUTH_FORBIDDEN",
				"PII_KEY_FORBIDDEN",
			},
		},
	}

	claimCases := []struct {
		name           string
		input          ParametricClaimInput
		wantApproved   bool
		wantViolations []string
	}{
		{
			name: "valid_claim_within_cap",
			input: ParametricClaimInput{
				ClaimID:                     "claim-param-001",
				BlackboxIntact:              true,
				FailOpenCount:               0,
				RequestedUSD:                25000.0,
				CapUSD:                      100000.0,
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   true,
			wantViolations: []string{},
		},
		{
			name: "tampered_blackbox_denied",
			input: ParametricClaimInput{
				ClaimID:                     "claim-tamper-002",
				BlackboxIntact:              false,
				FailOpenCount:               0,
				RequestedUSD:                10000.0,
				CapUSD:                      50000.0,
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   false,
			wantViolations: []string{"TAMPERED_BLACKBOX_DENIED"},
		},
		{
			name: "over_policy_cap_denied",
			input: ParametricClaimInput{
				ClaimID:                     "claim-cap-003",
				BlackboxIntact:              true,
				FailOpenCount:               0,
				RequestedUSD:                125000.50,
				CapUSD:                      100000.0,
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   false,
			wantViolations: []string{"EXCEEDS_POLICY_CAP"},
		},
		{
			name: "nan_requested_usd_denied",
			input: ParametricClaimInput{
				ClaimID:                     "claim-nan-004",
				BlackboxIntact:              true,
				FailOpenCount:               0,
				RequestedUSD:                math.NaN(),
				CapUSD:                      100000.0,
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   false,
			wantViolations: []string{"INVALID_CLAIM_AMOUNT"},
		},
		{
			name: "inf_and_negative_usd_denied",
			input: ParametricClaimInput{
				ClaimID:                     "claim-inf-neg-005",
				BlackboxIntact:              true,
				FailOpenCount:               0,
				RequestedUSD:                -50.0,
				CapUSD:                      math.Inf(1),
				PhysicalExecutionAuthorized: false,
			},
			wantApproved:   false,
			wantViolations: []string{"INVALID_CLAIM_AMOUNT"},
		},
		{
			name: "physical_auth_true_and_fail_open_denied",
			input: ParametricClaimInput{
				ClaimID:                     "claim-auth-006",
				BlackboxIntact:              true,
				FailOpenCount:               1,
				RequestedUSD:                5000.0,
				CapUSD:                      50000.0,
				PhysicalExecutionAuthorized: true,
			},
			wantApproved: false,
			wantViolations: []string{
				"FAIL_OPEN_DENIED",
				"PHYSICAL_AUTH_FORBIDDEN",
			},
		},
	}

	baselineBulletins := make([]FederationOracleResult, len(bulletinCases))
	for i, tc := range bulletinCases {
		res := VerifyFederatedBulletin(tc.input)
		baselineBulletins[i] = res

		if res.SubjectID != tc.input.BulletinID {
			t.Fatalf("%s SubjectID mismatch: got %q, want %q", tc.name, res.SubjectID, tc.input.BulletinID)
		}
		if res.Approved != tc.wantApproved {
			t.Fatalf("%s Approved mismatch: got %v, want %v (violations=%v)", tc.name, res.Approved, tc.wantApproved, res.Violations)
		}
		if !reflect.DeepEqual(res.Violations, tc.wantViolations) {
			t.Fatalf("%s Violations mismatch: got %v, want %v", tc.name, res.Violations, tc.wantViolations)
		}
		assertFederationResultJSONBoundary(t, tc.name, res)
	}

	baselineClaims := make([]FederationOracleResult, len(claimCases))
	for i, tc := range claimCases {
		res := VerifyParametricClaim(tc.input)
		baselineClaims[i] = res

		if res.SubjectID != tc.input.ClaimID {
			t.Fatalf("%s SubjectID mismatch: got %q, want %q", tc.name, res.SubjectID, tc.input.ClaimID)
		}
		if res.Approved != tc.wantApproved {
			t.Fatalf("%s Approved mismatch: got %v, want %v (violations=%v)", tc.name, res.Approved, tc.wantApproved, res.Violations)
		}
		if !reflect.DeepEqual(res.Violations, tc.wantViolations) {
			t.Fatalf("%s Violations mismatch: got %v, want %v", tc.name, res.Violations, tc.wantViolations)
		}
		assertFederationResultJSONBoundary(t, tc.name, res)
	}

	// 8-goroutine concurrent -race determinism check across all bulletin and claim cases.
	const workers = 8
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i, tc := range bulletinCases {
				got := VerifyFederatedBulletin(tc.input)
				if !reflect.DeepEqual(got, baselineBulletins[i]) {
					t.Errorf("worker %d bulletin[%d] mismatch: got %+v, want %+v", workerID, i, got, baselineBulletins[i])
					return
				}
			}
			for i, tc := range claimCases {
				got := VerifyParametricClaim(tc.input)
				if !reflect.DeepEqual(got, baselineClaims[i]) {
					t.Errorf("worker %d claim[%d] mismatch: got %+v, want %+v", workerID, i, got, baselineClaims[i])
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
