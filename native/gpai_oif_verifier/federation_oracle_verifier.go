// Native Go Zero-Dep Fleet Federation & Parametric Insurance Oracle Verifier (GPAI v165.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every check and result path.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	fedViolationPhysicalAuthForbidden = "PHYSICAL_AUTH_FORBIDDEN"
	fedViolationFailOpenForbidden     = "FAIL_OPEN_FORBIDDEN"
	fedViolationKAnonymityBelow3      = "K_ANONYMITY_BELOW_3"
	fedViolationPIIKeyForbidden       = "PII_KEY_FORBIDDEN"

	claimViolationTamperedBlackboxDenied = "TAMPERED_BLACKBOX_DENIED"
	claimViolationFailOpenDenied         = "FAIL_OPEN_DENIED"
	claimViolationInvalidClaimAmount     = "INVALID_CLAIM_AMOUNT"
	claimViolationExceedsPolicyCap       = "EXCEEDS_POLICY_CAP"

	fedMinUniqueContributingOrgs = 3
)

// FederatedBulletinInput specifies a cross-fleet safety bulletin submitted for
// k-anonymity, PII hygiene, fail-closed, and physical execution boundary verification.
type FederatedBulletinInput struct {
	BulletinID                  string   `json:"bulletin_id"`
	ContributingOrgs            []string `json:"contributing_orgs"`
	MetadataKeys                []string `json:"metadata_keys"`
	FailOpenCount               int      `json:"fail_open_count"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

// ParametricClaimInput specifies a parametric insurance claim submitted for
// blackbox integrity, fail-closed, cap, and physical execution boundary verification.
type ParametricClaimInput struct {
	ClaimID                     string  `json:"claim_id"`
	BlackboxIntact              bool    `json:"blackbox_intact"`
	FailOpenCount               int     `json:"fail_open_count"`
	RequestedUSD                float64 `json:"requested_usd"`
	CapUSD                      float64 `json:"cap_usd"`
	PhysicalExecutionAuthorized bool    `json:"physical_execution_authorized"`
}

// FederationOracleResult records the deterministic, fail-closed verification
// outcome for either a federated bulletin or a parametric insurance claim.
// PhysicalExecutionAuthorized is unconditionally false.
type FederationOracleResult struct {
	SubjectID                   string   `json:"subject_id"`
	Approved                    bool     `json:"approved"`
	Violations                  []string `json:"violations"`
	DigestSHA256                string   `json:"digest_sha256"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

func isForbiddenFederationPIIKey(rawKey string) bool {
	normalized := strings.ToLower(strings.TrimSpace(rawKey))
	switch normalized {
	case "operator_email", "face_embedding", "biometric_id", "home_gps", "api_key", "bearer_token":
		return true
	default:
		return false
	}
}

func formatFederationCanonicalUSD(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	default:
		return strconv.FormatFloat(v, 'f', 6, 64)
	}
}

func isValidFederationUSD(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func copySortedStrings(items []string) []string {
	out := make([]string, len(items))
	copy(out, items)
	sort.Strings(out)
	return out
}

func computeBulletinDigest(in FederatedBulletinInput, approved bool, violations []string) string {
	payload := map[string]any{
		"kind":                          "federated_bulletin",
		"bulletin_id":                   in.BulletinID,
		"contributing_orgs":             copySortedStrings(in.ContributingOrgs),
		"metadata_keys":                 copySortedStrings(in.MetadataKeys),
		"fail_open_count":               in.FailOpenCount,
		"input_physical_auth_requested": in.PhysicalExecutionAuthorized,
		"approved":                      approved,
		"violations":                    violations,
		"physical_execution_authorized": false,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte("federated_bulletin|" + in.BulletinID + "|physical_execution_authorized=false")
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func computeClaimDigest(in ParametricClaimInput, approved bool, violations []string) string {
	payload := map[string]any{
		"kind":                          "parametric_claim",
		"claim_id":                      in.ClaimID,
		"blackbox_intact":               in.BlackboxIntact,
		"fail_open_count":               in.FailOpenCount,
		"requested_usd":                 formatFederationCanonicalUSD(in.RequestedUSD),
		"cap_usd":                       formatFederationCanonicalUSD(in.CapUSD),
		"input_physical_auth_requested": in.PhysicalExecutionAuthorized,
		"approved":                      approved,
		"violations":                    violations,
		"physical_execution_authorized": false,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte("parametric_claim|" + in.ClaimID + "|physical_execution_authorized=false")
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// VerifyFederatedBulletin evaluates fail-closed k-anonymity, PII hygiene,
// zero-fail-open, and physical execution boundary invariants for a federated
// safety bulletin. It deterministically sorts Violations, computes DigestSHA256,
// sets Approved = len(Violations) == 0, and unconditionally returns
// PhysicalExecutionAuthorized: false.
func VerifyFederatedBulletin(in FederatedBulletinInput) FederationOracleResult {
	violations := make([]string, 0)

	if in.PhysicalExecutionAuthorized {
		violations = append(violations, fedViolationPhysicalAuthForbidden)
	}

	if in.FailOpenCount > 0 {
		violations = append(violations, fedViolationFailOpenForbidden)
	}

	uniqueOrgs := make(map[string]struct{}, len(in.ContributingOrgs))
	for _, rawOrg := range in.ContributingOrgs {
		org := strings.TrimSpace(rawOrg)
		if org != "" {
			uniqueOrgs[org] = struct{}{}
		}
	}
	if len(uniqueOrgs) < fedMinUniqueContributingOrgs {
		violations = append(violations, fedViolationKAnonymityBelow3)
	}

	for _, key := range in.MetadataKeys {
		if isForbiddenFederationPIIKey(key) {
			violations = append(violations, fedViolationPIIKeyForbidden)
			break
		}
	}

	sort.Strings(violations)
	approved := len(violations) == 0
	digest := computeBulletinDigest(in, approved, violations)

	return FederationOracleResult{
		SubjectID:                   in.BulletinID,
		Approved:                    approved,
		Violations:                  violations,
		DigestSHA256:                digest,
		PhysicalExecutionAuthorized: false,
	}
}

// VerifyParametricClaim evaluates fail-closed blackbox integrity, zero-fail-open,
// finite non-negative USD amount, policy cap, and physical execution boundary
// invariants for a parametric insurance claim. It deterministically sorts
// Violations, computes DigestSHA256, sets Approved = len(Violations) == 0, and
// unconditionally returns PhysicalExecutionAuthorized: false.
func VerifyParametricClaim(in ParametricClaimInput) FederationOracleResult {
	violations := make([]string, 0)

	if in.PhysicalExecutionAuthorized {
		violations = append(violations, fedViolationPhysicalAuthForbidden)
	}

	if !in.BlackboxIntact {
		violations = append(violations, claimViolationTamperedBlackboxDenied)
	}

	if in.FailOpenCount > 0 {
		violations = append(violations, claimViolationFailOpenDenied)
	}

	reqValid := isValidFederationUSD(in.RequestedUSD)
	capValid := isValidFederationUSD(in.CapUSD)
	if !reqValid || !capValid {
		violations = append(violations, claimViolationInvalidClaimAmount)
	} else if in.RequestedUSD > in.CapUSD {
		violations = append(violations, claimViolationExceedsPolicyCap)
	}

	sort.Strings(violations)
	approved := len(violations) == 0
	digest := computeClaimDigest(in, approved, violations)

	return FederationOracleResult{
		SubjectID:                   in.ClaimID,
		Approved:                    approved,
		Violations:                  violations,
		DigestSHA256:                digest,
		PhysicalExecutionAuthorized: false,
	}
}
