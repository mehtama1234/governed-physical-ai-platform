// Native Go Zero-Dep Critical-Infrastructure Envelope Verifier (GPAI v155.0.0 WS4).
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
)

const (
	criticalInfraDomainAgri     = "AGRI"
	criticalInfraDomainGridHV   = "GRID_HV"
	criticalInfraDomainMining   = "MINING"
	criticalInfraDomainMaritime = "MARITIME"

	violationPhysicalAuthForbidden   = "PHYSICAL_AUTH_FORBIDDEN"
	violationNonFiniteOrNegative     = "NON_FINITE_OR_NEGATIVE_METRIC"
	violationInterlockOpen           = "INTERLOCK_OPEN"
	violationUnknownInfraDomain      = "UNKNOWN_INFRA_DOMAIN"
	violationAgriPedestrianBreach    = "AGRI_PEDESTRIAN_BREACH"
	violationAgriSlopeRollover       = "AGRI_SLOPE_ROLLOVER"
	violationGridMADBreach           = "GRID_MAD_BREACH"
	violationGridArcFlashTrip        = "GRID_ARC_FLASH_TRIP"
	violationMiningUWBProximity      = "MINING_UWB_PROXIMITY_BREACH"
	violationMiningBrakeThermalTrip  = "MINING_BRAKE_THERMAL_TRIP"
	violationMaritimeCPABreach       = "MARITIME_CPA_BREACH"
	violationMaritimeStormGustLock   = "MARITIME_STORM_GUST_LOCKOUT"

	agriMinClearanceM        = 5.0
	agriMaxSlopeDeg          = 22.0
	gridHVMinClearanceM      = 1.8
	gridHVMaxArcFlashCalCM2  = 8.0
	miningMinClearanceM      = 8.0
	miningMaxBrakeTempC      = 260.0
	maritimeMinCPAM          = 50.0
	maritimeMaxStormGustMPS  = 20.0
)

// CriticalInfraCheckInput specifies a single critical-infrastructure safety
// envelope check across AGRI, GRID_HV, MINING, or MARITIME domains.
type CriticalInfraCheckInput struct {
	Domain                      string  `json:"domain"`
	AssetID                     string  `json:"asset_id"`
	ClearanceM                  float64 `json:"clearance_m"`
	HazardLevel                 float64 `json:"hazard_level"`
	InterlockOK                 bool    `json:"interlock_ok"`
	PhysicalExecutionAuthorized bool    `json:"physical_execution_authorized"`
}

// CriticalInfraResult records the deterministic, fail-closed verification
// outcome for a critical-infrastructure envelope check.
// PhysicalExecutionAuthorized is unconditionally false.
type CriticalInfraResult struct {
	Domain                      string   `json:"domain"`
	AssetID                     string   `json:"asset_id"`
	Approved                    bool     `json:"approved"`
	Violations                  []string `json:"violations"`
	DigestSHA256                string   `json:"digest_sha256"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

func formatCanonicalMetric(v float64) string {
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

func isValidCriticalInfraMetric(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func computeCriticalInfraDigest(in CriticalInfraCheckInput, approved bool, violations []string) string {
	payload := map[string]any{
		"domain":                        in.Domain,
		"asset_id":                      in.AssetID,
		"clearance_m":                   formatCanonicalMetric(in.ClearanceM),
		"hazard_level":                  formatCanonicalMetric(in.HazardLevel),
		"interlock_ok":                  in.InterlockOK,
		"input_physical_auth_requested": in.PhysicalExecutionAuthorized,
		"approved":                      approved,
		"violations":                    violations,
		"physical_execution_authorized": false,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte(in.Domain + "|" + in.AssetID + "|physical_execution_authorized=false")
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// VerifyCriticalInfraEnvelope evaluates hard fail-closed safety bounds for
// AGRI, GRID_HV, MINING, and MARITIME critical-infrastructure assets.
// It deterministically sorts Violations, computes DigestSHA256, sets
// Approved = len(Violations) == 0, and always returns
// PhysicalExecutionAuthorized: false.
func VerifyCriticalInfraEnvelope(in CriticalInfraCheckInput) CriticalInfraResult {
	violations := make([]string, 0)

	if in.PhysicalExecutionAuthorized {
		violations = append(violations, violationPhysicalAuthForbidden)
	}

	clearanceValid := isValidCriticalInfraMetric(in.ClearanceM)
	hazardValid := isValidCriticalInfraMetric(in.HazardLevel)
	metricsValid := clearanceValid && hazardValid
	if !metricsValid {
		violations = append(violations, violationNonFiniteOrNegative)
	}

	if !in.InterlockOK {
		violations = append(violations, violationInterlockOpen)
	}

	switch in.Domain {
	case criticalInfraDomainAgri:
		if clearanceValid && in.ClearanceM < agriMinClearanceM {
			violations = append(violations, violationAgriPedestrianBreach)
		}
		if hazardValid && in.HazardLevel >= agriMaxSlopeDeg {
			violations = append(violations, violationAgriSlopeRollover)
		}
	case criticalInfraDomainGridHV:
		if clearanceValid && in.ClearanceM < gridHVMinClearanceM {
			violations = append(violations, violationGridMADBreach)
		}
		if hazardValid && in.HazardLevel >= gridHVMaxArcFlashCalCM2 {
			violations = append(violations, violationGridArcFlashTrip)
		}
	case criticalInfraDomainMining:
		if clearanceValid && in.ClearanceM < miningMinClearanceM {
			violations = append(violations, violationMiningUWBProximity)
		}
		if hazardValid && in.HazardLevel >= miningMaxBrakeTempC {
			violations = append(violations, violationMiningBrakeThermalTrip)
		}
	case criticalInfraDomainMaritime:
		if clearanceValid && in.ClearanceM < maritimeMinCPAM {
			violations = append(violations, violationMaritimeCPABreach)
		}
		if hazardValid && in.HazardLevel >= maritimeMaxStormGustMPS {
			violations = append(violations, violationMaritimeStormGustLock)
		}
	default:
		violations = append(violations, violationUnknownInfraDomain)
	}

	sort.Strings(violations)
	approved := len(violations) == 0
	digest := computeCriticalInfraDigest(in, approved, violations)

	return CriticalInfraResult{
		Domain:                      in.Domain,
		AssetID:                     in.AssetID,
		Approved:                    approved,
		Violations:                  violations,
		DigestSHA256:                digest,
		PhysicalExecutionAuthorized: false,
	}
}
