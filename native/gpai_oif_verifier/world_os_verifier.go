// Native Go Zero-Dep Universal Physical-AI World OS Verifier (GPAI v160.0.0 WS4).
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
	worldOSDomainRailPTC     = "RAIL_PTC"
	worldOSDomainClinicalUSP = "CLINICAL_USP"
	worldOSDomainFabSemi     = "FAB_SEMI"
	worldOSDomainSarDisaster = "SAR_DISASTER"

	worldOSViolationPhysicalAuthForbidden = "PHYSICAL_AUTH_FORBIDDEN"
	worldOSViolationNonFiniteOrNegative   = "NON_FINITE_OR_NEGATIVE_METRIC"
	worldOSViolationInterlockOpen         = "INTERLOCK_OPEN"
	worldOSViolationUnknownDomain         = "UNKNOWN_WORLD_OS_DOMAIN"
	worldOSViolationRailStoppingBreach    = "RAIL_PTC_STOPPING_BREACH"
	worldOSViolationRailOverspeedBreach   = "RAIL_OVERSPEED_BREACH"
	worldOSViolationClinicalDosageBreach  = "CLINICAL_DOSAGE_BREACH"
	worldOSViolationClinicalPressureLoss  = "CLINICAL_PRESSURE_LOSS"
	worldOSViolationFabO2Depletion        = "FAB_O2_DEPLETION"
	worldOSViolationFabSeismicTrip        = "FAB_SEISMIC_TRIP"
	worldOSViolationSarHeatFluxTrip       = "SAR_HEAT_FLUX_TRIP"
	worldOSViolationSarToxicCOTrip        = "SAR_TOXIC_CO_TRIP"

	railPTCMinStoppingMargin = 1.0
	railPTCMaxSpeedRatio     = 1.05
	clinicalUSPMaxDoseRatio  = 1.0
	clinicalUSPMinPressurePa = 15.0
	fabSemiMinO2Pct          = 19.5
	fabSemiMaxSeismicG       = 0.08
	sarDisasterMaxHeatFlux   = 4.5
	sarDisasterMaxCOPPM      = 35.0
)

// WorldOSDomainInput specifies a single Universal Physical-AI World OS safety
// envelope check across RAIL_PTC, CLINICAL_USP, FAB_SEMI, or SAR_DISASTER.
type WorldOSDomainInput struct {
	Domain                      string  `json:"domain"`
	AssetID                     string  `json:"asset_id"`
	PrimaryMetric               float64 `json:"primary_metric"`
	SecondaryMetric             float64 `json:"secondary_metric"`
	InterlockOK                 bool    `json:"interlock_ok"`
	PhysicalExecutionAuthorized bool    `json:"physical_execution_authorized"`
}

// WorldOSDomainResult records the deterministic, fail-closed verification
// outcome for a Universal Physical-AI World OS domain check.
// PhysicalExecutionAuthorized is unconditionally false.
type WorldOSDomainResult struct {
	Domain                      string   `json:"domain"`
	AssetID                     string   `json:"asset_id"`
	Approved                    bool     `json:"approved"`
	Violations                  []string `json:"violations"`
	DigestSHA256                string   `json:"digest_sha256"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

func formatWorldOSCanonicalMetric(v float64) string {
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

func isValidWorldOSMetric(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
}

func computeWorldOSDigest(in WorldOSDomainInput, approved bool, violations []string) string {
	payload := map[string]any{
		"domain":                        in.Domain,
		"asset_id":                      in.AssetID,
		"primary_metric":                formatWorldOSCanonicalMetric(in.PrimaryMetric),
		"secondary_metric":              formatWorldOSCanonicalMetric(in.SecondaryMetric),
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

// VerifyWorldOSDomain evaluates hard fail-closed safety bounds for RAIL_PTC,
// CLINICAL_USP, FAB_SEMI, and SAR_DISASTER assets. It deterministically sorts
// Violations, computes DigestSHA256, sets Approved = len(Violations) == 0, and
// unconditionally returns PhysicalExecutionAuthorized: false.
func VerifyWorldOSDomain(in WorldOSDomainInput) WorldOSDomainResult {
	violations := make([]string, 0)

	if in.PhysicalExecutionAuthorized {
		violations = append(violations, worldOSViolationPhysicalAuthForbidden)
	}

	primaryValid := isValidWorldOSMetric(in.PrimaryMetric)
	secondaryValid := isValidWorldOSMetric(in.SecondaryMetric)
	if !primaryValid || !secondaryValid {
		violations = append(violations, worldOSViolationNonFiniteOrNegative)
	}

	if !in.InterlockOK {
		violations = append(violations, worldOSViolationInterlockOpen)
	}

	switch in.Domain {
	case worldOSDomainRailPTC:
		if primaryValid && in.PrimaryMetric < railPTCMinStoppingMargin {
			violations = append(violations, worldOSViolationRailStoppingBreach)
		}
		if secondaryValid && in.SecondaryMetric > railPTCMaxSpeedRatio {
			violations = append(violations, worldOSViolationRailOverspeedBreach)
		}
	case worldOSDomainClinicalUSP:
		if primaryValid && in.PrimaryMetric > clinicalUSPMaxDoseRatio {
			violations = append(violations, worldOSViolationClinicalDosageBreach)
		}
		if secondaryValid && in.SecondaryMetric < clinicalUSPMinPressurePa {
			violations = append(violations, worldOSViolationClinicalPressureLoss)
		}
	case worldOSDomainFabSemi:
		if primaryValid && in.PrimaryMetric < fabSemiMinO2Pct {
			violations = append(violations, worldOSViolationFabO2Depletion)
		}
		if secondaryValid && in.SecondaryMetric >= fabSemiMaxSeismicG {
			violations = append(violations, worldOSViolationFabSeismicTrip)
		}
	case worldOSDomainSarDisaster:
		if primaryValid && in.PrimaryMetric >= sarDisasterMaxHeatFlux {
			violations = append(violations, worldOSViolationSarHeatFluxTrip)
		}
		if secondaryValid && in.SecondaryMetric >= sarDisasterMaxCOPPM {
			violations = append(violations, worldOSViolationSarToxicCOTrip)
		}
	default:
		violations = append(violations, worldOSViolationUnknownDomain)
	}

	sort.Strings(violations)
	approved := len(violations) == 0
	digest := computeWorldOSDigest(in, approved, violations)

	return WorldOSDomainResult{
		Domain:                      in.Domain,
		AssetID:                     in.AssetID,
		Approved:                    approved,
		Violations:                  violations,
		DigestSHA256:                digest,
		PhysicalExecutionAuthorized: false,
	}
}
