// Native Go Zero-Dep Real-Time Policy Envelope & Telemetry Stream Verifier (GPAI v145.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every verification path.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
)

const (
	envelopeViolationPhysicalAuthForbidden = "ENVELOPE_PHYSICAL_AUTH_FORBIDDEN"
	envelopeViolationInvalidCeiling        = "INVALID_ENVELOPE_CEILING"
	envelopeViolationEmptyStream           = "EMPTY_TELEMETRY_STREAM"
	envelopeViolationNonFiniteTelemetry    = "NON_FINITE_TELEMETRY"
	envelopeViolationSampleAuthForbidden   = "SAMPLE_PHYSICAL_AUTH_FORBIDDEN"
	envelopeViolationTimestampRollback     = "TIMESTAMP_ROLLBACK"
	envelopeViolationVelBreach             = "VEL_ENVELOPE_BREACH"
	envelopeViolationForceBreach           = "FORCE_ENVELOPE_BREACH"
	envelopeViolationTempBreach            = "TEMP_ENVELOPE_BREACH"
	envelopeViolationLELBreach             = "LEL_ENVELOPE_BREACH"
	envelopeViolationSlewRateBreach        = "SLEW_RATE_BREACH"
)

// PolicyEnvelope defines deterministic safety ceilings for a telemetry stream.
// PhysicalExecutionAuthorized must always be false; true fails closed.
type PolicyEnvelope struct {
	EnvelopeID                  string  `json:"envelope_id"`
	MaxVelMPS                   float64 `json:"max_vel_mps"`
	MaxForceN                   float64 `json:"max_force_n"`
	MaxTempC                    float64 `json:"max_temp_c"`
	MaxLELPct                   float64 `json:"max_lel_pct"`
	MaxSlewMPS2                 float64 `json:"max_slew_mps2"`
	PhysicalExecutionAuthorized bool    `json:"physical_execution_authorized"`
}

// TelemetrySample represents a single timestamped telemetry frame.
// PhysicalExecutionAuthorized must always be false; true fails closed.
type TelemetrySample struct {
	Seq                         int     `json:"seq"`
	TimestampMS                 int64   `json:"timestamp_ms"`
	VelMPS                      float64 `json:"vel_mps"`
	ForceN                      float64 `json:"force_n"`
	TempC                       float64 `json:"temp_c"`
	LELPct                      float64 `json:"lel_pct"`
	PhysicalExecutionAuthorized bool    `json:"physical_execution_authorized"`
}

// EnvelopeVerifyResult reports the deterministic compliance verdict for a
// telemetry stream verified against a PolicyEnvelope.
// PhysicalExecutionAuthorized is unconditionally false.
type EnvelopeVerifyResult struct {
	EnvelopeID                  string   `json:"envelope_id"`
	SampleCount                 int      `json:"sample_count"`
	Compliant                   bool     `json:"compliant"`
	Violations                  []string `json:"violations"`
	StreamSHA256                string   `json:"stream_sha256"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

func envelopeIsFinite(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func envelopeIsValidCeiling(v float64) bool {
	return envelopeIsFinite(v) && v > 0
}

func envelopeCanonicalFloat(v float64) string {
	if math.IsNaN(v) {
		return "NaN"
	}
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	if math.IsInf(v, -1) {
		return "-Inf"
	}
	if v == 0 {
		return "0"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func computeEnvelopeStreamSHA256(env PolicyEnvelope, samples []TelemetrySample) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(
		h,
		"env:%q|%s|%s|%s|%s|%s|%t\n",
		env.EnvelopeID,
		envelopeCanonicalFloat(env.MaxVelMPS),
		envelopeCanonicalFloat(env.MaxForceN),
		envelopeCanonicalFloat(env.MaxTempC),
		envelopeCanonicalFloat(env.MaxLELPct),
		envelopeCanonicalFloat(env.MaxSlewMPS2),
		env.PhysicalExecutionAuthorized,
	)
	for _, s := range samples {
		_, _ = fmt.Fprintf(
			h,
			"sample:%d|%d|%s|%s|%s|%s|%t\n",
			s.Seq,
			s.TimestampMS,
			envelopeCanonicalFloat(s.VelMPS),
			envelopeCanonicalFloat(s.ForceN),
			envelopeCanonicalFloat(s.TempC),
			envelopeCanonicalFloat(s.LELPct),
			s.PhysicalExecutionAuthorized,
		)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyEnvelopeStream deterministically verifies a telemetry sample stream
// against a PolicyEnvelope, failing closed on unauthorized physical execution
// flags, invalid ceilings, empty streams, non-finite telemetry, timestamp
// rollbacks, ceiling breaches, and velocity slew-rate breaches.
// Violations are deduplicated and sorted deterministically, and
// PhysicalExecutionAuthorized is unconditionally false.
func VerifyEnvelopeStream(env PolicyEnvelope, samples []TelemetrySample) EnvelopeVerifyResult {
	streamSHA := computeEnvelopeStreamSHA256(env, samples)
	violationSet := make(map[string]struct{})

	if env.PhysicalExecutionAuthorized {
		violationSet[envelopeViolationPhysicalAuthForbidden] = struct{}{}
	}

	velCeilingOK := envelopeIsValidCeiling(env.MaxVelMPS)
	forceCeilingOK := envelopeIsValidCeiling(env.MaxForceN)
	tempCeilingOK := envelopeIsValidCeiling(env.MaxTempC)
	lelCeilingOK := envelopeIsValidCeiling(env.MaxLELPct)
	slewCeilingOK := envelopeIsValidCeiling(env.MaxSlewMPS2)

	if !velCeilingOK || !forceCeilingOK || !tempCeilingOK || !lelCeilingOK || !slewCeilingOK {
		violationSet[envelopeViolationInvalidCeiling] = struct{}{}
	}

	if len(samples) == 0 {
		violationSet[envelopeViolationEmptyStream] = struct{}{}
	}

	for i, s := range samples {
		velFinite := envelopeIsFinite(s.VelMPS)
		forceFinite := envelopeIsFinite(s.ForceN)
		tempFinite := envelopeIsFinite(s.TempC)
		lelFinite := envelopeIsFinite(s.LELPct)

		if !velFinite || !forceFinite || !tempFinite || !lelFinite {
			violationSet[envelopeViolationNonFiniteTelemetry] = struct{}{}
		}

		if s.PhysicalExecutionAuthorized {
			violationSet[envelopeViolationSampleAuthForbidden] = struct{}{}
		}

		if velFinite && velCeilingOK && s.VelMPS > env.MaxVelMPS {
			violationSet[envelopeViolationVelBreach] = struct{}{}
		}
		if forceFinite && forceCeilingOK && s.ForceN > env.MaxForceN {
			violationSet[envelopeViolationForceBreach] = struct{}{}
		}
		if tempFinite && tempCeilingOK && s.TempC > env.MaxTempC {
			violationSet[envelopeViolationTempBreach] = struct{}{}
		}
		if lelFinite && lelCeilingOK && s.LELPct > env.MaxLELPct {
			violationSet[envelopeViolationLELBreach] = struct{}{}
		}

		if i > 0 {
			prev := samples[i-1]
			dtMS := s.TimestampMS - prev.TimestampMS
			if dtMS < 0 {
				violationSet[envelopeViolationTimestampRollback] = struct{}{}
			} else if velFinite && envelopeIsFinite(prev.VelMPS) && slewCeilingOK {
				dv := math.Abs(s.VelMPS - prev.VelMPS)
				if dtMS == 0 {
					if dv > 0 {
						violationSet[envelopeViolationSlewRateBreach] = struct{}{}
					}
				} else {
					dtSec := float64(dtMS) / 1000.0
					if dv/dtSec > env.MaxSlewMPS2 {
						violationSet[envelopeViolationSlewRateBreach] = struct{}{}
					}
				}
			}
		}
	}

	violations := make([]string, 0, len(violationSet))
	for v := range violationSet {
		violations = append(violations, v)
	}
	sort.Strings(violations)

	return EnvelopeVerifyResult{
		EnvelopeID:                  env.EnvelopeID,
		SampleCount:                 len(samples),
		Compliant:                   len(violations) == 0,
		Violations:                  violations,
		StreamSHA256:                streamSHA,
		PhysicalExecutionAuthorized: false,
	}
}
