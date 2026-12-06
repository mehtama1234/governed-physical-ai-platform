// Native Go Multi-Robot Swarm CBF Policy-Diff Engine (GPAI v50.0.0).
//
// Reuses evalSwarmShield from swarm.go to evaluate baseline vs. candidate
// Multi-Robot Swarm trace JSON/NDJSON trajectories, detecting interventions,
// fail-closed regressions, recovery-unachievable regressions, minimum
// separation-clearance margin drops, and minimum braking-margin drops.
// Preserves the non-actuation claim boundary (`physical_execution_authorized: false`)
// and produces a deterministic RFC-8785 JCS `report_sha256`.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"strings"
	"unicode/utf8"
)

// SwarmDivergence records the first tick where baseline and candidate
// Swarm CBF shield verdicts or safe velocity outputs diverge.
type SwarmDivergence struct {
	StepIndex                  int        `json:"step_index"`
	BaselineSafeVelMS          [2]float64 `json:"baseline_safe_vel_m_s"`
	CandidateSafeVelMS         [2]float64 `json:"candidate_safe_vel_m_s"`
	BaselineReason             string     `json:"baseline_reason"`
	CandidateReason            string     `json:"candidate_reason"`
	BaselineMinClearanceM      float64    `json:"baseline_min_clearance_m"`
	CandidateMinClearanceM     float64    `json:"candidate_min_clearance_m"`
	BaselineMinBrakingMarginM  float64    `json:"baseline_min_braking_margin_m"`
	CandidateMinBrakingMarginM float64    `json:"candidate_min_braking_margin_m"`
}

// SwarmDiffReport is the deterministic, fail-closed policy-diff report for
// Multi-Robot Swarm deconfliction safety regression gating.
type SwarmDiffReport struct {
	Schema                      string           `json:"schema"`
	Verifier                    string           `json:"verifier"`
	Embodiment                  string           `json:"embodiment"`
	TotalTicks                  int              `json:"total_ticks"`
	DivergentTicks              int              `json:"divergent_ticks"`
	BaselineInterventions       int              `json:"baseline_interventions"`
	CandidateInterventions      int              `json:"candidate_interventions"`
	DeltaInterventions          int              `json:"delta_interventions"`
	NewCandidateInterventions   int              `json:"new_candidate_interventions"`
	BaselineFailClosed          int              `json:"baseline_fail_closed"`
	CandidateFailClosed         int              `json:"candidate_fail_closed"`
	NewCandidateFailClosed      int              `json:"new_candidate_fail_closed"`
	BaselineUnachievable        int              `json:"baseline_unachievable"`
	CandidateUnachievable       int              `json:"candidate_unachievable"`
	BaselineMinSepMarginM       float64          `json:"baseline_min_sep_margin_m"`
	CandidateMinSepMarginM      float64          `json:"candidate_min_sep_margin_m"`
	MinSepMarginDropM           float64          `json:"min_sep_margin_drop_m"`
	BaselineMinBrakingMarginM   float64          `json:"baseline_min_braking_margin_m"`
	CandidateMinBrakingMarginM  float64          `json:"candidate_min_braking_margin_m"`
	BrakingMarginDropM          float64          `json:"braking_margin_drop_m"`
	MaxDeltaInterventions       int              `json:"max_delta_interventions"`
	MaxMinSepDropM              float64          `json:"max_min_sep_drop_m"`
	MaxBrakingMarginDropM       float64          `json:"max_braking_margin_drop_m"`
	Passed                      bool             `json:"passed"`
	RegressionDetected          bool             `json:"regression_detected"`
	Regressions                 []string         `json:"regressions"`
	FirstDivergence             *SwarmDivergence `json:"first_divergence"`
	ReportSHA256                string           `json:"report_sha256"`
	PhysicalExecutionAuthorized bool             `json:"physical_execution_authorized"`
	Error                       string           `json:"error,omitempty"`
}

type swarmTraceTickParsed struct {
	StepIndex int
	Input     SwarmInputGo
}

type swarmTraceBundle struct {
	Config    SwarmConfigGo
	HasConfig bool
	Ticks     []swarmTraceTickParsed
}

func isSwarmFailClosed(statusCode int) bool {
	return statusCode >= rtFallbackEstop
}

func swarmConfigFromJSONStrict(env map[string]any) (SwarmConfigGo, error) {
	def := defaultSwarmConfigGo()
	if env == nil {
		return def, nil
	}
	var err error
	cfg := def
	if cfg.MinSeparationM, err = strictJSONFloat(env, "min_separation_m", false, def.MinSeparationM); err != nil {
		return cfg, err
	}
	if cfg.DeadNeighborMarginM, err = strictJSONFloat(env, "dead_neighbor_margin_m", false, def.DeadNeighborMarginM); err != nil {
		return cfg, err
	}
	if cfg.MaxSpeedMS, err = strictJSONFloat(env, "max_speed_m_s", false, def.MaxSpeedMS); err != nil {
		return cfg, err
	}
	if cfg.MaxAccelMS2, err = strictJSONFloat(env, "max_accel_m_s2", false, def.MaxAccelMS2); err != nil {
		return cfg, err
	}
	if cfg.MaxVelDeltaMS, err = strictJSONFloat(env, "max_vel_delta_m_s", false, def.MaxVelDeltaMS); err != nil {
		return cfg, err
	}
	if cfg.CbfGamma, err = strictJSONFloat(env, "cbf_gamma", false, def.CbfGamma); err != nil {
		return cfg, err
	}
	if cfg.TieBreakGain, err = strictJSONFloat(env, "tie_break_gain", false, def.TieBreakGain); err != nil {
		return cfg, err
	}
	if cfg.TieBreakEps, err = strictJSONFloat(env, "tie_break_eps", false, def.TieBreakEps); err != nil {
		return cfg, err
	}
	if cfg.DtS, err = strictJSONFloat(env, "dt_s", false, def.DtS); err != nil {
		return cfg, err
	}
	if cfg.FreshnessLimitMs, err = strictJSONFloat(env, "freshness_limit_ms", false, def.FreshnessLimitMs); err != nil {
		return cfg, err
	}
	if !swarmCfgValid(cfg) {
		return cfg, fmt.Errorf("invalid swarm config bounds")
	}
	return cfg, nil
}

func strictJSONFloatArray4(obj map[string]any, key string, minLen int) ([swarmMaxNeighbors]float64, int, bool, error) {
	var out [swarmMaxNeighbors]float64
	raw, exists := obj[key]
	if !exists {
		if minLen > 0 {
			return out, 0, false, fmt.Errorf("missing required numeric array field %q", key)
		}
		return out, 0, false, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return out, 0, true, fmt.Errorf("field %q must be a JSON array", key)
	}
	if len(arr) > swarmMaxNeighbors {
		return out, len(arr), true, fmt.Errorf("field %q length %d exceeds max neighbors %d", key, len(arr), swarmMaxNeighbors)
	}
	if len(arr) < minLen {
		return out, len(arr), true, fmt.Errorf("field %q length %d is smaller than num_neighbors %d", key, len(arr), minLen)
	}
	for i, item := range arr {
		switch v := item.(type) {
		case json.Number:
			f, err := v.Float64()
			if err != nil || !swarmFinite(f) {
				return out, len(arr), true, fmt.Errorf("field %q[%d] is non-finite or invalid number", key, i)
			}
			out[i] = f
		case float64:
			if !swarmFinite(v) {
				return out, len(arr), true, fmt.Errorf("field %q[%d] is non-finite", key, i)
			}
			out[i] = v
		default:
			return out, len(arr), true, fmt.Errorf("field %q[%d] must be numeric", key, i)
		}
	}
	return out, len(arr), true, nil
}

func strictJSONAliveArray4(obj map[string]any, key string, minLen int) ([swarmMaxNeighbors]int32, error) {
	out := [swarmMaxNeighbors]int32{1, 1, 1, 1}
	raw, exists := obj[key]
	if !exists {
		return out, nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return out, fmt.Errorf("field %q must be a JSON array", key)
	}
	if len(arr) > swarmMaxNeighbors {
		return out, fmt.Errorf("field %q length %d exceeds max neighbors %d", key, len(arr), swarmMaxNeighbors)
	}
	if len(arr) < minLen {
		return out, fmt.Errorf("field %q length %d is smaller than num_neighbors %d", key, len(arr), minLen)
	}
	for i, item := range arr {
		switch v := item.(type) {
		case bool:
			if v {
				out[i] = 1
			} else {
				out[i] = 0
			}
		default:
			iv, ok := jsonExactInt(item)
			if !ok || (iv != 0 && iv != 1) {
				return out, fmt.Errorf("field %q[%d] must be 0, 1, or boolean", key, i)
			}
			out[i] = int32(iv)
		}
	}
	return out, nil
}

func parseSwarmTickObject(obj map[string]any, fallbackStep int) (swarmTraceTickParsed, error) {
	var parsed swarmTraceTickParsed
	step := fallbackStep
	if rawStep, exists := obj["step_index"]; exists {
		iv, ok := jsonExactInt(rawStep)
		if !ok || iv < 0 {
			return parsed, fmt.Errorf("invalid step_index at tick %d", fallbackStep)
		}
		step = iv
	}
	px, err := strictJSONFloat(obj, "px", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	py, err := strictJSONFloat(obj, "py", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	vx, err := strictJSONFloat(obj, "vx", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	vy, err := strictJSONFloat(obj, "vy", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	cmdVx, err := strictJSONFloat(obj, "cmd_vx", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	cmdVy, err := strictJSONFloat(obj, "cmd_vy", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevVx, err := strictJSONFloat(obj, "prev_vx", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevVy, err := strictJSONFloat(obj, "prev_vy", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	obsMs, err := strictJSONFloat(obj, "obs_time_ms", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	nowMs, err := strictJSONFloat(obj, "now_ms", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	estop, err := strictJSONBool(obj, "estop_tripped", false)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}

	numNeighbors := 0
	hasNumNeighbors := false
	if rawN, exists := obj["num_neighbors"]; exists {
		iv, ok := jsonExactInt(rawN)
		if !ok || iv < 0 || iv > swarmMaxNeighbors {
			return parsed, fmt.Errorf("tick %d: invalid num_neighbors (expected int in [0, %d])", step, swarmMaxNeighbors)
		}
		numNeighbors = iv
		hasNumNeighbors = true
	}

	npx, npxLen, hasNpx, err := strictJSONFloatArray4(obj, "neighbor_px", numNeighbors)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	if !hasNumNeighbors && hasNpx {
		numNeighbors = npxLen
	}
	npy, _, _, err := strictJSONFloatArray4(obj, "neighbor_py", numNeighbors)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	nvx, _, _, err := strictJSONFloatArray4(obj, "neighbor_vx", numNeighbors)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	nvy, _, _, err := strictJSONFloatArray4(obj, "neighbor_vy", numNeighbors)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	nalive, err := strictJSONAliveArray4(obj, "neighbor_alive", numNeighbors)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}

	parsed.StepIndex = step
	parsed.Input = SwarmInputGo{
		Px:            px,
		Py:            py,
		Vx:            vx,
		Vy:            vy,
		CmdVx:         cmdVx,
		CmdVy:         cmdVy,
		PrevVx:        prevVx,
		PrevVy:        prevVy,
		NeighborPx:    npx,
		NeighborPy:    npy,
		NeighborVx:    nvx,
		NeighborVy:    nvy,
		NeighborAlive: nalive,
		NumNeighbors:  int32(numNeighbors),
		ObsTimeMs:     obsMs,
		NowMs:         nowMs,
		EstopTripped:  estop,
	}
	return parsed, nil
}

// loadSwarmTraceFile parses a Multi-Robot Swarm trace from JSON array, JSON object
// (`{"config"/"envelope": ..., "ticks": [...]}`), or NDJSON (one tick object per line).
func loadSwarmTraceFile(path string) (swarmTraceBundle, error) {
	bundle := swarmTraceBundle{
		Config: defaultSwarmConfigGo(),
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return bundle, fmt.Errorf("read trace %s: %w", path, err)
	}
	if !utf8.Valid(raw) {
		return bundle, fmt.Errorf("trace %s is not valid UTF-8", path)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return bundle, fmt.Errorf("trace %s is empty", path)
	}

	// Case 1: JSON array of tick objects.
	if trimmed[0] == '[' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var arr []any
		if err := dec.Decode(&arr); err != nil {
			return bundle, fmt.Errorf("parse JSON array %s: %w", path, err)
		}
		if err := ensureEOF(dec); err != nil {
			return bundle, fmt.Errorf("trailing data in JSON array %s: %w", path, err)
		}
		if len(arr) == 0 {
			return bundle, fmt.Errorf("trace %s has 0 ticks", path)
		}
		bundle.Ticks = make([]swarmTraceTickParsed, 0, len(arr))
		for idx, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
			}
			t, err := parseSwarmTickObject(obj, idx)
			if err != nil {
				return bundle, err
			}
			bundle.Ticks = append(bundle.Ticks, t)
		}
		return bundle, nil
	}

	// Case 2: Single JSON object containing "ticks" (optional "config"/"envelope").
	if trimmed[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var root map[string]any
		if err := dec.Decode(&root); err == nil && ensureEOF(dec) == nil && root != nil {
			if rawTicks, hasTicks := root["ticks"]; hasTicks {
				if rawCfg, exists := root["config"]; exists {
					cfgObj, ok := rawCfg.(map[string]any)
					if !ok {
						return bundle, fmt.Errorf("trace %s config must be a JSON object", path)
					}
					cfg, err := swarmConfigFromJSONStrict(cfgObj)
					if err != nil {
						return bundle, fmt.Errorf("trace %s config error: %w", path, err)
					}
					bundle.Config = cfg
					bundle.HasConfig = true
				} else if rawEnv, exists := root["envelope"]; exists {
					envObj, ok := rawEnv.(map[string]any)
					if !ok {
						return bundle, fmt.Errorf("trace %s envelope must be a JSON object", path)
					}
					cfg, err := swarmConfigFromJSONStrict(envObj)
					if err != nil {
						return bundle, fmt.Errorf("trace %s envelope error: %w", path, err)
					}
					bundle.Config = cfg
					bundle.HasConfig = true
				}
				arr, ok := rawTicks.([]any)
				if !ok || len(arr) == 0 {
					return bundle, fmt.Errorf("trace %s has invalid or empty ticks array", path)
				}
				bundle.Ticks = make([]swarmTraceTickParsed, 0, len(arr))
				for idx, item := range arr {
					obj, ok := item.(map[string]any)
					if !ok {
						return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
					}
					t, err := parseSwarmTickObject(obj, idx)
					if err != nil {
						return bundle, err
					}
					bundle.Ticks = append(bundle.Ticks, t)
				}
				return bundle, nil
			}
		}
	}

	// Case 3: NDJSON (one JSON object per non-empty line).
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		ln := strings.TrimSpace(sc.Text())
		if ln == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(ln))
		dec.UseNumber()
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return bundle, fmt.Errorf("trace %s line %d: invalid JSON: %w", path, lineNo, err)
		}
		if obj == nil {
			return bundle, fmt.Errorf("trace %s line %d: expected JSON object", path, lineNo)
		}
		if err := ensureEOF(dec); err != nil {
			return bundle, fmt.Errorf("trace %s line %d: trailing tokens: %w", path, lineNo, err)
		}
		t, err := parseSwarmTickObject(obj, len(bundle.Ticks))
		if err != nil {
			return bundle, fmt.Errorf("trace %s line %d: %w", path, lineNo, err)
		}
		bundle.Ticks = append(bundle.Ticks, t)
	}
	if err := sc.Err(); err != nil {
		return bundle, fmt.Errorf("trace %s scan error: %w", path, err)
	}
	if len(bundle.Ticks) == 0 {
		return bundle, fmt.Errorf("trace %s has 0 ticks", path)
	}
	return bundle, nil
}

func finalizeSwarmDiffReport(rep *SwarmDiffReport) {
	rep.PhysicalExecutionAuthorized = false
	if rep.Regressions == nil {
		rep.Regressions = []string{}
	}
	rep.ReportSHA256 = ""
	raw, err := json.Marshal(rep)
	if err != nil {
		return
	}
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return
	}
	delete(obj, "report_sha256")
	digest, err := canonicalSHA256(obj)
	if err == nil {
		rep.ReportSHA256 = digest
	}
}

func evalSwarmDiffTraces(
	cfg SwarmConfigGo,
	baseTicks []swarmTraceTickParsed,
	candTicks []swarmTraceTickParsed,
	maxDeltaInterventions int,
	maxMinSepDropM float64,
	maxBrakingMarginDropM float64,
) (SwarmDiffReport, error) {
	rep := SwarmDiffReport{
		Schema:                      "gpai.swarm_policy_diff.report.v1",
		Verifier:                    "gpai-oif-verify-go-zero-dep-swarm",
		Embodiment:                  "swarm_cbf",
		MaxDeltaInterventions:       maxDeltaInterventions,
		MaxMinSepDropM:              maxMinSepDropM,
		MaxBrakingMarginDropM:       maxBrakingMarginDropM,
		Passed:                      false,
		RegressionDetected:          true,
		Regressions:                 []string{},
		PhysicalExecutionAuthorized: false,
	}

	if maxDeltaInterventions < 0 ||
		!swarmFinite(maxMinSepDropM) || maxMinSepDropM < 0.0 ||
		!swarmFinite(maxBrakingMarginDropM) || maxBrakingMarginDropM < 0.0 {
		rep.MaxMinSepDropM = 0.0
		rep.MaxBrakingMarginDropM = 0.0
		rep.Error = "invalid regression threshold: thresholds must be finite and non-negative"
		rep.Regressions = append(rep.Regressions, "invalid_thresholds")
		finalizeSwarmDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) == 0 || len(candTicks) == 0 {
		rep.Error = "empty baseline or candidate trace"
		rep.Regressions = append(rep.Regressions, "empty_trace")
		finalizeSwarmDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) != len(candTicks) {
		rep.Error = fmt.Sprintf("trace length mismatch: baseline=%d candidate=%d", len(baseTicks), len(candTicks))
		rep.Regressions = append(rep.Regressions, "trace_length_mismatch")
		finalizeSwarmDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}

	totalTicks := len(baseTicks)
	divergent := 0
	baseInt := 0
	candInt := 0
	newCandInt := 0
	baseFC := 0
	candFC := 0
	newCandFC := 0
	baseUnach := 0
	candUnach := 0
	baseMinSep := math.Inf(1)
	candMinSep := math.Inf(1)
	baseMinBrake := math.Inf(1)
	candMinBrake := math.Inf(1)
	var firstDiv *SwarmDivergence

	for i := 0; i < totalTicks; i++ {
		bTick := baseTicks[i]
		cTick := candTicks[i]
		bOut := evalSwarmShield(cfg, bTick.Input)
		cOut := evalSwarmShield(cfg, cTick.Input)

		if bOut.Intervened {
			baseInt++
		}
		if cOut.Intervened {
			candInt++
		}
		if cOut.Intervened && !bOut.Intervened {
			newCandInt++
		}

		bFailClosed := isSwarmFailClosed(bOut.StatusCode)
		cFailClosed := isSwarmFailClosed(cOut.StatusCode)
		if bFailClosed {
			baseFC++
		}
		if cFailClosed {
			candFC++
		}
		if cFailClosed && !bFailClosed {
			newCandFC++
		}
		if bOut.StatusCode == rtRecoveryUnachievable {
			baseUnach++
		}
		if cOut.StatusCode == rtRecoveryUnachievable {
			candUnach++
		}

		if bOut.MinClearanceM < baseMinSep {
			baseMinSep = bOut.MinClearanceM
		}
		if cOut.MinClearanceM < candMinSep {
			candMinSep = cOut.MinClearanceM
		}
		if bOut.MinBrakingMarginM < baseMinBrake {
			baseMinBrake = bOut.MinBrakingMarginM
		}
		if cOut.MinBrakingMarginM < candMinBrake {
			candMinBrake = cOut.MinBrakingMarginM
		}

		div := bOut.StatusCode != cOut.StatusCode ||
			bOut.Intervened != cOut.Intervened ||
			math.Abs(bOut.SafeVx-cOut.SafeVx) > 1e-6 ||
			math.Abs(bOut.SafeVy-cOut.SafeVy) > 1e-6
		if div {
			divergent++
			if firstDiv == nil {
				firstDiv = &SwarmDivergence{
					StepIndex:                  bTick.StepIndex,
					BaselineSafeVelMS:          [2]float64{bOut.SafeVx, bOut.SafeVy},
					CandidateSafeVelMS:         [2]float64{cOut.SafeVx, cOut.SafeVy},
					BaselineReason:             rtStatusReason(bOut.StatusCode),
					CandidateReason:            rtStatusReason(cOut.StatusCode),
					BaselineMinClearanceM:      bOut.MinClearanceM,
					CandidateMinClearanceM:     cOut.MinClearanceM,
					BaselineMinBrakingMarginM:  bOut.MinBrakingMarginM,
					CandidateMinBrakingMarginM: cOut.MinBrakingMarginM,
				}
			}
		}
	}

	deltaInt := candInt - baseInt
	minSepDrop := baseMinSep - candMinSep
	brakingDrop := baseMinBrake - candMinBrake

	regressions := []string{}
	if deltaInt > maxDeltaInterventions {
		regressions = append(regressions, fmt.Sprintf("interventions_delta_exceeded:%d>%d", deltaInt, maxDeltaInterventions))
	}
	if candFC > baseFC || newCandFC > 0 {
		regressions = append(regressions, fmt.Sprintf("fail_closed_regression:baseline=%d,candidate=%d,new=%d", baseFC, candFC, newCandFC))
	}
	if candUnach > baseUnach {
		regressions = append(regressions, fmt.Sprintf("recovery_unachievable_regression:baseline=%d,candidate=%d", baseUnach, candUnach))
	}
	if minSepDrop > maxMinSepDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("min_sep_margin_drop_exceeded:%.6f>%.6f", minSepDrop, maxMinSepDropM))
	}
	if brakingDrop > maxBrakingMarginDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("braking_margin_drop_exceeded:%.6f>%.6f", brakingDrop, maxBrakingMarginDropM))
	}

	rep.TotalTicks = totalTicks
	rep.DivergentTicks = divergent
	rep.BaselineInterventions = baseInt
	rep.CandidateInterventions = candInt
	rep.DeltaInterventions = deltaInt
	rep.NewCandidateInterventions = newCandInt
	rep.BaselineFailClosed = baseFC
	rep.CandidateFailClosed = candFC
	rep.NewCandidateFailClosed = newCandFC
	rep.BaselineUnachievable = baseUnach
	rep.CandidateUnachievable = candUnach
	rep.BaselineMinSepMarginM = baseMinSep
	rep.CandidateMinSepMarginM = candMinSep
	rep.MinSepMarginDropM = minSepDrop
	rep.BaselineMinBrakingMarginM = baseMinBrake
	rep.CandidateMinBrakingMarginM = candMinBrake
	rep.BrakingMarginDropM = brakingDrop
	rep.Regressions = regressions
	rep.RegressionDetected = len(regressions) > 0
	rep.Passed = len(regressions) == 0
	rep.FirstDivergence = firstDiv
	finalizeSwarmDiffReport(&rep)
	return rep, nil
}

// runSwarmDiffPolicy loads baseline and candidate Multi-Robot Swarm JSON/NDJSON
// trace files, evaluates every tick through evalSwarmShield, and returns
// a deterministic, fail-closed SwarmDiffReport.
func runSwarmDiffPolicy(
	baselinePath, candidatePath string,
	maxDeltaInterventions int,
	maxMinSepDropM float64,
	maxBrakingMarginDropM float64,
) (SwarmDiffReport, error) {
	failReport := func(code string, err error) (SwarmDiffReport, error) {
		rep := SwarmDiffReport{
			Schema:                      "gpai.swarm_policy_diff.report.v1",
			Verifier:                    "gpai-oif-verify-go-zero-dep-swarm",
			Embodiment:                  "swarm_cbf",
			MaxDeltaInterventions:       maxDeltaInterventions,
			Passed:                      false,
			RegressionDetected:          true,
			Regressions:                 []string{code},
			PhysicalExecutionAuthorized: false,
			Error:                       err.Error(),
		}
		if swarmFinite(maxMinSepDropM) {
			rep.MaxMinSepDropM = maxMinSepDropM
		}
		if swarmFinite(maxBrakingMarginDropM) {
			rep.MaxBrakingMarginDropM = maxBrakingMarginDropM
		}
		finalizeSwarmDiffReport(&rep)
		return rep, err
	}

	baseBundle, err := loadSwarmTraceFile(baselinePath)
	if err != nil {
		return failReport("baseline_trace_invalid", err)
	}
	candBundle, err := loadSwarmTraceFile(candidatePath)
	if err != nil {
		return failReport("candidate_trace_invalid", err)
	}
	cfg := baseBundle.Config
	if !baseBundle.HasConfig && candBundle.HasConfig {
		cfg = candBundle.Config
	}
	return evalSwarmDiffTraces(
		cfg,
		baseBundle.Ticks,
		candBundle.Ticks,
		maxDeltaInterventions,
		maxMinSepDropM,
		maxBrakingMarginDropM,
	)
}

// cmdSwarmDiffPolicy is a CLI entry helper that can be wired into main.go as
// `gpai-oif-verify swarm-diff-policy ...`. Returns 0 on pass, 1 on regression,
// 2 on usage/I/O/parse error.
func cmdSwarmDiffPolicy(args []string) int {
	fs := flag.NewFlagSet("swarm-diff-policy", flag.ContinueOnError)
	baselinePath := fs.String("baseline", "", "Path to baseline Swarm CBF trace JSON/NDJSON")
	candidatePath := fs.String("candidate", "", "Path to candidate Swarm CBF trace JSON/NDJSON")
	maxDeltaInt := fs.Int("max-delta-interventions", 0, "Maximum allowed increase in shield interventions")
	maxMinSepDrop := fs.Float64("max-min-sep-drop-m", 0.05, "Maximum allowed drop in minimum separation margin (m)")
	maxBrakeDrop := fs.Float64("max-braking-margin-drop-m", 0.05, "Maximum allowed drop in minimum braking margin (m)")
	sarifOut := fs.String("sarif-out", "", "Optional path to write SARIF v2.1.0 JSON report")
	junitOut := fs.String("junit-out", "", "Optional path to write JUnit XML report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *baselinePath == "" || *candidatePath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify swarm-diff-policy --baseline <base.jsonl> --candidate <cand.jsonl> [--max-delta-interventions 0] [--max-min-sep-drop-m 0.05] [--max-braking-margin-drop-m 0.05] [--sarif-out <out.sarif>] [--junit-out <out.xml>]")
		return 2
	}
	rep, err := runSwarmDiffPolicy(*baselinePath, *candidatePath, *maxDeltaInt, *maxMinSepDrop, *maxBrakeDrop)
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
	if *sarifOut != "" {
		if wErr := WriteSARIFv210Report(*sarifOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256, *baselinePath, *candidatePath); wErr != nil {
			fmt.Fprintf(os.Stderr, "failed to write SARIF report: %v\n", wErr)
			return 2
		}
	}
	if *junitOut != "" {
		if wErr := WriteJUnitXMLReport(*junitOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256); wErr != nil {
			fmt.Fprintf(os.Stderr, "failed to write JUnit XML report: %v\n", wErr)
			return 2
		}
	}
	if err != nil {
		return 2
	}
	if !rep.Passed {
		return 1
	}
	return 0
}
