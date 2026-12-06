// Native Go Orbital / Space Rendezvous & Docking (RPO) Policy-Diff Engine (GPAI v65.0.0).
//
// Reuses evalSpaceRPOShield from rpo.go to evaluate baseline vs. candidate
// Orbital RPO trace JSON/NDJSON trajectories, detecting interventions,
// fail-closed regressions, recovery-unachievable regressions, minimum KOZ
// margin drops (m), and minimum corridor margin drops (m). Preserves the
// non-actuation claim boundary (`physical_execution_authorized: false`) and
// produces a deterministic RFC-8785 JCS `report_sha256`.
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

// RPODivergence records the first tick where baseline and candidate Orbital RPO
// Keep-Out-Zone & approach-corridor CBF shield verdicts or safe thruster
// acceleration outputs diverge.
type RPODivergence struct {
	StepIndex               int        `json:"step_index"`
	BaselineSafeAccelMS2    [3]float64 `json:"baseline_safe_accel_m_s2"`
	CandidateSafeAccelMS2   [3]float64 `json:"candidate_safe_accel_m_s2"`
	BaselineReason          string     `json:"baseline_reason"`
	CandidateReason         string     `json:"candidate_reason"`
	BaselineKozMarginM      float64    `json:"baseline_koz_margin_m"`
	CandidateKozMarginM     float64    `json:"candidate_koz_margin_m"`
	BaselineCorridorMarginM float64    `json:"baseline_corridor_margin_m"`
	CandidateCorridorMarginM float64   `json:"candidate_corridor_margin_m"`
}

// RPODiffReport is the deterministic, fail-closed policy-diff report for
// Orbital / Space RPO KOZ and docking-corridor safety regression gating.
type RPODiffReport struct {
	Schema                      string         `json:"schema"`
	Verifier                    string         `json:"verifier"`
	Embodiment                  string         `json:"embodiment"`
	TotalTicks                  int            `json:"total_ticks"`
	DivergentTicks              int            `json:"divergent_ticks"`
	BaselineInterventions       int            `json:"baseline_interventions"`
	CandidateInterventions      int            `json:"candidate_interventions"`
	DeltaInterventions          int            `json:"delta_interventions"`
	NewCandidateInterventions   int            `json:"new_candidate_interventions"`
	BaselineFailClosed          int            `json:"baseline_fail_closed"`
	CandidateFailClosed         int            `json:"candidate_fail_closed"`
	NewCandidateFailClosed      int            `json:"new_candidate_fail_closed"`
	BaselineUnachievable        int            `json:"baseline_unachievable"`
	CandidateUnachievable       int            `json:"candidate_unachievable"`
	BaselineMinKozMarginM       float64        `json:"baseline_min_koz_margin_m"`
	CandidateMinKozMarginM      float64        `json:"candidate_min_koz_margin_m"`
	KozMarginDropM              float64        `json:"koz_margin_drop_m"`
	BaselineMinCorridorMarginM  float64        `json:"baseline_min_corridor_margin_m"`
	CandidateMinCorridorMarginM float64        `json:"candidate_min_corridor_margin_m"`
	CorridorMarginDropM         float64        `json:"corridor_margin_drop_m"`
	MaxDeltaInterventions       int            `json:"max_delta_interventions"`
	MaxKozMarginDropM           float64        `json:"max_koz_margin_drop_m"`
	MaxCorridorMarginDropM      float64        `json:"max_corridor_margin_drop_m"`
	Passed                      bool           `json:"passed"`
	RegressionDetected          bool           `json:"regression_detected"`
	Regressions                 []string       `json:"regressions"`
	FirstDivergence             *RPODivergence `json:"first_divergence"`
	ReportSHA256                string         `json:"report_sha256"`
	PhysicalExecutionAuthorized bool           `json:"physical_execution_authorized"`
	Error                       string         `json:"error,omitempty"`
}

type rpoTraceTickParsed struct {
	StepIndex int
	Input     SpaceRPOInputGo
}

type rpoTraceBundle struct {
	Config    SpaceRPOConfigGo
	HasConfig bool
	Ticks     []rpoTraceTickParsed
}

func isRPOFailClosed(statusCode int) bool {
	return statusCode >= rtFallbackEstop
}

func rpoConfigFromJSONStrict(env map[string]any) (SpaceRPOConfigGo, error) {
	def := defaultSpaceRPOConfigGo()
	if env == nil {
		return def, nil
	}
	var err error
	cfg := def
	if cfg.MaxAccelMS2, err = strictJSONFloat(env, "max_accel_m_s2", false, def.MaxAccelMS2); err != nil {
		return cfg, err
	}
	if cfg.MaxAccelDeltaMS2, err = strictJSONFloat(env, "max_accel_delta_m_s2", false, def.MaxAccelDeltaMS2); err != nil {
		return cfg, err
	}
	if cfg.CamRetreatAccelMS2, err = strictJSONFloat(env, "cam_retreat_accel_m_s2", false, def.CamRetreatAccelMS2); err != nil {
		return cfg, err
	}
	if cfg.KozRadiusM, err = strictJSONFloat(env, "koz_radius_m", false, def.KozRadiusM); err != nil {
		return cfg, err
	}
	if cfg.SafetyMarginM, err = strictJSONFloat(env, "safety_margin_m", false, def.SafetyMarginM); err != nil {
		return cfg, err
	}
	if cfg.CorridorRangeM, err = strictJSONFloat(env, "corridor_range_m", false, def.CorridorRangeM); err != nil {
		return cfg, err
	}
	if cfg.CorridorTanHalfAngle, err = strictJSONFloat(env, "corridor_tan_half_angle", false, def.CorridorTanHalfAngle); err != nil {
		return cfg, err
	}
	if cfg.PlumeRangeM, err = strictJSONFloat(env, "plume_range_m", false, def.PlumeRangeM); err != nil {
		return cfg, err
	}
	if cfg.PlumeMinScale, err = strictJSONFloat(env, "plume_min_scale", false, def.PlumeMinScale); err != nil {
		return cfg, err
	}
	if cfg.MinCamFuelDvMS, err = strictJSONFloat(env, "min_cam_fuel_dv_m_s", false, def.MinCamFuelDvMS); err != nil {
		return cfg, err
	}
	if cfg.CbfGamma, err = strictJSONFloat(env, "cbf_gamma", false, def.CbfGamma); err != nil {
		return cfg, err
	}
	if cfg.DtS, err = strictJSONFloat(env, "dt_s", false, def.DtS); err != nil {
		return cfg, err
	}
	if cfg.FreshnessLimitMs, err = strictJSONFloat(env, "freshness_limit_ms", false, def.FreshnessLimitMs); err != nil {
		return cfg, err
	}
	if !rpoCfgValid(cfg) {
		return cfg, fmt.Errorf("invalid space RPO config bounds")
	}
	return cfg, nil
}

func parseRPOTickObject(obj map[string]any, fallbackStep int) (rpoTraceTickParsed, error) {
	var parsed rpoTraceTickParsed
	step := fallbackStep
	if rawStep, exists := obj["step_index"]; exists {
		iv, ok := jsonExactInt(rawStep)
		if !ok || iv < 0 {
			return parsed, fmt.Errorf("invalid step_index at tick %d", fallbackStep)
		}
		step = iv
	}
	rxM, err := strictJSONFloat(obj, "rx_m", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	ryM, err := strictJSONFloat(obj, "ry_m", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	rzM, err := strictJSONFloat(obj, "rz_m", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	vxMS, err := strictJSONFloat(obj, "vx_m_s", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	vyMS, err := strictJSONFloat(obj, "vy_m_s", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	vzMS, err := strictJSONFloat(obj, "vz_m_s", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	fuelDvMS, err := strictJSONFloat(obj, "fuel_dv_m_s", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	axMS2, err := strictJSONFloat(obj, "ax_m_s2", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	ayMS2, err := strictJSONFloat(obj, "ay_m_s2", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	azMS2, err := strictJSONFloat(obj, "az_m_s2", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevAx, err := strictJSONFloat(obj, "prev_ax", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevAy, err := strictJSONFloat(obj, "prev_ay", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevAz, err := strictJSONFloat(obj, "prev_az", false, 0.0)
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

	parsed.StepIndex = step
	parsed.Input = SpaceRPOInputGo{
		RxM:          rxM,
		RyM:          ryM,
		RzM:          rzM,
		VxMS:         vxMS,
		VyMS:         vyMS,
		VzMS:         vzMS,
		FuelDvMS:     fuelDvMS,
		AxMS2:        axMS2,
		AyMS2:        ayMS2,
		AzMS2:        azMS2,
		PrevAx:       prevAx,
		PrevAy:       prevAy,
		PrevAz:       prevAz,
		ObsTimeMs:    obsMs,
		NowMs:        nowMs,
		EstopTripped: estop,
	}
	return parsed, nil
}

// loadRPOTraceFile parses an Orbital RPO trace from JSON array, JSON object
// (`{"config"/"envelope": ..., "ticks": [...]}`), or NDJSON (one tick object
// per line).
func loadRPOTraceFile(path string) (rpoTraceBundle, error) {
	bundle := rpoTraceBundle{
		Config: defaultSpaceRPOConfigGo(),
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
		bundle.Ticks = make([]rpoTraceTickParsed, 0, len(arr))
		for idx, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
			}
			t, err := parseRPOTickObject(obj, idx)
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
					cfg, err := rpoConfigFromJSONStrict(cfgObj)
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
					cfg, err := rpoConfigFromJSONStrict(envObj)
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
				bundle.Ticks = make([]rpoTraceTickParsed, 0, len(arr))
				for idx, item := range arr {
					obj, ok := item.(map[string]any)
					if !ok {
						return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
					}
					t, err := parseRPOTickObject(obj, idx)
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
		t, err := parseRPOTickObject(obj, len(bundle.Ticks))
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

func finalizeRPODiffReport(rep *RPODiffReport) {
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

func evalRPODiffTraces(
	cfg SpaceRPOConfigGo,
	baseTicks []rpoTraceTickParsed,
	candTicks []rpoTraceTickParsed,
	maxDeltaInterventions int,
	maxKOZDropM float64,
	maxCorridorDropM float64,
) (RPODiffReport, error) {
	rep := RPODiffReport{
		Schema:                      "gpai.rpo_policy_diff.report.v1",
		Verifier:                    "gpai-oif-verify-go-zero-dep-rpo",
		Embodiment:                  "rpo",
		MaxDeltaInterventions:       maxDeltaInterventions,
		MaxKozMarginDropM:           maxKOZDropM,
		MaxCorridorMarginDropM:      maxCorridorDropM,
		Passed:                      false,
		RegressionDetected:          true,
		Regressions:                 []string{},
		PhysicalExecutionAuthorized: false,
	}

	if maxDeltaInterventions < 0 ||
		!rpoFinite(maxKOZDropM) || maxKOZDropM < 0.0 ||
		!rpoFinite(maxCorridorDropM) || maxCorridorDropM < 0.0 {
		rep.MaxKozMarginDropM = 0.0
		rep.MaxCorridorMarginDropM = 0.0
		rep.Error = "invalid regression threshold: thresholds must be finite and non-negative"
		rep.Regressions = append(rep.Regressions, "invalid_thresholds")
		finalizeRPODiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) == 0 || len(candTicks) == 0 {
		rep.Error = "empty baseline or candidate trace"
		rep.Regressions = append(rep.Regressions, "empty_trace")
		finalizeRPODiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) != len(candTicks) {
		rep.Error = fmt.Sprintf("trace length mismatch: baseline=%d candidate=%d", len(baseTicks), len(candTicks))
		rep.Regressions = append(rep.Regressions, "trace_length_mismatch")
		finalizeRPODiffReport(&rep)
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
	baseMinKoz := math.Inf(1)
	candMinKoz := math.Inf(1)
	baseMinCorr := math.Inf(1)
	candMinCorr := math.Inf(1)
	var firstDiv *RPODivergence

	for i := 0; i < totalTicks; i++ {
		bTick := baseTicks[i]
		cTick := candTicks[i]
		bOut := evalSpaceRPOShield(cfg, bTick.Input)
		cOut := evalSpaceRPOShield(cfg, cTick.Input)

		if bOut.Intervened {
			baseInt++
		}
		if cOut.Intervened {
			candInt++
		}
		if cOut.Intervened && !bOut.Intervened {
			newCandInt++
		}

		bFailClosed := isRPOFailClosed(bOut.StatusCode)
		cFailClosed := isRPOFailClosed(cOut.StatusCode)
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

		if bOut.KozMarginM < baseMinKoz {
			baseMinKoz = bOut.KozMarginM
		}
		if cOut.KozMarginM < candMinKoz {
			candMinKoz = cOut.KozMarginM
		}
		if bOut.CorridorMarginM < baseMinCorr {
			baseMinCorr = bOut.CorridorMarginM
		}
		if cOut.CorridorMarginM < candMinCorr {
			candMinCorr = cOut.CorridorMarginM
		}

		div := bOut.StatusCode != cOut.StatusCode ||
			bOut.Intervened != cOut.Intervened ||
			math.Abs(bOut.SafeAxMS2-cOut.SafeAxMS2) > 1e-6 ||
			math.Abs(bOut.SafeAyMS2-cOut.SafeAyMS2) > 1e-6 ||
			math.Abs(bOut.SafeAzMS2-cOut.SafeAzMS2) > 1e-6
		if div {
			divergent++
			if firstDiv == nil {
				firstDiv = &RPODivergence{
					StepIndex:                bTick.StepIndex,
					BaselineSafeAccelMS2:     [3]float64{bOut.SafeAxMS2, bOut.SafeAyMS2, bOut.SafeAzMS2},
					CandidateSafeAccelMS2:    [3]float64{cOut.SafeAxMS2, cOut.SafeAyMS2, cOut.SafeAzMS2},
					BaselineReason:           rtStatusReason(bOut.StatusCode),
					CandidateReason:          rtStatusReason(cOut.StatusCode),
					BaselineKozMarginM:       bOut.KozMarginM,
					CandidateKozMarginM:      cOut.KozMarginM,
					BaselineCorridorMarginM:  bOut.CorridorMarginM,
					CandidateCorridorMarginM: cOut.CorridorMarginM,
				}
			}
		}
	}

	deltaInt := candInt - baseInt
	kozDrop := baseMinKoz - candMinKoz
	corrDrop := baseMinCorr - candMinCorr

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
	if kozDrop > maxKOZDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("koz_margin_drop_exceeded:%.6f>%.6f", kozDrop, maxKOZDropM))
	}
	if corrDrop > maxCorridorDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("corridor_margin_drop_exceeded:%.6f>%.6f", corrDrop, maxCorridorDropM))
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
	rep.BaselineMinKozMarginM = baseMinKoz
	rep.CandidateMinKozMarginM = candMinKoz
	rep.KozMarginDropM = kozDrop
	rep.BaselineMinCorridorMarginM = baseMinCorr
	rep.CandidateMinCorridorMarginM = candMinCorr
	rep.CorridorMarginDropM = corrDrop
	rep.Regressions = regressions
	rep.RegressionDetected = len(regressions) > 0
	rep.Passed = len(regressions) == 0
	rep.FirstDivergence = firstDiv
	finalizeRPODiffReport(&rep)
	return rep, nil
}

// runRPODiffPolicy loads baseline and candidate Orbital RPO JSON/NDJSON trace
// files, evaluates every tick through evalSpaceRPOShield, and returns a
// deterministic, fail-closed RPODiffReport.
func runRPODiffPolicy(
	baselinePath, candidatePath string,
	maxDeltaInterventions int,
	maxKOZDropM float64,
	maxCorridorDropM float64,
) (RPODiffReport, error) {
	failReport := func(code string, err error) (RPODiffReport, error) {
		rep := RPODiffReport{
			Schema:                      "gpai.rpo_policy_diff.report.v1",
			Verifier:                    "gpai-oif-verify-go-zero-dep-rpo",
			Embodiment:                  "rpo",
			MaxDeltaInterventions:       maxDeltaInterventions,
			Passed:                      false,
			RegressionDetected:          true,
			Regressions:                 []string{code},
			PhysicalExecutionAuthorized: false,
			Error:                       err.Error(),
		}
		if rpoFinite(maxKOZDropM) {
			rep.MaxKozMarginDropM = maxKOZDropM
		}
		if rpoFinite(maxCorridorDropM) {
			rep.MaxCorridorMarginDropM = maxCorridorDropM
		}
		finalizeRPODiffReport(&rep)
		return rep, err
	}

	baseBundle, err := loadRPOTraceFile(baselinePath)
	if err != nil {
		return failReport("baseline_trace_invalid", err)
	}
	candBundle, err := loadRPOTraceFile(candidatePath)
	if err != nil {
		return failReport("candidate_trace_invalid", err)
	}
	cfg := baseBundle.Config
	if !baseBundle.HasConfig && candBundle.HasConfig {
		cfg = candBundle.Config
	}
	return evalRPODiffTraces(
		cfg,
		baseBundle.Ticks,
		candBundle.Ticks,
		maxDeltaInterventions,
		maxKOZDropM,
		maxCorridorDropM,
	)
}

// cmdRPODiffPolicy is a CLI entry helper that can be wired into main.go as
// `gpai-oif-verify rpo-diff-policy ...`. Returns 0 on pass, 1 on regression,
// 2 on usage/I/O/parse error.
func cmdRPODiffPolicy(args []string) int {
	fs := flag.NewFlagSet("rpo-diff-policy", flag.ContinueOnError)
	baselinePath := fs.String("baseline", "", "Path to baseline Orbital RPO trace JSON/NDJSON")
	candidatePath := fs.String("candidate", "", "Path to candidate Orbital RPO trace JSON/NDJSON")
	maxDeltaInt := fs.Int("max-delta-interventions", 0, "Maximum allowed increase in shield interventions")
	maxKOZDrop := fs.Float64("max-koz-margin-drop-m", 0.05, "Maximum allowed drop in minimum KOZ margin (m)")
	maxCorridorDrop := fs.Float64("max-corridor-margin-drop-m", 0.05, "Maximum allowed drop in minimum approach-corridor margin (m)")
	sarifOut := fs.String("sarif-out", "", "Optional path to write SARIF v2.1.0 JSON report")
	junitOut := fs.String("junit-out", "", "Optional path to write JUnit XML report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *baselinePath == "" || *candidatePath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify rpo-diff-policy --baseline <base.jsonl> --candidate <cand.jsonl> [--max-delta-interventions 0] [--max-koz-margin-drop-m 0.05] [--max-corridor-margin-drop-m 0.05] [--sarif-out <out.sarif>] [--junit-out <out.xml>]")
		return 2
	}
	rep, err := runRPODiffPolicy(*baselinePath, *candidatePath, *maxDeltaInt, *maxKOZDrop, *maxCorridorDrop)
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
