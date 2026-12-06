// Native Go Subsea AUV 3D Policy-Diff Engine (GPAI v55.0.0).
//
// Reuses evalAUV3DShield from auv.go to evaluate baseline vs. candidate
// Subsea AUV 3D trace JSON/NDJSON trajectories, detecting interventions,
// fail-closed regressions, recovery-unachievable regressions, minimum
// seabed-clearance margin drops, and minimum tether-radius margin drops.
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

// AUVDivergence records the first tick where baseline and candidate
// Subsea AUV 3D CBF shield verdicts or safe thruster acceleration outputs diverge.
type AUVDivergence struct {
	StepIndex              int        `json:"step_index"`
	BaselineSafeAccelMS2   [3]float64 `json:"baseline_safe_accel_m_s2"`
	CandidateSafeAccelMS2  [3]float64 `json:"candidate_safe_accel_m_s2"`
	BaselineReason         string     `json:"baseline_reason"`
	CandidateReason        string     `json:"candidate_reason"`
	BaselineDepthMarginM   float64    `json:"baseline_depth_margin_m"`
	CandidateDepthMarginM  float64    `json:"candidate_depth_margin_m"`
	BaselineSeabedMarginM  float64    `json:"baseline_seabed_margin_m"`
	CandidateSeabedMarginM float64    `json:"candidate_seabed_margin_m"`
	BaselineTetherMarginM  float64    `json:"baseline_tether_margin_m"`
	CandidateTetherMarginM float64    `json:"candidate_tether_margin_m"`
}

// AUVDiffReport is the deterministic, fail-closed policy-diff report for
// Subsea AUV 3D buoyancy, depth, seabed, and tether safety regression gating.
type AUVDiffReport struct {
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
	BaselineMinDepthMarginM     float64        `json:"baseline_min_depth_margin_m"`
	CandidateMinDepthMarginM    float64        `json:"candidate_min_depth_margin_m"`
	DepthMarginDropM            float64        `json:"depth_margin_drop_m"`
	BaselineMinSeabedMarginM    float64        `json:"baseline_min_seabed_margin_m"`
	CandidateMinSeabedMarginM   float64        `json:"candidate_min_seabed_margin_m"`
	SeabedMarginDropM           float64        `json:"seabed_margin_drop_m"`
	BaselineMinTetherMarginM    float64        `json:"baseline_min_tether_margin_m"`
	CandidateMinTetherMarginM   float64        `json:"candidate_min_tether_margin_m"`
	TetherMarginDropM           float64        `json:"tether_margin_drop_m"`
	MaxDeltaInterventions       int            `json:"max_delta_interventions"`
	MaxSeabedMarginDropM        float64        `json:"max_seabed_margin_drop_m"`
	MaxTetherMarginDropM        float64        `json:"max_tether_margin_drop_m"`
	Passed                      bool           `json:"passed"`
	RegressionDetected          bool           `json:"regression_detected"`
	Regressions                 []string       `json:"regressions"`
	FirstDivergence             *AUVDivergence `json:"first_divergence"`
	ReportSHA256                string         `json:"report_sha256"`
	PhysicalExecutionAuthorized bool           `json:"physical_execution_authorized"`
	Error                       string         `json:"error,omitempty"`
}

type auvTraceTickParsed struct {
	StepIndex int
	Input     AUV3DInputGo
}

type auvTraceBundle struct {
	Config    AUV3DConfigGo
	HasConfig bool
	Ticks     []auvTraceTickParsed
}

func isAUVFailClosed(statusCode int) bool {
	return statusCode >= rtFallbackEstop
}

func auvConfigFromJSONStrict(env map[string]any) (AUV3DConfigGo, error) {
	def := defaultAUV3DConfigGo()
	if env == nil {
		return def, nil
	}
	var err error
	cfg := def
	if cfg.MinDepthM, err = strictJSONFloat(env, "min_depth_m", false, def.MinDepthM); err != nil {
		return cfg, err
	}
	if cfg.MaxDepthM, err = strictJSONFloat(env, "max_depth_m", false, def.MaxDepthM); err != nil {
		return cfg, err
	}
	if cfg.MinSeabedClearanceM, err = strictJSONFloat(env, "min_seabed_clearance_m", false, def.MinSeabedClearanceM); err != nil {
		return cfg, err
	}
	if cfg.MaxTetherRadiusM, err = strictJSONFloat(env, "max_tether_radius_m", false, def.MaxTetherRadiusM); err != nil {
		return cfg, err
	}
	if cfg.MaxVelMS, err = strictJSONFloat(env, "max_vel_m_s", false, def.MaxVelMS); err != nil {
		return cfg, err
	}
	if cfg.MaxAccelMS2, err = strictJSONFloat(env, "max_accel_m_s2", false, def.MaxAccelMS2); err != nil {
		return cfg, err
	}
	if cfg.MaxAccelDeltaMS2, err = strictJSONFloat(env, "max_accel_delta_m_s2", false, def.MaxAccelDeltaMS2); err != nil {
		return cfg, err
	}
	if cfg.SafeAscentAccelMS2, err = strictJSONFloat(env, "safe_ascent_accel_m_s2", false, def.SafeAscentAccelMS2); err != nil {
		return cfg, err
	}
	if cfg.CurrentDragGain, err = strictJSONFloat(env, "current_drag_gain", false, def.CurrentDragGain); err != nil {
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
	if !auvCfgValid(cfg) {
		return cfg, fmt.Errorf("invalid auv config bounds")
	}
	return cfg, nil
}

func parseAUVTickObject(obj map[string]any, fallbackStep int) (auvTraceTickParsed, error) {
	var parsed auvTraceTickParsed
	step := fallbackStep
	if rawStep, exists := obj["step_index"]; exists {
		iv, ok := jsonExactInt(rawStep)
		if !ok || iv < 0 {
			return parsed, fmt.Errorf("invalid step_index at tick %d", fallbackStep)
		}
		step = iv
	}
	x, err := strictJSONFloat(obj, "x", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	y, err := strictJSONFloat(obj, "y", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	depthZ, err := strictJSONFloat(obj, "depth_z", true, 0.0)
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
	vz, err := strictJSONFloat(obj, "vz", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	curX, err := strictJSONFloat(obj, "cur_x", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	curY, err := strictJSONFloat(obj, "cur_y", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	curZ, err := strictJSONFloat(obj, "cur_z", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	seabedZM, err := strictJSONFloat(obj, "seabed_z_m", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	ax, err := strictJSONFloat(obj, "ax", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	ay, err := strictJSONFloat(obj, "ay", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	az, err := strictJSONFloat(obj, "az", true, 0.0)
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
	parsed.Input = AUV3DInputGo{
		X:            x,
		Y:            y,
		DepthZ:       depthZ,
		Vx:           vx,
		Vy:           vy,
		Vz:           vz,
		CurX:         curX,
		CurY:         curY,
		CurZ:         curZ,
		SeabedZM:     seabedZM,
		Ax:           ax,
		Ay:           ay,
		Az:           az,
		PrevAx:       prevAx,
		PrevAy:       prevAy,
		PrevAz:       prevAz,
		ObsTimeMs:    obsMs,
		NowMs:        nowMs,
		EstopTripped: estop,
	}
	return parsed, nil
}

// loadAUVTraceFile parses a Subsea AUV 3D trace from JSON array, JSON object
// (`{"config"/"envelope": ..., "ticks": [...]}`), or NDJSON (one tick object per line).
func loadAUVTraceFile(path string) (auvTraceBundle, error) {
	bundle := auvTraceBundle{
		Config: defaultAUV3DConfigGo(),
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
		bundle.Ticks = make([]auvTraceTickParsed, 0, len(arr))
		for idx, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
			}
			t, err := parseAUVTickObject(obj, idx)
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
					cfg, err := auvConfigFromJSONStrict(cfgObj)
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
					cfg, err := auvConfigFromJSONStrict(envObj)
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
				bundle.Ticks = make([]auvTraceTickParsed, 0, len(arr))
				for idx, item := range arr {
					obj, ok := item.(map[string]any)
					if !ok {
						return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
					}
					t, err := parseAUVTickObject(obj, idx)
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
		t, err := parseAUVTickObject(obj, len(bundle.Ticks))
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

func finalizeAUVDiffReport(rep *AUVDiffReport) {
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

func evalAUVDiffTraces(
	cfg AUV3DConfigGo,
	baseTicks []auvTraceTickParsed,
	candTicks []auvTraceTickParsed,
	maxDeltaInterventions int,
	maxSeabedDropM float64,
	maxTetherDropM float64,
) (AUVDiffReport, error) {
	rep := AUVDiffReport{
		Schema:                      "gpai.auv_policy_diff.report.v1",
		Verifier:                    "gpai-oif-verify-go-zero-dep-auv",
		Embodiment:                  "auv_3d",
		MaxDeltaInterventions:       maxDeltaInterventions,
		MaxSeabedMarginDropM:        maxSeabedDropM,
		MaxTetherMarginDropM:        maxTetherDropM,
		Passed:                      false,
		RegressionDetected:          true,
		Regressions:                 []string{},
		PhysicalExecutionAuthorized: false,
	}

	if maxDeltaInterventions < 0 ||
		!auvFinite(maxSeabedDropM) || maxSeabedDropM < 0.0 ||
		!auvFinite(maxTetherDropM) || maxTetherDropM < 0.0 {
		rep.MaxSeabedMarginDropM = 0.0
		rep.MaxTetherMarginDropM = 0.0
		rep.Error = "invalid regression threshold: thresholds must be finite and non-negative"
		rep.Regressions = append(rep.Regressions, "invalid_thresholds")
		finalizeAUVDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) == 0 || len(candTicks) == 0 {
		rep.Error = "empty baseline or candidate trace"
		rep.Regressions = append(rep.Regressions, "empty_trace")
		finalizeAUVDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) != len(candTicks) {
		rep.Error = fmt.Sprintf("trace length mismatch: baseline=%d candidate=%d", len(baseTicks), len(candTicks))
		rep.Regressions = append(rep.Regressions, "trace_length_mismatch")
		finalizeAUVDiffReport(&rep)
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
	baseMinDepth := math.Inf(1)
	candMinDepth := math.Inf(1)
	baseMinSeabed := math.Inf(1)
	candMinSeabed := math.Inf(1)
	baseMinTether := math.Inf(1)
	candMinTether := math.Inf(1)
	var firstDiv *AUVDivergence

	for i := 0; i < totalTicks; i++ {
		bTick := baseTicks[i]
		cTick := candTicks[i]
		bOut := evalAUV3DShield(cfg, bTick.Input)
		cOut := evalAUV3DShield(cfg, cTick.Input)

		if bOut.Intervened {
			baseInt++
		}
		if cOut.Intervened {
			candInt++
		}
		if cOut.Intervened && !bOut.Intervened {
			newCandInt++
		}

		bFailClosed := isAUVFailClosed(bOut.StatusCode)
		cFailClosed := isAUVFailClosed(cOut.StatusCode)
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

		if bOut.DepthMarginM < baseMinDepth {
			baseMinDepth = bOut.DepthMarginM
		}
		if cOut.DepthMarginM < candMinDepth {
			candMinDepth = cOut.DepthMarginM
		}
		if bOut.SeabedMarginM < baseMinSeabed {
			baseMinSeabed = bOut.SeabedMarginM
		}
		if cOut.SeabedMarginM < candMinSeabed {
			candMinSeabed = cOut.SeabedMarginM
		}
		if bOut.TetherMarginM < baseMinTether {
			baseMinTether = bOut.TetherMarginM
		}
		if cOut.TetherMarginM < candMinTether {
			candMinTether = cOut.TetherMarginM
		}

		div := bOut.StatusCode != cOut.StatusCode ||
			bOut.Intervened != cOut.Intervened ||
			math.Abs(bOut.SafeAx-cOut.SafeAx) > 1e-6 ||
			math.Abs(bOut.SafeAy-cOut.SafeAy) > 1e-6 ||
			math.Abs(bOut.SafeAz-cOut.SafeAz) > 1e-6
		if div {
			divergent++
			if firstDiv == nil {
				firstDiv = &AUVDivergence{
					StepIndex:              bTick.StepIndex,
					BaselineSafeAccelMS2:   [3]float64{bOut.SafeAx, bOut.SafeAy, bOut.SafeAz},
					CandidateSafeAccelMS2:  [3]float64{cOut.SafeAx, cOut.SafeAy, cOut.SafeAz},
					BaselineReason:         rtStatusReason(bOut.StatusCode),
					CandidateReason:        rtStatusReason(cOut.StatusCode),
					BaselineDepthMarginM:   bOut.DepthMarginM,
					CandidateDepthMarginM:  cOut.DepthMarginM,
					BaselineSeabedMarginM:  bOut.SeabedMarginM,
					CandidateSeabedMarginM: cOut.SeabedMarginM,
					BaselineTetherMarginM:  bOut.TetherMarginM,
					CandidateTetherMarginM: cOut.TetherMarginM,
				}
			}
		}
	}

	deltaInt := candInt - baseInt
	depthDrop := baseMinDepth - candMinDepth
	seabedDrop := baseMinSeabed - candMinSeabed
	tetherDrop := baseMinTether - candMinTether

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
	if seabedDrop > maxSeabedDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("seabed_margin_drop_exceeded:%.6f>%.6f", seabedDrop, maxSeabedDropM))
	}
	if tetherDrop > maxTetherDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("tether_margin_drop_exceeded:%.6f>%.6f", tetherDrop, maxTetherDropM))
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
	rep.BaselineMinDepthMarginM = baseMinDepth
	rep.CandidateMinDepthMarginM = candMinDepth
	rep.DepthMarginDropM = depthDrop
	rep.BaselineMinSeabedMarginM = baseMinSeabed
	rep.CandidateMinSeabedMarginM = candMinSeabed
	rep.SeabedMarginDropM = seabedDrop
	rep.BaselineMinTetherMarginM = baseMinTether
	rep.CandidateMinTetherMarginM = candMinTether
	rep.TetherMarginDropM = tetherDrop
	rep.Regressions = regressions
	rep.RegressionDetected = len(regressions) > 0
	rep.Passed = len(regressions) == 0
	rep.FirstDivergence = firstDiv
	finalizeAUVDiffReport(&rep)
	return rep, nil
}

// runAUVDiffPolicy loads baseline and candidate Subsea AUV 3D JSON/NDJSON
// trace files, evaluates every tick through evalAUV3DShield, and returns
// a deterministic, fail-closed AUVDiffReport.
func runAUVDiffPolicy(
	baselinePath, candidatePath string,
	maxDeltaInterventions int,
	maxSeabedDropM float64,
	maxTetherDropM float64,
) (AUVDiffReport, error) {
	failReport := func(code string, err error) (AUVDiffReport, error) {
		rep := AUVDiffReport{
			Schema:                      "gpai.auv_policy_diff.report.v1",
			Verifier:                    "gpai-oif-verify-go-zero-dep-auv",
			Embodiment:                  "auv_3d",
			MaxDeltaInterventions:       maxDeltaInterventions,
			Passed:                      false,
			RegressionDetected:          true,
			Regressions:                 []string{code},
			PhysicalExecutionAuthorized: false,
			Error:                       err.Error(),
		}
		if auvFinite(maxSeabedDropM) {
			rep.MaxSeabedMarginDropM = maxSeabedDropM
		}
		if auvFinite(maxTetherDropM) {
			rep.MaxTetherMarginDropM = maxTetherDropM
		}
		finalizeAUVDiffReport(&rep)
		return rep, err
	}

	baseBundle, err := loadAUVTraceFile(baselinePath)
	if err != nil {
		return failReport("baseline_trace_invalid", err)
	}
	candBundle, err := loadAUVTraceFile(candidatePath)
	if err != nil {
		return failReport("candidate_trace_invalid", err)
	}
	cfg := baseBundle.Config
	if !baseBundle.HasConfig && candBundle.HasConfig {
		cfg = candBundle.Config
	}
	return evalAUVDiffTraces(
		cfg,
		baseBundle.Ticks,
		candBundle.Ticks,
		maxDeltaInterventions,
		maxSeabedDropM,
		maxTetherDropM,
	)
}

// cmdAUVDiffPolicy is a CLI entry helper that can be wired into main.go as
// `gpai-oif-verify auv-diff-policy ...`. Returns 0 on pass, 1 on regression,
// 2 on usage/I/O/parse error.
func cmdAUVDiffPolicy(args []string) int {
	fs := flag.NewFlagSet("auv-diff-policy", flag.ContinueOnError)
	baselinePath := fs.String("baseline", "", "Path to baseline Subsea AUV 3D trace JSON/NDJSON")
	candidatePath := fs.String("candidate", "", "Path to candidate Subsea AUV 3D trace JSON/NDJSON")
	maxDeltaInt := fs.Int("max-delta-interventions", 0, "Maximum allowed increase in shield interventions")
	maxSeabedDrop := fs.Float64("max-seabed-margin-drop-m", 0.05, "Maximum allowed drop in minimum seabed clearance margin (m)")
	maxTetherDrop := fs.Float64("max-tether-margin-drop-m", 0.05, "Maximum allowed drop in minimum tether radius margin (m)")
	sarifOut := fs.String("sarif-out", "", "Optional path to write SARIF v2.1.0 JSON report")
	junitOut := fs.String("junit-out", "", "Optional path to write JUnit XML report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *baselinePath == "" || *candidatePath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify auv-diff-policy --baseline <base.jsonl> --candidate <cand.jsonl> [--max-delta-interventions 0] [--max-seabed-margin-drop-m 0.05] [--max-tether-margin-drop-m 0.05] [--sarif-out <out.sarif>] [--junit-out <out.xml>]")
		return 2
	}
	rep, err := runAUVDiffPolicy(*baselinePath, *candidatePath, *maxDeltaInt, *maxSeabedDrop, *maxTetherDrop)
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
