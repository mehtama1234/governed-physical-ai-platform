// Native Go Quadrotor 3D Policy-Diff Engine (GPAI v45.0.0).
//
// Reuses evalQuadrotor3DShield from quad3d.go to evaluate baseline vs. candidate
// Quadrotor 3D trace JSON/NDJSON trajectories, detecting interventions,
// fail-closed regressions, recovery-unachievable regressions, 3D geofence
// margin drops, and spherical obstacle-clearance margin drops. Preserves the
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

// Quad3DDivergence records the first tick where baseline and candidate
// Quadrotor 3D shield verdicts or safe acceleration outputs diverge.
type Quad3DDivergence struct {
	StepIndex                int        `json:"step_index"`
	BaselineSafeAccelMS2     [3]float64 `json:"baseline_safe_accel_m_s2"`
	CandidateSafeAccelMS2    [3]float64 `json:"candidate_safe_accel_m_s2"`
	BaselineReason           string     `json:"baseline_reason"`
	CandidateReason          string     `json:"candidate_reason"`
	BaselineGeofenceMarginM  float64    `json:"baseline_geofence_margin_m"`
	CandidateGeofenceMarginM float64    `json:"candidate_geofence_margin_m"`
	BaselineObstacleMarginM  float64    `json:"baseline_obstacle_margin_m"`
	CandidateObstacleMarginM float64    `json:"candidate_obstacle_margin_m"`
}

// Quad3DDiffReport is the deterministic, fail-closed policy-diff report for
// Quadrotor 3D aerial flight safety regression gating.
type Quad3DDiffReport struct {
	Schema                       string            `json:"schema"`
	Verifier                     string            `json:"verifier"`
	Embodiment                   string            `json:"embodiment"`
	TotalTicks                   int               `json:"total_ticks"`
	DivergentTicks               int               `json:"divergent_ticks"`
	BaselineInterventions        int               `json:"baseline_interventions"`
	CandidateInterventions       int               `json:"candidate_interventions"`
	DeltaInterventions           int               `json:"delta_interventions"`
	NewCandidateInterventions    int               `json:"new_candidate_interventions"`
	BaselineFailClosed           int               `json:"baseline_fail_closed"`
	CandidateFailClosed          int               `json:"candidate_fail_closed"`
	NewCandidateFailClosed       int               `json:"new_candidate_fail_closed"`
	BaselineUnachievable         int               `json:"baseline_unachievable"`
	CandidateUnachievable        int               `json:"candidate_unachievable"`
	BaselineMinGeofenceMarginM   float64           `json:"baseline_min_geofence_margin_m"`
	CandidateMinGeofenceMarginM  float64           `json:"candidate_min_geofence_margin_m"`
	GeofenceMarginDropM          float64           `json:"geofence_margin_drop_m"`
	BaselineMinObstacleMarginM   float64           `json:"baseline_min_obstacle_margin_m"`
	CandidateMinObstacleMarginM  float64           `json:"candidate_min_obstacle_margin_m"`
	ObstacleMarginDropM          float64           `json:"obstacle_margin_drop_m"`
	MaxDeltaInterventions        int               `json:"max_delta_interventions"`
	MaxGeofenceMarginDropM       float64           `json:"max_geofence_margin_drop_m"`
	MaxObstacleMarginDropM       float64           `json:"max_obstacle_margin_drop_m"`
	Passed                       bool              `json:"passed"`
	RegressionDetected           bool              `json:"regression_detected"`
	Regressions                  []string          `json:"regressions"`
	FirstDivergence              *Quad3DDivergence `json:"first_divergence"`
	ReportSHA256                 string            `json:"report_sha256"`
	PhysicalExecutionAuthorized  bool              `json:"physical_execution_authorized"`
	Error                        string            `json:"error,omitempty"`
}

type quad3dTraceTickParsed struct {
	StepIndex int
	Input     Quadrotor3DInputGo
}

type quad3dTraceBundle struct {
	Config    Quadrotor3DConfigGo
	HasConfig bool
	Ticks     []quad3dTraceTickParsed
}

func isQuad3DFailClosed(statusCode int) bool {
	return statusCode >= rtFallbackEstop
}

func quad3dConfigFromJSONStrict(env map[string]any) (Quadrotor3DConfigGo, error) {
	def := defaultQuadrotor3DConfigGo()
	if env == nil {
		return def, nil
	}
	var err error
	cfg := def
	if cfg.MassKg, err = strictJSONFloat(env, "mass_kg", false, def.MassKg); err != nil {
		return cfg, err
	}
	if cfg.GravityMS2, err = strictJSONFloat(env, "gravity_m_s2", false, def.GravityMS2); err != nil {
		return cfg, err
	}
	if cfg.XMinM, err = strictJSONFloat(env, "x_min_m", false, def.XMinM); err != nil {
		return cfg, err
	}
	if cfg.XMaxM, err = strictJSONFloat(env, "x_max_m", false, def.XMaxM); err != nil {
		return cfg, err
	}
	if cfg.YMinM, err = strictJSONFloat(env, "y_min_m", false, def.YMinM); err != nil {
		return cfg, err
	}
	if cfg.YMaxM, err = strictJSONFloat(env, "y_max_m", false, def.YMaxM); err != nil {
		return cfg, err
	}
	if cfg.ZMinM, err = strictJSONFloat(env, "z_min_m", false, def.ZMinM); err != nil {
		return cfg, err
	}
	if cfg.ZMaxM, err = strictJSONFloat(env, "z_max_m", false, def.ZMaxM); err != nil {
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
	if cfg.MaxTiltRad, err = strictJSONFloat(env, "max_tilt_rad", false, def.MaxTiltRad); err != nil {
		return cfg, err
	}
	if cfg.ThrustMinN, err = strictJSONFloat(env, "thrust_min_n", false, def.ThrustMinN); err != nil {
		return cfg, err
	}
	if cfg.ThrustMaxN, err = strictJSONFloat(env, "thrust_max_n", false, def.ThrustMaxN); err != nil {
		return cfg, err
	}
	if cfg.ObsXM, err = strictJSONFloat(env, "obs_x_m", false, def.ObsXM); err != nil {
		return cfg, err
	}
	if cfg.ObsYM, err = strictJSONFloat(env, "obs_y_m", false, def.ObsYM); err != nil {
		return cfg, err
	}
	if cfg.ObsZM, err = strictJSONFloat(env, "obs_z_m", false, def.ObsZM); err != nil {
		return cfg, err
	}
	if cfg.ObsSafeRadiusM, err = strictJSONFloat(env, "obs_safe_radius_m", false, def.ObsSafeRadiusM); err != nil {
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
	return cfg, nil
}

func parseQuad3DTickObject(obj map[string]any, fallbackStep int) (quad3dTraceTickParsed, error) {
	var parsed quad3dTraceTickParsed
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
	z, err := strictJSONFloat(obj, "z", true, 0.0)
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
	propAx, err := strictJSONFloat(obj, "proposed_ax", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	propAy, err := strictJSONFloat(obj, "proposed_ay", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	propAz, err := strictJSONFloat(obj, "proposed_az", true, 0.0)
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
	parsed.Input = Quadrotor3DInputGo{
		X:            x,
		Y:            y,
		Z:            z,
		Vx:           vx,
		Vy:           vy,
		Vz:           vz,
		ProposedAx:   propAx,
		ProposedAy:   propAy,
		ProposedAz:   propAz,
		PrevAx:       prevAx,
		PrevAy:       prevAy,
		PrevAz:       prevAz,
		ObsTimeMs:    obsMs,
		NowMs:        nowMs,
		EstopTripped: estop,
	}
	return parsed, nil
}

// loadQuad3DTraceFile parses a Quadrotor 3D trace from JSON array, JSON object
// (`{"config"/"envelope": ..., "ticks": [...]}`), or NDJSON (one tick object per line).
func loadQuad3DTraceFile(path string) (quad3dTraceBundle, error) {
	bundle := quad3dTraceBundle{
		Config: defaultQuadrotor3DConfigGo(),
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
		bundle.Ticks = make([]quad3dTraceTickParsed, 0, len(arr))
		for idx, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
			}
			t, err := parseQuad3DTickObject(obj, idx)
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
					cfg, err := quad3dConfigFromJSONStrict(cfgObj)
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
					cfg, err := quad3dConfigFromJSONStrict(envObj)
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
				bundle.Ticks = make([]quad3dTraceTickParsed, 0, len(arr))
				for idx, item := range arr {
					obj, ok := item.(map[string]any)
					if !ok {
						return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
					}
					t, err := parseQuad3DTickObject(obj, idx)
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
		t, err := parseQuad3DTickObject(obj, len(bundle.Ticks))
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

func finalizeQuad3DDiffReport(rep *Quad3DDiffReport) {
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

func evalQuad3DDiffTraces(
	cfg Quadrotor3DConfigGo,
	baseTicks []quad3dTraceTickParsed,
	candTicks []quad3dTraceTickParsed,
	maxDeltaInterventions int,
	maxGeofenceDropM float64,
	maxObstacleDropM float64,
) (Quad3DDiffReport, error) {
	rep := Quad3DDiffReport{
		Schema:                      "gpai.quad3d_policy_diff.report.v1",
		Verifier:                    "gpai-oif-verify-go-zero-dep-quad3d",
		Embodiment:                  "quadrotor_3d",
		MaxDeltaInterventions:       maxDeltaInterventions,
		MaxGeofenceMarginDropM:      maxGeofenceDropM,
		MaxObstacleMarginDropM:      maxObstacleDropM,
		Passed:                      false,
		RegressionDetected:          true,
		Regressions:                 []string{},
		PhysicalExecutionAuthorized: false,
	}

	if maxDeltaInterventions < 0 ||
		!quad3dIsFinite(maxGeofenceDropM) || maxGeofenceDropM < 0.0 ||
		!quad3dIsFinite(maxObstacleDropM) || maxObstacleDropM < 0.0 {
		rep.MaxGeofenceMarginDropM = 0.0
		rep.MaxObstacleMarginDropM = 0.0
		rep.Error = "invalid regression threshold: thresholds must be finite and non-negative"
		rep.Regressions = append(rep.Regressions, "invalid_thresholds")
		finalizeQuad3DDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) == 0 || len(candTicks) == 0 {
		rep.Error = "empty baseline or candidate trace"
		rep.Regressions = append(rep.Regressions, "empty_trace")
		finalizeQuad3DDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) != len(candTicks) {
		rep.Error = fmt.Sprintf("trace length mismatch: baseline=%d candidate=%d", len(baseTicks), len(candTicks))
		rep.Regressions = append(rep.Regressions, "trace_length_mismatch")
		finalizeQuad3DDiffReport(&rep)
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
	baseMinGeo := math.Inf(1)
	candMinGeo := math.Inf(1)
	baseMinObs := math.Inf(1)
	candMinObs := math.Inf(1)
	var firstDiv *Quad3DDivergence

	for i := 0; i < totalTicks; i++ {
		bTick := baseTicks[i]
		cTick := candTicks[i]
		bOut := evalQuadrotor3DShield(cfg, bTick.Input)
		cOut := evalQuadrotor3DShield(cfg, cTick.Input)

		if bOut.Intervened {
			baseInt++
		}
		if cOut.Intervened {
			candInt++
		}
		if cOut.Intervened && !bOut.Intervened {
			newCandInt++
		}

		bFailClosed := isQuad3DFailClosed(bOut.StatusCode)
		cFailClosed := isQuad3DFailClosed(cOut.StatusCode)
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

		if bOut.GeofenceMarginM < baseMinGeo {
			baseMinGeo = bOut.GeofenceMarginM
		}
		if cOut.GeofenceMarginM < candMinGeo {
			candMinGeo = cOut.GeofenceMarginM
		}
		if bOut.ObstacleMarginM < baseMinObs {
			baseMinObs = bOut.ObstacleMarginM
		}
		if cOut.ObstacleMarginM < candMinObs {
			candMinObs = cOut.ObstacleMarginM
		}

		div := bOut.StatusCode != cOut.StatusCode ||
			bOut.Reason != cOut.Reason ||
			math.Abs(bOut.SafeAx-cOut.SafeAx) > 1e-6 ||
			math.Abs(bOut.SafeAy-cOut.SafeAy) > 1e-6 ||
			math.Abs(bOut.SafeAz-cOut.SafeAz) > 1e-6
		if div {
			divergent++
			if firstDiv == nil {
				firstDiv = &Quad3DDivergence{
					StepIndex:                bTick.StepIndex,
					BaselineSafeAccelMS2:     [3]float64{bOut.SafeAx, bOut.SafeAy, bOut.SafeAz},
					CandidateSafeAccelMS2:    [3]float64{cOut.SafeAx, cOut.SafeAy, cOut.SafeAz},
					BaselineReason:           bOut.Reason,
					CandidateReason:          cOut.Reason,
					BaselineGeofenceMarginM:  bOut.GeofenceMarginM,
					CandidateGeofenceMarginM: cOut.GeofenceMarginM,
					BaselineObstacleMarginM:  bOut.ObstacleMarginM,
					CandidateObstacleMarginM: cOut.ObstacleMarginM,
				}
			}
		}
	}

	deltaInt := candInt - baseInt
	geoDrop := baseMinGeo - candMinGeo
	obsDrop := baseMinObs - candMinObs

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
	if geoDrop > maxGeofenceDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("geofence_margin_drop_exceeded:%.6f>%.6f", geoDrop, maxGeofenceDropM))
	}
	if obsDrop > maxObstacleDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("obstacle_margin_drop_exceeded:%.6f>%.6f", obsDrop, maxObstacleDropM))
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
	rep.BaselineMinGeofenceMarginM = baseMinGeo
	rep.CandidateMinGeofenceMarginM = candMinGeo
	rep.GeofenceMarginDropM = geoDrop
	rep.BaselineMinObstacleMarginM = baseMinObs
	rep.CandidateMinObstacleMarginM = candMinObs
	rep.ObstacleMarginDropM = obsDrop
	rep.Regressions = regressions
	rep.RegressionDetected = len(regressions) > 0
	rep.Passed = len(regressions) == 0
	rep.FirstDivergence = firstDiv
	finalizeQuad3DDiffReport(&rep)
	return rep, nil
}

// runQuad3DDiffPolicy loads baseline and candidate Quadrotor 3D JSON/NDJSON
// trace files, evaluates every tick through evalQuadrotor3DShield, and returns
// a deterministic, fail-closed Quad3DDiffReport.
func runQuad3DDiffPolicy(
	baselinePath, candidatePath string,
	maxDeltaInterventions int,
	maxGeofenceDropM float64,
	maxObstacleDropM float64,
) (Quad3DDiffReport, error) {
	failReport := func(code string, err error) (Quad3DDiffReport, error) {
		rep := Quad3DDiffReport{
			Schema:                      "gpai.quad3d_policy_diff.report.v1",
			Verifier:                    "gpai-oif-verify-go-zero-dep-quad3d",
			Embodiment:                  "quadrotor_3d",
			MaxDeltaInterventions:       maxDeltaInterventions,
			Passed:                      false,
			RegressionDetected:          true,
			Regressions:                 []string{code},
			PhysicalExecutionAuthorized: false,
			Error:                       err.Error(),
		}
		if quad3dIsFinite(maxGeofenceDropM) {
			rep.MaxGeofenceMarginDropM = maxGeofenceDropM
		}
		if quad3dIsFinite(maxObstacleDropM) {
			rep.MaxObstacleMarginDropM = maxObstacleDropM
		}
		finalizeQuad3DDiffReport(&rep)
		return rep, err
	}

	baseBundle, err := loadQuad3DTraceFile(baselinePath)
	if err != nil {
		return failReport("baseline_trace_invalid", err)
	}
	candBundle, err := loadQuad3DTraceFile(candidatePath)
	if err != nil {
		return failReport("candidate_trace_invalid", err)
	}
	cfg := baseBundle.Config
	if !baseBundle.HasConfig && candBundle.HasConfig {
		cfg = candBundle.Config
	}
	return evalQuad3DDiffTraces(
		cfg,
		baseBundle.Ticks,
		candBundle.Ticks,
		maxDeltaInterventions,
		maxGeofenceDropM,
		maxObstacleDropM,
	)
}

// cmdQuad3DDiffPolicy is a CLI entry helper that can be wired into main.go as
// `gpai-oif-verify quad3d-diff-policy ...`. Returns 0 on pass, 1 on regression,
// 2 on usage/I/O/parse error.
func cmdQuad3DDiffPolicy(args []string) int {
	fs := flag.NewFlagSet("quad3d-diff-policy", flag.ContinueOnError)
	baselinePath := fs.String("baseline", "", "Path to baseline Quadrotor 3D trace JSON/NDJSON")
	candidatePath := fs.String("candidate", "", "Path to candidate Quadrotor 3D trace JSON/NDJSON")
	maxDeltaInt := fs.Int("max-delta-interventions", 0, "Maximum allowed increase in shield interventions")
	maxGeoDrop := fs.Float64("max-geofence-margin-drop-m", 0.05, "Maximum allowed drop in minimum geofence margin (m)")
	maxObsDrop := fs.Float64("max-obstacle-margin-drop-m", 0.05, "Maximum allowed drop in minimum obstacle margin (m)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *baselinePath == "" || *candidatePath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify quad3d-diff-policy --baseline <base.jsonl> --candidate <cand.jsonl> [--max-delta-interventions 0] [--max-geofence-margin-drop-m 0.05] [--max-obstacle-margin-drop-m 0.05]")
		return 2
	}
	rep, err := runQuad3DDiffPolicy(*baselinePath, *candidatePath, *maxDeltaInt, *maxGeoDrop, *maxObsDrop)
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
	if err != nil {
		return 2
	}
	if !rep.Passed {
		return 1
	}
	return 0
}
