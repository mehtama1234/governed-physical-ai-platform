// Native Go Humanoid ZMP Policy-Diff Engine (GPAI v40.0.0).
//
// Reuses evalHumanoidZMPShield from zmp.go to evaluate baseline vs. candidate
// Humanoid ZMP trace JSON/NDJSON trajectories, detecting interventions,
// fail-closed regressions, ZMP support-polygon margin drops, and Coulomb
// friction-cone margin drops. Preserves the non-actuation claim boundary
// (`physical_execution_authorized: false`) and produces a deterministic
// RFC-8785 JCS `report_sha256`.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"unicode/utf8"
)

// ZMPDivergence records the first tick where baseline and candidate Humanoid
// ZMP shield verdicts or safe contact-force outputs diverge.
type ZMPDivergence struct {
	StepIndex           int        `json:"step_index"`
	BaselineSafeForce   [3]float64 `json:"baseline_safe_force_n"`
	CandidateSafeForce  [3]float64 `json:"candidate_safe_force_n"`
	BaselineReason      string     `json:"baseline_reason"`
	CandidateReason     string     `json:"candidate_reason"`
	BaselineZmpMarginM  float64    `json:"baseline_zmp_margin_m"`
	CandidateZmpMarginM float64    `json:"candidate_zmp_margin_m"`
	BaselineFricMarginN float64    `json:"baseline_friction_margin_n"`
	CandidateFricMargin float64    `json:"candidate_friction_margin_n"`
}

// ZMPDiffReport is the deterministic, fail-closed policy-diff report for
// Humanoid ZMP whole-body locomotion safety regression gating.
type ZMPDiffReport struct {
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
	BaselineMinZmpMarginM       float64        `json:"baseline_min_zmp_margin_m"`
	CandidateMinZmpMarginM      float64        `json:"candidate_min_zmp_margin_m"`
	ZmpMarginDropM              float64        `json:"zmp_margin_drop_m"`
	BaselineMinFricMarginN      float64        `json:"baseline_min_friction_margin_n"`
	CandidateMinFricMarginN     float64        `json:"candidate_min_friction_margin_n"`
	FricMarginDropN             float64        `json:"friction_margin_drop_n"`
	MaxDeltaInterventions       int            `json:"max_delta_interventions"`
	MaxZmpMarginDropM           float64        `json:"max_zmp_margin_drop_m"`
	MaxFricMarginDropN          float64        `json:"max_friction_margin_drop_n"`
	Passed                      bool           `json:"passed"`
	RegressionDetected          bool           `json:"regression_detected"`
	Regressions                 []string       `json:"regressions"`
	FirstDivergence             *ZMPDivergence `json:"first_divergence"`
	ReportSHA256                string         `json:"report_sha256"`
	PhysicalExecutionAuthorized bool           `json:"physical_execution_authorized"`
	Error                       string         `json:"error,omitempty"`
}

type zmpTraceTickParsed struct {
	StepIndex int
	Input     HumanoidZMPInputGo
}

type zmpTraceBundle struct {
	Config    HumanoidZMPConfigGo
	HasConfig bool
	Ticks     []zmpTraceTickParsed
}

func isZMPFailClosed(statusCode int) bool {
	return statusCode >= rtFallbackEstop
}

func strictJSONFloat(m map[string]any, key string, required bool, def float64) (float64, error) {
	v, exists := m[key]
	if !exists {
		if required {
			return 0.0, fmt.Errorf("missing required numeric field %q", key)
		}
		return def, nil
	}
	if v == nil {
		return 0.0, fmt.Errorf("field %q is null", key)
	}
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		if err != nil || !zmpIsFinite(f) {
			return 0.0, fmt.Errorf("field %q is not a finite number: %q", key, x.String())
		}
		return f, nil
	case float64:
		if !zmpIsFinite(x) {
			return 0.0, fmt.Errorf("field %q is not a finite number", key)
		}
		return x, nil
	default:
		return 0.0, fmt.Errorf("field %q must be numeric, got %T", key, v)
	}
}

func strictJSONBool(m map[string]any, key string, def bool) (bool, error) {
	v, exists := m[key]
	if !exists {
		return def, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("field %q must be boolean, got %T", key, v)
	}
	return b, nil
}

func zmpConfigFromJSONStrict(env map[string]any) (HumanoidZMPConfigGo, error) {
	def := defaultHumanoidZMPConfigGo()
	if env == nil {
		return def, nil
	}
	var err error
	cfg := def
	if cfg.MassKg, err = strictJSONFloat(env, "mass_kg", false, def.MassKg); err != nil {
		return cfg, err
	}
	if cfg.ComHeightM, err = strictJSONFloat(env, "com_height_m", false, def.ComHeightM); err != nil {
		return cfg, err
	}
	if cfg.GravityMS2, err = strictJSONFloat(env, "gravity_m_s2", false, def.GravityMS2); err != nil {
		return cfg, err
	}
	if cfg.FootHalfLenM, err = strictJSONFloat(env, "foot_half_len_m", false, def.FootHalfLenM); err != nil {
		return cfg, err
	}
	if cfg.FootHalfWidM, err = strictJSONFloat(env, "foot_half_wid_m", false, def.FootHalfWidM); err != nil {
		return cfg, err
	}
	if cfg.MuFriction, err = strictJSONFloat(env, "mu_friction", false, def.MuFriction); err != nil {
		return cfg, err
	}
	if cfg.FzMinN, err = strictJSONFloat(env, "fz_min_n", false, def.FzMinN); err != nil {
		return cfg, err
	}
	if cfg.FzMaxN, err = strictJSONFloat(env, "fz_max_n", false, def.FzMaxN); err != nil {
		return cfg, err
	}
	if cfg.FxMaxN, err = strictJSONFloat(env, "fx_max_n", false, def.FxMaxN); err != nil {
		return cfg, err
	}
	if cfg.FyMaxN, err = strictJSONFloat(env, "fy_max_n", false, def.FyMaxN); err != nil {
		return cfg, err
	}
	if cfg.MaxForceDeltaN, err = strictJSONFloat(env, "max_force_delta_n", false, def.MaxForceDeltaN); err != nil {
		return cfg, err
	}
	if cfg.MaxComVelMS, err = strictJSONFloat(env, "max_com_vel_m_s", false, def.MaxComVelMS); err != nil {
		return cfg, err
	}
	if cfg.DtS, err = strictJSONFloat(env, "dt_s", false, def.DtS); err != nil {
		return cfg, err
	}
	if cfg.FreshnessLimitMs, err = strictJSONFloat(env, "freshness_limit_ms", false, def.FreshnessLimitMs); err != nil {
		return cfg, err
	}
	if cfg.FallbackFxN, err = strictJSONFloat(env, "fallback_fx_n", false, def.FallbackFxN); err != nil {
		return cfg, err
	}
	if cfg.FallbackFyN, err = strictJSONFloat(env, "fallback_fy_n", false, def.FallbackFyN); err != nil {
		return cfg, err
	}
	if cfg.FallbackFzN, err = strictJSONFloat(env, "fallback_fz_n", false, def.FallbackFzN); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func parseZMPTickObject(obj map[string]any, fallbackStep int, cfg HumanoidZMPConfigGo) (zmpTraceTickParsed, error) {
	var parsed zmpTraceTickParsed
	step := fallbackStep
	if rawStep, exists := obj["step_index"]; exists {
		iv, ok := jsonExactInt(rawStep)
		if !ok || iv < 0 {
			return parsed, fmt.Errorf("invalid step_index at tick %d", fallbackStep)
		}
		step = iv
	}
	comX, err := strictJSONFloat(obj, "com_x", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	comY, err := strictJSONFloat(obj, "com_y", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	comVx, err := strictJSONFloat(obj, "com_vx", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	comVy, err := strictJSONFloat(obj, "com_vy", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	propFx, err := strictJSONFloat(obj, "proposed_fx", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	propFy, err := strictJSONFloat(obj, "proposed_fy", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	propFz, err := strictJSONFloat(obj, "proposed_fz", true, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevFx, err := strictJSONFloat(obj, "prev_fx", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevFy, err := strictJSONFloat(obj, "prev_fy", false, 0.0)
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevFz, err := strictJSONFloat(obj, "prev_fz", false, cfg.FallbackFzN)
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
	parsed.Input = HumanoidZMPInputGo{
		ComX:         comX,
		ComY:         comY,
		ComVx:        comVx,
		ComVy:        comVy,
		ProposedFx:   propFx,
		ProposedFy:   propFy,
		ProposedFz:   propFz,
		PrevFx:       prevFx,
		PrevFy:       prevFy,
		PrevFz:       prevFz,
		ObsTimeMs:    obsMs,
		NowMs:        nowMs,
		EstopTripped: estop,
	}
	return parsed, nil
}

// loadZMPTraceFile parses a Humanoid ZMP trace from JSON array, JSON object
// (`{"config": ..., "ticks": [...]}`), or NDJSON (one tick object per line).
func loadZMPTraceFile(path string) (zmpTraceBundle, error) {
	bundle := zmpTraceBundle{
		Config: defaultHumanoidZMPConfigGo(),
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
		bundle.Ticks = make([]zmpTraceTickParsed, 0, len(arr))
		for idx, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
			}
			t, err := parseZMPTickObject(obj, idx, bundle.Config)
			if err != nil {
				return bundle, err
			}
			bundle.Ticks = append(bundle.Ticks, t)
		}
		return bundle, nil
	}

	// Case 2: Try single JSON object containing "ticks" (optional "config"/"envelope").
	if trimmed[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var root map[string]any
		if err := dec.Decode(&root); err == nil && ensureEOF(dec) == nil && root != nil {
			if rawTicks, hasTicks := root["ticks"]; hasTicks {
				if rawCfg, ok := root["config"].(map[string]any); ok {
					cfg, err := zmpConfigFromJSONStrict(rawCfg)
					if err != nil {
						return bundle, fmt.Errorf("trace %s config error: %w", path, err)
					}
					bundle.Config = cfg
					bundle.HasConfig = true
				} else if rawEnv, ok := root["envelope"].(map[string]any); ok {
					cfg, err := zmpConfigFromJSONStrict(rawEnv)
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
				bundle.Ticks = make([]zmpTraceTickParsed, 0, len(arr))
				for idx, item := range arr {
					obj, ok := item.(map[string]any)
					if !ok {
						return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
					}
					t, err := parseZMPTickObject(obj, idx, bundle.Config)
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
		t, err := parseZMPTickObject(obj, len(bundle.Ticks), bundle.Config)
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

func ensureEOF(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unexpected extra JSON value")
}

func finalizeZMPDiffReport(rep *ZMPDiffReport) {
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

func evalZMPDiffTraces(
	cfg HumanoidZMPConfigGo,
	baseTicks []zmpTraceTickParsed,
	candTicks []zmpTraceTickParsed,
	maxDeltaInterventions int,
	maxZmpMarginDropM float64,
	maxFricMarginDropN float64,
) (ZMPDiffReport, error) {
	rep := ZMPDiffReport{
		Schema:                      "gpai.zmp_policy_diff.report.v1",
		Verifier:                    "gpai-oif-verify-go-zero-dep-zmp",
		Embodiment:                  "humanoid_zmp",
		MaxDeltaInterventions:       maxDeltaInterventions,
		MaxZmpMarginDropM:           maxZmpMarginDropM,
		MaxFricMarginDropN:          maxFricMarginDropN,
		Passed:                      false,
		RegressionDetected:          true,
		Regressions:                 []string{},
		PhysicalExecutionAuthorized: false,
	}

	if maxDeltaInterventions < 0 ||
		!zmpIsFinite(maxZmpMarginDropM) || maxZmpMarginDropM < 0.0 ||
		!zmpIsFinite(maxFricMarginDropN) || maxFricMarginDropN < 0.0 {
		rep.MaxZmpMarginDropM = 0.0
		rep.MaxFricMarginDropN = 0.0
		rep.Error = "invalid regression threshold: thresholds must be finite and non-negative"
		rep.Regressions = append(rep.Regressions, "invalid_thresholds")
		finalizeZMPDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) == 0 || len(candTicks) == 0 {
		rep.Error = "empty baseline or candidate trace"
		rep.Regressions = append(rep.Regressions, "empty_trace")
		finalizeZMPDiffReport(&rep)
		return rep, fmt.Errorf("%s", rep.Error)
	}
	if len(baseTicks) != len(candTicks) {
		rep.Error = fmt.Sprintf("trace length mismatch: baseline=%d candidate=%d", len(baseTicks), len(candTicks))
		rep.Regressions = append(rep.Regressions, "trace_length_mismatch")
		finalizeZMPDiffReport(&rep)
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
	baseMinZmp := math.Inf(1)
	candMinZmp := math.Inf(1)
	baseMinFric := math.Inf(1)
	candMinFric := math.Inf(1)
	var firstDiv *ZMPDivergence

	for i := 0; i < totalTicks; i++ {
		bTick := baseTicks[i]
		cTick := candTicks[i]
		bOut := evalHumanoidZMPShield(cfg, bTick.Input)
		cOut := evalHumanoidZMPShield(cfg, cTick.Input)

		if bOut.Intervened {
			baseInt++
		}
		if cOut.Intervened {
			candInt++
		}
		if cOut.Intervened && !bOut.Intervened {
			newCandInt++
		}

		bFailClosed := isZMPFailClosed(bOut.StatusCode)
		cFailClosed := isZMPFailClosed(cOut.StatusCode)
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

		if bOut.ZmpMarginM < baseMinZmp {
			baseMinZmp = bOut.ZmpMarginM
		}
		if cOut.ZmpMarginM < candMinZmp {
			candMinZmp = cOut.ZmpMarginM
		}
		if bOut.FrictionMarginN < baseMinFric {
			baseMinFric = bOut.FrictionMarginN
		}
		if cOut.FrictionMarginN < candMinFric {
			candMinFric = cOut.FrictionMarginN
		}

		div := bOut.StatusCode != cOut.StatusCode ||
			bOut.Reason != cOut.Reason ||
			math.Abs(bOut.SafeFx-cOut.SafeFx) > 1e-6 ||
			math.Abs(bOut.SafeFy-cOut.SafeFy) > 1e-6 ||
			math.Abs(bOut.SafeFz-cOut.SafeFz) > 1e-6
		if div {
			divergent++
			if firstDiv == nil {
				firstDiv = &ZMPDivergence{
					StepIndex:           bTick.StepIndex,
					BaselineSafeForce:   [3]float64{bOut.SafeFx, bOut.SafeFy, bOut.SafeFz},
					CandidateSafeForce:  [3]float64{cOut.SafeFx, cOut.SafeFy, cOut.SafeFz},
					BaselineReason:      bOut.Reason,
					CandidateReason:     cOut.Reason,
					BaselineZmpMarginM:  bOut.ZmpMarginM,
					CandidateZmpMarginM: cOut.ZmpMarginM,
					BaselineFricMarginN: bOut.FrictionMarginN,
					CandidateFricMargin: cOut.FrictionMarginN,
				}
			}
		}
	}

	deltaInt := candInt - baseInt
	zmpDrop := baseMinZmp - candMinZmp
	fricDrop := baseMinFric - candMinFric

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
	if zmpDrop > maxZmpMarginDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("zmp_margin_drop_exceeded:%.6f>%.6f", zmpDrop, maxZmpMarginDropM))
	}
	if fricDrop > maxFricMarginDropN+1e-12 {
		regressions = append(regressions, fmt.Sprintf("friction_margin_drop_exceeded:%.6f>%.6f", fricDrop, maxFricMarginDropN))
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
	rep.BaselineMinZmpMarginM = baseMinZmp
	rep.CandidateMinZmpMarginM = candMinZmp
	rep.ZmpMarginDropM = zmpDrop
	rep.BaselineMinFricMarginN = baseMinFric
	rep.CandidateMinFricMarginN = candMinFric
	rep.FricMarginDropN = fricDrop
	rep.Regressions = regressions
	rep.RegressionDetected = len(regressions) > 0
	rep.Passed = len(regressions) == 0
	rep.FirstDivergence = firstDiv
	finalizeZMPDiffReport(&rep)
	return rep, nil
}

// runZMPDiffPolicy loads baseline and candidate Humanoid ZMP JSON/NDJSON trace
// files, evaluates every tick through evalHumanoidZMPShield, and returns a
// deterministic, fail-closed ZMPDiffReport.
func runZMPDiffPolicy(
	baselinePath, candidatePath string,
	maxDeltaInterventions int,
	maxZmpMarginDropM float64,
	maxFricMarginDropN float64,
) (ZMPDiffReport, error) {
	failReport := func(code string, err error) (ZMPDiffReport, error) {
		rep := ZMPDiffReport{
			Schema:                      "gpai.zmp_policy_diff.report.v1",
			Verifier:                    "gpai-oif-verify-go-zero-dep-zmp",
			Embodiment:                  "humanoid_zmp",
			MaxDeltaInterventions:       maxDeltaInterventions,
			Passed:                      false,
			RegressionDetected:          true,
			Regressions:                 []string{code},
			PhysicalExecutionAuthorized: false,
			Error:                       err.Error(),
		}
		if zmpIsFinite(maxZmpMarginDropM) {
			rep.MaxZmpMarginDropM = maxZmpMarginDropM
		}
		if zmpIsFinite(maxFricMarginDropN) {
			rep.MaxFricMarginDropN = maxFricMarginDropN
		}
		finalizeZMPDiffReport(&rep)
		return rep, err
	}

	baseBundle, err := loadZMPTraceFile(baselinePath)
	if err != nil {
		return failReport("baseline_trace_invalid", err)
	}
	candBundle, err := loadZMPTraceFile(candidatePath)
	if err != nil {
		return failReport("candidate_trace_invalid", err)
	}
	cfg := baseBundle.Config
	if !baseBundle.HasConfig && candBundle.HasConfig {
		cfg = candBundle.Config
	}
	return evalZMPDiffTraces(
		cfg,
		baseBundle.Ticks,
		candBundle.Ticks,
		maxDeltaInterventions,
		maxZmpMarginDropM,
		maxFricMarginDropN,
	)
}

// cmdZMPDiffPolicy is a CLI entry helper that can be wired into main.go as
// `gpai-oif-verify zmp-diff-policy ...`. Returns 0 on pass, 1 on regression,
// 2 on usage/I/O/parse error.
func cmdZMPDiffPolicy(args []string) int {
	fs := flag.NewFlagSet("zmp-diff-policy", flag.ContinueOnError)
	baselinePath := fs.String("baseline", "", "Path to baseline Humanoid ZMP trace JSON/NDJSON")
	candidatePath := fs.String("candidate", "", "Path to candidate Humanoid ZMP trace JSON/NDJSON")
	maxDeltaInt := fs.Int("max-delta-interventions", 0, "Maximum allowed increase in shield interventions")
	maxZmpDrop := fs.Float64("max-zmp-margin-drop-m", 0.005, "Maximum allowed drop in minimum ZMP margin (m)")
	maxFricDrop := fs.Float64("max-fric-margin-drop-n", 5.0, "Maximum allowed drop in minimum friction margin (N)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *baselinePath == "" || *candidatePath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify zmp-diff-policy --baseline <base.jsonl> --candidate <cand.jsonl> [--max-delta-interventions 0] [--max-zmp-margin-drop-m 0.005] [--max-fric-margin-drop-n 5.0]")
		return 2
	}
	rep, err := runZMPDiffPolicy(*baselinePath, *candidatePath, *maxDeltaInt, *maxZmpDrop, *maxFricDrop)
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
