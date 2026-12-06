// Universal Multi-Embodiment Policy-Diff Router & GitHub PR Markdown/SARIF/JUnit Generator (GPAI v65.0.0).
//
// Auto-detects or routes 6-DOF Manipulator (`6dof`), Humanoid ZMP (`zmp`),
// Quadrotor 3D (`quad3d`), Multi-Robot Swarm (`swarm`), Subsea AUV 3D (`auv`),
// Surgical Micro-Manipulation (`surgical`), and Orbital / Space RPO (`rpo`)
// baseline vs. candidate policy traces through their native bit-exact Go safety
// shields, emitting a deterministic RFC-8785 JCS `gpai.universal_diff.report.v1`
// JSON report plus optional GitHub PR Markdown review table, SARIF v2.1.0 JSON,
// and JUnit XML CI reports. Always enforces `physical_execution_authorized: false`.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"unicode/utf8"
)

// UniversalDiffOptions configures a multi-embodiment policy-diff evaluation.
type UniversalDiffOptions struct {
	Embodiment             string
	BaselinePath           string
	CandidatePath          string
	MarkdownOutPath        string
	SarifOutPath           string
	JunitOutPath           string
	MaxDeltaInterventions  int
	MaxZmpMarginDropM      float64
	MaxFricMarginDropN     float64
	MaxGeofenceDropM       float64
	MaxObstacleDropM       float64
	MaxBarrierDropM        float64
	MaxMinSepDropM         float64
	MaxBrakingMarginDropM  float64
	MaxSeabedDropM         float64
	MaxTetherDropM         float64
	MaxVfMarginDropMM      float64
	MaxForceMarginDropN    float64
	MaxKozMarginDropM      float64
	MaxCorridorMarginDropM float64
}

// UniversalDiffMetrics aggregates cross-embodiment safety metrics.
type UniversalDiffMetrics struct {
	TotalTicks             int                `json:"total_ticks"`
	DivergentTicks         int                `json:"divergent_ticks"`
	BaselineInterventions  int                `json:"baseline_interventions"`
	CandidateInterventions int                `json:"candidate_interventions"`
	DeltaInterventions     int                `json:"delta_interventions"`
	BaselineFailClosed     int                `json:"baseline_fail_closed"`
	CandidateFailClosed    int                `json:"candidate_fail_closed"`
	BaselineUnachievable   int                `json:"baseline_unachievable"`
	CandidateUnachievable  int                `json:"candidate_unachievable"`
	Margins                map[string]float64 `json:"margins"`
}

// UniversalDiffReport is the deterministic, fail-closed multi-embodiment diff report.
type UniversalDiffReport struct {
	Schema                      string               `json:"schema"`
	Verifier                    string               `json:"verifier"`
	Embodiment                  string               `json:"embodiment"`
	AutoDetected                bool                 `json:"auto_detected"`
	Passed                      bool                 `json:"passed"`
	RegressionDetected          bool                 `json:"regression_detected"`
	Regressions                 []string             `json:"regressions"`
	Metrics                     UniversalDiffMetrics `json:"metrics"`
	Detail                      any                  `json:"detail,omitempty"`
	ReportSHA256                string               `json:"report_sha256"`
	PhysicalExecutionAuthorized bool                 `json:"physical_execution_authorized"`
	Error                       string               `json:"error,omitempty"`
}

// Arm6DOFTraceDiffReport is the standalone trace-based 6-DOF diff report used
// by the universal router.
type Arm6DOFTraceDiffReport struct {
	Schema                      string             `json:"schema"`
	Verifier                    string             `json:"verifier"`
	Embodiment                  string             `json:"embodiment"`
	TotalTicks                  int                `json:"total_ticks"`
	DivergentTicks              int                `json:"divergent_ticks"`
	BaselineInterventions       int                `json:"baseline_interventions"`
	CandidateInterventions      int                `json:"candidate_interventions"`
	DeltaInterventions          int                `json:"delta_interventions"`
	NewCandidateInterventions   int                `json:"new_candidate_interventions"`
	BaselineFailClosed          int                `json:"baseline_fail_closed"`
	CandidateFailClosed         int                `json:"candidate_fail_closed"`
	NewCandidateFailClosed      int                `json:"new_candidate_fail_closed"`
	BaselineUnachievable        int                `json:"baseline_unachievable"`
	CandidateUnachievable       int                `json:"candidate_unachievable"`
	BaselineMinBarrierHM        float64            `json:"baseline_min_barrier_h_m"`
	CandidateMinBarrierHM       float64            `json:"candidate_min_barrier_h_m"`
	BarrierMarginDropM          float64            `json:"barrier_margin_drop_m"`
	MaxDeltaInterventions       int                `json:"max_delta_interventions"`
	MaxBarrierMarginDropM       float64            `json:"max_barrier_margin_drop_m"`
	Passed                      bool               `json:"passed"`
	RegressionDetected          bool               `json:"regression_detected"`
	Regressions                 []string           `json:"regressions"`
	FirstDivergence             *Arm6DOFDivergence `json:"first_divergence"`
	PhysicalExecutionAuthorized bool               `json:"physical_execution_authorized"`
	Error                       string             `json:"error,omitempty"`
}

type arm6dofTraceTickParsed struct {
	StepIndex int
	Input     Arm6DOFInputGo
}

type arm6dofTraceBundle struct {
	Config    Arm6DOFConfigGo
	HasConfig bool
	Ticks     []arm6dofTraceTickParsed
}

func defaultUniversalDiffOptions() UniversalDiffOptions {
	return UniversalDiffOptions{
		Embodiment:             "auto",
		MaxDeltaInterventions:  0,
		MaxZmpMarginDropM:      0.005,
		MaxFricMarginDropN:     5.0,
		MaxGeofenceDropM:       0.05,
		MaxObstacleDropM:       0.05,
		MaxBarrierDropM:        0.01,
		MaxMinSepDropM:         0.05,
		MaxBrakingMarginDropM:  0.05,
		MaxSeabedDropM:         0.05,
		MaxTetherDropM:         0.05,
		MaxVfMarginDropMM:      0.05,
		MaxForceMarginDropN:    0.05,
		MaxKozMarginDropM:      0.05,
		MaxCorridorMarginDropM: 0.05,
	}
}

func normalizeEmbodimentFlag(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto", nil
	case "6dof", "arm_6dof", "arm6dof":
		return "6dof", nil
	case "zmp", "humanoid_zmp":
		return "zmp", nil
	case "quad3d", "quadrotor_3d", "quadrotor3d":
		return "quad3d", nil
	case "swarm", "swarm_cbf", "swarm2d":
		return "swarm", nil
	case "auv", "auv_3d", "auv3d":
		return "auv", nil
	case "surgical", "surgical_arm", "surgical_micro":
		return "surgical", nil
	case "rpo", "space_rpo", "orbital_rpo":
		return "rpo", nil
	default:
		return "", fmt.Errorf("unsupported embodiment %q: expected auto|6dof|zmp|quad3d|swarm|auv|surgical|rpo", raw)
	}
}

func extractFirstTickObject(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trace %s: %w", path, err)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("trace %s is not valid UTF-8", path)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("trace %s is empty", path)
	}

	if trimmed[0] == '[' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var arr []any
		if err := dec.Decode(&arr); err != nil {
			return nil, fmt.Errorf("parse JSON array %s: %w", path, err)
		}
		if err := ensureEOF(dec); err != nil {
			return nil, fmt.Errorf("trailing data in JSON array %s: %w", path, err)
		}
		if len(arr) == 0 {
			return nil, fmt.Errorf("trace %s has 0 ticks", path)
		}
		obj, ok := arr[0].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("trace %s tick 0 is not a JSON object", path)
		}
		return obj, nil
	}

	if trimmed[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var root map[string]any
		if err := dec.Decode(&root); err == nil && ensureEOF(dec) == nil && root != nil {
			if rawTicks, hasTicks := root["ticks"]; hasTicks {
				arr, ok := rawTicks.([]any)
				if !ok || len(arr) == 0 {
					return nil, fmt.Errorf("trace %s has invalid or empty ticks array", path)
				}
				obj, ok := arr[0].(map[string]any)
				if !ok {
					return nil, fmt.Errorf("trace %s tick 0 is not a JSON object", path)
				}
				return obj, nil
			}
			return root, nil
		}
	}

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
			return nil, fmt.Errorf("trace %s line %d: invalid JSON: %w", path, lineNo, err)
		}
		if obj == nil {
			return nil, fmt.Errorf("trace %s line %d: expected JSON object", path, lineNo)
		}
		if err := ensureEOF(dec); err != nil {
			return nil, fmt.Errorf("trace %s line %d: trailing tokens: %w", path, lineNo, err)
		}
		return obj, nil
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("trace %s scan error: %w", path, err)
	}
	return nil, fmt.Errorf("trace %s has 0 ticks", path)
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// detectEmbodimentFromTick classifies a tick JSON object into "6dof", "zmp",
// "swarm", "auv", "surgical", "rpo", or "quad3d".
func detectEmbodimentFromTick(tick map[string]any) (string, error) {
	if hasAnyKey(tick, "q_pos", "q_dot", "q", "qdot", "proposed_torque") {
		return "6dof", nil
	}
	if hasAnyKey(tick, "com_x", "proposed_fz", "com_y", "proposed_fx") {
		return "zmp", nil
	}
	if hasAnyKey(tick, "neighbor_x", "neighbor_px", "neighbor_py", "neighbor_vx", "neighbor_vy", "cmd_vx", "cmd_vy", "neighbor_alive", "num_neighbors") {
		return "swarm", nil
	}
	if hasAnyKey(tick, "depth_z", "seabed_z_m", "cur_x", "cur_y", "cur_z") {
		return "auv", nil
	}
	if hasAnyKey(tick, "x_mm", "tip_force_n", "nf_x_mm", "cmd_vx_mm_s") {
		return "surgical", nil
	}
	if hasAnyKey(tick, "rx_m", "fuel_dv_m_s", "ax_m_s2", "koz_radius_m") {
		return "rpo", nil
	}
	_, hasX := tick["x"]
	_, hasY := tick["y"]
	_, hasZ := tick["z"]
	if hasAnyKey(tick, "proposed_ax", "proposed_az", "obs_x") || (hasX && hasY && hasZ) {
		return "quad3d", nil
	}
	return "", fmt.Errorf("cannot auto-detect embodiment from trace tick keys")
}

func strictJSONFloatSlice6(m map[string]any, keys []string, required bool, def [6]float64) ([6]float64, error) {
	var raw any
	var matchedKey string
	found := false
	for _, k := range keys {
		if v, exists := m[k]; exists {
			raw = v
			matchedKey = k
			found = true
			break
		}
	}
	if !found {
		if required {
			return def, fmt.Errorf("missing required 6-element array field %q", keys[0])
		}
		return def, nil
	}
	arr, ok := raw.([]any)
	if !ok || len(arr) != 6 {
		return def, fmt.Errorf("field %q must be a 6-element numeric array", matchedKey)
	}
	var out [6]float64
	for i := 0; i < 6; i++ {
		switch x := arr[i].(type) {
		case json.Number:
			f, err := x.Float64()
			if err != nil || !armIsFinite(f) {
				return def, fmt.Errorf("field %s[%d] is not a finite number", matchedKey, i)
			}
			out[i] = f
		case float64:
			if !armIsFinite(x) {
				return def, fmt.Errorf("field %s[%d] is not a finite number", matchedKey, i)
			}
			out[i] = x
		default:
			return def, fmt.Errorf("field %s[%d] must be numeric, got %T", matchedKey, i, arr[i])
		}
	}
	return out, nil
}

func strictJSONFloatSlice3(m map[string]any, key string, required bool, def [3]float64) ([3]float64, error) {
	v, exists := m[key]
	if !exists {
		if required {
			return def, fmt.Errorf("missing required 3-element array field %q", key)
		}
		return def, nil
	}
	arr, ok := v.([]any)
	if !ok || len(arr) != 3 {
		return def, fmt.Errorf("field %q must be a 3-element numeric array", key)
	}
	var out [3]float64
	for i := 0; i < 3; i++ {
		switch x := arr[i].(type) {
		case json.Number:
			f, err := x.Float64()
			if err != nil || !armIsFinite(f) {
				return def, fmt.Errorf("field %s[%d] is not a finite number", key, i)
			}
			out[i] = f
		case float64:
			if !armIsFinite(x) {
				return def, fmt.Errorf("field %s[%d] is not a finite number", key, i)
			}
			out[i] = x
		default:
			return def, fmt.Errorf("field %s[%d] must be numeric, got %T", key, i, arr[i])
		}
	}
	return out, nil
}

func arm6DOFConfigFromJSONStrict(env map[string]any) (Arm6DOFConfigGo, error) {
	def := defaultArm6DOFConfigGo()
	if env == nil {
		return def, nil
	}
	var err error
	cfg := def
	if cfg.QMin, err = strictJSONFloat(env, "q_min", false, def.QMin); err != nil {
		return cfg, err
	}
	if cfg.QMax, err = strictJSONFloat(env, "q_max", false, def.QMax); err != nil {
		return cfg, err
	}
	if cfg.MaxJointVel, err = strictJSONFloat(env, "max_joint_vel", false, def.MaxJointVel); err != nil {
		return cfg, err
	}
	if cfg.TorqueLow, err = strictJSONFloat(env, "torque_low", false, def.TorqueLow); err != nil {
		return cfg, err
	}
	if cfg.TorqueHigh, err = strictJSONFloat(env, "torque_high", false, def.TorqueHigh); err != nil {
		return cfg, err
	}
	if cfg.MaxTorqueDelta, err = strictJSONFloat(env, "max_torque_delta", false, def.MaxTorqueDelta); err != nil {
		return cfg, err
	}
	if cfg.JointInertia, err = strictJSONFloat(env, "joint_inertia", false, def.JointInertia); err != nil {
		return cfg, err
	}
	if cfg.LinkLengths, err = strictJSONFloatSlice6(env, []string{"link_lengths"}, false, def.LinkLengths); err != nil {
		return cfg, err
	}
	if cfg.MinSeparationM, err = strictJSONFloat(env, "min_separation_m", false, def.MinSeparationM); err != nil {
		return cfg, err
	}
	if cfg.LinkRadiusM, err = strictJSONFloat(env, "link_radius_m", false, def.LinkRadiusM); err != nil {
		return cfg, err
	}
	if cfg.HumanRadiusM, err = strictJSONFloat(env, "human_radius_m", false, def.HumanRadiusM); err != nil {
		return cfg, err
	}
	if cfg.ReactionTimeS, err = strictJSONFloat(env, "reaction_time_s", false, def.ReactionTimeS); err != nil {
		return cfg, err
	}
	if cfg.StoppingTimeS, err = strictJSONFloat(env, "stopping_time_s", false, def.StoppingTimeS); err != nil {
		return cfg, err
	}
	if cfg.CBFAlpha, err = strictJSONFloat(env, "cbf_alpha", false, def.CBFAlpha); err != nil {
		return cfg, err
	}
	if cfg.DtS, err = strictJSONFloat(env, "dt_s", false, def.DtS); err != nil {
		return cfg, err
	}
	if cfg.FreshnessLimitMs, err = strictJSONFloat(env, "freshness_limit_ms", false, def.FreshnessLimitMs); err != nil {
		return cfg, err
	}
	if cfg.FallbackTorque, err = strictJSONFloat(env, "fallback_torque", false, def.FallbackTorque); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func parseArm6DOFTickObject(obj map[string]any, fallbackStep int) (arm6dofTraceTickParsed, error) {
	var parsed arm6dofTraceTickParsed
	step := fallbackStep
	if rawStep, exists := obj["step_index"]; exists {
		iv, ok := jsonExactInt(rawStep)
		if !ok || iv < 0 {
			return parsed, fmt.Errorf("invalid step_index at tick %d", fallbackStep)
		}
		step = iv
	}
	q, err := strictJSONFloatSlice6(obj, []string{"q_pos", "q"}, true, [6]float64{})
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	qdot, err := strictJSONFloatSlice6(obj, []string{"q_dot", "qdot"}, true, [6]float64{})
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	propTorque, err := strictJSONFloatSlice6(obj, []string{"proposed_torque"}, true, [6]float64{})
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	prevTorque, err := strictJSONFloatSlice6(obj, []string{"prev_torque"}, false, [6]float64{})
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	humanXYZ, err := strictJSONFloatSlice3(obj, "human_xyz", false, [3]float64{2.0, 0.0, 1.0})
	if err != nil {
		return parsed, fmt.Errorf("tick %d: %w", step, err)
	}
	humanVelXYZ, err := strictJSONFloatSlice3(obj, "human_vel_xyz", false, [3]float64{})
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
	parsed.Input = Arm6DOFInputGo{
		Q:              q,
		Qdot:           qdot,
		ProposedTorque: propTorque,
		PrevTorque:     prevTorque,
		HumanXYZ:       humanXYZ,
		HumanVelXYZ:    humanVelXYZ,
		ObsTimeMs:      obsMs,
		NowMs:          nowMs,
		EstopTripped:   estop,
	}
	return parsed, nil
}

func loadArm6DOFTraceFile(path string) (arm6dofTraceBundle, error) {
	bundle := arm6dofTraceBundle{
		Config: defaultArm6DOFConfigGo(),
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
		bundle.Ticks = make([]arm6dofTraceTickParsed, 0, len(arr))
		for idx, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
			}
			t, err := parseArm6DOFTickObject(obj, idx)
			if err != nil {
				return bundle, err
			}
			bundle.Ticks = append(bundle.Ticks, t)
		}
		return bundle, nil
	}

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
					cfg, err := arm6DOFConfigFromJSONStrict(cfgObj)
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
					cfg, err := arm6DOFConfigFromJSONStrict(envObj)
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
				bundle.Ticks = make([]arm6dofTraceTickParsed, 0, len(arr))
				for idx, item := range arr {
					obj, ok := item.(map[string]any)
					if !ok {
						return bundle, fmt.Errorf("trace %s tick %d is not a JSON object", path, idx)
					}
					t, err := parseArm6DOFTickObject(obj, idx)
					if err != nil {
						return bundle, err
					}
					bundle.Ticks = append(bundle.Ticks, t)
				}
				return bundle, nil
			}
		}
	}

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
		t, err := parseArm6DOFTickObject(obj, len(bundle.Ticks))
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

func runArm6DOFTraceDiffPolicy(
	baselinePath, candidatePath string,
	maxDeltaInterventions int,
	maxBarrierDropM float64,
) (Arm6DOFTraceDiffReport, error) {
	rep := Arm6DOFTraceDiffReport{
		Schema:                      "gpai.arm6dof_policy_diff.report.v1",
		Verifier:                    "gpai-oif-verify-go-zero-dep-arm6dof",
		Embodiment:                  "arm_6dof",
		MaxDeltaInterventions:       maxDeltaInterventions,
		Passed:                      false,
		RegressionDetected:          true,
		Regressions:                 []string{},
		PhysicalExecutionAuthorized: false,
	}
	if maxDeltaInterventions < 0 || !armIsFinite(maxBarrierDropM) || maxBarrierDropM < 0.0 {
		rep.Error = "invalid regression threshold: thresholds must be finite and non-negative"
		rep.Regressions = append(rep.Regressions, "invalid_thresholds")
		return rep, fmt.Errorf("%s", rep.Error)
	}
	rep.MaxBarrierMarginDropM = maxBarrierDropM

	baseBundle, err := loadArm6DOFTraceFile(baselinePath)
	if err != nil {
		rep.Error = err.Error()
		rep.Regressions = append(rep.Regressions, "baseline_trace_invalid")
		return rep, err
	}
	candBundle, err := loadArm6DOFTraceFile(candidatePath)
	if err != nil {
		rep.Error = err.Error()
		rep.Regressions = append(rep.Regressions, "candidate_trace_invalid")
		return rep, err
	}
	if len(baseBundle.Ticks) != len(candBundle.Ticks) {
		rep.Error = fmt.Sprintf("trace length mismatch: baseline=%d candidate=%d", len(baseBundle.Ticks), len(candBundle.Ticks))
		rep.Regressions = append(rep.Regressions, "trace_length_mismatch")
		return rep, fmt.Errorf("%s", rep.Error)
	}
	cfg := baseBundle.Config
	if !baseBundle.HasConfig && candBundle.HasConfig {
		cfg = candBundle.Config
	}

	totalTicks := len(baseBundle.Ticks)
	divergent := 0
	baseInt, candInt, newCandInt := 0, 0, 0
	baseFC, candFC, newCandFC := 0, 0, 0
	baseUnach, candUnach := 0, 0
	baseMinBar := math.Inf(1)
	candMinBar := math.Inf(1)
	var firstDiv *Arm6DOFDivergence

	for i := 0; i < totalTicks; i++ {
		bTick := baseBundle.Ticks[i]
		cTick := candBundle.Ticks[i]
		bOut := evalArm6DOFShield(cfg, bTick.Input)
		cOut := evalArm6DOFShield(cfg, cTick.Input)

		if bOut.Intervened {
			baseInt++
		}
		if cOut.Intervened {
			candInt++
		}
		if cOut.Intervened && !bOut.Intervened {
			newCandInt++
		}
		bFail := bOut.StatusCode >= rtFallbackEstop
		cFail := cOut.StatusCode >= rtFallbackEstop
		if bFail {
			baseFC++
		}
		if cFail {
			candFC++
		}
		if cFail && !bFail {
			newCandFC++
		}
		if bOut.StatusCode == rtRecoveryUnachievable {
			baseUnach++
		}
		if cOut.StatusCode == rtRecoveryUnachievable {
			candUnach++
		}
		if bOut.BarrierHM < baseMinBar {
			baseMinBar = bOut.BarrierHM
		}
		if cOut.BarrierHM < candMinBar {
			candMinBar = cOut.BarrierHM
		}

		div := bOut.StatusCode != cOut.StatusCode || bOut.Reason != cOut.Reason
		if !div {
			for j := 0; j < 6; j++ {
				if math.Abs(bOut.SafeTorque[j]-cOut.SafeTorque[j]) > 1e-6 {
					div = true
					break
				}
			}
		}
		if div {
			divergent++
			if firstDiv == nil {
				firstDiv = &Arm6DOFDivergence{
					StepIndex:        bTick.StepIndex,
					BaselineSafe:     bOut.SafeTorque,
					CandidateSafe:    cOut.SafeTorque,
					BaselineReason:   bOut.Reason,
					CandidateReason:  cOut.Reason,
					BaselineBarrier:  bOut.BarrierHM,
					CandidateBarrier: cOut.BarrierHM,
				}
			}
		}
	}

	deltaInt := candInt - baseInt
	barDrop := baseMinBar - candMinBar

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
	if barDrop > maxBarrierDropM+1e-12 {
		regressions = append(regressions, fmt.Sprintf("barrier_margin_drop_exceeded:%.6f>%.6f", barDrop, maxBarrierDropM))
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
	rep.BaselineMinBarrierHM = baseMinBar
	rep.CandidateMinBarrierHM = candMinBar
	rep.BarrierMarginDropM = barDrop
	rep.Regressions = regressions
	rep.RegressionDetected = len(regressions) > 0
	rep.Passed = len(regressions) == 0
	rep.FirstDivergence = firstDiv
	rep.PhysicalExecutionAuthorized = false
	return rep, nil
}

func finalizeUniversalDiffReport(rep *UniversalDiffReport) {
	rep.PhysicalExecutionAuthorized = false
	if rep.Regressions == nil {
		rep.Regressions = []string{}
	}
	if rep.Metrics.Margins == nil {
		rep.Metrics.Margins = map[string]float64{}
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

// runUniversalDiffPolicy resolves the embodiment (auto or explicit), dispatches
// to the corresponding bit-exact Go shield diff engine, and builds a unified,
// deterministically hashed UniversalDiffReport.
func runUniversalDiffPolicy(opts UniversalDiffOptions) (UniversalDiffReport, error) {
	rep := UniversalDiffReport{
		Schema:                      "gpai.universal_diff.report.v1",
		Verifier:                    "gpai-oif-verify-go-zero-dep-universal",
		Embodiment:                  "unknown",
		Passed:                      false,
		RegressionDetected:          true,
		Regressions:                 []string{},
		Metrics:                     UniversalDiffMetrics{Margins: map[string]float64{}},
		PhysicalExecutionAuthorized: false,
	}

	emb, err := normalizeEmbodimentFlag(opts.Embodiment)
	if err != nil {
		rep.Error = err.Error()
		rep.Regressions = []string{"invalid_embodiment"}
		finalizeUniversalDiffReport(&rep)
		return rep, err
	}

	if emb == "auto" {
		firstTick, detErr := extractFirstTickObject(opts.BaselinePath)
		if detErr != nil {
			rep.Error = detErr.Error()
			rep.Regressions = []string{"baseline_trace_invalid"}
			finalizeUniversalDiffReport(&rep)
			return rep, detErr
		}
		detected, detErr := detectEmbodimentFromTick(firstTick)
		if detErr != nil {
			rep.Error = detErr.Error()
			rep.Regressions = []string{"embodiment_autodetect_failed"}
			finalizeUniversalDiffReport(&rep)
			return rep, detErr
		}
		emb = detected
		rep.AutoDetected = true
	}
	rep.Embodiment = emb

	switch emb {
	case "6dof":
		sub, subErr := runArm6DOFTraceDiffPolicy(
			opts.BaselinePath,
			opts.CandidatePath,
			opts.MaxDeltaInterventions,
			opts.MaxBarrierDropM,
		)
		rep.Passed = sub.Passed
		rep.RegressionDetected = sub.RegressionDetected
		rep.Regressions = sub.Regressions
		rep.Error = sub.Error
		rep.Detail = sub
		rep.Metrics = UniversalDiffMetrics{
			TotalTicks:             sub.TotalTicks,
			DivergentTicks:         sub.DivergentTicks,
			BaselineInterventions:  sub.BaselineInterventions,
			CandidateInterventions: sub.CandidateInterventions,
			DeltaInterventions:     sub.DeltaInterventions,
			BaselineFailClosed:     sub.BaselineFailClosed,
			CandidateFailClosed:    sub.CandidateFailClosed,
			BaselineUnachievable:   sub.BaselineUnachievable,
			CandidateUnachievable:  sub.CandidateUnachievable,
			Margins: map[string]float64{
				"baseline_min_barrier_h_m":  sub.BaselineMinBarrierHM,
				"candidate_min_barrier_h_m": sub.CandidateMinBarrierHM,
				"barrier_margin_drop_m":     sub.BarrierMarginDropM,
			},
		}
		finalizeUniversalDiffReport(&rep)
		return rep, subErr

	case "zmp":
		sub, subErr := runZMPDiffPolicy(
			opts.BaselinePath,
			opts.CandidatePath,
			opts.MaxDeltaInterventions,
			opts.MaxZmpMarginDropM,
			opts.MaxFricMarginDropN,
		)
		rep.Passed = sub.Passed
		rep.RegressionDetected = sub.RegressionDetected
		rep.Regressions = sub.Regressions
		rep.Error = sub.Error
		rep.Detail = sub
		rep.Metrics = UniversalDiffMetrics{
			TotalTicks:             sub.TotalTicks,
			DivergentTicks:         sub.DivergentTicks,
			BaselineInterventions:  sub.BaselineInterventions,
			CandidateInterventions: sub.CandidateInterventions,
			DeltaInterventions:     sub.DeltaInterventions,
			BaselineFailClosed:     sub.BaselineFailClosed,
			CandidateFailClosed:    sub.CandidateFailClosed,
			BaselineUnachievable:   sub.BaselineUnachievable,
			CandidateUnachievable:  sub.CandidateUnachievable,
			Margins: map[string]float64{
				"baseline_min_zmp_margin_m":       sub.BaselineMinZmpMarginM,
				"candidate_min_zmp_margin_m":      sub.CandidateMinZmpMarginM,
				"zmp_margin_drop_m":               sub.ZmpMarginDropM,
				"baseline_min_friction_margin_n":  sub.BaselineMinFricMarginN,
				"candidate_min_friction_margin_n": sub.CandidateMinFricMarginN,
				"friction_margin_drop_n":          sub.FricMarginDropN,
			},
		}
		finalizeUniversalDiffReport(&rep)
		return rep, subErr

	case "quad3d":
		sub, subErr := runQuad3DDiffPolicy(
			opts.BaselinePath,
			opts.CandidatePath,
			opts.MaxDeltaInterventions,
			opts.MaxGeofenceDropM,
			opts.MaxObstacleDropM,
		)
		rep.Passed = sub.Passed
		rep.RegressionDetected = sub.RegressionDetected
		rep.Regressions = sub.Regressions
		rep.Error = sub.Error
		rep.Detail = sub
		rep.Metrics = UniversalDiffMetrics{
			TotalTicks:             sub.TotalTicks,
			DivergentTicks:         sub.DivergentTicks,
			BaselineInterventions:  sub.BaselineInterventions,
			CandidateInterventions: sub.CandidateInterventions,
			DeltaInterventions:     sub.DeltaInterventions,
			BaselineFailClosed:     sub.BaselineFailClosed,
			CandidateFailClosed:    sub.CandidateFailClosed,
			BaselineUnachievable:   sub.BaselineUnachievable,
			CandidateUnachievable:  sub.CandidateUnachievable,
			Margins: map[string]float64{
				"baseline_min_geofence_margin_m":  sub.BaselineMinGeofenceMarginM,
				"candidate_min_geofence_margin_m": sub.CandidateMinGeofenceMarginM,
				"geofence_margin_drop_m":          sub.GeofenceMarginDropM,
				"baseline_min_obstacle_margin_m":  sub.BaselineMinObstacleMarginM,
				"candidate_min_obstacle_margin_m": sub.CandidateMinObstacleMarginM,
				"obstacle_margin_drop_m":          sub.ObstacleMarginDropM,
			},
		}
		finalizeUniversalDiffReport(&rep)
		return rep, subErr

	case "swarm":
		sub, subErr := runSwarmDiffPolicy(
			opts.BaselinePath,
			opts.CandidatePath,
			opts.MaxDeltaInterventions,
			opts.MaxMinSepDropM,
			opts.MaxBrakingMarginDropM,
		)
		rep.Passed = sub.Passed
		rep.RegressionDetected = sub.RegressionDetected
		rep.Regressions = sub.Regressions
		rep.Error = sub.Error
		rep.Detail = sub
		rep.Metrics = UniversalDiffMetrics{
			TotalTicks:             sub.TotalTicks,
			DivergentTicks:         sub.DivergentTicks,
			BaselineInterventions:  sub.BaselineInterventions,
			CandidateInterventions: sub.CandidateInterventions,
			DeltaInterventions:     sub.DeltaInterventions,
			BaselineFailClosed:     sub.BaselineFailClosed,
			CandidateFailClosed:    sub.CandidateFailClosed,
			BaselineUnachievable:   sub.BaselineUnachievable,
			CandidateUnachievable:  sub.CandidateUnachievable,
			Margins: map[string]float64{
				"baseline_min_sep_margin_m":     sub.BaselineMinSepMarginM,
				"candidate_min_sep_margin_m":    sub.CandidateMinSepMarginM,
				"min_sep_margin_drop_m":         sub.MinSepMarginDropM,
				"baseline_min_braking_margin_m": sub.BaselineMinBrakingMarginM,
				"candidate_min_braking_margin_m": sub.CandidateMinBrakingMarginM,
				"braking_margin_drop_m":         sub.BrakingMarginDropM,
			},
		}
		finalizeUniversalDiffReport(&rep)
		return rep, subErr

	case "auv":
		sub, subErr := runAUVDiffPolicy(
			opts.BaselinePath,
			opts.CandidatePath,
			opts.MaxDeltaInterventions,
			opts.MaxSeabedDropM,
			opts.MaxTetherDropM,
		)
		rep.Passed = sub.Passed
		rep.RegressionDetected = sub.RegressionDetected
		rep.Regressions = sub.Regressions
		rep.Error = sub.Error
		rep.Detail = sub
		rep.Metrics = UniversalDiffMetrics{
			TotalTicks:             sub.TotalTicks,
			DivergentTicks:         sub.DivergentTicks,
			BaselineInterventions:  sub.BaselineInterventions,
			CandidateInterventions: sub.CandidateInterventions,
			DeltaInterventions:     sub.DeltaInterventions,
			BaselineFailClosed:     sub.BaselineFailClosed,
			CandidateFailClosed:    sub.CandidateFailClosed,
			BaselineUnachievable:   sub.BaselineUnachievable,
			CandidateUnachievable:  sub.CandidateUnachievable,
			Margins: map[string]float64{
				"baseline_min_depth_margin_m":   sub.BaselineMinDepthMarginM,
				"candidate_min_depth_margin_m":  sub.CandidateMinDepthMarginM,
				"depth_margin_drop_m":           sub.DepthMarginDropM,
				"baseline_min_seabed_margin_m":  sub.BaselineMinSeabedMarginM,
				"candidate_min_seabed_margin_m": sub.CandidateMinSeabedMarginM,
				"seabed_margin_drop_m":          sub.SeabedMarginDropM,
				"baseline_min_tether_margin_m":  sub.BaselineMinTetherMarginM,
				"candidate_min_tether_margin_m": sub.CandidateMinTetherMarginM,
				"tether_margin_drop_m":          sub.TetherMarginDropM,
			},
		}
		finalizeUniversalDiffReport(&rep)
		return rep, subErr

	case "surgical":
		sub, subErr := runSurgicalDiffPolicy(
			opts.BaselinePath,
			opts.CandidatePath,
			opts.MaxDeltaInterventions,
			opts.MaxVfMarginDropMM,
			opts.MaxForceMarginDropN,
		)
		rep.Passed = sub.Passed
		rep.RegressionDetected = sub.RegressionDetected
		rep.Regressions = sub.Regressions
		rep.Error = sub.Error
		rep.Detail = sub
		rep.Metrics = UniversalDiffMetrics{
			TotalTicks:             sub.TotalTicks,
			DivergentTicks:         sub.DivergentTicks,
			BaselineInterventions:  sub.BaselineInterventions,
			CandidateInterventions: sub.CandidateInterventions,
			DeltaInterventions:     sub.DeltaInterventions,
			BaselineFailClosed:     sub.BaselineFailClosed,
			CandidateFailClosed:    sub.CandidateFailClosed,
			BaselineUnachievable:   sub.BaselineUnachievable,
			CandidateUnachievable:  sub.CandidateUnachievable,
			Margins: map[string]float64{
				"baseline_min_vf_margin_mm":    sub.BaselineMinVfMarginMM,
				"candidate_min_vf_margin_mm":   sub.CandidateMinVfMarginMM,
				"vf_margin_drop_mm":            sub.VfMarginDropMM,
				"baseline_min_force_margin_n":  sub.BaselineMinForceMarginN,
				"candidate_min_force_margin_n": sub.CandidateMinForceMarginN,
				"force_margin_drop_n":          sub.ForceMarginDropN,
			},
		}
		finalizeUniversalDiffReport(&rep)
		return rep, subErr

	case "rpo":
		sub, subErr := runRPODiffPolicy(
			opts.BaselinePath,
			opts.CandidatePath,
			opts.MaxDeltaInterventions,
			opts.MaxKozMarginDropM,
			opts.MaxCorridorMarginDropM,
		)
		rep.Passed = sub.Passed
		rep.RegressionDetected = sub.RegressionDetected
		rep.Regressions = sub.Regressions
		rep.Error = sub.Error
		rep.Detail = sub
		rep.Metrics = UniversalDiffMetrics{
			TotalTicks:             sub.TotalTicks,
			DivergentTicks:         sub.DivergentTicks,
			BaselineInterventions:  sub.BaselineInterventions,
			CandidateInterventions: sub.CandidateInterventions,
			DeltaInterventions:     sub.DeltaInterventions,
			BaselineFailClosed:     sub.BaselineFailClosed,
			CandidateFailClosed:    sub.CandidateFailClosed,
			BaselineUnachievable:   sub.BaselineUnachievable,
			CandidateUnachievable:  sub.CandidateUnachievable,
			Margins: map[string]float64{
				"baseline_min_koz_margin_m":       sub.BaselineMinKozMarginM,
				"candidate_min_koz_margin_m":      sub.CandidateMinKozMarginM,
				"koz_margin_drop_m":               sub.KozMarginDropM,
				"baseline_min_corridor_margin_m":  sub.BaselineMinCorridorMarginM,
				"candidate_min_corridor_margin_m": sub.CandidateMinCorridorMarginM,
				"corridor_margin_drop_m":          sub.CorridorMarginDropM,
			},
		}
		finalizeUniversalDiffReport(&rep)
		return rep, subErr
	}

	err = fmt.Errorf("unhandled embodiment %q", emb)
	rep.Error = err.Error()
	rep.Regressions = []string{"invalid_embodiment"}
	finalizeUniversalDiffReport(&rep)
	return rep, err
}

// renderUniversalDiffMarkdown formats a UniversalDiffReport as a clean,
// deterministic GitHub PR Markdown review table.
func renderUniversalDiffMarkdown(rep UniversalDiffReport) string {
	var sb strings.Builder
	verdict := "PASS"
	if rep.Error != "" {
		verdict = "ERROR (FAIL-CLOSED)"
	} else if !rep.Passed {
		verdict = "FAIL (REGRESSION DETECTED)"
	}
	embLabel := rep.Embodiment
	if rep.AutoDetected {
		embLabel += " (auto-detected)"
	}

	sb.WriteString("## GPAI Universal Policy-Diff Review\n\n")
	sb.WriteString("| Field | Value |\n")
	sb.WriteString("| :--- | :--- |\n")
	sb.WriteString(fmt.Sprintf("| **Verdict** | **%s** |\n", verdict))
	sb.WriteString(fmt.Sprintf("| **Embodiment** | `%s` |\n", embLabel))
	sb.WriteString(fmt.Sprintf("| **Schema** | `%s` |\n", rep.Schema))
	sb.WriteString(fmt.Sprintf("| **Total Ticks** | %d (divergent: %d) |\n", rep.Metrics.TotalTicks, rep.Metrics.DivergentTicks))
	sb.WriteString(fmt.Sprintf("| **Interventions** | baseline=%d, candidate=%d, delta=%+d |\n",
		rep.Metrics.BaselineInterventions, rep.Metrics.CandidateInterventions, rep.Metrics.DeltaInterventions))
	sb.WriteString(fmt.Sprintf("| **Fail-Closed** | baseline=%d, candidate=%d |\n",
		rep.Metrics.BaselineFailClosed, rep.Metrics.CandidateFailClosed))
	sb.WriteString(fmt.Sprintf("| **Recovery Unachievable** | baseline=%d, candidate=%d |\n",
		rep.Metrics.BaselineUnachievable, rep.Metrics.CandidateUnachievable))
	sb.WriteString(fmt.Sprintf("| **Physical Execution Authorized** | `%t` |\n", rep.PhysicalExecutionAuthorized))
	sb.WriteString(fmt.Sprintf("| **Report SHA-256** | `%s` |\n", rep.ReportSHA256))

	if len(rep.Metrics.Margins) > 0 {
		sb.WriteString("\n### Safety Margins\n\n")
		sb.WriteString("| Metric | Value |\n")
		sb.WriteString("| :--- | ---: |\n")
		keys := make([]string, 0, len(rep.Metrics.Margins))
		for k := range rep.Metrics.Margins {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sb.WriteString(fmt.Sprintf("| `%s` | %.6f |\n", k, rep.Metrics.Margins[k]))
		}
	}

	sb.WriteString("\n### Regressions\n\n")
	if len(rep.Regressions) == 0 {
		sb.WriteString("- None detected.\n")
	} else {
		for _, r := range rep.Regressions {
			sb.WriteString(fmt.Sprintf("- `%s`\n", r))
		}
	}

	if rep.Error != "" {
		sb.WriteString("\n### Error\n\n")
		sb.WriteString(fmt.Sprintf("`%s`\n", rep.Error))
	}

	return sb.String()
}

// cmdUniversalDiffPolicy is the CLI entry helper for multi-embodiment policy
// diffing (`gpai-oif-verify universal-diff-policy ...`).
// Returns 0 on pass, 1 on regression, 2 on usage/I/O/parse error.
func cmdUniversalDiffPolicy(args []string) int {
	def := defaultUniversalDiffOptions()
	fs := flag.NewFlagSet("universal-diff-policy", flag.ContinueOnError)
	embodiment := fs.String("embodiment", def.Embodiment, "Embodiment selector: auto|6dof|zmp|quad3d|swarm|auv|surgical|rpo")
	baselinePath := fs.String("baseline", "", "Path to baseline trace JSON/NDJSON")
	candidatePath := fs.String("candidate", "", "Path to candidate trace JSON/NDJSON")
	markdownOut := fs.String("markdown-out", "", "Optional path to write GitHub PR Markdown review table")
	sarifOut := fs.String("sarif-out", "", "Optional path to write SARIF v2.1.0 JSON report")
	junitOut := fs.String("junit-out", "", "Optional path to write JUnit XML report")
	maxDeltaInt := fs.Int("max-delta-interventions", def.MaxDeltaInterventions, "Maximum allowed increase in shield interventions")
	maxZmpDrop := fs.Float64("max-zmp-margin-drop-m", def.MaxZmpMarginDropM, "Maximum allowed drop in minimum ZMP margin (m)")
	maxFricDrop := fs.Float64("max-fric-margin-drop-n", def.MaxFricMarginDropN, "Maximum allowed drop in minimum friction margin (N)")
	maxGeoDrop := fs.Float64("max-geofence-margin-drop-m", def.MaxGeofenceDropM, "Maximum allowed drop in minimum geofence margin (m)")
	maxObsDrop := fs.Float64("max-obstacle-margin-drop-m", def.MaxObstacleDropM, "Maximum allowed drop in minimum obstacle margin (m)")
	maxBarDrop := fs.Float64("max-barrier-margin-drop-m", def.MaxBarrierDropM, "Maximum allowed drop in minimum 6-DOF barrier margin (m)")
	maxMinSepDrop := fs.Float64("max-min-sep-drop-m", def.MaxMinSepDropM, "Maximum allowed drop in minimum swarm separation margin (m)")
	maxBrakeDrop := fs.Float64("max-braking-margin-drop-m", def.MaxBrakingMarginDropM, "Maximum allowed drop in minimum swarm braking margin (m)")
	maxSeabedDrop := fs.Float64("max-seabed-margin-drop-m", def.MaxSeabedDropM, "Maximum allowed drop in minimum AUV seabed clearance margin (m)")
	maxTetherDrop := fs.Float64("max-tether-margin-drop-m", def.MaxTetherDropM, "Maximum allowed drop in minimum AUV tether radius margin (m)")
	maxVfDrop := fs.Float64("max-vf-margin-drop-mm", def.MaxVfMarginDropMM, "Maximum allowed drop in minimum surgical virtual-fixture margin (mm)")
	maxForceDrop := fs.Float64("max-force-margin-drop-n", def.MaxForceMarginDropN, "Maximum allowed drop in minimum surgical tip-force margin (N)")
	maxKozDrop := fs.Float64("max-koz-margin-drop-m", def.MaxKozMarginDropM, "Maximum allowed drop in minimum Orbital RPO KOZ margin (m)")
	maxCorridorDrop := fs.Float64("max-corridor-margin-drop-m", def.MaxCorridorMarginDropM, "Maximum allowed drop in minimum Orbital RPO approach-corridor margin (m)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *baselinePath == "" || *candidatePath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify universal-diff-policy --embodiment auto|6dof|zmp|quad3d|swarm|auv|surgical|rpo --baseline <base> --candidate <cand> [--markdown-out <pr.md>] [--sarif-out <out.sarif>] [--junit-out <out.xml>]")
		return 2
	}

	opts := UniversalDiffOptions{
		Embodiment:             *embodiment,
		BaselinePath:           *baselinePath,
		CandidatePath:          *candidatePath,
		MarkdownOutPath:        *markdownOut,
		SarifOutPath:           *sarifOut,
		JunitOutPath:           *junitOut,
		MaxDeltaInterventions:  *maxDeltaInt,
		MaxZmpMarginDropM:      *maxZmpDrop,
		MaxFricMarginDropN:     *maxFricDrop,
		MaxGeofenceDropM:       *maxGeoDrop,
		MaxObstacleDropM:       *maxObsDrop,
		MaxBarrierDropM:        *maxBarDrop,
		MaxMinSepDropM:         *maxMinSepDrop,
		MaxBrakingMarginDropM:  *maxBrakeDrop,
		MaxSeabedDropM:         *maxSeabedDrop,
		MaxTetherDropM:         *maxTetherDrop,
		MaxVfMarginDropMM:      *maxVfDrop,
		MaxForceMarginDropN:    *maxForceDrop,
		MaxKozMarginDropM:      *maxKozDrop,
		MaxCorridorMarginDropM: *maxCorridorDrop,
	}

	rep, err := runUniversalDiffPolicy(opts)
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))

	if *markdownOut != "" {
		md := renderUniversalDiffMarkdown(rep)
		if writeErr := os.WriteFile(*markdownOut, []byte(md), 0o644); writeErr != nil {
			fmt.Fprintf(os.Stderr, "write markdown %s: %v\n", *markdownOut, writeErr)
			return 2
		}
	}
	if *sarifOut != "" {
		if writeErr := WriteSARIFv210Report(*sarifOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256, *baselinePath, *candidatePath); writeErr != nil {
			fmt.Fprintf(os.Stderr, "write SARIF %s: %v\n", *sarifOut, writeErr)
			return 2
		}
	}
	if *junitOut != "" {
		if writeErr := WriteJUnitXMLReport(*junitOut, rep.Embodiment, rep.Passed, rep.Regressions, rep.ReportSHA256); writeErr != nil {
			fmt.Fprintf(os.Stderr, "write JUnit %s: %v\n", *junitOut, writeErr)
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
