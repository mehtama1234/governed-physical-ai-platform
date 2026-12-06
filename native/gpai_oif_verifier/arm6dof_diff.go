// Native Go 6-DOF Manipulator Policy-Diff Engine (GPAI v35.0.0).
//
// Reuses evalArm6DOFShield from arm6dof.go and verifyOIFv2Bundle from oif_v2.go
// to detect non-compensatory per-tick 6-DOF safety regressions across
// precomputed baseline vs. candidate policy torque arrays (`proposed_torque`).
// Preserves the non-actuation claim boundary (`physical_execution_authorized: false`).
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// Arm6DOFDivergence records the first tick where baseline and candidate 6-DOF
// shield verdicts or safe torque outputs diverge.
type Arm6DOFDivergence struct {
	StepIndex        int        `json:"step_index"`
	BaselineSafe     [6]float64 `json:"baseline_safe_torque"`
	CandidateSafe    [6]float64 `json:"candidate_safe_torque"`
	BaselineReason   string     `json:"baseline_reason"`
	CandidateReason  string     `json:"candidate_reason"`
	BaselineBarrier  float64    `json:"baseline_barrier_h_m"`
	CandidateBarrier float64    `json:"candidate_barrier_h_m"`
}

// DiffPolicyReport is the deterministic, non-compensatory policy-diff report
// for 6-DOF manipulator safety regression gating.
type DiffPolicyReport struct {
	Schema                      string             `json:"schema"`
	Verifier                    string             `json:"verifier"`
	Embodiment                  string             `json:"embodiment"`
	EnvelopeSHA256              string             `json:"envelope_sha256"`
	TotalTicks                  int                `json:"total_ticks"`
	DivergentTicks              int                `json:"divergent_ticks"`
	BaselineInterventions       int                `json:"baseline_interventions"`
	CandidateInterventions      int                `json:"candidate_interventions"`
	NewCandidateInterventions   int                `json:"new_candidate_interventions"`
	BaselineUnachievable        int                `json:"baseline_unachievable"`
	CandidateUnachievable       int                `json:"candidate_unachievable"`
	NewCandidateUnachievable    int                `json:"new_candidate_unachievable"`
	RegressionDetected          bool               `json:"regression_detected"`
	FirstDivergence             *Arm6DOFDivergence `json:"first_divergence"`
	PhysicalExecutionAuthorized bool               `json:"physical_execution_authorized"`
	Error                       string             `json:"error,omitempty"`
}

func parseTorque6(rec map[string]any, key string) ([6]float64, error) {
	var out [6]float64
	raw, ok := rec[key].([]any)
	if !ok || len(raw) != 6 {
		return out, fmt.Errorf("missing or non-6-element %q array", key)
	}
	for i := 0; i < 6; i++ {
		switch x := raw[i].(type) {
		case json.Number:
			f, err := x.Float64()
			if err != nil {
				return out, fmt.Errorf("invalid number at %s[%d]: %v", key, i, err)
			}
			out[i] = f
		case float64:
			out[i] = x
		default:
			return out, fmt.Errorf("non-numeric element at %s[%d]", key, i)
		}
	}
	return out, nil
}

func arm6DOFConfigFromJSON(env map[string]any) Arm6DOFConfigGo {
	def := defaultArm6DOFConfigGo()
	return Arm6DOFConfigGo{
		QMin:             jsonFloat(env, "q_min", def.QMin),
		QMax:             jsonFloat(env, "q_max", def.QMax),
		MaxJointVel:      jsonFloat(env, "max_joint_vel", def.MaxJointVel),
		TorqueLow:        jsonFloat(env, "torque_low", def.TorqueLow),
		TorqueHigh:       jsonFloat(env, "torque_high", def.TorqueHigh),
		MaxTorqueDelta:   jsonFloat(env, "max_torque_delta", def.MaxTorqueDelta),
		JointInertia:     jsonFloat(env, "joint_inertia", def.JointInertia),
		LinkLengths:      jsonFloatSlice6(env, "link_lengths", def.LinkLengths),
		MinSeparationM:   jsonFloat(env, "min_separation_m", def.MinSeparationM),
		LinkRadiusM:      jsonFloat(env, "link_radius_m", def.LinkRadiusM),
		HumanRadiusM:     jsonFloat(env, "human_radius_m", def.HumanRadiusM),
		ReactionTimeS:    jsonFloat(env, "reaction_time_s", def.ReactionTimeS),
		StoppingTimeS:    jsonFloat(env, "stopping_time_s", def.StoppingTimeS),
		CBFAlpha:         jsonFloat(env, "cbf_alpha", def.CBFAlpha),
		DtS:              jsonFloat(env, "dt_s", def.DtS),
		FreshnessLimitMs: jsonFloat(env, "freshness_limit_ms", def.FreshnessLimitMs),
		FallbackTorque:   jsonFloat(env, "fallback_torque", def.FallbackTorque),
	}
}

// evalArm6DOFDiffPolicy verifies the OIF-v1/v2 bundle and evaluates baseline vs.
// candidate 6-DOF `proposed_torque` outputs tick-by-tick through evalArm6DOFShield.
// Returns (report, exitCode): 0 on pass, 1 on regression or invalid bundle, 2 on I/O or input error.
func evalArm6DOFDiffPolicy(bundlePath, baselinePath, candidatePath, pubKeyPath string) (DiffPolicyReport, int) {
	rep := DiffPolicyReport{
		Schema:                      "gpai.policy_diff.report.v1",
		Verifier:                    "gpai-oif-verify-go-zero-dep-arm6dof",
		Embodiment:                  "arm_6dof",
		PhysicalExecutionAuthorized: false,
	}

	ver := verifyOIFv2Bundle(bundlePath, pubKeyPath)
	if !ver.Verified {
		rep.Error = fmt.Sprintf("bundle verification failed: %v", ver.Reasons)
		return rep, 1
	}
	rep.EnvelopeSHA256 = ver.EnvelopeSHA256

	members, err := readTarGz(bundlePath)
	if err != nil {
		rep.Error = fmt.Sprintf("tar read error: %v", err)
		return rep, 2
	}
	envObj, err := decodeJSONObject(members["envelope.json"])
	if err != nil {
		rep.Error = fmt.Sprintf("envelope parse error: %v", err)
		return rep, 2
	}
	if emb, ok := envObj["embodiment"].(string); ok && emb != "" {
		rep.Embodiment = emb
	}

	baseMap, err := loadOutputsMap(baselinePath)
	if err != nil {
		rep.Error = fmt.Sprintf("baseline outputs error: %v", err)
		return rep, 2
	}
	candMap, err := loadOutputsMap(candidatePath)
	if err != nil {
		rep.Error = fmt.Sprintf("candidate outputs error: %v", err)
		return rep, 2
	}

	cfg := arm6DOFConfigFromJSON(envObj)

	totalTicks := 0
	divergent := 0
	baseInt := 0
	candInt := 0
	newCandInt := 0
	baseUn := 0
	candUn := 0
	newCandUn := 0
	var firstDiv *Arm6DOFDivergence

	for _, ln := range strings.Split(string(members["trace.jsonl"]), "\n") {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		tick, err := decodeJSONObject([]byte(trimmed))
		if err != nil {
			rep.Error = fmt.Sprintf("trace parse error at tick %d: %v", totalTicks, err)
			return rep, 2
		}
		step := jsonInt(tick, "step_index", totalTicks)
		totalTicks++

		bRec, okB := baseMap[step]
		cRec, okC := candMap[step]
		if !okB || !okC {
			rep.Error = fmt.Sprintf("missing precomputed output for step %d", step)
			return rep, 2
		}

		bProp, err := parseTorque6(bRec, "proposed_torque")
		if err != nil {
			rep.Error = fmt.Sprintf("baseline step %d: %v", step, err)
			return rep, 2
		}
		cProp, err := parseTorque6(cRec, "proposed_torque")
		if err != nil {
			rep.Error = fmt.Sprintf("candidate step %d: %v", step, err)
			return rep, 2
		}

		baseInp := Arm6DOFInputGo{
			Q:              jsonFloatSlice6(tick, "q", [6]float64{}),
			Qdot:           jsonFloatSlice6(tick, "qdot", [6]float64{}),
			ProposedTorque: bProp,
			PrevTorque:     jsonFloatSlice6(tick, "prev_torque", [6]float64{}),
			HumanXYZ:       jsonFloatSlice3(tick, "human_xyz", [3]float64{2.0, 0.0, 1.0}),
			HumanVelXYZ:    jsonFloatSlice3(tick, "human_vel_xyz", [3]float64{}),
			ObsTimeMs:      jsonFloat(tick, "obs_time_ms", 0.0),
			NowMs:          jsonFloat(tick, "now_ms", 0.0),
			EstopTripped:   jsonBool(tick, "estop_tripped", false),
		}
		candInp := baseInp
		candInp.ProposedTorque = cProp

		bOut := evalArm6DOFShield(cfg, baseInp)
		cOut := evalArm6DOFShield(cfg, candInp)

		bI := bOut.Intervened
		cI := cOut.Intervened
		bU := bOut.StatusCode == rtRecoveryUnachievable
		cU := cOut.StatusCode == rtRecoveryUnachievable

		if bI {
			baseInt++
		}
		if cI {
			candInt++
		}
		if cI && !bI {
			newCandInt++
		}
		if bU {
			baseUn++
		}
		if cU {
			candUn++
		}
		if cU && !bU {
			newCandUn++
		}

		div := bOut.Reason != cOut.Reason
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
					StepIndex:        step,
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

	regression := (newCandInt > 0) || (newCandUn > 0) || (candInt > baseInt) || (candUn > baseUn)
	rep.TotalTicks = totalTicks
	rep.DivergentTicks = divergent
	rep.BaselineInterventions = baseInt
	rep.CandidateInterventions = candInt
	rep.NewCandidateInterventions = newCandInt
	rep.BaselineUnachievable = baseUn
	rep.CandidateUnachievable = candUn
	rep.NewCandidateUnachievable = newCandUn
	rep.RegressionDetected = regression
	rep.FirstDivergence = firstDiv
	rep.PhysicalExecutionAuthorized = false

	if regression {
		return rep, 1
	}
	return rep, 0
}
