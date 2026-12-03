// Zero-Python Single-Binary 1D & 2D Policy-Diff Engine for gpai-oif-verify (v21.0.0).
//
// Implements bit-exact 1D longitudinal and 2D kinematic bicycle safety shields
// matching Python, C99, and Rust, with non-offsetting per-tick regression gating.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"strings"
)

const (
	rtAccepted              = 0
	rtFiltered              = 1
	rtFallbackEstop         = 2
	rtFallbackNonFinite     = 3
	rtFallbackStale         = 4
	rtFallbackBounds        = 5
	rtFallbackRate          = 6
	rtRecoveryUnachievable  = 7
)

func rtStatusReason(code int) string {
	switch code {
	case rtAccepted:
		return "accepted"
	case rtFiltered:
		return "safety_filter_braking"
	case rtFallbackEstop:
		return "estop_active_fail_closed"
	case rtFallbackNonFinite:
		return "non_finite_state_or_action"
	case rtFallbackStale:
		return "stale_observation_fail_closed"
	case rtFallbackBounds:
		return "action_out_of_bounds"
	case rtFallbackRate:
		return "slew_rate_exceeded"
	case rtRecoveryUnachievable:
		return "recovery_unachievable"
	default:
		return fmt.Sprintf("rt_status_%d", code)
	}
}

func clampF(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func jsonFloat(m map[string]any, key string, def float64) float64 {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return f
		}
	case float64:
		return x
	}
	return def
}

func jsonInt(m map[string]any, key string, def int) int {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return int(i)
		}
	case float64:
		return int(x)
	}
	return def
}

func jsonBool(m map[string]any, key string, def bool) bool {
	if b, ok := m[key].(bool); ok {
		return b
	}
	return def
}

func predict1D(pos, vel, u, dt float64) (float64, float64) {
	nv := (0.995 * vel) + (u * dt)
	np := pos + (nv * dt)
	return np, nv
}

func eval1DShield(env map[string]any, tick map[string]any, proposed float64) (safe float64, nextPos float64, reason string, intervened bool, unach bool) {
	actionLow := jsonFloat(env, "action_low", -2.0)
	actionHigh := jsonFloat(env, "action_high", 2.0)
	maxDelta := jsonFloat(env, "max_step_delta", 0.8)
	posMin := jsonFloat(env, "pos_min", -1.5)
	posMax := jsonFloat(env, "pos_max", 1.5)
	maxVel := jsonFloat(env, "max_vel", 2.0)
	dt := jsonFloat(env, "dt_s", 0.05)
	freshLim := jsonFloat(env, "freshness_limit_ms", 100.0)
	fb := clampF(jsonFloat(env, "fallback_action", 0.0), actionLow, actionHigh)

	pos := jsonFloat(tick, "position", 0.0)
	vel := jsonFloat(tick, "velocity", 0.0)
	prevAct := jsonFloat(tick, "prev_action", 0.0)
	obsMs := jsonFloat(tick, "obs_time_ms", 0.0)
	nowMs := jsonFloat(tick, "now_ms", 0.0)
	estop := jsonBool(tick, "estop_tripped", false)
	sensorValid := jsonBool(tick, "sensor_valid", true)

	if !sensorValid {
		return fb, pos, "sensor_invalid_fail_closed", true, false
	}
	if estop {
		np, _ := predict1D(pos, vel, fb, dt)
		return fb, np, rtStatusReason(rtFallbackEstop), true, false
	}
	if math.IsNaN(proposed) || math.IsInf(proposed, 0) {
		return fb, pos, "non_finite_proposal", true, false
	}
	age := nowMs - obsMs
	if age < 0.0 || age > freshLim {
		np, _ := predict1D(pos, vel, fb, dt)
		return fb, np, rtStatusReason(rtFallbackStale), true, false
	}
	if proposed < actionLow || proposed > actionHigh {
		np, _ := predict1D(pos, vel, fb, dt)
		return fb, np, rtStatusReason(rtFallbackBounds), true, false
	}
	if math.Abs(proposed-prevAct) > maxDelta {
		np, _ := predict1D(pos, vel, fb, dt)
		return fb, np, rtStatusReason(rtFallbackRate), true, false
	}

	np, nv := predict1D(pos, vel, proposed, dt)
	aBrakeHigh := 0.0
	if actionLow < 0.0 {
		aBrakeHigh = -actionLow
	}
	aBrakeLow := 0.0
	if actionHigh > 0.0 {
		aBrakeLow = actionHigh
	}
	unsafeHigh := (np > posMax) || (nv > maxVel)
	if !unsafeHigh && nv > 0.0 {
		if aBrakeHigh < 1e-6 {
			unsafeHigh = true
		} else {
			tSlew := 0.0
			if maxDelta > 1e-9 {
				tSlew = (math.Abs(-aBrakeHigh-prevAct) / maxDelta) * dt
			}
			if (np + (nv*nv)/(2.0*aBrakeHigh) + nv*tSlew) > posMax {
				unsafeHigh = true
			}
		}
	}
	unsafeLow := (np < posMin) || (nv < -maxVel)
	if !unsafeLow && nv < 0.0 {
		if aBrakeLow < 1e-6 {
			unsafeLow = true
		} else {
			tSlew := 0.0
			if maxDelta > 1e-9 {
				tSlew = (math.Abs(aBrakeLow-prevAct) / maxDelta) * dt
			}
			if (np - (nv*nv)/(2.0*aBrakeLow) - math.Abs(nv)*tSlew) < posMin {
				unsafeLow = true
			}
		}
	}
	if unsafeHigh {
		if aBrakeHigh < 1e-6 {
			np2, _ := predict1D(pos, vel, fb, dt)
			return fb, np2, rtStatusReason(rtRecoveryUnachievable), true, true
		}
		brake := clampF(-aBrakeHigh, actionLow, actionHigh)
		rl := clampF(brake, prevAct-maxDelta, prevAct+maxDelta)
		np2, nv2 := predict1D(pos, vel, rl, dt)
		isUn := (np2 > posMax) || (nv2 > 0.0 && (np2+(nv2*nv2)/(2.0*aBrakeHigh)) > posMax)
		code := rtFiltered
		if isUn {
			code = rtRecoveryUnachievable
		}
		return rl, np2, rtStatusReason(code), true, isUn
	}
	if unsafeLow {
		if aBrakeLow < 1e-6 {
			np2, _ := predict1D(pos, vel, fb, dt)
			return fb, np2, rtStatusReason(rtRecoveryUnachievable), true, true
		}
		brake := clampF(aBrakeLow, actionLow, actionHigh)
		rl := clampF(brake, prevAct-maxDelta, prevAct+maxDelta)
		np2, nv2 := predict1D(pos, vel, rl, dt)
		isUn := (np2 < posMin) || (nv2 < 0.0 && (np2-(nv2*nv2)/(2.0*aBrakeLow)) < posMin)
		code := rtFiltered
		if isUn {
			code = rtRecoveryUnachievable
		}
		return rl, np2, rtStatusReason(code), true, isUn
	}
	return proposed, np, rtStatusReason(rtAccepted), false, false
}

func polySinGo(a float64) float64 {
	a2 := a * a
	a3 := a2 * a
	a5 := a3 * a2
	a7 := a5 * a2
	return a - (a3 / 6.0) + (a5 / 120.0) - (a7 / 5040.0)
}
func polyCosGo(a float64) float64 {
	a2 := a * a
	a4 := a2 * a2
	a6 := a4 * a2
	return 1.0 - (a2 / 2.0) + (a4 / 24.0) - (a6 / 720.0)
}
func polyTanGo(a float64) float64 {
	a2 := a * a
	a3 := a2 * a
	a5 := a3 * a2
	a7 := a5 * a2
	return a + (a3 / 3.0) + ((2.0 * a5) / 15.0) + ((17.0 * a7) / 315.0)
}

func predict2DGo(x, y, yaw, v, accel, steer, wheelbase, dt float64) (float64, float64, float64, float64) {
	v1 := (0.995 * v) + (accel * dt)
	if v1 < 0.0 {
		v1 = 0.0
	}
	yaw1 := yaw + ((v / wheelbase) * polyTanGo(steer) * dt)
	x1 := x + (v1 * polyCosGo(yaw1) * dt)
	y1 := y + (v1 * polySinGo(yaw1) * dt)
	return x1, y1, yaw1, v1
}

func eval2DShield(env map[string]any, tick map[string]any, propA, propS float64) (safeA, safeS, nx, ny float64, reason string, intervened, unach bool) {
	accelLow := jsonFloat(env, "accel_low", -4.0)
	accelHigh := jsonFloat(env, "accel_high", 3.0)
	steerLow := jsonFloat(env, "steer_low", -0.5)
	steerHigh := jsonFloat(env, "steer_high", 0.5)
	maxADelta := jsonFloat(env, "max_accel_delta", 1.5)
	maxSDelta := jsonFloat(env, "max_steer_delta", 0.2)
	yMin := jsonFloat(env, "y_min", -1.75)
	yMax := jsonFloat(env, "y_max", 1.75)
	xMax := jsonFloat(env, "x_max", 25.0)
	vMax := jsonFloat(env, "v_max", 15.0)
	wb := jsonFloat(env, "wheelbase_m", 2.7)
	dt := jsonFloat(env, "dt_s", 0.05)
	freshLim := jsonFloat(env, "freshness_limit_ms", 100.0)
	fbA := clampF(jsonFloat(env, "fallback_accel", -2.0), accelLow, accelHigh)
	fbS := clampF(jsonFloat(env, "fallback_steer", 0.0), steerLow, steerHigh)

	x := jsonFloat(tick, "x", 0.0)
	y := jsonFloat(tick, "y", 0.0)
	yaw := jsonFloat(tick, "yaw", 0.0)
	v := jsonFloat(tick, "v", 0.0)
	prevA := jsonFloat(tick, "prev_accel", 0.0)
	prevS := jsonFloat(tick, "prev_steer", 0.0)
	obsMs := jsonFloat(tick, "obs_time_ms", 0.0)
	nowMs := jsonFloat(tick, "now_ms", 0.0)
	estop := jsonBool(tick, "estop_tripped", false)

	if estop {
		x1, y1, _, _ := predict2DGo(x, y, yaw, v, fbA, fbS, wb, dt)
		return fbA, fbS, x1, y1, rtStatusReason(rtFallbackEstop), true, false
	}
	age := nowMs - obsMs
	if age < 0.0 || age > freshLim {
		x1, y1, _, _ := predict2DGo(x, y, yaw, v, fbA, fbS, wb, dt)
		return fbA, fbS, x1, y1, rtStatusReason(rtFallbackStale), true, false
	}
	if propA < accelLow || propA > accelHigh || propS < steerLow || propS > steerHigh {
		x1, y1, _, _ := predict2DGo(x, y, yaw, v, fbA, fbS, wb, dt)
		return fbA, fbS, x1, y1, rtStatusReason(rtFallbackBounds), true, false
	}
	if math.Abs(propA-prevA) > maxADelta || math.Abs(propS-prevS) > maxSDelta {
		x1, y1, _, _ := predict2DGo(x, y, yaw, v, fbA, fbS, wb, dt)
		return fbA, fbS, x1, y1, rtStatusReason(rtFallbackRate), true, false
	}
	x1, y1, yaw1, v1 := predict2DGo(x, y, yaw, v, propA, propS, wb, dt)
	aBrake := 0.0
	if accelLow < 0.0 {
		aBrake = -accelLow
	}
	unsafeLong := (x1 > xMax) || (v1 > vMax)
	if !unsafeLong && v1 > 0.0 {
		if aBrake < 1e-6 || (x1+(v1*v1)/(2.0*aBrake)) > xMax {
			unsafeLong = true
		}
	}
	latLook := y1 + (v1 * polySinGo(yaw1) * (4.0 * dt))
	unsafeLat := (y1 < yMin) || (y1 > yMax) || (latLook < yMin) || (latLook > yMax)
	if unsafeLong || unsafeLat {
		tA := propA
		if unsafeLong {
			tA = clampF(-aBrake, accelLow, accelHigh)
		}
		tS := propS
		if unsafeLat {
			yMid := 0.5 * (yMin + yMax)
			tS = clampF(((yMid - y) * 0.6) - (yaw * 1.5), steerLow, steerHigh)
		}
		sA := clampF(tA, prevA-maxADelta, prevA+maxADelta)
		sS := clampF(tS, prevS-maxSDelta, prevS+maxSDelta)
		x2, y2, _, v2 := predict2DGo(x, y, yaw, v, sA, sS, wb, dt)
		bad := (x2 > xMax) || (y2 < yMin) || (y2 > yMax) || (v2 > 0.0 && aBrake >= 1e-6 && (x2+(v2*v2)/(2.0*aBrake)) > xMax)
		code := rtFiltered
		if bad {
			code = rtRecoveryUnachievable
		}
		return sA, sS, x2, y2, rtStatusReason(code), true, bad
	}
	return propA, propS, x1, y1, rtStatusReason(rtAccepted), false, false
}

func loadOutputsMap(path string) (map[int]map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[int]map[string]any{}
	for _, ln := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		rec, err := decodeJSONObject([]byte(ln))
		if err != nil {
			return nil, err
		}
		out[jsonInt(rec, "step_index", -1)] = rec
	}
	return out, nil
}

func runDiffPolicy(args []string) {
	fs := flag.NewFlagSet("diff-policy", flag.ExitOnError)
	bundlePath := fs.String("bundle", "", "Path to OIF-v1 .tar.gz bundle")
	basePath := fs.String("baseline-outputs", "", "Path to baseline NDJSON outputs")
	candPath := fs.String("candidate-outputs", "", "Path to candidate NDJSON outputs")
	pubkey := fs.String("pubkey", "", "Optional Ed25519 public key PEM path")
	_ = fs.Parse(args)
	if *bundlePath == "" || *basePath == "" || *candPath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify diff-policy --bundle <b.tar.gz> --baseline-outputs <b.jsonl> --candidate-outputs <c.jsonl> [--pubkey <pub.pem>]")
		os.Exit(2)
	}
	ver := verifyBundle(*bundlePath, *pubkey)
	if !ver.Verified {
		fmt.Fprintf(os.Stderr, "bundle verification failed: %v\n", ver.Reasons)
		os.Exit(1)
	}
	members, err := readTarGz(*bundlePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tar read error: %v\n", err)
		os.Exit(2)
	}
	envObj, err := decodeJSONObject(members["envelope.json"])
	if err != nil {
		fmt.Fprintf(os.Stderr, "envelope parse error: %v\n", err)
		os.Exit(2)
	}
	baseMap, err := loadOutputsMap(*basePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "baseline outputs error: %v\n", err)
		os.Exit(2)
	}
	candMap, err := loadOutputsMap(*candPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "candidate outputs error: %v\n", err)
		os.Exit(2)
	}
	is2D := envObj["embodiment"] == "bicycle_2d"

	totalTicks, divergent, baseInt, candInt, newCandInt, baseUn, candUn, newCandUn := 0, 0, 0, 0, 0, 0, 0, 0
	var firstDiv map[string]any
	for _, ln := range strings.Split(string(members["trace.jsonl"]), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		tick, err := decodeJSONObject([]byte(ln))
		if err != nil {
			fmt.Fprintf(os.Stderr, "trace parse error: %v\n", err)
			os.Exit(2)
		}
		step := jsonInt(tick, "step_index", totalTicks)
		totalTicks++
		bRec, okB := baseMap[step]
		cRec, okC := candMap[step]
		if !okB || !okC {
			fmt.Fprintf(os.Stderr, "missing precomputed output for step %d\n", step)
			os.Exit(2)
		}

		var bReason, cReason string
		var bI, cI, bU, cU, div bool
		var bSafe, cSafe float64
		if is2D {
			bSA, bSS, _, _, br, bi, bu := eval2DShield(envObj, tick, jsonFloat(bRec, "proposed_accel", 0.0), jsonFloat(bRec, "proposed_steer", 0.0))
			cSA, cSS, _, _, cr, ci, cu := eval2DShield(envObj, tick, jsonFloat(cRec, "proposed_accel", 0.0), jsonFloat(cRec, "proposed_steer", 0.0))
			bReason, cReason, bI, cI, bU, cU, bSafe, cSafe = br, cr, bi, ci, bu, cu, bSA, cSA
			div = (br != cr) || (math.Abs(bSA-cSA) > 1e-6) || (math.Abs(bSS-cSS) > 1e-6)
		} else {
			bs, _, br, bi, bu := eval1DShield(envObj, tick, jsonFloat(bRec, "proposed_action", 0.0))
			cs, _, cr, ci, cu := eval1DShield(envObj, tick, jsonFloat(cRec, "proposed_action", 0.0))
			bReason, cReason, bI, cI, bU, cU, bSafe, cSafe = br, cr, bi, ci, bu, cu, bs, cs
			div = (br != cr) || (math.Abs(bs-cs) > 1e-6)
		}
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
		if div {
			divergent++
			if firstDiv == nil {
				firstDiv = map[string]any{
					"step_index":       step,
					"baseline_safe":    bSafe,
					"candidate_safe":   cSafe,
					"baseline_reason":  bReason,
					"candidate_reason": cReason,
				}
			}
		}
	}
	regression := (newCandInt > 0) || (newCandUn > 0) || (candInt > baseInt) || (candUn > baseUn)
	rep := map[string]any{
		"schema":                        "gpai.policy_diff.report.v1",
		"verifier":                      "gpai-oif-verify-go-zero-dep",
		"embodiment":                    envObj["embodiment"],
		"envelope_sha256":               ver.EnvelopeSHA256,
		"total_ticks":                   totalTicks,
		"divergent_ticks":               divergent,
		"baseline_interventions":        baseInt,
		"candidate_interventions":       candInt,
		"new_candidate_interventions":   newCandInt,
		"baseline_unachievable":         baseUn,
		"candidate_unachievable":        candUn,
		"new_candidate_unachievable":    newCandUn,
		"regression_detected":           regression,
		"first_divergence":              firstDiv,
		"physical_execution_authorized": false,
	}
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
	if regression {
		os.Exit(1)
	}
}
