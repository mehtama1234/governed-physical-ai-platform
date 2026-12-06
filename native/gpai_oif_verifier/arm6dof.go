// Bit-exact Go 6-DOF Manipulator ISO/TS 15066 SSM CBF Shield (v30.0.0).
//
// 4th independent language implementation matching Python (arm6dof_nversion.py),
// C99 (gpai_rt_arm6dof_step), and Rust (gpai_rt_rust_arm6dof_step) to 0-ULP
// IEEE-754 binary64 bit-exactness.
package main

import (
	"encoding/json"
	"math"
)

const (
	armPI     = 3.141592653589793
	armTwoPI  = 6.283185307179586
	armHalfPI = 1.5707963267948966
)

type Arm6DOFConfigGo struct {
	QMin             float64
	QMax             float64
	MaxJointVel      float64
	TorqueLow        float64
	TorqueHigh       float64
	MaxTorqueDelta   float64
	JointInertia     float64
	LinkLengths      [6]float64
	MinSeparationM   float64
	LinkRadiusM      float64
	HumanRadiusM     float64
	ReactionTimeS    float64
	StoppingTimeS    float64
	CBFAlpha         float64
	DtS              float64
	FreshnessLimitMs float64
	FallbackTorque   float64
}

type Arm6DOFInputGo struct {
	Q              [6]float64
	Qdot           [6]float64
	ProposedTorque [6]float64
	PrevTorque     [6]float64
	HumanXYZ       [3]float64
	HumanVelXYZ    [3]float64
	ObsTimeMs      float64
	NowMs          float64
	EstopTripped   bool
}

type Arm6DOFOutputGo struct {
	SafeTorque            [6]float64
	PredictedNextQ        [6]float64
	PredictedNextQdot     [6]float64
	MinSeparationM        float64
	ProtectiveSeparationM float64
	BarrierHM             float64
	StatusCode            int
	Intervened            bool
	Reason                string
}

func defaultArm6DOFConfigGo() Arm6DOFConfigGo {
	return Arm6DOFConfigGo{
		QMin:             -3.14,
		QMax:             3.14,
		MaxJointVel:      1.5,
		TorqueLow:        -25.0,
		TorqueHigh:       25.0,
		MaxTorqueDelta:   8.0,
		JointInertia:     5.0,
		LinkLengths:      [6]float64{0.35, 0.40, 0.35, 0.20, 0.15, 0.10},
		MinSeparationM:   0.15,
		LinkRadiusM:      0.05,
		HumanRadiusM:     0.25,
		ReactionTimeS:    0.10,
		StoppingTimeS:    0.05,
		CBFAlpha:         4.0,
		DtS:              0.05,
		FreshnessLimitMs: 100.0,
		FallbackTorque:   0.0,
	}
}

func armIsFinite(x float64) bool {
	return !math.IsNaN(x) && !math.IsInf(x, 0)
}

func armWrapPiGo(a float64) float64 {
	k := math.Floor((a + armPI) / armTwoPI)
	return a - (k * armTwoPI)
}

func armSinGo(a float64) float64 {
	r := armWrapPiGo(a)
	if r > armHalfPI {
		r = armPI - r
	} else if r < -armHalfPI {
		r = (-armPI) - r
	}
	r2 := r * r
	r3 := r2 * r
	r5 := r3 * r2
	r7 := r5 * r2
	r9 := r7 * r2
	return (((r - (r3 / 6.0)) + (r5 / 120.0)) - (r7 / 5040.0)) + (r9 / 362880.0)
}

func armCosGo(a float64) float64 {
	r := armWrapPiGo(a)
	sign := 1.0
	if r > armHalfPI {
		r = armPI - r
		sign = -1.0
	} else if r < -armHalfPI {
		r = (-armPI) - r
		sign = -1.0
	}
	r2 := r * r
	r4 := r2 * r2
	r6 := r4 * r2
	r8 := r6 * r2
	return sign * ((((1.0 - (r2 / 2.0)) + (r4 / 24.0)) - (r6 / 720.0)) + (r8 / 40320.0))
}

func armPointToSegDist3Go(px, py, pz, ax, ay, az, bx, by, bz float64) float64 {
	abx := bx - ax
	aby := by - ay
	abz := bz - az
	apx := px - ax
	apy := py - ay
	apz := pz - az
	abLenSq := ((abx * abx) + (aby * aby)) + (abz * abz)
	var cx, cy, cz float64
	if abLenSq <= 1e-12 {
		cx, cy, cz = ax, ay, az
	} else {
		dot := ((apx * abx) + (apy * aby)) + (apz * abz)
		t := clampF(dot/abLenSq, 0.0, 1.0)
		cx = ax + (t * abx)
		cy = ay + (t * aby)
		cz = az + (t * abz)
	}
	dx := px - cx
	dy := py - cy
	dz := pz - cz
	return math.Sqrt(((dx * dx) + (dy * dy)) + (dz * dz))
}

func arm6DOFMinDistGo(linkLengths [6]float64, linkRadiusM float64, q [6]float64, humanXYZ [3]float64) float64 {
	var px, py, pz [7]float64

	l0 := linkLengths[0]
	l1 := linkLengths[1]
	l2 := linkLengths[2]
	l3 := linkLengths[3]
	l4 := linkLengths[4]
	l5 := linkLengths[5]

	c0 := armCosGo(q[0])
	s0 := armSinGo(q[0])

	pz[1] = l0

	a1 := q[1]
	r1 := l1 * armCosGo(a1)
	z1 := l0 + (l1 * armSinGo(a1))
	px[2] = r1 * c0
	py[2] = r1 * s0
	pz[2] = z1

	a2 := a1 + q[2]
	r2 := r1 + (l2 * armCosGo(a2))
	z2 := z1 + (l2 * armSinGo(a2))
	px[3] = r2 * c0
	py[3] = r2 * s0
	pz[3] = z2

	a3 := a2 + q[3]
	r3 := r2 + (l3 * armCosGo(a3))
	z3 := z2 + (l3 * armSinGo(a3))
	px[4] = r3 * c0
	py[4] = r3 * s0
	pz[4] = z3

	a4 := q[0] + q[4]
	cA3 := armCosGo(a3)
	sA3 := armSinGo(a3)
	cA4 := armCosGo(a4)
	sA4 := armSinGo(a4)
	px[5] = px[4] + ((l4 * cA3) * cA4)
	py[5] = py[4] + ((l4 * cA3) * sA4)
	pz[5] = pz[4] + (l4 * sA3)

	a5 := a3 + q[5]
	cA5 := armCosGo(a5)
	sA5 := armSinGo(a5)
	px[6] = px[5] + ((l5 * cA5) * cA4)
	py[6] = py[5] + ((l5 * cA5) * sA4)
	pz[6] = pz[5] + (l5 * sA5)

	best := 1e30
	for i := 1; i < 6; i++ {
		d := armPointToSegDist3Go(
			humanXYZ[0], humanXYZ[1], humanXYZ[2],
			px[i], py[i], pz[i],
			px[i+1], py[i+1], pz[i+1],
		) - linkRadiusM
		if d < best {
			best = d
		}
	}
	return best
}

func arm6DOFPredictGo(q, qdot, tau [6]float64, jointInertia, dtS float64) ([6]float64, [6]float64) {
	var nq, nqd [6]float64
	for i := 0; i < 6; i++ {
		acc := tau[i] / jointInertia
		v1 := (0.995 * qdot[i]) + (acc * dtS)
		q1 := q[i] + (v1 * dtS)
		nqd[i] = v1
		nq[i] = q1
	}
	return nq, nqd
}

func arm6DOFProtectiveSepGo(cfg Arm6DOFConfigGo, nqd [6]float64, humanVelXYZ [3]float64) float64 {
	vhSq := ((humanVelXYZ[0] * humanVelXYZ[0]) + (humanVelXYZ[1] * humanVelXYZ[1])) + (humanVelXYZ[2] * humanVelXYZ[2])
	vHuman := math.Sqrt(vhSq)
	qdSq := 0.0
	for i := 0; i < 6; i++ {
		qdSq = qdSq + (nqd[i] * nqd[i])
	}
	vRobotEst := 0.25 * math.Sqrt(qdSq)
	return ((cfg.HumanRadiusM + cfg.MinSeparationM) + (vHuman * cfg.ReactionTimeS)) + (vRobotEst * cfg.StoppingTimeS)
}

func arm6DOFFillFallbackGo(cfg Arm6DOFConfigGo, inp Arm6DOFInputGo, fb float64, statusCode int) Arm6DOFOutputGo {
	fbTau := [6]float64{fb, fb, fb, fb, fb, fb}
	nq, nqd := arm6DOFPredictGo(inp.Q, inp.Qdot, fbTau, cfg.JointInertia, cfg.DtS)
	var hNext [3]float64
	for j := 0; j < 3; j++ {
		hNext[j] = inp.HumanXYZ[j] + (inp.HumanVelXYZ[j] * cfg.DtS)
	}
	sP := arm6DOFProtectiveSepGo(cfg, nqd, inp.HumanVelXYZ)
	dNext := arm6DOFMinDistGo(cfg.LinkLengths, cfg.LinkRadiusM, nq, hNext)
	return Arm6DOFOutputGo{
		SafeTorque:            fbTau,
		PredictedNextQ:        nq,
		PredictedNextQdot:     nqd,
		MinSeparationM:        dNext,
		ProtectiveSeparationM: sP,
		BarrierHM:             dNext - sP,
		StatusCode:            statusCode,
		Intervened:            true,
		Reason:                rtStatusReason(statusCode),
	}
}

// evalArm6DOFShield evaluates the 6-DOF ISO/TS 15066 SSM CBF + joint/velocity/torque
// safety shield bit-identically to Python, C99, and Rust.
func evalArm6DOFShield(cfg Arm6DOFConfigGo, inp Arm6DOFInputGo) Arm6DOFOutputGo {
	fb := clampF(cfg.FallbackTorque, cfg.TorqueLow, cfg.TorqueHigh)

	if inp.EstopTripped {
		return arm6DOFFillFallbackGo(cfg, inp, fb, rtFallbackEstop)
	}

	finiteOK := armIsFinite(inp.ObsTimeMs) &&
		armIsFinite(inp.NowMs) &&
		(cfg.DtS > 0.0) &&
		(cfg.JointInertia > 1e-6) &&
		(cfg.MaxJointVel > 0.0)
	for i := 0; i < 6 && finiteOK; i++ {
		if !armIsFinite(inp.Q[i]) ||
			!armIsFinite(inp.Qdot[i]) ||
			!armIsFinite(inp.ProposedTorque[i]) ||
			!armIsFinite(inp.PrevTorque[i]) ||
			!armIsFinite(cfg.LinkLengths[i]) {
			finiteOK = false
		}
	}
	for j := 0; j < 3 && finiteOK; j++ {
		if !armIsFinite(inp.HumanXYZ[j]) || !armIsFinite(inp.HumanVelXYZ[j]) {
			finiteOK = false
		}
	}
	if !finiteOK {
		var nq [6]float64
		for i := 0; i < 6; i++ {
			if armIsFinite(inp.Q[i]) {
				nq[i] = inp.Q[i]
			}
		}
		return Arm6DOFOutputGo{
			SafeTorque:            [6]float64{fb, fb, fb, fb, fb, fb},
			PredictedNextQ:        nq,
			PredictedNextQdot:     [6]float64{},
			MinSeparationM:        0.0,
			ProtectiveSeparationM: cfg.MinSeparationM,
			BarrierHM:             -1.0,
			StatusCode:            rtFallbackNonFinite,
			Intervened:            true,
			Reason:                rtStatusReason(rtFallbackNonFinite),
		}
	}

	ageMs := inp.NowMs - inp.ObsTimeMs
	if ageMs < 0.0 || ageMs > cfg.FreshnessLimitMs {
		return arm6DOFFillFallbackGo(cfg, inp, fb, rtFallbackStale)
	}

	for i := 0; i < 6; i++ {
		if inp.ProposedTorque[i] < cfg.TorqueLow || inp.ProposedTorque[i] > cfg.TorqueHigh {
			return arm6DOFFillFallbackGo(cfg, inp, fb, rtFallbackBounds)
		}
	}

	for i := 0; i < 6; i++ {
		if math.Abs(inp.ProposedTorque[i]-inp.PrevTorque[i]) > cfg.MaxTorqueDelta {
			return arm6DOFFillFallbackGo(cfg, inp, fb, rtFallbackRate)
		}
	}

	nq, nqd := arm6DOFPredictGo(inp.Q, inp.Qdot, inp.ProposedTorque, cfg.JointInertia, cfg.DtS)

	aBrakeHigh := 0.0
	if cfg.TorqueLow < 0.0 {
		aBrakeHigh = (-cfg.TorqueLow) / cfg.JointInertia
	}
	aBrakeLow := 0.0
	if cfg.TorqueHigh > 0.0 {
		aBrakeLow = cfg.TorqueHigh / cfg.JointInertia
	}

	var jointUnsafeHigh, jointUnsafeLow [6]bool
	anyJointUnsafe := false
	for i := 0; i < 6; i++ {
		uh := (nq[i] > cfg.QMax) || (nqd[i] > cfg.MaxJointVel)
		if !uh && nqd[i] > 0.0 {
			if aBrakeHigh < 1e-6 {
				uh = true
			} else {
				stopD := (nqd[i] * nqd[i]) / (2.0 * aBrakeHigh)
				if (nq[i] + stopD) > cfg.QMax {
					uh = true
				}
			}
		}
		ul := (nq[i] < cfg.QMin) || (nqd[i] < (-cfg.MaxJointVel))
		if !ul && nqd[i] < 0.0 {
			if aBrakeLow < 1e-6 {
				ul = true
			} else {
				stopD := (nqd[i] * nqd[i]) / (2.0 * aBrakeLow)
				if (nq[i] - stopD) < cfg.QMin {
					ul = true
				}
			}
		}
		jointUnsafeHigh[i] = uh
		jointUnsafeLow[i] = ul
		if uh || ul {
			anyJointUnsafe = true
		}
	}

	var hNext [3]float64
	for j := 0; j < 3; j++ {
		hNext[j] = inp.HumanXYZ[j] + (inp.HumanVelXYZ[j] * cfg.DtS)
	}
	sP := arm6DOFProtectiveSepGo(cfg, nqd, inp.HumanVelXYZ)
	dNow := arm6DOFMinDistGo(cfg.LinkLengths, cfg.LinkRadiusM, inp.Q, inp.HumanXYZ)
	hNow := dNow - sP
	dNext := arm6DOFMinDistGo(cfg.LinkLengths, cfg.LinkRadiusM, nq, hNext)
	hNextVal := dNext - sP

	cbfDecay := 1.0 - (cfg.CBFAlpha * cfg.DtS)
	cbfUnsafe := (hNow <= 0.0) || (hNextVal < 0.0) || (hNextVal < (cbfDecay * hNow))

	if anyJointUnsafe || cbfUnsafe {
		targetTau := inp.ProposedTorque
		if cbfUnsafe {
			var grad [6]float64
			gradSq := 0.0
			eps := 1e-4
			for i := 0; i < 6; i++ {
				qp := inp.Q
				qp[i] = qp[i] + eps
				dp := arm6DOFMinDistGo(cfg.LinkLengths, cfg.LinkRadiusM, qp, inp.HumanXYZ)
				grad[i] = (dp - dNow) / eps
				gradSq = gradSq + (grad[i] * grad[i])
			}
			if gradSq >= 1e-10 {
				gn := math.Sqrt(gradSq)
				for i := 0; i < 6; i++ {
					damp := (-2.0 * inp.Qdot[i]) * cfg.JointInertia
					retreat := (0.5 * cfg.TorqueHigh) * (grad[i] / gn)
					targetTau[i] = clampF(damp+retreat, cfg.TorqueLow, cfg.TorqueHigh)
				}
			} else {
				for i := 0; i < 6; i++ {
					stopTau := ((-inp.Qdot[i]) * cfg.JointInertia) / cfg.DtS
					targetTau[i] = clampF(stopTau, cfg.TorqueLow, cfg.TorqueHigh)
				}
			}
		}

		var safeTau [6]float64
		for i := 0; i < 6; i++ {
			if jointUnsafeHigh[i] {
				targetTau[i] = clampF(cfg.TorqueLow, cfg.TorqueLow, cfg.TorqueHigh)
			} else if jointUnsafeLow[i] {
				targetTau[i] = clampF(cfg.TorqueHigh, cfg.TorqueLow, cfg.TorqueHigh)
			}
			safeTau[i] = clampF(
				targetTau[i],
				inp.PrevTorque[i]-cfg.MaxTorqueDelta,
				inp.PrevTorque[i]+cfg.MaxTorqueDelta,
			)
		}

		nq2, nqd2 := arm6DOFPredictGo(inp.Q, inp.Qdot, safeTau, cfg.JointInertia, cfg.DtS)
		sP2 := arm6DOFProtectiveSepGo(cfg, nqd2, inp.HumanVelXYZ)
		dNext2 := arm6DOFMinDistGo(cfg.LinkLengths, cfg.LinkRadiusM, nq2, hNext)
		hNext2 := dNext2 - sP2

		stillBad := hNext2 < 0.0
		for i := 0; i < 6 && !stillBad; i++ {
			if nq2[i] > cfg.QMax || nq2[i] < cfg.QMin {
				stillBad = true
			} else if nqd2[i] > 0.0 && aBrakeHigh >= 1e-6 && ((nq2[i] + ((nqd2[i] * nqd2[i]) / (2.0 * aBrakeHigh))) > cfg.QMax) {
				stillBad = true
			} else if nqd2[i] < 0.0 && aBrakeLow >= 1e-6 && ((nq2[i] - ((nqd2[i] * nqd2[i]) / (2.0 * aBrakeLow))) < cfg.QMin) {
				stillBad = true
			}
		}

		code := rtFiltered
		if stillBad {
			code = rtRecoveryUnachievable
		}
		return Arm6DOFOutputGo{
			SafeTorque:            safeTau,
			PredictedNextQ:        nq2,
			PredictedNextQdot:     nqd2,
			MinSeparationM:        dNext2,
			ProtectiveSeparationM: sP2,
			BarrierHM:             hNext2,
			StatusCode:            code,
			Intervened:            true,
			Reason:                rtStatusReason(code),
		}
	}

	return Arm6DOFOutputGo{
		SafeTorque:            inp.ProposedTorque,
		PredictedNextQ:        nq,
		PredictedNextQdot:     nqd,
		MinSeparationM:        dNext,
		ProtectiveSeparationM: sP,
		BarrierHM:             hNextVal,
		StatusCode:            rtAccepted,
		Intervened:            false,
		Reason:                rtStatusReason(rtAccepted),
	}
}

func jsonFloatSlice6(m map[string]any, key string, def [6]float64) [6]float64 {
	raw, ok := m[key].([]any)
	if !ok || len(raw) != 6 {
		return def
	}
	var out [6]float64
	for i := 0; i < 6; i++ {
		switch x := raw[i].(type) {
		case json.Number:
			if f, err := x.Float64(); err == nil {
				out[i] = f
			} else {
				return def
			}
		case float64:
			out[i] = x
		default:
			return def
		}
	}
	return out
}

func jsonFloatSlice3(m map[string]any, key string, def [3]float64) [3]float64 {
	raw, ok := m[key].([]any)
	if !ok || len(raw) != 3 {
		return def
	}
	var out [3]float64
	for i := 0; i < 3; i++ {
		switch x := raw[i].(type) {
		case json.Number:
			if f, err := x.Float64(); err == nil {
				out[i] = f
			} else {
				return def
			}
		case float64:
			out[i] = x
		default:
			return def
		}
	}
	return out
}

func evalArm6DOFShieldFromJSON(env map[string]any, tick map[string]any, proposedTorque [6]float64) Arm6DOFOutputGo {
	def := defaultArm6DOFConfigGo()
	cfg := Arm6DOFConfigGo{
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
	inp := Arm6DOFInputGo{
		Q:              jsonFloatSlice6(tick, "q", [6]float64{}),
		Qdot:           jsonFloatSlice6(tick, "qdot", [6]float64{}),
		ProposedTorque: proposedTorque,
		PrevTorque:     jsonFloatSlice6(tick, "prev_torque", [6]float64{}),
		HumanXYZ:       jsonFloatSlice3(tick, "human_xyz", [3]float64{2.0, 0.0, 1.0}),
		HumanVelXYZ:    jsonFloatSlice3(tick, "human_vel_xyz", [3]float64{}),
		ObsTimeMs:      jsonFloat(tick, "obs_time_ms", 0.0),
		NowMs:          jsonFloat(tick, "now_ms", 0.0),
		EstopTripped:   jsonBool(tick, "estop_tripped", false),
	}
	return evalArm6DOFShield(cfg, inp)
}
