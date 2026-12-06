// Zero-dependency Go Subsea / Maritime AUV 3D Buoyancy, Depth & Current-Disturbance CBF Shield (v50.0.0).
//
// Bit-exact IEEE-754 binary64 twin of:
//   - C99:    native/gpai_rt_core/gpai_rt_auv.c (gpai_rt_auv_step)
//   - Rust:   native/gpai_rt_rust/src/auv.rs (gpai_rt_auv_step)
//   - Python: src/gpai/robotics/auv_3d.py (eval_auv_3d_shield)

package main

import (
	"math"
)

type AUV3DConfigGo struct {
	MinDepthM           float64 `json:"min_depth_m"`
	MaxDepthM           float64 `json:"max_depth_m"`
	MinSeabedClearanceM float64 `json:"min_seabed_clearance_m"`
	MaxTetherRadiusM    float64 `json:"max_tether_radius_m"`
	MaxVelMS            float64 `json:"max_vel_m_s"`
	MaxAccelMS2         float64 `json:"max_accel_m_s2"`
	MaxAccelDeltaMS2    float64 `json:"max_accel_delta_m_s2"`
	SafeAscentAccelMS2  float64 `json:"safe_ascent_accel_m_s2"`
	CurrentDragGain     float64 `json:"current_drag_gain"`
	CbfGamma            float64 `json:"cbf_gamma"`
	DtS                 float64 `json:"dt_s"`
	FreshnessLimitMs    float64 `json:"freshness_limit_ms"`
}

type AUV3DInputGo struct {
	X            float64 `json:"x"`
	Y            float64 `json:"y"`
	DepthZ       float64 `json:"depth_z"`
	Vx           float64 `json:"vx"`
	Vy           float64 `json:"vy"`
	Vz           float64 `json:"vz"`
	CurX         float64 `json:"cur_x"`
	CurY         float64 `json:"cur_y"`
	CurZ         float64 `json:"cur_z"`
	SeabedZM     float64 `json:"seabed_z_m"`
	Ax           float64 `json:"ax"`
	Ay           float64 `json:"ay"`
	Az           float64 `json:"az"`
	PrevAx       float64 `json:"prev_ax"`
	PrevAy       float64 `json:"prev_ay"`
	PrevAz       float64 `json:"prev_az"`
	ObsTimeMs    float64 `json:"obs_time_ms"`
	NowMs        float64 `json:"now_ms"`
	EstopTripped bool    `json:"estop_tripped"`
}

type AUV3DOutputGo struct {
	SafeAx              float64 `json:"safe_ax"`
	SafeAy              float64 `json:"safe_ay"`
	SafeAz              float64 `json:"safe_az"`
	PredictedNextX      float64 `json:"predicted_next_x"`
	PredictedNextY      float64 `json:"predicted_next_y"`
	PredictedNextDepthZ float64 `json:"predicted_next_depth_z"`
	PredictedNextVx     float64 `json:"predicted_next_vx"`
	PredictedNextVy     float64 `json:"predicted_next_vy"`
	PredictedNextVz     float64 `json:"predicted_next_vz"`
	DepthMarginM        float64 `json:"depth_margin_m"`
	SeabedMarginM       float64 `json:"seabed_margin_m"`
	TetherMarginM       float64 `json:"tether_margin_m"`
	CurrentCompNormMS2  float64 `json:"current_comp_norm_m_s2"`
	StatusCode          int     `json:"status_code"`
	Intervened          bool    `json:"intervened"`
}

func defaultAUV3DConfigGo() AUV3DConfigGo {
	return AUV3DConfigGo{
		MinDepthM:           2.0,
		MaxDepthM:           100.0,
		MinSeabedClearanceM: 3.0,
		MaxTetherRadiusM:    50.0,
		MaxVelMS:            3.0,
		MaxAccelMS2:         2.0,
		MaxAccelDeltaMS2:    0.8,
		SafeAscentAccelMS2:  0.4,
		CurrentDragGain:     0.5,
		CbfGamma:            0.5,
		DtS:                 0.1,
		FreshnessLimitMs:    100.0,
	}
}

func auvFinite(x float64) bool {
	return !math.IsNaN(x) && !math.IsInf(x, 0)
}

func auvMinD(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func auvMaxD(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func auvClampD(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func auvCleanZero(x float64) float64 {
	if x == 0.0 {
		return 0.0
	}
	return x
}

func auvCfgValid(cfg AUV3DConfigGo) bool {
	if !auvFinite(cfg.MinDepthM) ||
		!auvFinite(cfg.MaxDepthM) ||
		!auvFinite(cfg.MinSeabedClearanceM) ||
		!auvFinite(cfg.MaxTetherRadiusM) ||
		!auvFinite(cfg.MaxVelMS) ||
		!auvFinite(cfg.MaxAccelMS2) ||
		!auvFinite(cfg.MaxAccelDeltaMS2) ||
		!auvFinite(cfg.SafeAscentAccelMS2) ||
		!auvFinite(cfg.CurrentDragGain) ||
		!auvFinite(cfg.CbfGamma) ||
		!auvFinite(cfg.DtS) ||
		!auvFinite(cfg.FreshnessLimitMs) {
		return false
	}
	if cfg.MinDepthM < 0.0 ||
		cfg.MaxDepthM <= cfg.MinDepthM ||
		cfg.MinSeabedClearanceM < 0.0 ||
		cfg.MaxTetherRadiusM <= 0.0 ||
		cfg.MaxVelMS <= 0.0 ||
		cfg.MaxAccelMS2 <= 0.0 ||
		cfg.MaxAccelDeltaMS2 <= 0.0 ||
		cfg.SafeAscentAccelMS2 < 0.0 ||
		cfg.CurrentDragGain < 0.0 ||
		cfg.CurrentDragGain > 2.0 ||
		cfg.CbfGamma <= 0.0 ||
		cfg.CbfGamma > 1.0 ||
		cfg.DtS <= 0.0 ||
		cfg.FreshnessLimitMs < 0.0 {
		return false
	}
	return true
}

func auvInValid(in AUV3DInputGo) bool {
	return auvFinite(in.X) &&
		auvFinite(in.Y) &&
		auvFinite(in.DepthZ) &&
		auvFinite(in.Vx) &&
		auvFinite(in.Vy) &&
		auvFinite(in.Vz) &&
		auvFinite(in.CurX) &&
		auvFinite(in.CurY) &&
		auvFinite(in.CurZ) &&
		auvFinite(in.SeabedZM) &&
		auvFinite(in.Ax) &&
		auvFinite(in.Ay) &&
		auvFinite(in.Az) &&
		auvFinite(in.PrevAx) &&
		auvFinite(in.PrevAy) &&
		auvFinite(in.PrevAz) &&
		auvFinite(in.ObsTimeMs) &&
		auvFinite(in.NowMs)
}

func auvComputeStateMargins(
	cfg AUV3DConfigGo,
	x, y, depthZ, vx, vy, vz, seabedZM, aBrake float64,
) (mSurf, mPress, mSeabed, mTether, r, urx, ury, vRad float64) {
	twoA := 2.0 * aBrake
	vBrakeUp := 0.0
	if vz < 0.0 {
		vBrakeUp = (vz * vz) / twoA
	}
	vBrakeDn := 0.0
	if vz > 0.0 {
		vBrakeDn = (vz * vz) / twoA
	}
	mSurf = (depthZ - cfg.MinDepthM) - vBrakeUp
	mPress = (cfg.MaxDepthM - depthZ) - vBrakeDn
	mSeabed = ((seabedZM - depthZ) - cfg.MinSeabedClearanceM) - vBrakeDn

	r = math.Sqrt((x * x) + (y * y))
	urx = 1.0
	ury = 0.0
	vRad = 0.0
	if r > 1.0e-9 {
		urx = x / r
		ury = y / r
		vRad = (vx * urx) + (vy * ury)
	}
	hBrake := 0.0
	if vRad > 0.0 {
		hBrake = (vRad * vRad) / twoA
	}
	mTether = (cfg.MaxTetherRadiusM - r) - hBrake
	return mSurf, mPress, mSeabed, mTether, r, urx, ury, vRad
}

func auvPredictNext(
	cfg AUV3DConfigGo,
	in AUV3DInputGo,
	sax, say, saz float64,
) (nx, ny, nz, nvx, nvy, nvz float64) {
	dt := cfg.DtS
	dcx := cfg.CurrentDragGain * in.CurX
	dcy := cfg.CurrentDragGain * in.CurY
	dcz := cfg.CurrentDragGain * in.CurZ
	effAx := sax + dcx
	effAy := say + dcy
	effAz := saz + dcz

	nvx = in.Vx + (effAx * dt)
	nvy = in.Vy + (effAy * dt)
	nvz = in.Vz + (effAz * dt)
	nx = (in.X + (in.Vx * dt)) + (((0.5 * effAx) * dt) * dt)
	ny = (in.Y + (in.Vy * dt)) + (((0.5 * effAy) * dt) * dt)
	nz = (in.DepthZ + (in.Vz * dt)) + (((0.5 * effAz) * dt) * dt)
	return nx, ny, nz, nvx, nvy, nvz
}

func auvFillOutput(
	cfg AUV3DConfigGo,
	in AUV3DInputGo,
	saxIn, sayIn, sazIn, compNorm float64,
	statusCode int,
	intervened bool,
) AUV3DOutputGo {
	aBrake := 0.95 * cfg.MaxAccelMS2
	sax := auvCleanZero(saxIn)
	say := auvCleanZero(sayIn)
	saz := auvCleanZero(sazIn)
	nx, ny, nz, nvx, nvy, nvz := auvPredictNext(cfg, in, sax, say, saz)
	mSurf, mPress, mSeabed, mTether, _, _, _, _ := auvComputeStateMargins(
		cfg, nx, ny, nz, nvx, nvy, nvz, in.SeabedZM, aBrake,
	)
	return AUV3DOutputGo{
		SafeAx:              sax,
		SafeAy:              say,
		SafeAz:              saz,
		PredictedNextX:      nx,
		PredictedNextY:      ny,
		PredictedNextDepthZ: nz,
		PredictedNextVx:     nvx,
		PredictedNextVy:     nvy,
		PredictedNextVz:     nvz,
		DepthMarginM:        auvMinD(mSurf, mPress),
		SeabedMarginM:       mSeabed,
		TetherMarginM:       mTether,
		CurrentCompNormMS2:  auvCleanZero(compNorm),
		StatusCode:          statusCode,
		Intervened:          intervened,
	}
}

func evalAUV3DShield(cfg AUV3DConfigGo, in AUV3DInputGo) AUV3DOutputGo {
	if !auvCfgValid(cfg) {
		return AUV3DOutputGo{
			StatusCode: rtFallbackNonFinite,
			Intervened: true,
		}
	}

	fbAz := auvCleanZero(-auvMinD(cfg.SafeAscentAccelMS2, cfg.MaxAccelMS2))

	if !auvInValid(in) {
		return AUV3DOutputGo{
			SafeAz:     fbAz,
			StatusCode: rtFallbackNonFinite,
			Intervened: true,
		}
	}

	if in.EstopTripped {
		return auvFillOutput(cfg, in, 0.0, 0.0, fbAz, 0.0, rtFallbackEstop, true)
	}

	ageMs := in.NowMs - in.ObsTimeMs
	if ageMs < 0.0 || ageMs > cfg.FreshnessLimitMs {
		return auvFillOutput(cfg, in, 0.0, 0.0, fbAz, 0.0, rtFallbackStale, true)
	}

	if math.Abs(in.Ax) > cfg.MaxAccelMS2 ||
		math.Abs(in.Ay) > cfg.MaxAccelMS2 ||
		math.Abs(in.Az) > cfg.MaxAccelMS2 {
		return auvFillOutput(cfg, in, 0.0, 0.0, fbAz, 0.0, rtFallbackBounds, true)
	}

	if math.Abs(in.Ax-in.PrevAx) > cfg.MaxAccelDeltaMS2 ||
		math.Abs(in.Ay-in.PrevAy) > cfg.MaxAccelDeltaMS2 ||
		math.Abs(in.Az-in.PrevAz) > cfg.MaxAccelDeltaMS2 {
		return auvFillOutput(cfg, in, 0.0, 0.0, fbAz, 0.0, rtFallbackRate, true)
	}

	aBrake := 0.95 * cfg.MaxAccelMS2
	curMSurf, curMPress, curMSeabed, curMTether, curR, curUrx, curUry, _ := auvComputeStateMargins(
		cfg, in.X, in.Y, in.DepthZ, in.Vx, in.Vy, in.Vz, in.SeabedZM, aBrake,
	)

	if curMSurf < 0.0 || curMPress < 0.0 || curMSeabed < 0.0 || curMTether < 0.0 {
		recAx := 0.0
		recAy := 0.0
		recAz := fbAz
		if curMTether < 0.0 && curR > 1.0e-9 {
			recAx = -(cfg.MaxAccelMS2 * curUrx)
			recAy = -(cfg.MaxAccelMS2 * curUry)
		}
		if curMPress < 0.0 || curMSeabed < 0.0 {
			recAz = -cfg.MaxAccelMS2
		} else if curMSurf < 0.0 {
			recAz = cfg.MaxAccelMS2
		}
		recAx = auvClampD(recAx, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		recAy = auvClampD(recAy, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		recAz = auvClampD(recAz, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		return auvFillOutput(cfg, in, recAx, recAy, recAz, 0.0, rtRecoveryUnachievable, true)
	}

	sax := in.Ax
	say := in.Ay
	saz := in.Az
	compNorm := 0.0
	filtered := false
	dt := cfg.DtS
	dcx := cfg.CurrentDragGain * in.CurX
	dcy := cfg.CurrentDragGain * in.CurY
	dcz := cfg.CurrentDragGain * in.CurZ
	cbfDecay := 1.0 - cfg.CbfGamma

	// 1. Horizontal current-disturbance feedforward near tether perimeter
	curRad := (dcx * curUrx) + (dcy * curUry)
	if curR > (0.7*cfg.MaxTetherRadiusM) && curRad > 1.0e-6 {
		ffRad := auvMinD(curRad, cfg.MaxAccelMS2)
		sax = auvClampD(sax-(ffRad*curUrx), -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		say = auvClampD(say-(ffRad*curUry), -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		compNorm = ffRad
		filtered = true
	}

	// 2. Horizontal tether-radius geofence CBF
	nx, ny, nz, nvx, nvy, nvz := auvPredictNext(cfg, in, sax, say, saz)
	_, _, _, nextMTether, _, nurx, nury, _ := auvComputeStateMargins(
		cfg, nx, ny, nz, nvx, nvy, nvz, in.SeabedZM, aBrake,
	)
	if nextMTether < (cbfDecay*curMTether) || nextMTether < 0.0 {
		ux := nurx
		uy := nury
		if curR > 1.0e-9 {
			ux = curUrx
			uy = curUry
		}
		aRad := (sax * ux) + (say * uy)
		curRadU := (dcx * ux) + (dcy * uy)
		vRadPos := auvMaxD(0.0, (in.Vx*ux)+(in.Vy*uy))
		aRadMax := ((-curRadU) - (vRadPos / dt)) - (0.5 * cfg.MaxAccelMS2)
		if curRadU > 1.0e-6 && compNorm == 0.0 {
			compNorm = auvMinD(curRadU, cfg.MaxAccelMS2)
		}
		if aRad > aRadMax {
			diffRad := aRad - aRadMax
			sax = auvClampD(sax-(diffRad*ux), -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
			say = auvClampD(say-(diffRad*uy), -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		}
		nx2, ny2, nz2, nvx2, nvy2, nvz2 := auvPredictNext(cfg, in, sax, say, saz)
		_, _, _, nextMTether2, _, _, _, _ := auvComputeStateMargins(
			cfg, nx2, ny2, nz2, nvx2, nvy2, nvz2, in.SeabedZM, aBrake,
		)
		if nextMTether2 < (cbfDecay*curMTether) || nextMTether2 < 0.0 {
			sax = auvClampD(-(cfg.MaxAccelMS2 * ux), -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
			say = auvClampD(-(cfg.MaxAccelMS2 * uy), -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		}
		filtered = true
	}

	// 3. Depth pressure ceiling & seabed terrain-clearance CBF (downward guard)
	nx3, ny3, nz3, nvx3, nvy3, nvz3 := auvPredictNext(cfg, in, sax, say, saz)
	_, nextMPress, nextMSeabed, _, _, _, _, _ := auvComputeStateMargins(
		cfg, nx3, ny3, nz3, nvx3, nvy3, nvz3, in.SeabedZM, aBrake,
	)
	curMDown := auvMinD(curMPress, curMSeabed)
	nextMDown := auvMinD(nextMPress, nextMSeabed)
	if nextMDown < (cbfDecay*curMDown) || nextMDown < 0.0 {
		vzPos := auvMaxD(0.0, in.Vz)
		sazReq := ((-dcz) - (vzPos / dt)) - (0.5 * cfg.MaxAccelMS2)
		saz = auvClampD(auvMinD(saz, sazReq), -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		filtered = true
	}

	// 4. Surface exclusion ceiling CBF (upward guard)
	nx4, ny4, nz4, nvx4, nvy4, nvz4 := auvPredictNext(cfg, in, sax, say, saz)
	nextMSurf, _, _, _, _, _, _, _ := auvComputeStateMargins(
		cfg, nx4, ny4, nz4, nvx4, nvy4, nvz4, in.SeabedZM, aBrake,
	)
	if nextMSurf < (cbfDecay*curMSurf) || nextMSurf < 0.0 {
		vzNeg := auvMaxD(0.0, -in.Vz)
		sazReq := ((-dcz) + (vzNeg / dt)) + (0.5 * cfg.MaxAccelMS2)
		saz = auvClampD(auvMaxD(saz, sazReq), -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		filtered = true
	}

	// 5. 3D velocity magnitude cap guard
	_, _, _, nvx5, nvy5, nvz5 := auvPredictNext(cfg, in, sax, say, saz)
	nspeed := math.Sqrt(((nvx5 * nvx5) + (nvy5 * nvy5)) + (nvz5 * nvz5))
	if nspeed > cfg.MaxVelMS {
		scale := cfg.MaxVelMS / nspeed
		tvx := nvx5 * scale
		tvy := nvy5 * scale
		tvz := nvz5 * scale
		sax = auvClampD(((tvx-in.Vx)/dt)-dcx, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		say = auvClampD(((tvy-in.Vy)/dt)-dcy, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		saz = auvClampD(((tvz-in.Vz)/dt)-dcz, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		filtered = true
	}

	status := rtAccepted
	if filtered {
		status = rtFiltered
	}
	return auvFillOutput(cfg, in, sax, say, saz, compNorm, status, filtered)
}
