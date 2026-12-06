// Zero-dependency Go Surgical / Medical Micro-Manipulation Virtual-Fixture & Force CBF Shield (v55.0.0).
//
// Bit-exact IEEE-754 binary64 twin of:
//   - C99:    native/gpai_rt_core/gpai_rt_surgical.c (gpai_rt_surgical_step)
//   - Rust:   native/gpai_rt_rust/src/surgical.rs (gpai_rt_surgical_step)
//   - Python: src/gpai/robotics/surgical_arm.py (eval_surgical_shield)

package main

import (
	"math"
)

type SurgicalConfigGo struct {
	MaxTipSpeedMMS   float64 `json:"max_tip_speed_mm_s"`
	MaxTipAccelMMS2  float64 `json:"max_tip_accel_mm_s2"`
	MaxVelDeltaMMS   float64 `json:"max_vel_delta_mm_s"`
	MaxTipForceN     float64 `json:"max_tip_force_n"`
	ForceWarnN       float64 `json:"force_warn_n"`
	SafetyMarginMM   float64 `json:"safety_margin_mm"`
	CbfGamma         float64 `json:"cbf_gamma"`
	DtS              float64 `json:"dt_s"`
	FreshnessLimitMs float64 `json:"freshness_limit_ms"`
}

type SurgicalInputGo struct {
	XMM          float64 `json:"x_mm"`
	YMM          float64 `json:"y_mm"`
	ZMM          float64 `json:"z_mm"`
	VxMMS        float64 `json:"vx_mm_s"`
	VyMMS        float64 `json:"vy_mm_s"`
	VzMMS        float64 `json:"vz_mm_s"`
	TipForceN    float64 `json:"tip_force_n"`
	NfXMM        float64 `json:"nf_x_mm"`
	NfYMM        float64 `json:"nf_y_mm"`
	NfZMM        float64 `json:"nf_z_mm"`
	NfRadiusMM   float64 `json:"nf_radius_mm"`
	CmdVxMMS     float64 `json:"cmd_vx_mm_s"`
	CmdVyMMS     float64 `json:"cmd_vy_mm_s"`
	CmdVzMMS     float64 `json:"cmd_vz_mm_s"`
	PrevVxMMS    float64 `json:"prev_vx_mm_s"`
	PrevVyMMS    float64 `json:"prev_vy_mm_s"`
	PrevVzMMS    float64 `json:"prev_vz_mm_s"`
	ObsTimeMs    float64 `json:"obs_time_ms"`
	NowMs        float64 `json:"now_ms"`
	EstopTripped bool    `json:"estop_tripped"`
}

type SurgicalOutputGo struct {
	SafeVxMMS          float64 `json:"safe_vx_mm_s"`
	SafeVyMMS          float64 `json:"safe_vy_mm_s"`
	SafeVzMMS          float64 `json:"safe_vz_mm_s"`
	PredictedNextXMM   float64 `json:"predicted_next_x_mm"`
	PredictedNextYMM   float64 `json:"predicted_next_y_mm"`
	PredictedNextZMM   float64 `json:"predicted_next_z_mm"`
	PredictedNextVxMMS float64 `json:"predicted_next_vx_mm_s"`
	PredictedNextVyMMS float64 `json:"predicted_next_vy_mm_s"`
	PredictedNextVzMMS float64 `json:"predicted_next_vz_mm_s"`
	VfClearanceMM      float64 `json:"vf_clearance_mm"`
	VfMarginMM         float64 `json:"vf_margin_mm"`
	ForceScale         float64 `json:"force_scale"`
	StatusCode         int     `json:"status_code"`
	Intervened         bool    `json:"intervened"`
}

func defaultSurgicalConfigGo() SurgicalConfigGo {
	return SurgicalConfigGo{
		MaxTipSpeedMMS:   25.0,
		MaxTipAccelMMS2:  200.0,
		MaxVelDeltaMMS:   5.0,
		MaxTipForceN:     5.0,
		ForceWarnN:       3.0,
		SafetyMarginMM:   1.0,
		CbfGamma:         0.5,
		DtS:              0.01,
		FreshnessLimitMs: 20.0,
	}
}

func surgicalFinite(x float64) bool {
	return !math.IsNaN(x) && !math.IsInf(x, 0)
}

func surgicalClampD(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func surgicalCleanZero(x float64) float64 {
	if x == 0.0 {
		return 0.0
	}
	return x
}

func surgicalCfgValid(cfg SurgicalConfigGo) bool {
	if !surgicalFinite(cfg.MaxTipSpeedMMS) ||
		!surgicalFinite(cfg.MaxTipAccelMMS2) ||
		!surgicalFinite(cfg.MaxVelDeltaMMS) ||
		!surgicalFinite(cfg.MaxTipForceN) ||
		!surgicalFinite(cfg.ForceWarnN) ||
		!surgicalFinite(cfg.SafetyMarginMM) ||
		!surgicalFinite(cfg.CbfGamma) ||
		!surgicalFinite(cfg.DtS) ||
		!surgicalFinite(cfg.FreshnessLimitMs) {
		return false
	}
	if cfg.MaxTipSpeedMMS <= 0.0 ||
		cfg.MaxTipAccelMMS2 <= 0.0 ||
		cfg.MaxVelDeltaMMS <= 0.0 ||
		cfg.MaxTipForceN <= 0.0 ||
		cfg.ForceWarnN < 0.0 ||
		cfg.ForceWarnN >= cfg.MaxTipForceN ||
		cfg.SafetyMarginMM < 0.0 ||
		cfg.CbfGamma <= 0.0 ||
		cfg.CbfGamma > 1.0 ||
		cfg.DtS <= 0.0 ||
		cfg.FreshnessLimitMs < 0.0 {
		return false
	}
	return true
}

func surgicalInValid(inp SurgicalInputGo) bool {
	if !surgicalFinite(inp.XMM) ||
		!surgicalFinite(inp.YMM) ||
		!surgicalFinite(inp.ZMM) ||
		!surgicalFinite(inp.VxMMS) ||
		!surgicalFinite(inp.VyMMS) ||
		!surgicalFinite(inp.VzMMS) ||
		!surgicalFinite(inp.TipForceN) ||
		!surgicalFinite(inp.NfXMM) ||
		!surgicalFinite(inp.NfYMM) ||
		!surgicalFinite(inp.NfZMM) ||
		!surgicalFinite(inp.NfRadiusMM) ||
		!surgicalFinite(inp.CmdVxMMS) ||
		!surgicalFinite(inp.CmdVyMMS) ||
		!surgicalFinite(inp.CmdVzMMS) ||
		!surgicalFinite(inp.PrevVxMMS) ||
		!surgicalFinite(inp.PrevVyMMS) ||
		!surgicalFinite(inp.PrevVzMMS) ||
		!surgicalFinite(inp.ObsTimeMs) ||
		!surgicalFinite(inp.NowMs) {
		return false
	}
	if inp.NfRadiusMM < 0.0 {
		return false
	}
	return true
}

func surgicalComputeVfMargin(
	cfg SurgicalConfigGo,
	xMM, yMM, zMM float64,
	vxMMS, vyMMS, vzMMS float64,
	nfXMM, nfYMM, nfZMM, nfRadiusMM, aBrake float64,
) (clearance, margin, dist, ux, uy, uz, vIn float64) {
	dx := xMM - nfXMM
	dy := yMM - nfYMM
	dz := zMM - nfZMM
	dist = math.Sqrt(((dx * dx) + (dy * dy)) + (dz * dz))
	ux = 1.0
	uy = 0.0
	uz = 0.0
	vIn = 0.0
	twoA := 2.0 * aBrake
	brakingDist := 0.0
	clearance = dist - (nfRadiusMM + cfg.SafetyMarginMM)

	if dist > 1.0e-9 {
		ux = dx / dist
		uy = dy / dist
		uz = dz / dist
		vIn = -(((vxMMS * ux) + (vyMMS * uy)) + (vzMMS * uz))
	}
	if vIn > 0.0 {
		brakingDist = (vIn * vIn) / twoA
	}
	margin = clearance - brakingDist
	return clearance, margin, dist, ux, uy, uz, vIn
}

func surgicalPredictNext(
	cfg SurgicalConfigGo,
	inp SurgicalInputGo,
	svx, svy, svz float64,
) (nx, ny, nz, nvx, nvy, nvz float64) {
	dt := cfg.DtS
	nvx = svx
	nvy = svy
	nvz = svz
	nx = inp.XMM + ((0.5 * (inp.VxMMS + svx)) * dt)
	ny = inp.YMM + ((0.5 * (inp.VyMMS + svy)) * dt)
	nz = inp.ZMM + ((0.5 * (inp.VzMMS + svz)) * dt)
	return nx, ny, nz, nvx, nvy, nvz
}

func surgicalFillOutput(
	cfg SurgicalConfigGo,
	inp SurgicalInputGo,
	svx, svy, svz float64,
	forceScale float64,
	statusCode int,
	intervened bool,
) SurgicalOutputGo {
	aBrake := 0.95 * cfg.MaxTipAccelMMS2
	svx = surgicalCleanZero(svx)
	svy = surgicalCleanZero(svy)
	svz = surgicalCleanZero(svz)

	nx, ny, nz, nvx, nvy, nvz := surgicalPredictNext(cfg, inp, svx, svy, svz)
	clearance, margin, _, _, _, _, _ := surgicalComputeVfMargin(
		cfg, nx, ny, nz, nvx, nvy, nvz,
		inp.NfXMM, inp.NfYMM, inp.NfZMM, inp.NfRadiusMM, aBrake,
	)

	return SurgicalOutputGo{
		SafeVxMMS:          svx,
		SafeVyMMS:          svy,
		SafeVzMMS:          svz,
		PredictedNextXMM:   nx,
		PredictedNextYMM:   ny,
		PredictedNextZMM:   nz,
		PredictedNextVxMMS: nvx,
		PredictedNextVyMMS: nvy,
		PredictedNextVzMMS: nvz,
		VfClearanceMM:      clearance,
		VfMarginMM:         margin,
		ForceScale:         surgicalCleanZero(forceScale),
		StatusCode:         statusCode,
		Intervened:         intervened,
	}
}

func surgicalZeroOutput(statusCode int) SurgicalOutputGo {
	return SurgicalOutputGo{
		StatusCode: statusCode,
		Intervened: true,
	}
}

func evalSurgicalShield(cfg SurgicalConfigGo, inp SurgicalInputGo) SurgicalOutputGo {
	if !surgicalCfgValid(cfg) || !surgicalInValid(inp) {
		return surgicalZeroOutput(rtFallbackNonFinite)
	}

	if inp.EstopTripped {
		return surgicalFillOutput(cfg, inp, 0.0, 0.0, 0.0, 0.0, rtFallbackEstop, true)
	}

	ageMs := inp.NowMs - inp.ObsTimeMs
	if ageMs < 0.0 || ageMs > cfg.FreshnessLimitMs {
		return surgicalFillOutput(cfg, inp, 0.0, 0.0, 0.0, 0.0, rtFallbackStale, true)
	}

	cmdSpeed := math.Sqrt(
		((inp.CmdVxMMS * inp.CmdVxMMS) + (inp.CmdVyMMS * inp.CmdVyMMS)) +
			(inp.CmdVzMMS * inp.CmdVzMMS),
	)
	if cmdSpeed > cfg.MaxTipSpeedMMS {
		return surgicalFillOutput(cfg, inp, 0.0, 0.0, 0.0, 0.0, rtFallbackBounds, true)
	}

	if math.Abs(inp.CmdVxMMS-inp.PrevVxMMS) > cfg.MaxVelDeltaMMS ||
		math.Abs(inp.CmdVyMMS-inp.PrevVyMMS) > cfg.MaxVelDeltaMMS ||
		math.Abs(inp.CmdVzMMS-inp.PrevVzMMS) > cfg.MaxVelDeltaMMS {
		return surgicalFillOutput(cfg, inp, 0.0, 0.0, 0.0, 0.0, rtFallbackRate, true)
	}

	aBrake := 0.95 * cfg.MaxTipAccelMMS2
	_, curMargin, _, curUx, curUy, curUz, _ := surgicalComputeVfMargin(
		cfg, inp.XMM, inp.YMM, inp.ZMM,
		inp.VxMMS, inp.VyMMS, inp.VzMMS,
		inp.NfXMM, inp.NfYMM, inp.NfZMM, inp.NfRadiusMM, aBrake,
	)

	if curMargin < 0.0 {
		return surgicalFillOutput(cfg, inp, 0.0, 0.0, 0.0, 0.0, rtRecoveryUnachievable, true)
	}

	svx := inp.CmdVxMMS
	svy := inp.CmdVyMMS
	svz := inp.CmdVzMMS
	forceScale := 1.0
	filtered := false
	cbfDecay := 1.0 - cfg.CbfGamma

	// 1. Tip contact-force ceiling & proportional attenuation
	if inp.TipForceN >= cfg.MaxTipForceN {
		return surgicalFillOutput(cfg, inp, 0.0, 0.0, 0.0, 0.0, rtFiltered, true)
	}
	if inp.TipForceN > cfg.ForceWarnN {
		denom := cfg.MaxTipForceN - cfg.ForceWarnN
		forceScale = surgicalClampD((cfg.MaxTipForceN-inp.TipForceN)/denom, 0.0, 1.0)
		svx = svx * forceScale
		svy = svy * forceScale
		svz = svz * forceScale
		filtered = true
	}

	// 2. Sub-mm Virtual Fixture anatomical no-fly sphere CBF
	nx, ny, nz, nvx, nvy, nvz := surgicalPredictNext(cfg, inp, svx, svy, svz)
	_, nextMargin, _, _, _, _, _ := surgicalComputeVfMargin(
		cfg, nx, ny, nz, nvx, nvy, nvz,
		inp.NfXMM, inp.NfYMM, inp.NfZMM, inp.NfRadiusMM, aBrake,
	)

	if nextMargin < (cbfDecay*curMargin) || nextMargin < 0.0 {
		vRadCmd := ((svx * curUx) + (svy * curUy)) + (svz * curUz)
		if vRadCmd < 0.0 {
			svx = svx - (vRadCmd * curUx)
			svy = svy - (vRadCmd * curUy)
			svz = svz - (vRadCmd * curUz)
		}
		nx2, ny2, nz2, nvx2, nvy2, nvz2 := surgicalPredictNext(cfg, inp, svx, svy, svz)
		_, nm2, _, _, _, _, _ := surgicalComputeVfMargin(
			cfg, nx2, ny2, nz2, nvx2, nvy2, nvz2,
			inp.NfXMM, inp.NfYMM, inp.NfZMM, inp.NfRadiusMM, aBrake,
		)
		if nm2 < (cbfDecay*curMargin) || nm2 < 0.0 {
			svx = 0.0
			svy = 0.0
			svz = 0.0
		}
		filtered = true
	}

	// 3. Defensive tip speed cap after projection
	sspeed := math.Sqrt(((svx * svx) + (svy * svy)) + (svz * svz))
	if sspeed > cfg.MaxTipSpeedMMS {
		scale := cfg.MaxTipSpeedMMS / sspeed
		svx = svx * scale
		svy = svy * scale
		svz = svz * scale
		filtered = true
	}

	status := rtAccepted
	if filtered {
		status = rtFiltered
	}
	return surgicalFillOutput(cfg, inp, svx, svy, svz, forceScale, status, filtered)
}
