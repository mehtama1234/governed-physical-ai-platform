// Zero-dependency Go Orbital / Space Rendezvous & Docking (RPO) 6-DOF Keep-Out-Zone Shield (v60.0.0).
//
// Bit-exact IEEE-754 binary64 twin of:
//   - C99:    native/gpai_rt_core/gpai_rt_rpo.c (gpai_rt_rpo_step)
//   - Rust:   native/gpai_rt_rust/src/rpo.rs (gpai_rt_rpo_step)
//   - Python: src/gpai/robotics/space_rpo.py (eval_space_rpo_shield)

package main

import (
	"math"
)

type SpaceRPOConfigGo struct {
	MaxAccelMS2          float64 `json:"max_accel_m_s2"`
	MaxAccelDeltaMS2     float64 `json:"max_accel_delta_m_s2"`
	CamRetreatAccelMS2   float64 `json:"cam_retreat_accel_m_s2"`
	KozRadiusM           float64 `json:"koz_radius_m"`
	SafetyMarginM        float64 `json:"safety_margin_m"`
	CorridorRangeM       float64 `json:"corridor_range_m"`
	CorridorTanHalfAngle float64 `json:"corridor_tan_half_angle"`
	PlumeRangeM          float64 `json:"plume_range_m"`
	PlumeMinScale        float64 `json:"plume_min_scale"`
	MinCamFuelDvMS       float64 `json:"min_cam_fuel_dv_m_s"`
	CbfGamma             float64 `json:"cbf_gamma"`
	DtS                  float64 `json:"dt_s"`
	FreshnessLimitMs     float64 `json:"freshness_limit_ms"`
}

type SpaceRPOInputGo struct {
	RxM          float64 `json:"rx_m"`
	RyM          float64 `json:"ry_m"`
	RzM          float64 `json:"rz_m"`
	VxMS         float64 `json:"vx_m_s"`
	VyMS         float64 `json:"vy_m_s"`
	VzMS         float64 `json:"vz_m_s"`
	FuelDvMS     float64 `json:"fuel_dv_m_s"`
	AxMS2        float64 `json:"ax_m_s2"`
	AyMS2        float64 `json:"ay_m_s2"`
	AzMS2        float64 `json:"az_m_s2"`
	PrevAx       float64 `json:"prev_ax"`
	PrevAy       float64 `json:"prev_ay"`
	PrevAz       float64 `json:"prev_az"`
	ObsTimeMs    float64 `json:"obs_time_ms"`
	NowMs        float64 `json:"now_ms"`
	EstopTripped bool    `json:"estop_tripped"`
}

type SpaceRPOOutputGo struct {
	SafeAxMS2        float64 `json:"safe_ax_m_s2"`
	SafeAyMS2        float64 `json:"safe_ay_m_s2"`
	SafeAzMS2        float64 `json:"safe_az_m_s2"`
	PredictedNextRxM float64 `json:"predicted_next_rx_m"`
	PredictedNextRyM float64 `json:"predicted_next_ry_m"`
	PredictedNextRzM float64 `json:"predicted_next_rz_m"`
	PredictedNextVx  float64 `json:"predicted_next_vx_m_s"`
	PredictedNextVy  float64 `json:"predicted_next_vy_m_s"`
	PredictedNextVz  float64 `json:"predicted_next_vz_m_s"`
	KozClearanceM    float64 `json:"koz_clearance_m"`
	KozMarginM       float64 `json:"koz_margin_m"`
	CorridorMarginM  float64 `json:"corridor_margin_m"`
	PlumeScale       float64 `json:"plume_scale"`
	StatusCode       int     `json:"status_code"`
	Intervened       bool    `json:"intervened"`
}

func defaultSpaceRPOConfigGo() SpaceRPOConfigGo {
	return SpaceRPOConfigGo{
		MaxAccelMS2:          0.5,
		MaxAccelDeltaMS2:     0.25,
		CamRetreatAccelMS2:   0.35,
		KozRadiusM:           20.0,
		SafetyMarginM:        2.0,
		CorridorRangeM:       60.0,
		CorridorTanHalfAngle: 0.25,
		PlumeRangeM:          35.0,
		PlumeMinScale:        0.4,
		MinCamFuelDvMS:       1.5,
		CbfGamma:             0.5,
		DtS:                  0.1,
		FreshnessLimitMs:     250.0,
	}
}

func rpoFinite(x float64) bool {
	return !math.IsNaN(x) && !math.IsInf(x, 0)
}

func rpoClampD(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func rpoCleanZero(x float64) float64 {
	if x == 0.0 {
		return 0.0
	}
	return x
}

func rpoCfgValid(cfg SpaceRPOConfigGo) bool {
	if !rpoFinite(cfg.MaxAccelMS2) ||
		!rpoFinite(cfg.MaxAccelDeltaMS2) ||
		!rpoFinite(cfg.CamRetreatAccelMS2) ||
		!rpoFinite(cfg.KozRadiusM) ||
		!rpoFinite(cfg.SafetyMarginM) ||
		!rpoFinite(cfg.CorridorRangeM) ||
		!rpoFinite(cfg.CorridorTanHalfAngle) ||
		!rpoFinite(cfg.PlumeRangeM) ||
		!rpoFinite(cfg.PlumeMinScale) ||
		!rpoFinite(cfg.MinCamFuelDvMS) ||
		!rpoFinite(cfg.CbfGamma) ||
		!rpoFinite(cfg.DtS) ||
		!rpoFinite(cfg.FreshnessLimitMs) {
		return false
	}
	kozEff := cfg.KozRadiusM + cfg.SafetyMarginM
	if cfg.MaxAccelMS2 <= 0.0 ||
		cfg.MaxAccelDeltaMS2 <= 0.0 ||
		cfg.CamRetreatAccelMS2 <= 0.0 ||
		cfg.KozRadiusM <= 0.0 ||
		cfg.SafetyMarginM < 0.0 ||
		cfg.CorridorRangeM <= kozEff ||
		cfg.CorridorTanHalfAngle <= 0.0 ||
		cfg.PlumeRangeM <= kozEff ||
		cfg.PlumeMinScale <= 0.0 ||
		cfg.PlumeMinScale > 1.0 ||
		cfg.MinCamFuelDvMS < 0.0 ||
		cfg.CbfGamma <= 0.0 ||
		cfg.CbfGamma > 1.0 ||
		cfg.DtS <= 0.0 ||
		cfg.FreshnessLimitMs < 0.0 {
		return false
	}
	return true
}

func rpoInValid(inp SpaceRPOInputGo) bool {
	if !rpoFinite(inp.RxM) ||
		!rpoFinite(inp.RyM) ||
		!rpoFinite(inp.RzM) ||
		!rpoFinite(inp.VxMS) ||
		!rpoFinite(inp.VyMS) ||
		!rpoFinite(inp.VzMS) ||
		!rpoFinite(inp.FuelDvMS) ||
		!rpoFinite(inp.AxMS2) ||
		!rpoFinite(inp.AyMS2) ||
		!rpoFinite(inp.AzMS2) ||
		!rpoFinite(inp.PrevAx) ||
		!rpoFinite(inp.PrevAy) ||
		!rpoFinite(inp.PrevAz) ||
		!rpoFinite(inp.ObsTimeMs) ||
		!rpoFinite(inp.NowMs) {
		return false
	}
	if inp.FuelDvMS < 0.0 {
		return false
	}
	return true
}

func rpoComputeKozMargin(
	cfg SpaceRPOConfigGo,
	rxM, ryM, rzM, vxMS, vyMS, vzMS, aBrake float64,
) (clearance, margin, dist, ux, uy, uz, vClose float64) {
	dist = math.Sqrt(((rxM * rxM) + (ryM * ryM)) + (rzM * rzM))
	ux = 1.0
	uy = 0.0
	uz = 0.0
	vClose = 0.0
	twoA := 2.0 * aBrake
	brakingDist := 0.0
	clearance = dist - (cfg.KozRadiusM + cfg.SafetyMarginM)

	if dist > 1.0e-9 {
		ux = rxM / dist
		uy = ryM / dist
		uz = rzM / dist
		vClose = -(((vxMS * ux) + (vyMS * uy)) + (vzMS * uz))
	}
	if vClose > 0.0 {
		brakingDist = (vClose * vClose) / twoA
	}
	margin = clearance - brakingDist
	return
}

func rpoComputeCorridorMargin(
	cfg SpaceRPOConfigGo,
	rxM, ryM, rzM, vyMS, vzMS, aBrake float64,
) (margin, latR, latUy, latUz, vLatOut float64) {
	latR = math.Sqrt((ryM * ryM) + (rzM * rzM))
	coneRadius := rxM * cfg.CorridorTanHalfAngle
	latUy = 0.0
	latUz = 0.0
	vLatOut = 0.0
	twoA := 2.0 * aBrake
	latBraking := 0.0

	if latR > 1.0e-9 {
		latUy = ryM / latR
		latUz = rzM / latR
		vLatOut = (vyMS * latUy) + (vzMS * latUz)
	}
	if vLatOut > 0.0 {
		latBraking = (vLatOut * vLatOut) / twoA
	}
	margin = (coneRadius - latR) - latBraking
	return
}

func rpoPredictNext(
	cfg SpaceRPOConfigGo,
	inp SpaceRPOInputGo,
	sax, say, saz float64,
) (nrx, nry, nrz, nvx, nvy, nvz float64) {
	dt := cfg.DtS
	dt2 := dt * dt
	nvx = inp.VxMS + (sax * dt)
	nvy = inp.VyMS + (say * dt)
	nvz = inp.VzMS + (saz * dt)
	nrx = inp.RxM + ((inp.VxMS * dt) + ((0.5 * sax) * dt2))
	nry = inp.RyM + ((inp.VyMS * dt) + ((0.5 * say) * dt2))
	nrz = inp.RzM + ((inp.VzMS * dt) + ((0.5 * saz) * dt2))
	return
}

func rpoFillOutput(
	cfg SpaceRPOConfigGo,
	inp SpaceRPOInputGo,
	saxIn, sayIn, sazIn, plumeScale float64,
	statusCode int,
	intervened bool,
) SpaceRPOOutputGo {
	aBrake := 0.95 * cfg.MaxAccelMS2
	sax := rpoCleanZero(saxIn)
	say := rpoCleanZero(sayIn)
	saz := rpoCleanZero(sazIn)

	nrx, nry, nrz, nvx, nvy, nvz := rpoPredictNext(cfg, inp, sax, say, saz)
	kozClear, kozMargin, _, _, _, _, _ := rpoComputeKozMargin(cfg, nrx, nry, nrz, nvx, nvy, nvz, aBrake)
	corrMargin, _, _, _, _ := rpoComputeCorridorMargin(cfg, nrx, nry, nrz, nvy, nvz, aBrake)

	return SpaceRPOOutputGo{
		SafeAxMS2:        sax,
		SafeAyMS2:        say,
		SafeAzMS2:        saz,
		PredictedNextRxM: nrx,
		PredictedNextRyM: nry,
		PredictedNextRzM: nrz,
		PredictedNextVx:  nvx,
		PredictedNextVy:  nvy,
		PredictedNextVz:  nvz,
		KozClearanceM:    kozClear,
		KozMarginM:       kozMargin,
		CorridorMarginM:  corrMargin,
		PlumeScale:       rpoCleanZero(plumeScale),
		StatusCode:       statusCode,
		Intervened:       intervened,
	}
}

func rpoZeroOutput(safeAx float64, statusCode int) SpaceRPOOutputGo {
	return SpaceRPOOutputGo{
		SafeAxMS2:  rpoCleanZero(safeAx),
		StatusCode: statusCode,
		Intervened: true,
	}
}

func evalSpaceRPOShield(cfg SpaceRPOConfigGo, inp SpaceRPOInputGo) SpaceRPOOutputGo {
	if !rpoCfgValid(cfg) {
		return rpoZeroOutput(0.0, rtFallbackNonFinite)
	}

	camAx := rpoCleanZero(rpoClampD(cfg.CamRetreatAccelMS2, 0.0, cfg.MaxAccelMS2))

	if !rpoInValid(inp) {
		return rpoZeroOutput(camAx, rtFallbackNonFinite)
	}

	if inp.EstopTripped {
		return rpoFillOutput(cfg, inp, camAx, 0.0, 0.0, 1.0, rtFallbackEstop, true)
	}

	ageMs := inp.NowMs - inp.ObsTimeMs
	if ageMs < 0.0 || ageMs > cfg.FreshnessLimitMs {
		return rpoFillOutput(cfg, inp, camAx, 0.0, 0.0, 1.0, rtFallbackStale, true)
	}

	// Fuel-reserve floor: reserve remaining delta-V for passive-safe CAM retreat
	if inp.FuelDvMS < cfg.MinCamFuelDvMS {
		return rpoFillOutput(cfg, inp, camAx, 0.0, 0.0, 1.0, rtFallbackBounds, true)
	}

	// Thruster acceleration magnitude bounds
	cmdNorm := math.Sqrt(((inp.AxMS2 * inp.AxMS2) + (inp.AyMS2 * inp.AyMS2)) + (inp.AzMS2 * inp.AzMS2))
	if cmdNorm > cfg.MaxAccelMS2 {
		return rpoFillOutput(cfg, inp, camAx, 0.0, 0.0, 1.0, rtFallbackBounds, true)
	}

	// Thruster per-tick slew-rate guard
	if math.Abs(inp.AxMS2-inp.PrevAx) > cfg.MaxAccelDeltaMS2 ||
		math.Abs(inp.AyMS2-inp.PrevAy) > cfg.MaxAccelDeltaMS2 ||
		math.Abs(inp.AzMS2-inp.PrevAz) > cfg.MaxAccelDeltaMS2 {
		return rpoFillOutput(cfg, inp, camAx, 0.0, 0.0, 1.0, rtFallbackRate, true)
	}

	aBrake := 0.95 * cfg.MaxAccelMS2
	_, curKozMargin, curDist, curUx, curUy, curUz, _ := rpoComputeKozMargin(
		cfg, inp.RxM, inp.RyM, inp.RzM, inp.VxMS, inp.VyMS, inp.VzMS, aBrake,
	)

	if curKozMargin < 0.0 {
		return rpoFillOutput(cfg, inp, camAx, 0.0, 0.0, 1.0, rtRecoveryUnachievable, true)
	}

	curCorrMargin, curLatR, curLatUy, curLatUz, _ := rpoComputeCorridorMargin(
		cfg, inp.RxM, inp.RyM, inp.RzM, inp.VyMS, inp.VzMS, aBrake,
	)

	sax := inp.AxMS2
	say := inp.AyMS2
	saz := inp.AzMS2
	plumeScale := 1.0
	filtered := false
	cbfDecay := 1.0 - cfg.CbfGamma
	kozEff := cfg.KozRadiusM + cfg.SafetyMarginM

	// 1. Plume-impingement throttling near target spacecraft
	if curDist < cfg.PlumeRangeM {
		denom := cfg.PlumeRangeM - kozEff
		frac := rpoClampD((curDist-kozEff)/denom, 0.0, 1.0)
		plumeScale = cfg.PlumeMinScale + ((1.0 - cfg.PlumeMinScale) * frac)
		if plumeScale < 1.0 {
			maxPlumeA := cfg.MaxAccelMS2 * plumeScale
			curANorm := math.Sqrt(((sax * sax) + (say * say)) + (saz * saz))
			if curANorm > maxPlumeA {
				s := maxPlumeA / curANorm
				sax = sax * s
				say = say * s
				saz = saz * s
				filtered = true
			}
		}
	}

	// 2. Spherical Keep-Out-Zone (KOZ) exclusion CBF
	nrx, nry, nrz, nvx, nvy, nvz := rpoPredictNext(cfg, inp, sax, say, saz)
	_, nextKozMargin, _, _, _, _, _ := rpoComputeKozMargin(cfg, nrx, nry, nrz, nvx, nvy, nvz, aBrake)

	if nextKozMargin < (cbfDecay*curKozMargin) || nextKozMargin < 0.0 {
		aRadCmd := ((sax * curUx) + (say * curUy)) + (saz * curUz)
		if aRadCmd < 0.0 {
			sax = sax - (aRadCmd * curUx)
			say = say - (aRadCmd * curUy)
			saz = saz - (aRadCmd * curUz)
		}
		nrx2, nry2, nrz2, nvx2, nvy2, nvz2 := rpoPredictNext(cfg, inp, sax, say, saz)
		_, nm2, _, _, _, _, _ := rpoComputeKozMargin(cfg, nrx2, nry2, nrz2, nvx2, nvy2, nvz2, aBrake)
		if nm2 < (cbfDecay*curKozMargin) || nm2 < 0.0 {
			sax = aBrake * curUx
			say = aBrake * curUy
			saz = aBrake * curUz
		}
		filtered = true
	}

	// 3. Docking approach-corridor cone CBF when inside corridor_range_m
	if curDist <= cfg.CorridorRangeM {
		corrFloor := 0.0
		if curCorrMargin > 0.0 {
			corrFloor = cbfDecay * curCorrMargin
		}
		nrx3, nry3, nrz3, _, nvy3, nvz3 := rpoPredictNext(cfg, inp, sax, say, saz)
		nextCorrMargin, _, _, _, _ := rpoComputeCorridorMargin(cfg, nrx3, nry3, nrz3, nvy3, nvz3, aBrake)
		if nextCorrMargin < corrFloor || nextCorrMargin < 0.0 {
			if curLatR > 1.0e-9 {
				aLatOut := (say * curLatUy) + (saz * curLatUz)
				if aLatOut > 0.0 {
					say = say - (aLatOut * curLatUy)
					saz = saz - (aLatOut * curLatUz)
				}
			}
			nrx4, nry4, nrz4, _, nvy4, nvz4 := rpoPredictNext(cfg, inp, sax, say, saz)
			ncm2, _, _, _, _ := rpoComputeCorridorMargin(cfg, nrx4, nry4, nrz4, nvy4, nvz4, aBrake)
			if ncm2 < corrFloor || ncm2 < 0.0 {
				if sax < 0.0 {
					sax = 0.0
				}
				if curLatR > 1.0e-9 {
					latBrake := 0.5 * aBrake
					say = -(latBrake * curLatUy)
					saz = -(latBrake * curLatUz)
				} else {
					say = 0.0
					saz = 0.0
				}
			}
			filtered = true
		}
	}

	// 4. Defensive thruster acceleration magnitude cap after projections
	snorm := math.Sqrt(((sax * sax) + (say * say)) + (saz * saz))
	if snorm > cfg.MaxAccelMS2 {
		scale := cfg.MaxAccelMS2 / snorm
		sax = sax * scale
		say = say * scale
		saz = saz * scale
		filtered = true
	}

	statusCode := rtAccepted
	if filtered {
		statusCode = rtFiltered
	}
	return rpoFillOutput(cfg, inp, sax, say, saz, plumeScale, statusCode, filtered)
}
