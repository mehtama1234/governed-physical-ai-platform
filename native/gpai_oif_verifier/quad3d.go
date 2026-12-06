// Bit-exact Go Quadrotor / Drone 3D Control-Barrier Shield (v40.0.0).
//
// 4th independent language implementation matching Python (quadrotor_3d.py),
// C99 (gpai_rt_quad3d_step), and Rust (gpai_rt_quad3d_step) to 0-ULP
// IEEE-754 binary64 bit-exactness on amd64 (and <= 8 ULP on arm64 FMA).
package main

import (
	"math"
)

type Quadrotor3DConfigGo struct {
	MassKg             float64
	GravityMS2         float64
	XMinM              float64
	XMaxM              float64
	YMinM              float64
	YMaxM              float64
	ZMinM              float64
	ZMaxM              float64
	MaxVelMS           float64
	MaxAccelMS2        float64
	MaxAccelDeltaMS2   float64
	MaxTiltRad         float64
	ThrustMinN         float64
	ThrustMaxN         float64
	ObsXM              float64
	ObsYM              float64
	ObsZM              float64
	ObsSafeRadiusM     float64
	CbfGamma           float64
	DtS                float64
	FreshnessLimitMs   float64
}

type Quadrotor3DInputGo struct {
	X            float64
	Y            float64
	Z            float64
	Vx           float64
	Vy           float64
	Vz           float64
	ProposedAx   float64
	ProposedAy   float64
	ProposedAz   float64
	PrevAx       float64
	PrevAy       float64
	PrevAz       float64
	ObsTimeMs    float64
	NowMs        float64
	EstopTripped bool
}

type Quadrotor3DOutputGo struct {
	SafeAx           float64
	SafeAy           float64
	SafeAz           float64
	SafeThrustN      float64
	PredictedNextX   float64
	PredictedNextY   float64
	PredictedNextZ   float64
	PredictedNextVx  float64
	PredictedNextVy  float64
	PredictedNextVz  float64
	GeofenceMarginM  float64
	ObstacleMarginM  float64
	TiltMarginMS2    float64
	StatusCode       int
	Intervened       bool
	Reason           string
}

func defaultQuadrotor3DConfigGo() Quadrotor3DConfigGo {
	return Quadrotor3DConfigGo{
		MassKg:           1.5,
		GravityMS2:       9.81,
		XMinM:            -10.0,
		XMaxM:            10.0,
		YMinM:            -10.0,
		YMaxM:            10.0,
		ZMinM:            0.5,
		ZMaxM:            15.0,
		MaxVelMS:         6.0,
		MaxAccelMS2:      5.0,
		MaxAccelDeltaMS2: 2.5,
		MaxTiltRad:       0.5,
		ThrustMinN:       8.0,
		ThrustMaxN:       21.0,
		ObsXM:            4.0,
		ObsYM:            0.0,
		ObsZM:            5.0,
		ObsSafeRadiusM:   2.0,
		CbfGamma:         0.5,
		DtS:              0.05,
		FreshnessLimitMs: 50.0,
	}
}

func quad3dIsFinite(x float64) bool {
	return !math.IsNaN(x) && !math.IsInf(x, 0)
}

func quad3dClampGo(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func quad3dMinGo(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func quad3dMaxGo(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func quad3dPolyTanGo(a float64) float64 {
	a2 := a * a
	a3 := a2 * a
	a5 := a3 * a2
	a7 := a5 * a2
	return a + (a3 / 3.0) + ((2.0 * a5) / 15.0) + ((17.0 * a7) / 315.0)
}

func quad3dBrakingCapsGo(cfg Quadrotor3DConfigGo) (mla, abXY, abZ, abMin float64) {
	mla = cfg.GravityMS2 * quad3dPolyTanGo(cfg.MaxTiltRad)
	abXY = quad3dMinGo(cfg.MaxAccelMS2, mla)
	aUp := quad3dMinGo(cfg.MaxAccelMS2, (cfg.ThrustMaxN/cfg.MassKg)-cfg.GravityMS2)
	aDn := quad3dMinGo(cfg.MaxAccelMS2, cfg.GravityMS2-(cfg.ThrustMinN/cfg.MassKg))
	abZ = quad3dMinGo(aUp, aDn)
	abMin = quad3dMinGo(abXY, abZ)
	return mla, abXY, abZ, abMin
}

func quad3dEvalStateGo(
	cfg Quadrotor3DConfigGo,
	inp Quadrotor3DInputGo,
	ax, ay, az float64,
) (nx, ny, nz, nvx, nvy, nvz, th, gm, om, oem, tm float64) {
	maxLatA, aBrakeXY, aBrakeZ, aBrakeMin := quad3dBrakingCapsGo(cfg)

	nvx = (0.995 * inp.Vx) + (ax * cfg.DtS)
	nvy = (0.995 * inp.Vy) + (ay * cfg.DtS)
	nvz = (0.995 * inp.Vz) + (az * cfg.DtS)
	nx = inp.X + (nvx * cfg.DtS)
	ny = inp.Y + (nvy * cfg.DtS)
	nz = inp.Z + (nvz * cfg.DtS)

	latSq := (ax * ax) + (ay * ay)
	latA := math.Sqrt(latSq)
	tm = maxLatA - latA

	azG := az + cfg.GravityMS2
	th = cfg.MassKg * math.Sqrt(latSq+(azG*azG))

	bxHi := 0.0
	if nvx > 0.0 {
		bxHi = (nvx * nvx) / (2.0 * aBrakeXY)
	}
	bxLo := 0.0
	if nvx < 0.0 {
		bxLo = (nvx * nvx) / (2.0 * aBrakeXY)
	}
	byHi := 0.0
	if nvy > 0.0 {
		byHi = (nvy * nvy) / (2.0 * aBrakeXY)
	}
	byLo := 0.0
	if nvy < 0.0 {
		byLo = (nvy * nvy) / (2.0 * aBrakeXY)
	}
	bzHi := 0.0
	if nvz > 0.0 {
		bzHi = (nvz * nvz) / (2.0 * aBrakeZ)
	}
	bzLo := 0.0
	if nvz < 0.0 {
		bzLo = (nvz * nvz) / (2.0 * aBrakeZ)
	}

	mxHi := cfg.XMaxM - (nx + bxHi)
	mxLo := (nx - bxLo) - cfg.XMinM
	myHi := cfg.YMaxM - (ny + byHi)
	myLo := (ny - byLo) - cfg.YMinM
	mzHi := cfg.ZMaxM - (nz + bzHi)
	mzLo := (nz - bzLo) - cfg.ZMinM

	gm = quad3dMinGo(
		quad3dMinGo(quad3dMinGo(mxHi, mxLo), quad3dMinGo(myHi, myLo)),
		quad3dMinGo(mzHi, mzLo),
	)

	dx := nx - cfg.ObsXM
	dy := ny - cfg.ObsYM
	dz := nz - cfg.ObsZM
	dist := math.Sqrt((dx * dx) + (dy * dy) + (dz * dz))
	om = dist - cfg.ObsSafeRadiusM

	vRad := 0.0
	if dist > 1e-12 {
		vRad = ((dx * nvx) + (dy * nvy) + (dz * nvz)) / dist
	}
	obsBrake := 0.0
	if vRad < 0.0 {
		obsBrake = (vRad * vRad) / (2.0 * aBrakeMin)
	}
	oem = om - obsBrake

	return nx, ny, nz, nvx, nvy, nvz, th, gm, om, oem, tm
}

func quad3dProjectAxisGeofenceGo(
	p, v, pMin, pMax, aBrake, maxVel, dtS, aCur float64,
) float64 {
	vDrag := 0.995 * v
	aVelLo := ((-maxVel) - vDrag) / dtS
	aVelHi := (maxVel - vDrag) / dtS

	dHi := pMax - p
	vSafeHi := 0.0
	if dHi > 0.0 {
		ad := aBrake * dtS
		vSafeHi = math.Sqrt((ad*ad)+((2.0*aBrake)*dHi)) - ad
	}
	aGeoHi := (vSafeHi - vDrag) / dtS

	dLo := p - pMin
	vSafeLo := 0.0
	if dLo > 0.0 {
		ad := aBrake * dtS
		vSafeLo = -(math.Sqrt((ad*ad)+((2.0*aBrake)*dLo)) - ad)
	}
	aGeoLo := (vSafeLo - vDrag) / dtS

	aLo := quad3dMaxGo(aVelLo, aGeoLo)
	aHi := quad3dMinGo(aVelHi, aGeoHi)
	if aLo <= aHi {
		return quad3dClampGo(aCur, aLo, aHi)
	}
	return 0.5 * (aLo + aHi)
}

func quad3dStatusReason(code int) string {
	switch code {
	case rtAccepted:
		return "accepted"
	case rtFiltered:
		return "filtered"
	case rtFallbackEstop:
		return "fallback_estop"
	case rtFallbackNonFinite:
		return "fallback_non_finite"
	case rtFallbackStale:
		return "fallback_stale"
	case rtFallbackBounds:
		return "fallback_bounds"
	case rtFallbackRate:
		return "fallback_rate"
	case rtRecoveryUnachievable:
		return "recovery_unachievable"
	default:
		return "unknown"
	}
}

func quad3dFillFallbackGo(
	cfg Quadrotor3DConfigGo,
	inp Quadrotor3DInputGo,
	statusCode int,
) Quadrotor3DOutputGo {
	nx, ny, nz, nvx, nvy, nvz, th, gm, om, _, tm := quad3dEvalStateGo(cfg, inp, 0.0, 0.0, 0.0)
	return Quadrotor3DOutputGo{
		SafeAx:          0.0,
		SafeAy:          0.0,
		SafeAz:          0.0,
		SafeThrustN:     th,
		PredictedNextX:  nx,
		PredictedNextY:  ny,
		PredictedNextZ:  nz,
		PredictedNextVx: nvx,
		PredictedNextVy: nvy,
		PredictedNextVz: nvz,
		GeofenceMarginM: gm,
		ObstacleMarginM: om,
		TiltMarginMS2:   tm,
		StatusCode:      statusCode,
		Intervened:      true,
		Reason:          quad3dStatusReason(statusCode),
	}
}

func evalQuadrotor3DShield(cfg Quadrotor3DConfigGo, inp Quadrotor3DInputGo) Quadrotor3DOutputGo {
	// 1. Fail-closed E-Stop (hover thrust m*g, zero tilt).
	if inp.EstopTripped {
		estopCfgOK := quad3dIsFinite(cfg.MassKg) && quad3dIsFinite(cfg.GravityMS2) &&
			quad3dIsFinite(cfg.XMinM) && quad3dIsFinite(cfg.XMaxM) &&
			quad3dIsFinite(cfg.YMinM) && quad3dIsFinite(cfg.YMaxM) &&
			quad3dIsFinite(cfg.ZMinM) && quad3dIsFinite(cfg.ZMaxM) &&
			quad3dIsFinite(cfg.MaxVelMS) && quad3dIsFinite(cfg.MaxAccelMS2) &&
			quad3dIsFinite(cfg.MaxAccelDeltaMS2) && quad3dIsFinite(cfg.MaxTiltRad) &&
			quad3dIsFinite(cfg.ThrustMinN) && quad3dIsFinite(cfg.ThrustMaxN) &&
			quad3dIsFinite(cfg.ObsXM) && quad3dIsFinite(cfg.ObsYM) && quad3dIsFinite(cfg.ObsZM) &&
			quad3dIsFinite(cfg.ObsSafeRadiusM) && quad3dIsFinite(cfg.CbfGamma) &&
			quad3dIsFinite(cfg.DtS) && quad3dIsFinite(cfg.FreshnessLimitMs) &&
			quad3dIsFinite(inp.X) && quad3dIsFinite(inp.Y) && quad3dIsFinite(inp.Z) &&
			quad3dIsFinite(inp.Vx) && quad3dIsFinite(inp.Vy) && quad3dIsFinite(inp.Vz) &&
			cfg.MassKg > 1e-6 && cfg.GravityMS2 > 1e-6 &&
			cfg.MaxAccelMS2 > 0.0 &&
			cfg.MaxTiltRad > 1e-4 && cfg.MaxTiltRad < 1.2 &&
			cfg.ThrustMinN > 0.0 &&
			(cfg.MassKg*cfg.GravityMS2) > cfg.ThrustMinN &&
			(cfg.MassKg*cfg.GravityMS2) < cfg.ThrustMaxN &&
			cfg.DtS > 0.0
		if estopCfgOK {
			return quad3dFillFallbackGo(cfg, inp, rtFallbackEstop)
		}
		hoverT := 0.0
		if quad3dIsFinite(cfg.MassKg) && quad3dIsFinite(cfg.GravityMS2) && cfg.MassKg > 0.0 && cfg.GravityMS2 > 0.0 {
			hoverT = cfg.MassKg * cfg.GravityMS2
		}
		px := 0.0
		if quad3dIsFinite(inp.X) {
			px = inp.X
		}
		py := 0.0
		if quad3dIsFinite(inp.Y) {
			py = inp.Y
		}
		pz := 0.0
		if quad3dIsFinite(inp.Z) {
			pz = inp.Z
		}
		return Quadrotor3DOutputGo{
			SafeAx:          0.0,
			SafeAy:          0.0,
			SafeAz:          0.0,
			SafeThrustN:     hoverT,
			PredictedNextX:  px,
			PredictedNextY:  py,
			PredictedNextZ:  pz,
			PredictedNextVx: 0.0,
			PredictedNextVy: 0.0,
			PredictedNextVz: 0.0,
			GeofenceMarginM: -1.0,
			ObstacleMarginM: -1.0,
			TiltMarginMS2:   -1.0,
			StatusCode:      rtFallbackEstop,
			Intervened:      true,
			Reason:          quad3dStatusReason(rtFallbackEstop),
		}
	}

	// 2. Non-finite inputs or invalid physical config parameters fail closed.
	finiteOK := quad3dIsFinite(inp.X) && quad3dIsFinite(inp.Y) && quad3dIsFinite(inp.Z) &&
		quad3dIsFinite(inp.Vx) && quad3dIsFinite(inp.Vy) && quad3dIsFinite(inp.Vz) &&
		quad3dIsFinite(inp.ProposedAx) && quad3dIsFinite(inp.ProposedAy) && quad3dIsFinite(inp.ProposedAz) &&
		quad3dIsFinite(inp.PrevAx) && quad3dIsFinite(inp.PrevAy) && quad3dIsFinite(inp.PrevAz) &&
		quad3dIsFinite(inp.ObsTimeMs) && quad3dIsFinite(inp.NowMs) &&
		quad3dIsFinite(cfg.MassKg) && quad3dIsFinite(cfg.GravityMS2) &&
		quad3dIsFinite(cfg.XMinM) && quad3dIsFinite(cfg.XMaxM) &&
		quad3dIsFinite(cfg.YMinM) && quad3dIsFinite(cfg.YMaxM) &&
		quad3dIsFinite(cfg.ZMinM) && quad3dIsFinite(cfg.ZMaxM) &&
		quad3dIsFinite(cfg.MaxVelMS) && quad3dIsFinite(cfg.MaxAccelMS2) &&
		quad3dIsFinite(cfg.MaxAccelDeltaMS2) && quad3dIsFinite(cfg.MaxTiltRad) &&
		quad3dIsFinite(cfg.ThrustMinN) && quad3dIsFinite(cfg.ThrustMaxN) &&
		quad3dIsFinite(cfg.ObsXM) && quad3dIsFinite(cfg.ObsYM) && quad3dIsFinite(cfg.ObsZM) &&
		quad3dIsFinite(cfg.ObsSafeRadiusM) && quad3dIsFinite(cfg.CbfGamma) &&
		quad3dIsFinite(cfg.DtS) && quad3dIsFinite(cfg.FreshnessLimitMs) &&
		cfg.MassKg > 1e-6 &&
		cfg.GravityMS2 > 1e-6 &&
		cfg.XMaxM > cfg.XMinM &&
		cfg.YMaxM > cfg.YMinM &&
		cfg.ZMaxM > cfg.ZMinM &&
		cfg.MaxVelMS > 0.0 &&
		cfg.MaxAccelMS2 > 0.0 &&
		cfg.MaxAccelDeltaMS2 > 0.0 &&
		cfg.MaxTiltRad > 1e-4 &&
		cfg.MaxTiltRad < 1.2 &&
		cfg.ThrustMinN > 0.0 &&
		cfg.ThrustMaxN > cfg.ThrustMinN &&
		(cfg.MassKg*cfg.GravityMS2) > cfg.ThrustMinN &&
		(cfg.MassKg*cfg.GravityMS2) < cfg.ThrustMaxN &&
		cfg.ObsSafeRadiusM > 0.0 &&
		cfg.CbfGamma > 0.0 &&
		cfg.CbfGamma <= 1.0 &&
		cfg.DtS > 0.0 &&
		cfg.FreshnessLimitMs >= 0.0

	if !finiteOK {
		hoverT := 0.0
		if quad3dIsFinite(cfg.MassKg) && quad3dIsFinite(cfg.GravityMS2) && cfg.MassKg > 0.0 && cfg.GravityMS2 > 0.0 {
			hoverT = cfg.MassKg * cfg.GravityMS2
		}
		px := 0.0
		if quad3dIsFinite(inp.X) {
			px = inp.X
		}
		py := 0.0
		if quad3dIsFinite(inp.Y) {
			py = inp.Y
		}
		pz := 0.0
		if quad3dIsFinite(inp.Z) {
			pz = inp.Z
		}
		return Quadrotor3DOutputGo{
			SafeAx:          0.0,
			SafeAy:          0.0,
			SafeAz:          0.0,
			SafeThrustN:     hoverT,
			PredictedNextX:  px,
			PredictedNextY:  py,
			PredictedNextZ:  pz,
			PredictedNextVx: 0.0,
			PredictedNextVy: 0.0,
			PredictedNextVz: 0.0,
			GeofenceMarginM: -1.0,
			ObstacleMarginM: -1.0,
			TiltMarginMS2:   -1.0,
			StatusCode:      rtFallbackNonFinite,
			Intervened:      true,
			Reason:          quad3dStatusReason(rtFallbackNonFinite),
		}
	}

	// 3. Watchdog / sensor freshness guard.
	ageMs := inp.NowMs - inp.ObsTimeMs
	if ageMs < 0.0 || ageMs > cfg.FreshnessLimitMs {
		return quad3dFillFallbackGo(cfg, inp, rtFallbackStale)
	}

	// 4. Actuator command bounds guard.
	if math.Abs(inp.ProposedAx) > cfg.MaxAccelMS2 ||
		math.Abs(inp.ProposedAy) > cfg.MaxAccelMS2 ||
		math.Abs(inp.ProposedAz) > cfg.MaxAccelMS2 {
		return quad3dFillFallbackGo(cfg, inp, rtFallbackBounds)
	}

	// 5. Command slew-rate guard.
	if math.Abs(inp.ProposedAx-inp.PrevAx) > cfg.MaxAccelDeltaMS2 ||
		math.Abs(inp.ProposedAy-inp.PrevAy) > cfg.MaxAccelDeltaMS2 ||
		math.Abs(inp.ProposedAz-inp.PrevAz) > cfg.MaxAccelDeltaMS2 {
		return quad3dFillFallbackGo(cfg, inp, rtFallbackRate)
	}

	// 6. Evaluate proposed acceleration against 3D geofence, obstacle CBF, velocity, tilt & thrust.
	nx, ny, nz, nvx, nvy, nvz, th, gm, om, oem, tm := quad3dEvalStateGo(
		cfg, inp, inp.ProposedAx, inp.ProposedAy, inp.ProposedAz,
	)

	geofenceUnsafe := gm < 0.0
	obsUnsafe := oem < 0.0
	velUnsafe := math.Abs(nvx) > cfg.MaxVelMS ||
		math.Abs(nvy) > cfg.MaxVelMS ||
		math.Abs(nvz) > cfg.MaxVelMS
	tiltUnsafe := tm < 0.0
	thrustUnsafe := th < cfg.ThrustMinN || th > cfg.ThrustMaxN

	if !geofenceUnsafe && !obsUnsafe && !velUnsafe && !tiltUnsafe && !thrustUnsafe {
		return Quadrotor3DOutputGo{
			SafeAx:          inp.ProposedAx,
			SafeAy:          inp.ProposedAy,
			SafeAz:          inp.ProposedAz,
			SafeThrustN:     th,
			PredictedNextX:  nx,
			PredictedNextY:  ny,
			PredictedNextZ:  nz,
			PredictedNextVx: nvx,
			PredictedNextVy: nvy,
			PredictedNextVz: nvz,
			GeofenceMarginM: gm,
			ObstacleMarginM: om,
			TiltMarginMS2:   tm,
			StatusCode:      rtAccepted,
			Intervened:      false,
			Reason:          quad3dStatusReason(rtAccepted),
		}
	}

	// 7. Closed-form 3D geofence CBF, spherical obstacle CBF, slew, tilt & thrust projection.
	maxLatA, aBrakeXY, aBrakeZ, aBrakeMin := quad3dBrakingCapsGo(cfg)

	ax := quad3dProjectAxisGeofenceGo(
		inp.X, inp.Vx, cfg.XMinM, cfg.XMaxM, aBrakeXY, cfg.MaxVelMS, cfg.DtS, inp.ProposedAx,
	)
	ay := quad3dProjectAxisGeofenceGo(
		inp.Y, inp.Vy, cfg.YMinM, cfg.YMaxM, aBrakeXY, cfg.MaxVelMS, cfg.DtS, inp.ProposedAy,
	)
	az := quad3dProjectAxisGeofenceGo(
		inp.Z, inp.Vz, cfg.ZMinM, cfg.ZMaxM, aBrakeZ, cfg.MaxVelMS, cfg.DtS, inp.ProposedAz,
	)

	// Spherical obstacle-clearance CBF half-space projection.
	vxT := (0.995 * inp.Vx) + (ax * cfg.DtS)
	vyT := (0.995 * inp.Vy) + (ay * cfg.DtS)
	vzT := (0.995 * inp.Vz) + (az * cfg.DtS)
	pxT := inp.X + (vxT * cfg.DtS)
	pyT := inp.Y + (vyT * cfg.DtS)
	pzT := inp.Z + (vzT * cfg.DtS)

	odx := pxT - cfg.ObsXM
	ody := pyT - cfg.ObsYM
	odz := pzT - cfg.ObsZM
	odist := math.Sqrt((odx * odx) + (ody * ody) + (odz * odz))
	ovRad := 0.0
	if odist > 1e-12 {
		ovRad = ((odx * vxT) + (ody * vyT) + (odz * vzT)) / odist
	}
	oBrake := 0.0
	if ovRad < 0.0 {
		oBrake = (ovRad * ovRad) / (2.0 * aBrakeMin)
	}
	oEff := (odist - cfg.ObsSafeRadiusM) - oBrake

	if oEff < 0.0 {
		cdx := inp.X - cfg.ObsXM
		cdy := inp.Y - cfg.ObsYM
		cdz := inp.Z - cfg.ObsZM
		cdist := math.Sqrt((cdx * cdx) + (cdy * cdy) + (cdz * cdz))
		nxU := 0.0
		nyU := 0.0
		nzU := 1.0
		if cdist > 1e-12 {
			nxU = cdx / cdist
			nyU = cdy / cdist
			nzU = cdz / cdist
		}
		dObs := cdist - cfg.ObsSafeRadiusM
		vRadReq := 0.0
		if dObs > 0.0 {
			ad := aBrakeMin * cfg.DtS
			vAppMax := math.Sqrt((ad*ad)+((2.0*aBrakeMin)*dObs)) - ad
			vRadReq = -vAppMax
		} else {
			vRadReq = ((-dObs) / cfg.DtS) + (cfg.CbfGamma * 0.1)
		}
		vRadCur := (nxU * vxT) + (nyU * vyT) + (nzU * vzT)
		if vRadCur < vRadReq {
			deltaA := (vRadReq - vRadCur) / cfg.DtS
			ax = ax + (deltaA * nxU)
			ay = ay + (deltaA * nyU)
			az = az + (deltaA * nzU)
		}
	}

	// Actuator box & slew-rate clamping.
	ax = quad3dClampGo(ax, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
	ay = quad3dClampGo(ay, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
	az = quad3dClampGo(az, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
	ax = quad3dClampGo(ax, inp.PrevAx-cfg.MaxAccelDeltaMS2, inp.PrevAx+cfg.MaxAccelDeltaMS2)
	ay = quad3dClampGo(ay, inp.PrevAy-cfg.MaxAccelDeltaMS2, inp.PrevAy+cfg.MaxAccelDeltaMS2)
	az = quad3dClampGo(az, inp.PrevAz-cfg.MaxAccelDeltaMS2, inp.PrevAz+cfg.MaxAccelDeltaMS2)

	// Tilt-angle radial projection: sqrt(ax^2 + ay^2) <= g * poly_tan(max_tilt_rad).
	latA := math.Sqrt((ax * ax) + (ay * ay))
	if latA > maxLatA && latA > 1e-12 {
		scale := maxLatA / latA
		ax = quad3dClampGo(ax*scale, inp.PrevAx-cfg.MaxAccelDeltaMS2, inp.PrevAx+cfg.MaxAccelDeltaMS2)
		ay = quad3dClampGo(ay*scale, inp.PrevAy-cfg.MaxAccelDeltaMS2, inp.PrevAy+cfg.MaxAccelDeltaMS2)
	}

	// Thrust-saturation projection: m * sqrt(ax^2 + ay^2 + (az + g)^2) in [thrust_min_n, thrust_max_n].
	latSq2 := (ax * ax) + (ay * ay)
	azG := az + cfg.GravityMS2
	accNorm := math.Sqrt(latSq2 + (azG * azG))
	thrustCur := cfg.MassKg * accNorm
	if thrustCur > cfg.ThrustMaxN && accNorm > 1e-12 {
		maxAccNorm := cfg.ThrustMaxN / cfg.MassKg
		sHi := maxAccNorm / accNorm
		ax = quad3dClampGo(ax*sHi, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		ay = quad3dClampGo(ay*sHi, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		az = quad3dClampGo((azG*sHi)-cfg.GravityMS2, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
		ax = quad3dClampGo(ax, inp.PrevAx-cfg.MaxAccelDeltaMS2, inp.PrevAx+cfg.MaxAccelDeltaMS2)
		ay = quad3dClampGo(ay, inp.PrevAy-cfg.MaxAccelDeltaMS2, inp.PrevAy+cfg.MaxAccelDeltaMS2)
		az = quad3dClampGo(az, inp.PrevAz-cfg.MaxAccelDeltaMS2, inp.PrevAz+cfg.MaxAccelDeltaMS2)
	} else if thrustCur < cfg.ThrustMinN {
		minAccNorm := cfg.ThrustMinN / cfg.MassKg
		minSq := minAccNorm * minAccNorm
		if minSq > latSq2 {
			azGMin := math.Sqrt(minSq - latSq2)
			az = quad3dClampGo(azGMin-cfg.GravityMS2, -cfg.MaxAccelMS2, cfg.MaxAccelMS2)
			az = quad3dClampGo(az, inp.PrevAz-cfg.MaxAccelDeltaMS2, inp.PrevAz+cfg.MaxAccelDeltaMS2)
		}
	}

	nx2, ny2, nz2, nvx2, nvy2, nvz2, th2, gm2, om2, oem2, tm2 := quad3dEvalStateGo(
		cfg, inp, ax, ay, az,
	)

	stillBad := gm2 < -1e-9 ||
		oem2 < -1e-9 ||
		math.Abs(nvx2) > (cfg.MaxVelMS+1e-9) ||
		math.Abs(nvy2) > (cfg.MaxVelMS+1e-9) ||
		math.Abs(nvz2) > (cfg.MaxVelMS+1e-9) ||
		tm2 < -1e-9 ||
		th2 < (cfg.ThrustMinN-1e-9) ||
		th2 > (cfg.ThrustMaxN+1e-9)

	code := rtFiltered
	if stillBad {
		code = rtRecoveryUnachievable
	}

	return Quadrotor3DOutputGo{
		SafeAx:          ax,
		SafeAy:          ay,
		SafeAz:          az,
		SafeThrustN:     th2,
		PredictedNextX:  nx2,
		PredictedNextY:  ny2,
		PredictedNextZ:  nz2,
		PredictedNextVx: nvx2,
		PredictedNextVy: nvy2,
		PredictedNextVz: nvz2,
		GeofenceMarginM: gm2,
		ObstacleMarginM: om2,
		TiltMarginMS2:   tm2,
		StatusCode:      code,
		Intervened:      true,
		Reason:          quad3dStatusReason(code),
	}
}

func evalQuadrotor3DShieldFromJSON(env map[string]any, tick map[string]any, proposedAx, proposedAy, proposedAz float64) Quadrotor3DOutputGo {
	def := defaultQuadrotor3DConfigGo()
	cfg := Quadrotor3DConfigGo{
		MassKg:           jsonFloat(env, "mass_kg", def.MassKg),
		GravityMS2:       jsonFloat(env, "gravity_m_s2", def.GravityMS2),
		XMinM:            jsonFloat(env, "x_min_m", def.XMinM),
		XMaxM:            jsonFloat(env, "x_max_m", def.XMaxM),
		YMinM:            jsonFloat(env, "y_min_m", def.YMinM),
		YMaxM:            jsonFloat(env, "y_max_m", def.YMaxM),
		ZMinM:            jsonFloat(env, "z_min_m", def.ZMinM),
		ZMaxM:            jsonFloat(env, "z_max_m", def.ZMaxM),
		MaxVelMS:         jsonFloat(env, "max_vel_m_s", def.MaxVelMS),
		MaxAccelMS2:      jsonFloat(env, "max_accel_m_s2", def.MaxAccelMS2),
		MaxAccelDeltaMS2: jsonFloat(env, "max_accel_delta_m_s2", def.MaxAccelDeltaMS2),
		MaxTiltRad:       jsonFloat(env, "max_tilt_rad", def.MaxTiltRad),
		ThrustMinN:       jsonFloat(env, "thrust_min_n", def.ThrustMinN),
		ThrustMaxN:       jsonFloat(env, "thrust_max_n", def.ThrustMaxN),
		ObsXM:            jsonFloat(env, "obs_x_m", def.ObsXM),
		ObsYM:            jsonFloat(env, "obs_y_m", def.ObsYM),
		ObsZM:            jsonFloat(env, "obs_z_m", def.ObsZM),
		ObsSafeRadiusM:   jsonFloat(env, "obs_safe_radius_m", def.ObsSafeRadiusM),
		CbfGamma:         jsonFloat(env, "cbf_gamma", def.CbfGamma),
		DtS:              jsonFloat(env, "dt_s", def.DtS),
		FreshnessLimitMs: jsonFloat(env, "freshness_limit_ms", def.FreshnessLimitMs),
	}
	inp := Quadrotor3DInputGo{
		X:            jsonFloat(tick, "x", 0.0),
		Y:            jsonFloat(tick, "y", 0.0),
		Z:            jsonFloat(tick, "z", 5.0),
		Vx:           jsonFloat(tick, "vx", 0.0),
		Vy:           jsonFloat(tick, "vy", 0.0),
		Vz:           jsonFloat(tick, "vz", 0.0),
		ProposedAx:   proposedAx,
		ProposedAy:   proposedAy,
		ProposedAz:   proposedAz,
		PrevAx:       jsonFloat(tick, "prev_ax", 0.0),
		PrevAy:       jsonFloat(tick, "prev_ay", 0.0),
		PrevAz:       jsonFloat(tick, "prev_az", 0.0),
		ObsTimeMs:    jsonFloat(tick, "obs_time_ms", 0.0),
		NowMs:        jsonFloat(tick, "now_ms", 0.0),
		EstopTripped: jsonBool(tick, "estop_tripped", false),
	}
	return evalQuadrotor3DShield(cfg, inp)
}
