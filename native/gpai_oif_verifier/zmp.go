// Bit-exact Go Humanoid / Quadruped Whole-Body ZMP & Contact-Force Shield (v35.0.0).
//
// 4th independent language implementation matching Python (humanoid_zmp.py),
// C99 (gpai_rt_zmp_step), and Rust (gpai_rt_rust_zmp_step) to 0-ULP
// IEEE-754 binary64 bit-exactness on amd64 (and <= 8 ULP on arm64 FMA).
package main

import (
	"math"
)

type HumanoidZMPConfigGo struct {
	MassKg           float64
	ComHeightM       float64
	GravityMS2       float64
	FootHalfLenM     float64
	FootHalfWidM     float64
	MuFriction       float64
	FzMinN           float64
	FzMaxN           float64
	FxMaxN           float64
	FyMaxN           float64
	MaxForceDeltaN   float64
	MaxComVelMS      float64
	DtS              float64
	FreshnessLimitMs float64
	FallbackFxN      float64
	FallbackFyN      float64
	FallbackFzN      float64
}

type HumanoidZMPInputGo struct {
	ComX         float64
	ComY         float64
	ComVx        float64
	ComVy        float64
	ProposedFx   float64
	ProposedFy   float64
	ProposedFz   float64
	PrevFx       float64
	PrevFy       float64
	PrevFz       float64
	ObsTimeMs    float64
	NowMs        float64
	EstopTripped bool
}

type HumanoidZMPOutputGo struct {
	SafeFx          float64
	SafeFy          float64
	SafeFz          float64
	PredictedNextX  float64
	PredictedNextY  float64
	PredictedNextVx float64
	PredictedNextVy float64
	ZmpX            float64
	ZmpY            float64
	FrictionMarginN float64
	ZmpMarginM      float64
	StatusCode      int
	Intervened      bool
	Reason          string
}

func defaultHumanoidZMPConfigGo() HumanoidZMPConfigGo {
	return HumanoidZMPConfigGo{
		MassKg:           65.0,
		ComHeightM:       0.85,
		GravityMS2:       9.81,
		FootHalfLenM:     0.12,
		FootHalfWidM:     0.08,
		MuFriction:       0.6,
		FzMinN:           150.0,
		FzMaxN:           1500.0,
		FxMaxN:           500.0,
		FyMaxN:           500.0,
		MaxForceDeltaN:   120.0,
		MaxComVelMS:      1.5,
		DtS:              0.02,
		FreshnessLimitMs: 50.0,
		FallbackFxN:      0.0,
		FallbackFyN:      0.0,
		FallbackFzN:      637.65,
	}
}

func zmpIsFinite(x float64) bool {
	return !math.IsNaN(x) && !math.IsInf(x, 0)
}

func zmpClampGo(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func zmpEvalStateGo(
	cfg HumanoidZMPConfigGo,
	inp HumanoidZMPInputGo,
	fx, fy, fz float64,
) (nx, ny, nvx, nvy, zx, zy, tf, fm, zm float64) {
	ax := fx / cfg.MassKg
	ay := fy / cfg.MassKg
	nvx = (0.995 * inp.ComVx) + (ax * cfg.DtS)
	nvy = (0.995 * inp.ComVy) + (ay * cfg.DtS)
	nx = inp.ComX + (nvx * cfg.DtS)
	ny = inp.ComY + (nvy * cfg.DtS)
	zmpScale := cfg.ComHeightM / cfg.GravityMS2
	zx = nx - (zmpScale * ax)
	zy = ny - (zmpScale * ay)
	tf = math.Sqrt((fx * fx) + (fy * fy))
	fm = (cfg.MuFriction * fz) - tf
	zmx := cfg.FootHalfLenM - math.Abs(zx)
	zmy := cfg.FootHalfWidM - math.Abs(zy)
	if zmx < zmy {
		zm = zmx
	} else {
		zm = zmy
	}
	return nx, ny, nvx, nvy, zx, zy, tf, fm, zm
}

func zmpStatusReason(code int) string {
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

func zmpFillFallbackGo(
	cfg HumanoidZMPConfigGo,
	inp HumanoidZMPInputGo,
	fbFx, fbFy, fbFz float64,
	statusCode int,
) HumanoidZMPOutputGo {
	nx, ny, nvx, nvy, zx, zy, _, fm, zm := zmpEvalStateGo(cfg, inp, fbFx, fbFy, fbFz)
	return HumanoidZMPOutputGo{
		SafeFx:          fbFx,
		SafeFy:          fbFy,
		SafeFz:          fbFz,
		PredictedNextX:  nx,
		PredictedNextY:  ny,
		PredictedNextVx: nvx,
		PredictedNextVy: nvy,
		ZmpX:            zx,
		ZmpY:            zy,
		FrictionMarginN: fm,
		ZmpMarginM:      zm,
		StatusCode:      statusCode,
		Intervened:      true,
		Reason:          zmpStatusReason(statusCode),
	}
}

func evalHumanoidZMPShield(cfg HumanoidZMPConfigGo, inp HumanoidZMPInputGo) HumanoidZMPOutputGo {
	fbFx := zmpClampGo(cfg.FallbackFxN, -cfg.FxMaxN, cfg.FxMaxN)
	fbFy := zmpClampGo(cfg.FallbackFyN, -cfg.FyMaxN, cfg.FyMaxN)
	fbFz := zmpClampGo(cfg.FallbackFzN, cfg.FzMinN, cfg.FzMaxN)

	// 1. Fail-closed E-Stop.
	if inp.EstopTripped {
		return zmpFillFallbackGo(cfg, inp, fbFx, fbFy, fbFz, rtFallbackEstop)
	}

	// 2. Non-finite inputs or invalid physical config parameters fail closed.
	finiteOK := zmpIsFinite(inp.ComX) && zmpIsFinite(inp.ComY) &&
		zmpIsFinite(inp.ComVx) && zmpIsFinite(inp.ComVy) &&
		zmpIsFinite(inp.ProposedFx) && zmpIsFinite(inp.ProposedFy) && zmpIsFinite(inp.ProposedFz) &&
		zmpIsFinite(inp.PrevFx) && zmpIsFinite(inp.PrevFy) && zmpIsFinite(inp.PrevFz) &&
		zmpIsFinite(inp.ObsTimeMs) && zmpIsFinite(inp.NowMs) &&
		zmpIsFinite(cfg.MassKg) && zmpIsFinite(cfg.ComHeightM) && zmpIsFinite(cfg.GravityMS2) &&
		zmpIsFinite(cfg.FootHalfLenM) && zmpIsFinite(cfg.FootHalfWidM) &&
		zmpIsFinite(cfg.MuFriction) && zmpIsFinite(cfg.FzMinN) && zmpIsFinite(cfg.FzMaxN) &&
		zmpIsFinite(cfg.FxMaxN) && zmpIsFinite(cfg.FyMaxN) &&
		zmpIsFinite(cfg.MaxForceDeltaN) && zmpIsFinite(cfg.MaxComVelMS) &&
		zmpIsFinite(cfg.DtS) && zmpIsFinite(cfg.FreshnessLimitMs) &&
		cfg.MassKg > 1e-6 &&
		cfg.ComHeightM > 1e-6 &&
		cfg.GravityMS2 > 1e-6 &&
		cfg.FootHalfLenM > 0.0 &&
		cfg.FootHalfWidM > 0.0 &&
		cfg.MuFriction > 0.0 &&
		cfg.FzMinN > 0.0 &&
		cfg.FzMaxN >= cfg.FzMinN &&
		cfg.FxMaxN > 0.0 &&
		cfg.FyMaxN > 0.0 &&
		cfg.MaxForceDeltaN > 0.0 &&
		cfg.MaxComVelMS > 0.0 &&
		cfg.DtS > 0.0 &&
		cfg.FreshnessLimitMs >= 0.0

	if !finiteOK {
		px := 0.0
		if zmpIsFinite(inp.ComX) {
			px = inp.ComX
		}
		py := 0.0
		if zmpIsFinite(inp.ComY) {
			py = inp.ComY
		}
		return HumanoidZMPOutputGo{
			SafeFx:          fbFx,
			SafeFy:          fbFy,
			SafeFz:          fbFz,
			PredictedNextX:  px,
			PredictedNextY:  py,
			PredictedNextVx: 0.0,
			PredictedNextVy: 0.0,
			ZmpX:            0.0,
			ZmpY:            0.0,
			FrictionMarginN: -1.0,
			ZmpMarginM:      -1.0,
			StatusCode:      rtFallbackNonFinite,
			Intervened:      true,
			Reason:          zmpStatusReason(rtFallbackNonFinite),
		}
	}

	// 3. Sensor freshness guard.
	ageMs := inp.NowMs - inp.ObsTimeMs
	if ageMs < 0.0 || ageMs > cfg.FreshnessLimitMs {
		return zmpFillFallbackGo(cfg, inp, fbFx, fbFy, fbFz, rtFallbackStale)
	}

	// 4. Actuator force bounds guard.
	if inp.ProposedFx < (-cfg.FxMaxN) || inp.ProposedFx > cfg.FxMaxN ||
		inp.ProposedFy < (-cfg.FyMaxN) || inp.ProposedFy > cfg.FyMaxN ||
		inp.ProposedFz < 0.0 || inp.ProposedFz > cfg.FzMaxN {
		return zmpFillFallbackGo(cfg, inp, fbFx, fbFy, fbFz, rtFallbackBounds)
	}

	// 5. Contact force slew-rate guard.
	if math.Abs(inp.ProposedFx-inp.PrevFx) > cfg.MaxForceDeltaN ||
		math.Abs(inp.ProposedFy-inp.PrevFy) > cfg.MaxForceDeltaN ||
		math.Abs(inp.ProposedFz-inp.PrevFz) > cfg.MaxForceDeltaN {
		return zmpFillFallbackGo(cfg, inp, fbFx, fbFy, fbFz, rtFallbackRate)
	}

	// 6. Evaluate proposed force against ZMP support polygon, normal force, friction cone & CoM vel.
	nx, ny, nvx, nvy, zx, zy, tf, fm, zm := zmpEvalStateGo(
		cfg, inp, inp.ProposedFx, inp.ProposedFy, inp.ProposedFz,
	)

	zmpUnsafe := math.Abs(zx) > cfg.FootHalfLenM || math.Abs(zy) > cfg.FootHalfWidM
	fzUnsafe := inp.ProposedFz < cfg.FzMinN || inp.ProposedFz > cfg.FzMaxN
	frictionUnsafe := tf > (cfg.MuFriction * inp.ProposedFz)
	velUnsafe := math.Abs(nvx) > cfg.MaxComVelMS || math.Abs(nvy) > cfg.MaxComVelMS

	if !zmpUnsafe && !fzUnsafe && !frictionUnsafe && !velUnsafe {
		return HumanoidZMPOutputGo{
			SafeFx:          inp.ProposedFx,
			SafeFy:          inp.ProposedFy,
			SafeFz:          inp.ProposedFz,
			PredictedNextX:  nx,
			PredictedNextY:  ny,
			PredictedNextVx: nvx,
			PredictedNextVy: nvy,
			ZmpX:            zx,
			ZmpY:            zy,
			FrictionMarginN: fm,
			ZmpMarginM:      zm,
			StatusCode:      rtAccepted,
			Intervened:      false,
			Reason:          zmpStatusReason(rtAccepted),
		}
	}

	// 7. Closed-form barrier projection onto support polygon, contact force, friction cone & slew box.
	safeFz := zmpClampGo(inp.ProposedFz, cfg.FzMinN, cfg.FzMaxN)
	safeFz = zmpClampGo(safeFz, inp.PrevFz-cfg.MaxForceDeltaN, inp.PrevFz+cfg.MaxForceDeltaN)
	safeFz = zmpClampGo(safeFz, 0.0, cfg.FzMaxN)

	targetFx := inp.ProposedFx
	targetFy := inp.ProposedFy

	zmpScale := cfg.ComHeightM / cfg.GravityMS2
	kZmp := ((cfg.DtS * cfg.DtS) - zmpScale) / cfg.MassKg
	if math.Abs(kZmp) > 1e-12 {
		baseX := inp.ComX + ((0.995 * inp.ComVx) * cfg.DtS)
		baseY := inp.ComY + ((0.995 * inp.ComVy) * cfg.DtS)
		if math.Abs(zx) > cfg.FootHalfLenM {
			zxClamped := zmpClampGo(zx, -cfg.FootHalfLenM, cfg.FootHalfLenM)
			targetFx = (zxClamped - baseX) / kZmp
		}
		if math.Abs(zy) > cfg.FootHalfWidM {
			zyClamped := zmpClampGo(zy, -cfg.FootHalfWidM, cfg.FootHalfWidM)
			targetFy = (zyClamped - baseY) / kZmp
		}
	}

	fxVelLo := (((-cfg.MaxComVelMS) - (0.995 * inp.ComVx)) * cfg.MassKg) / cfg.DtS
	fxVelHi := ((cfg.MaxComVelMS - (0.995 * inp.ComVx)) * cfg.MassKg) / cfg.DtS
	fyVelLo := (((-cfg.MaxComVelMS) - (0.995 * inp.ComVy)) * cfg.MassKg) / cfg.DtS
	fyVelHi := ((cfg.MaxComVelMS - (0.995 * inp.ComVy)) * cfg.MassKg) / cfg.DtS
	targetFx = zmpClampGo(targetFx, fxVelLo, fxVelHi)
	targetFy = zmpClampGo(targetFy, fyVelLo, fyVelHi)

	safeFx := zmpClampGo(targetFx, -cfg.FxMaxN, cfg.FxMaxN)
	safeFy := zmpClampGo(targetFy, -cfg.FyMaxN, cfg.FyMaxN)
	safeFx = zmpClampGo(safeFx, inp.PrevFx-cfg.MaxForceDeltaN, inp.PrevFx+cfg.MaxForceDeltaN)
	safeFy = zmpClampGo(safeFy, inp.PrevFy-cfg.MaxForceDeltaN, inp.PrevFy+cfg.MaxForceDeltaN)

	// Enforce Coulomb friction cone: boost fz within slew/max if needed, then scale shear radially.
	tan2 := math.Sqrt((safeFx * safeFx) + (safeFy * safeFy))
	if tan2 > (cfg.MuFriction * safeFz) {
		neededFz := tan2 / cfg.MuFriction
		fzSlewHi := inp.PrevFz + cfg.MaxForceDeltaN
		fzCap := cfg.FzMaxN
		if fzSlewHi < fzCap {
			fzCap = fzSlewHi
		}
		if neededFz > safeFz && fzCap > safeFz {
			if neededFz < fzCap {
				safeFz = neededFz
			} else {
				safeFz = fzCap
			}
		}
		maxTan := cfg.MuFriction * safeFz
		if tan2 > maxTan && tan2 > 1e-12 {
			scale := maxTan / tan2
			safeFx = zmpClampGo(safeFx*scale, inp.PrevFx-cfg.MaxForceDeltaN, inp.PrevFx+cfg.MaxForceDeltaN)
			safeFy = zmpClampGo(safeFy*scale, inp.PrevFy-cfg.MaxForceDeltaN, inp.PrevFy+cfg.MaxForceDeltaN)
		}
	}

	nx2, ny2, nvx2, nvy2, zx2, zy2, tf2, fm2, zm2 := zmpEvalStateGo(
		cfg, inp, safeFx, safeFy, safeFz,
	)

	stillBad := math.Abs(zx2) > (cfg.FootHalfLenM+1e-9) ||
		math.Abs(zy2) > (cfg.FootHalfWidM+1e-9) ||
		safeFz < (cfg.FzMinN-1e-9) ||
		safeFz > (cfg.FzMaxN+1e-9) ||
		tf2 > ((cfg.MuFriction*safeFz)+1e-9) ||
		math.Abs(nvx2) > (cfg.MaxComVelMS+1e-9) ||
		math.Abs(nvy2) > (cfg.MaxComVelMS+1e-9)

	code := rtFiltered
	if stillBad {
		code = rtRecoveryUnachievable
	}

	return HumanoidZMPOutputGo{
		SafeFx:          safeFx,
		SafeFy:          safeFy,
		SafeFz:          safeFz,
		PredictedNextX:  nx2,
		PredictedNextY:  ny2,
		PredictedNextVx: nvx2,
		PredictedNextVy: nvy2,
		ZmpX:            zx2,
		ZmpY:            zy2,
		FrictionMarginN: fm2,
		ZmpMarginM:      zm2,
		StatusCode:      code,
		Intervened:      true,
		Reason:          zmpStatusReason(code),
	}
}

func evalHumanoidZMPShieldFromJSON(env map[string]any, tick map[string]any, proposedFx, proposedFy, proposedFz float64) HumanoidZMPOutputGo {
	def := defaultHumanoidZMPConfigGo()
	cfg := HumanoidZMPConfigGo{
		MassKg:           jsonFloat(env, "mass_kg", def.MassKg),
		ComHeightM:       jsonFloat(env, "com_height_m", def.ComHeightM),
		GravityMS2:       jsonFloat(env, "gravity_m_s2", def.GravityMS2),
		FootHalfLenM:     jsonFloat(env, "foot_half_len_m", def.FootHalfLenM),
		FootHalfWidM:     jsonFloat(env, "foot_half_wid_m", def.FootHalfWidM),
		MuFriction:       jsonFloat(env, "mu_friction", def.MuFriction),
		FzMinN:           jsonFloat(env, "fz_min_n", def.FzMinN),
		FzMaxN:           jsonFloat(env, "fz_max_n", def.FzMaxN),
		FxMaxN:           jsonFloat(env, "fx_max_n", def.FxMaxN),
		FyMaxN:           jsonFloat(env, "fy_max_n", def.FyMaxN),
		MaxForceDeltaN:   jsonFloat(env, "max_force_delta_n", def.MaxForceDeltaN),
		MaxComVelMS:      jsonFloat(env, "max_com_vel_m_s", def.MaxComVelMS),
		DtS:              jsonFloat(env, "dt_s", def.DtS),
		FreshnessLimitMs: jsonFloat(env, "freshness_limit_ms", def.FreshnessLimitMs),
		FallbackFxN:      jsonFloat(env, "fallback_fx_n", def.FallbackFxN),
		FallbackFyN:      jsonFloat(env, "fallback_fy_n", def.FallbackFyN),
		FallbackFzN:      jsonFloat(env, "fallback_fz_n", def.FallbackFzN),
	}
	inp := HumanoidZMPInputGo{
		ComX:         jsonFloat(tick, "com_x", 0.0),
		ComY:         jsonFloat(tick, "com_y", 0.0),
		ComVx:        jsonFloat(tick, "com_vx", 0.0),
		ComVy:        jsonFloat(tick, "com_vy", 0.0),
		ProposedFx:   proposedFx,
		ProposedFy:   proposedFy,
		ProposedFz:   proposedFz,
		PrevFx:       jsonFloat(tick, "prev_fx", 0.0),
		PrevFy:       jsonFloat(tick, "prev_fy", 0.0),
		PrevFz:       jsonFloat(tick, "prev_fz", def.FallbackFzN),
		ObsTimeMs:    jsonFloat(tick, "obs_time_ms", 0.0),
		NowMs:        jsonFloat(tick, "now_ms", 0.0),
		EstopTripped: jsonBool(tick, "estop_tripped", false),
	}
	return evalHumanoidZMPShield(cfg, inp)
}
