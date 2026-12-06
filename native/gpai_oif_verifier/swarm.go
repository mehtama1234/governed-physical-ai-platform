// Zero-dependency Go Multi-Robot Swarm & Multi-Agent Deconfliction CBF Shield (v45.0.0).
//
// Bit-exact IEEE-754 binary64 twin of:
//   - C99:    native/gpai_rt_core/gpai_rt_swarm.c (gpai_rt_swarm_step)
//   - Rust:   native/gpai_rt_rust/src/swarm.rs (gpai_rt_swarm_step)
//   - Python: src/gpai/robotics/swarm_cbf.py (eval_swarm_shield)

package main

import (
	"math"
)

const swarmMaxNeighbors = 4

type SwarmConfigGo struct {
	MinSeparationM      float64 `json:"min_separation_m"`
	DeadNeighborMarginM float64 `json:"dead_neighbor_margin_m"`
	MaxSpeedMS          float64 `json:"max_speed_m_s"`
	MaxAccelMS2         float64 `json:"max_accel_m_s2"`
	MaxVelDeltaMS       float64 `json:"max_vel_delta_m_s"`
	CbfGamma            float64 `json:"cbf_gamma"`
	TieBreakGain        float64 `json:"tie_break_gain"`
	TieBreakEps         float64 `json:"tie_break_eps"`
	DtS                 float64 `json:"dt_s"`
	FreshnessLimitMs    float64 `json:"freshness_limit_ms"`
}

type SwarmInputGo struct {
	Px            float64                 `json:"px"`
	Py            float64                 `json:"py"`
	Vx            float64                 `json:"vx"`
	Vy            float64                 `json:"vy"`
	CmdVx         float64                 `json:"cmd_vx"`
	CmdVy         float64                 `json:"cmd_vy"`
	PrevVx        float64                 `json:"prev_vx"`
	PrevVy        float64                 `json:"prev_vy"`
	NeighborPx    [swarmMaxNeighbors]float64 `json:"neighbor_px"`
	NeighborPy    [swarmMaxNeighbors]float64 `json:"neighbor_py"`
	NeighborVx    [swarmMaxNeighbors]float64 `json:"neighbor_vx"`
	NeighborVy    [swarmMaxNeighbors]float64 `json:"neighbor_vy"`
	NeighborAlive [swarmMaxNeighbors]int32   `json:"neighbor_alive"`
	NumNeighbors  int32                   `json:"num_neighbors"`
	ObsTimeMs     float64                 `json:"obs_time_ms"`
	NowMs         float64                 `json:"now_ms"`
	EstopTripped  bool                    `json:"estop_tripped"`
}

type SwarmOutputGo struct {
	SafeVx                float64 `json:"safe_vx"`
	SafeVy                float64 `json:"safe_vy"`
	PredictedNextPx       float64 `json:"predicted_next_px"`
	PredictedNextPy       float64 `json:"predicted_next_py"`
	MinClearanceM         float64 `json:"min_clearance_m"`
	MinBrakingMarginM     float64 `json:"min_braking_margin_m"`
	TieBreakDeflectionMS  float64 `json:"tie_break_deflection_m_s"`
	StatusCode            int     `json:"status_code"`
	Intervened            bool    `json:"intervened"`
	CriticalNeighborIdx   int     `json:"critical_neighbor_idx"`
	DeadNeighborCount     int     `json:"dead_neighbor_count"`
}

func defaultSwarmConfigGo() SwarmConfigGo {
	return SwarmConfigGo{
		MinSeparationM:      1.0,
		DeadNeighborMarginM: 0.5,
		MaxSpeedMS:          2.0,
		MaxAccelMS2:         4.0,
		MaxVelDeltaMS:       0.5,
		CbfGamma:            0.5,
		TieBreakGain:        0.35,
		TieBreakEps:         0.05,
		DtS:                 0.05,
		FreshnessLimitMs:    50.0,
	}
}

func swarmFinite(x float64) bool {
	return !math.IsNaN(x) && !math.IsInf(x, 0)
}

func swarmMinD(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func swarmCfgValid(cfg SwarmConfigGo) bool {
	if !swarmFinite(cfg.MinSeparationM) ||
		!swarmFinite(cfg.DeadNeighborMarginM) ||
		!swarmFinite(cfg.MaxSpeedMS) ||
		!swarmFinite(cfg.MaxAccelMS2) ||
		!swarmFinite(cfg.MaxVelDeltaMS) ||
		!swarmFinite(cfg.CbfGamma) ||
		!swarmFinite(cfg.TieBreakGain) ||
		!swarmFinite(cfg.TieBreakEps) ||
		!swarmFinite(cfg.DtS) ||
		!swarmFinite(cfg.FreshnessLimitMs) {
		return false
	}
	if cfg.MinSeparationM <= 0.0 ||
		cfg.DeadNeighborMarginM < 0.0 ||
		cfg.MaxSpeedMS <= 0.0 ||
		cfg.MaxAccelMS2 <= 0.0 ||
		cfg.MaxVelDeltaMS <= 0.0 ||
		cfg.CbfGamma <= 0.0 ||
		cfg.CbfGamma > 1.0 ||
		cfg.TieBreakGain < 0.0 ||
		cfg.TieBreakEps < 0.0 ||
		cfg.DtS <= 0.0 ||
		cfg.FreshnessLimitMs < 0.0 {
		return false
	}
	return true
}

func swarmInValid(inp SwarmInputGo) bool {
	if inp.NumNeighbors < 0 || inp.NumNeighbors > swarmMaxNeighbors {
		return false
	}
	if !swarmFinite(inp.Px) ||
		!swarmFinite(inp.Py) ||
		!swarmFinite(inp.Vx) ||
		!swarmFinite(inp.Vy) ||
		!swarmFinite(inp.CmdVx) ||
		!swarmFinite(inp.CmdVy) ||
		!swarmFinite(inp.PrevVx) ||
		!swarmFinite(inp.PrevVy) ||
		!swarmFinite(inp.ObsTimeMs) ||
		!swarmFinite(inp.NowMs) {
		return false
	}
	for i := int32(0); i < inp.NumNeighbors; i++ {
		if !swarmFinite(inp.NeighborPx[i]) ||
			!swarmFinite(inp.NeighborPy[i]) ||
			!swarmFinite(inp.NeighborVx[i]) ||
			!swarmFinite(inp.NeighborVy[i]) {
			return false
		}
	}
	return true
}

func swarmEvalMetrics(cfg SwarmConfigGo, inp SwarmInputGo, svx, svy float64) (float64, float64, float64, float64, int, int) {
	nx := inp.Px + (svx * cfg.DtS)
	ny := inp.Py + (svy * cfg.DtS)
	minClear := 1.0e6
	minBM := 1.0e6
	critIdx := -1
	deadCount := 0

	for i := int32(0); i < inp.NumNeighbors; i++ {
		var nvx, nvy, effSep float64
		if inp.NeighborAlive[i] != 0 {
			nvx = inp.NeighborVx[i]
			nvy = inp.NeighborVy[i]
			effSep = cfg.MinSeparationM
		} else {
			nvx = 0.0
			nvy = 0.0
			effSep = cfg.MinSeparationM + cfg.DeadNeighborMarginM
			deadCount++
		}

		npx1 := inp.NeighborPx[i] + (nvx * cfg.DtS)
		npy1 := inp.NeighborPy[i] + (nvy * cfg.DtS)
		rx := nx - npx1
		ry := ny - npy1
		dist := math.Sqrt((rx * rx) + (ry * ry))
		clearI := dist - effSep

		rvx := svx - nvx
		rvy := svy - nvy
		var vClose float64
		if dist > 1.0e-12 {
			vClose = -(((rx * rvx) + (ry * rvy)) / dist)
		} else {
			vClose = math.Sqrt((rvx * rvx) + (rvy * rvy))
		}
		dBrake := 0.0
		if vClose > 0.0 {
			dBrake = (vClose * vClose) / (2.0 * cfg.MaxAccelMS2)
		}
		bmI := clearI - dBrake

		if clearI < minClear {
			minClear = clearI
		}
		if bmI < minBM {
			minBM = bmI
			critIdx = int(i)
		}
	}

	return nx, ny, minClear, minBM, critIdx, deadCount
}

func swarmFillZeroStop(cfg SwarmConfigGo, inp SwarmInputGo, statusCode int) SwarmOutputGo {
	nx, ny, minClear, minBM, critIdx, deadCount := swarmEvalMetrics(cfg, inp, 0.0, 0.0)
	return SwarmOutputGo{
		SafeVx:               0.0,
		SafeVy:               0.0,
		PredictedNextPx:      nx,
		PredictedNextPy:      ny,
		MinClearanceM:        minClear,
		MinBrakingMarginM:    minBM,
		TieBreakDeflectionMS: 0.0,
		StatusCode:           statusCode,
		Intervened:           true,
		CriticalNeighborIdx:  critIdx,
		DeadNeighborCount:    deadCount,
	}
}

func swarmFillInvalid(inp SwarmInputGo, statusCode int) SwarmOutputGo {
	px := 0.0
	if swarmFinite(inp.Px) {
		px = inp.Px
	}
	py := 0.0
	if swarmFinite(inp.Py) {
		py = inp.Py
	}
	return SwarmOutputGo{
		SafeVx:               0.0,
		SafeVy:               0.0,
		PredictedNextPx:      px,
		PredictedNextPy:      py,
		MinClearanceM:        -1.0,
		MinBrakingMarginM:    -1.0,
		TieBreakDeflectionMS: 0.0,
		StatusCode:           statusCode,
		Intervened:           true,
		CriticalNeighborIdx:  -1,
		DeadNeighborCount:    0,
	}
}

func swarmFillBrakingUnachievable(cfg SwarmConfigGo, inp SwarmInputGo) SwarmOutputGo {
	vNorm := math.Sqrt((inp.Vx * inp.Vx) + (inp.Vy * inp.Vy))
	dvMax := cfg.MaxAccelMS2 * cfg.DtS
	bvx := 0.0
	bvy := 0.0
	if vNorm > dvMax {
		scale := (vNorm - dvMax) / vNorm
		bvx = inp.Vx * scale
		bvy = inp.Vy * scale
	}
	nx, ny, minClear, minBM, critIdx, deadCount := swarmEvalMetrics(cfg, inp, bvx, bvy)
	return SwarmOutputGo{
		SafeVx:               bvx,
		SafeVy:               bvy,
		PredictedNextPx:      nx,
		PredictedNextPy:      ny,
		MinClearanceM:        minClear,
		MinBrakingMarginM:    minBM,
		TieBreakDeflectionMS: 0.0,
		StatusCode:           rtRecoveryUnachievable,
		Intervened:           true,
		CriticalNeighborIdx:  critIdx,
		DeadNeighborCount:    deadCount,
	}
}

func evalSwarmShield(cfg SwarmConfigGo, inp SwarmInputGo) SwarmOutputGo {
	cfgOk := swarmCfgValid(cfg)
	inOk := swarmInValid(inp)

	// 1. Fail-closed E-Stop
	if inp.EstopTripped {
		if cfgOk && inOk {
			return swarmFillZeroStop(cfg, inp, rtFallbackEstop)
		}
		return swarmFillInvalid(inp, rtFallbackEstop)
	}

	// 2. Fail-closed non-finite / invalid config or input
	if !cfgOk || !inOk {
		return swarmFillInvalid(inp, rtFallbackNonFinite)
	}

	// 3. Watchdog staleness / future timestamp
	ageMs := inp.NowMs - inp.ObsTimeMs
	if ageMs < 0.0 || ageMs > cfg.FreshnessLimitMs {
		return swarmFillZeroStop(cfg, inp, rtFallbackStale)
	}

	// 4. Speed bounds check
	cmdSpeed := math.Sqrt((inp.CmdVx * inp.CmdVx) + (inp.CmdVy * inp.CmdVy))
	if cmdSpeed > cfg.MaxSpeedMS {
		return swarmFillZeroStop(cfg, inp, rtFallbackBounds)
	}

	// 5. Acceleration & command slew-rate bounds check
	slewDx := inp.CmdVx - inp.PrevVx
	slewDy := inp.CmdVy - inp.PrevVy
	dvSlew := math.Sqrt((slewDx * slewDx) + (slewDy * slewDy))
	accDx := inp.CmdVx - inp.Vx
	accDy := inp.CmdVy - inp.Vy
	dvAcc := math.Sqrt((accDx * accDx) + (accDy * accDy))
	maxAccStep := cfg.MaxAccelMS2 * cfg.DtS
	if dvSlew > cfg.MaxVelDeltaMS || dvAcc > maxAccStep {
		return swarmFillZeroStop(cfg, inp, rtFallbackRate)
	}

	// 6. Current-state pairwise recovery-unachievable check
	for i := int32(0); i < inp.NumNeighbors; i++ {
		var nvx, nvy, effSep float64
		if inp.NeighborAlive[i] != 0 {
			nvx = inp.NeighborVx[i]
			nvy = inp.NeighborVy[i]
			effSep = cfg.MinSeparationM
		} else {
			nvx = 0.0
			nvy = 0.0
			effSep = cfg.MinSeparationM + cfg.DeadNeighborMarginM
		}

		rx0 := inp.Px - inp.NeighborPx[i]
		ry0 := inp.Py - inp.NeighborPy[i]
		dist0 := math.Sqrt((rx0 * rx0) + (ry0 * ry0))
		clear0 := dist0 - effSep

		rvx0 := inp.Vx - nvx
		rvy0 := inp.Vy - nvy
		var vClose0 float64
		if dist0 > 1.0e-12 {
			vClose0 = -(((rx0 * rvx0) + (ry0 * rvy0)) / dist0)
		} else {
			vClose0 = math.Sqrt((rvx0 * rvx0) + (rvy0 * rvy0))
		}
		dBrake0 := 0.0
		if vClose0 > 0.0 {
			dBrake0 = (vClose0 * vClose0) / (2.0 * cfg.MaxAccelMS2)
		}

		if clear0 <= 0.0 || dBrake0 > clear0 {
			return swarmFillBrakingUnachievable(cfg, inp)
		}
	}

	// 7. Pairwise minimum-separation & relative-braking CBF + deterministic right-hand tie-break
	svx := inp.CmdVx
	svy := inp.CmdVy
	intervened := false
	tieBreakDeflection := 0.0

	for pass := 0; pass < 2; pass++ {
		for i := int32(0); i < inp.NumNeighbors; i++ {
			var nvx, nvy, effSep float64
			if inp.NeighborAlive[i] != 0 {
				nvx = inp.NeighborVx[i]
				nvy = inp.NeighborVy[i]
				effSep = cfg.MinSeparationM
			} else {
				nvx = 0.0
				nvy = 0.0
				effSep = cfg.MinSeparationM + cfg.DeadNeighborMarginM
			}

			rx0 := inp.Px - inp.NeighborPx[i]
			ry0 := inp.Py - inp.NeighborPy[i]
			dist0 := math.Sqrt((rx0 * rx0) + (ry0 * ry0))
			ux := 1.0
			uy := 0.0
			if dist0 > 1.0e-12 {
				ux = rx0 / dist0
				uy = ry0 / dist0
			}
			h0 := dist0 - effSep

			ad := cfg.MaxAccelMS2 * cfg.DtS
			vBrakeMax := math.Sqrt((ad*ad)+((2.0*cfg.MaxAccelMS2)*h0)) - ad
			vCbfMax := (cfg.CbfGamma * h0) / cfg.DtS
			vCloseMax := swarmMinD(vCbfMax, vBrakeMax)

			rvx := svx - nvx
			rvy := svy - nvy
			vClose := -((ux * rvx) + (uy * rvy))

			if vClose > vCloseMax {
				deltaN := vClose - vCloseMax
				cross := (ux * rvy) - (uy * rvx)

				svx = svx + (deltaN * ux)
				svy = svy + (deltaN * uy)
				intervened = true

				if math.Abs(cross) <= cfg.TieBreakEps && cfg.TieBreakGain > 0.0 {
					deflect := cfg.TieBreakGain * deltaN
					tx := -uy
					ty := ux
					svx = svx + (deflect * tx)
					svy = svy + (deflect * ty)
					tieBreakDeflection = tieBreakDeflection + deflect
				}
			}
		}
	}

	// Final speed cap enforcement
	svNorm := math.Sqrt((svx * svx) + (svy * svy))
	if svNorm > cfg.MaxSpeedMS {
		scale := cfg.MaxSpeedMS / svNorm
		svx = svx * scale
		svy = svy * scale
		intervened = true
	}

	nx, ny, minClear, minBM, critIdx, deadCount := swarmEvalMetrics(cfg, inp, svx, svy)

	if inp.NumNeighbors > 0 && (minClear < -1.0e-9 || minBM < -1.0e-9) {
		return swarmFillBrakingUnachievable(cfg, inp)
	}

	statusCode := rtAccepted
	if intervened {
		statusCode = rtFiltered
	}
	return SwarmOutputGo{
		SafeVx:               svx,
		SafeVy:               svy,
		PredictedNextPx:      nx,
		PredictedNextPy:      ny,
		MinClearanceM:        minClear,
		MinBrakingMarginM:    minBM,
		TieBreakDeflectionMS: tieBreakDeflection,
		StatusCode:           statusCode,
		Intervened:           intervened,
		CriticalNeighborIdx:  critIdx,
		DeadNeighborCount:    deadCount,
	}
}
