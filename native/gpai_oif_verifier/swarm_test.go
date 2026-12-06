package main

import (
	"math"
	"runtime"
	"testing"
)

type swarmGoldenCase struct {
	name      string
	inp       SwarmInputGo
	wantCode  int
	wantInt   bool
	wantCrit  int
	wantDead  int
	wantSvx   uint64
	wantSvy   uint64
	wantNx    uint64
	wantNy    uint64
	wantClr   uint64
	wantBM    uint64
	wantTB    uint64
}

func TestSwarmShield4WayBitExactVectors(t *testing.T) {
	cfg := defaultSwarmConfigGo()

	cases := []swarmGoldenCase{
		{
			name: "nominal_accept",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 0.5, Vy: 0.1,
				CmdVx: 0.55, CmdVy: 0.12, PrevVx: 0.5, PrevVy: 0.1,
				NeighborPx:    [4]float64{3.5, -2.5, 0.0, 0.0},
				NeighborPy:    [4]float64{0.5, 2.0, 0.0, 0.0},
				NeighborVx:    [4]float64{-0.2, 0.3, 0.0, 0.0},
				NeighborVy:    [4]float64{0.0, -0.1, 0.0, 0.0},
				NeighborAlive: [4]int32{1, 1, 1, 1},
				NumNeighbors:  2,
				ObsTimeMs:     1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtAccepted,
			wantInt:  false,
			wantCrit: 1,
			wantDead: 0,
			wantSvx:  0x3fe199999999999a,
			wantSvy:  0x3fbeb851eb851eb8,
			wantNx:   0x3f9c28f5c28f5c2a,
			wantNy:   0x3f789374bc6a7efa,
			wantClr:  0x4001a2cd60ddb4ac,
			wantBM:   0x4001a2cd60ddb4ac,
			wantTB:   0x0,
		},
		{
			name: "estop_fail_closed",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 0.5, Vy: 0.0,
				CmdVx: 0.5, CmdVy: 0.0, PrevVx: 0.5, PrevVy: 0.0,
				NeighborPx:    [4]float64{3.0, 0.0, 0.0, 0.0},
				NeighborPy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVx:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborAlive: [4]int32{1, 1, 1, 1},
				NumNeighbors:  1,
				ObsTimeMs:     1000.0, NowMs: 1010.0, EstopTripped: true,
			},
			wantCode: rtFallbackEstop,
			wantInt:  true,
			wantCrit: 0,
			wantDead: 0,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantNx:   0x0,
			wantNy:   0x0,
			wantClr:  0x4000000000000000,
			wantBM:   0x4000000000000000,
			wantTB:   0x0,
		},
		{
			name: "stale_fail_closed",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 0.5, Vy: 0.0,
				CmdVx: 0.5, CmdVy: 0.0, PrevVx: 0.5, PrevVy: 0.0,
				NeighborPx:    [4]float64{3.0, 0.0, 0.0, 0.0},
				NeighborPy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVx:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborAlive: [4]int32{1, 1, 1, 1},
				NumNeighbors:  1,
				ObsTimeMs:     1000.0, NowMs: 1120.0, EstopTripped: false,
			},
			wantCode: rtFallbackStale,
			wantInt:  true,
			wantCrit: 0,
			wantDead: 0,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantNx:   0x0,
			wantNy:   0x0,
			wantClr:  0x4000000000000000,
			wantBM:   0x4000000000000000,
			wantTB:   0x0,
		},
		{
			name: "bounds_fail_closed",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 1.9, Vy: 0.0,
				CmdVx: 2.05, CmdVy: 0.0, PrevVx: 1.9, PrevVy: 0.0,
				NeighborPx:    [4]float64{4.0, 0.0, 0.0, 0.0},
				NeighborPy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVx:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborAlive: [4]int32{1, 1, 1, 1},
				NumNeighbors:  1,
				ObsTimeMs:     1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFallbackBounds,
			wantInt:  true,
			wantCrit: 0,
			wantDead: 0,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantNx:   0x0,
			wantNy:   0x0,
			wantClr:  0x4008000000000000,
			wantBM:   0x4008000000000000,
			wantTB:   0x0,
		},
		{
			name: "rate_fail_closed",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 0.2, Vy: 0.0,
				CmdVx: 0.9, CmdVy: 0.0, PrevVx: 0.2, PrevVy: 0.0,
				NeighborPx:    [4]float64{4.0, 0.0, 0.0, 0.0},
				NeighborPy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVx:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborAlive: [4]int32{1, 1, 1, 1},
				NumNeighbors:  1,
				ObsTimeMs:     1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFallbackRate,
			wantInt:  true,
			wantCrit: 0,
			wantDead: 0,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantNx:   0x0,
			wantNy:   0x0,
			wantClr:  0x4008000000000000,
			wantBM:   0x4008000000000000,
			wantTB:   0x0,
		},
		{
			name: "pairwise_cbf_filtered",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 0.9, Vy: 0.2,
				CmdVx: 1.05, CmdVy: 0.2, PrevVx: 0.9, PrevVy: 0.2,
				NeighborPx:    [4]float64{1.35, 0.0, 0.0, 0.0},
				NeighborPy:    [4]float64{0.25, 0.0, 0.0, 0.0},
				NeighborVx:    [4]float64{-0.5, 0.0, 0.0, 0.0},
				NeighborVy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborAlive: [4]int32{1, 1, 1, 1},
				NumNeighbors:  1,
				ObsTimeMs:     1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantCrit: 0,
			wantDead: 0,
			wantSvx:  0x3ff0759ce8fde9c7,
			wantSvy:  0x3fc9186f18b2f3f0,
			wantNx:   0x3faa55c7db2fdc72,
			wantNy:   0x3f84138c13c25cc0,
			wantClr:  0x3fd2f1f23f158aa8,
			wantBM:   0x3f1f31322118b000,
			wantTB:   0x0,
		},
		{
			name: "dead_neighbor_inflated_filtered",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 0.8, Vy: 0.15,
				CmdVx: 0.95, CmdVy: 0.15, PrevVx: 0.8, PrevVy: 0.15,
				NeighborPx:    [4]float64{1.62, 0.0, 0.0, 0.0},
				NeighborPy:    [4]float64{0.1, 0.0, 0.0, 0.0},
				NeighborVx:    [4]float64{1.2, 0.5, 0.0, 0.0},
				NeighborVy:    [4]float64{0.8, 0.0, 0.0, 0.0},
				NeighborAlive: [4]int32{0, 1, 1, 1},
				NumNeighbors:  1,
				ObsTimeMs:     1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantCrit: 0,
			wantDead: 1,
			wantSvx:  0x3fe9c35c4adbba76,
			wantSvy:  0x3fc20e1a94b22531,
			wantNx:   0x3fa49c49d57c952c,
			wantNy:   0x3f7ce35dbab6a1e8,
			wantClr:  0x3fb51d3856689da0,
			wantBM:   0x3f0fc449ec3a8800,
			wantTB:   0x0,
		},
		{
			name: "head_on_tie_break_filtered",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 0.9, Vy: 0.0,
				CmdVx: 1.05, CmdVy: 0.0, PrevVx: 0.9, PrevVy: 0.0,
				NeighborPx:    [4]float64{1.45, 0.0, 0.0, 0.0},
				NeighborPy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVx:    [4]float64{-0.9, 0.0, 0.0, 0.0},
				NeighborVy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborAlive: [4]int32{1, 1, 1, 1},
				NumNeighbors:  1,
				ObsTimeMs:     1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantCrit: 0,
			wantDead: 0,
			wantSvx:  0x3fe9da23ceea1ef0,
			wantSvy:  0xbfb5b1b03784f10f,
			wantNx:   0x3fa4ae830bee7f27,
			wantNy:   0xbf715af35f9d8da6,
			wantClr:  0x3fd755d0547af1f0,
			wantBM:   0x3f200c19e9e19800,
			wantTB:   0x3fb5b1b03784f10f,
		},
		{
			name: "recovery_unachievable",
			inp: SwarmInputGo{
				Px: 0.0, Py: 0.0, Vx: 1.6, Vy: 0.0,
				CmdVx: 1.6, CmdVy: 0.0, PrevVx: 1.6, PrevVy: 0.0,
				NeighborPx:    [4]float64{1.25, 0.0, 0.0, 0.0},
				NeighborPy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborVx:    [4]float64{-1.0, 0.0, 0.0, 0.0},
				NeighborVy:    [4]float64{0.0, 0.0, 0.0, 0.0},
				NeighborAlive: [4]int32{1, 1, 1, 1},
				NumNeighbors:  1,
				ObsTimeMs:     1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtRecoveryUnachievable,
			wantInt:  true,
			wantCrit: 0,
			wantDead: 0,
			wantSvx:  0x3ff6666666666667,
			wantSvy:  0x0,
			wantNx:   0x3fb1eb851eb851ec,
			wantNy:   0x0,
			wantClr:  0x3fc0a3d70a3d70a0,
			wantBM:   0xbfe2e147ae147ae4,
			wantTB:   0x0,
		},
	}

	assertBits := func(t *testing.T, label string, got float64, want uint64) {
		t.Helper()
		gb := math.Float64bits(got)
		if gb == want {
			return
		}
		if runtime.GOARCH == "arm64" {
			var diff uint64
			if gb > want {
				diff = gb - want
			} else {
				diff = want - gb
			}
			if diff <= 8 || math.Abs(got-math.Float64frombits(want)) <= 1e-12 {
				return
			}
		}
		t.Errorf("%s bit mismatch: got 0x%x, want 0x%x", label, gb, want)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalSwarmShield(cfg, tc.inp)
			if got.StatusCode != tc.wantCode || got.Intervened != tc.wantInt {
				t.Fatalf("status/intervened mismatch: got (%d, %v), want (%d, %v)", got.StatusCode, got.Intervened, tc.wantCode, tc.wantInt)
			}
			if got.CriticalNeighborIdx != tc.wantCrit || got.DeadNeighborCount != tc.wantDead {
				t.Fatalf("crit/dead mismatch: got (%d, %d), want (%d, %d)", got.CriticalNeighborIdx, got.DeadNeighborCount, tc.wantCrit, tc.wantDead)
			}
			assertBits(t, "SafeVx", got.SafeVx, tc.wantSvx)
			assertBits(t, "SafeVy", got.SafeVy, tc.wantSvy)
			assertBits(t, "PredictedNextPx", got.PredictedNextPx, tc.wantNx)
			assertBits(t, "PredictedNextPy", got.PredictedNextPy, tc.wantNy)
			assertBits(t, "MinClearanceM", got.MinClearanceM, tc.wantClr)
			assertBits(t, "MinBrakingMarginM", got.MinBrakingMarginM, tc.wantBM)
			assertBits(t, "TieBreakDeflectionMS", got.TieBreakDeflectionMS, tc.wantTB)
		})
	}
}

func TestSwarmShieldNonFiniteFailClosed(t *testing.T) {
	cfg := defaultSwarmConfigGo()
	badInputs := []SwarmInputGo{
		{
			Px: math.NaN(), Py: 0.0, Vx: 0.0, Vy: 0.0,
			CmdVx: 0.0, CmdVy: 0.0, PrevVx: 0.0, PrevVy: 0.0,
			NumNeighbors: 0, ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
		{
			Px: 0.0, Py: 0.0, Vx: 0.0, Vy: 0.0,
			CmdVx: math.Inf(1), CmdVy: 0.0, PrevVx: 0.0, PrevVy: 0.0,
			NumNeighbors: 0, ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
		{
			Px: 0.0, Py: 0.0, Vx: 0.0, Vy: 0.0,
			CmdVx: 0.0, CmdVy: 0.0, PrevVx: 0.0, PrevVy: 0.0,
			NeighborPx: [4]float64{math.Inf(-1), 0.0, 0.0, 0.0},
			NumNeighbors: 1, ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
		{
			Px: 0.0, Py: 0.0, Vx: 0.0, Vy: 0.0,
			CmdVx: 0.0, CmdVy: 0.0, PrevVx: 0.0, PrevVy: 0.0,
			NumNeighbors: 5, ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
	}

	for idx, inp := range badInputs {
		got := evalSwarmShield(cfg, inp)
		if got.StatusCode != rtFallbackNonFinite || !got.Intervened || got.SafeVx != 0.0 || got.SafeVy != 0.0 {
			t.Fatalf("case %d did not fail closed: %+v", idx, got)
		}
	}

	badCfg := cfg
	badCfg.MinSeparationM = -0.5
	gotCfg := evalSwarmShield(badCfg, SwarmInputGo{
		ObsTimeMs: 1000.0, NowMs: 1010.0,
	})
	if gotCfg.StatusCode != rtFallbackNonFinite || !gotCfg.Intervened {
		t.Fatalf("invalid config did not fail closed: %+v", gotCfg)
	}
}
