package main

import (
	"math"
	"runtime"
	"testing"
)

type surgicalGoldenCase struct {
	name     string
	inp      SurgicalInputGo
	wantCode int
	wantInt  bool
	wantSvx  uint64
	wantSvy  uint64
	wantSvz  uint64
	wantNx   uint64
	wantNy   uint64
	wantNz   uint64
	wantNvx  uint64
	wantNvy  uint64
	wantNvz  uint64
	wantClr  uint64
	wantMrg  uint64
	wantFs   uint64
}

func TestSurgicalShield4WayBitExactVectors(t *testing.T) {
	cfg := defaultSurgicalConfigGo()

	cases := []surgicalGoldenCase{
		{
			name: "nominal_accept",
			inp: SurgicalInputGo{
				XMM: 15.0, YMM: 2.0, ZMM: -1.0,
				VxMMS: 2.0, VyMMS: -1.0, VzMMS: 0.5,
				TipForceN: 1.2,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: 3.0, CmdVyMMS: -0.5, CmdVzMMS: 1.0,
				PrevVxMMS: 2.0, PrevVyMMS: -1.0, PrevVzMMS: 0.5,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: false,
			},
			wantCode: rtAccepted,
			wantInt:  false,
			wantSvx:  0x4008000000000000,
			wantSvy:  0xbfe0000000000000,
			wantSvz:  0x3ff0000000000000,
			wantNx:   0x402e0ccccccccccd,
			wantNy:   0x3fffe147ae147ae1,
			wantNz:   0xbfefc28f5c28f5c3,
			wantNvx:  0x4008000000000000,
			wantNvy:  0xbfe0000000000000,
			wantNvz:  0x3ff0000000000000,
			wantClr:  0x402260c4addf907e,
			wantMrg:  0x402260c4addf907e,
			wantFs:   0x3ff0000000000000,
		},
		{
			name: "estop_fail_closed",
			inp: SurgicalInputGo{
				XMM: 12.0, YMM: 0.0, ZMM: 0.0,
				VxMMS: 1.5, VyMMS: 0.0, VzMMS: 0.0,
				TipForceN: 0.5,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: 2.0, CmdVyMMS: 0.0, CmdVzMMS: 0.0,
				PrevVxMMS: 1.5, PrevVyMMS: 0.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: true,
			},
			wantCode: rtFallbackEstop,
			wantInt:  true,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantSvz:  0x0,
			wantNx:   0x402803d70a3d70a4,
			wantNy:   0x0,
			wantNz:   0x0,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantClr:  0x401807ae147ae148,
			wantMrg:  0x401807ae147ae148,
			wantFs:   0x0,
		},
		{
			name: "stale_fail_closed",
			inp: SurgicalInputGo{
				XMM: 12.0, YMM: 0.0, ZMM: 0.0,
				VxMMS: 1.5, VyMMS: 0.0, VzMMS: 0.0,
				TipForceN: 0.5,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: 2.0, CmdVyMMS: 0.0, CmdVzMMS: 0.0,
				PrevVxMMS: 1.5, PrevVyMMS: 0.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1030.0, EstopTripped: false,
			},
			wantCode: rtFallbackStale,
			wantInt:  true,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantSvz:  0x0,
			wantNx:   0x402803d70a3d70a4,
			wantNy:   0x0,
			wantNz:   0x0,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantClr:  0x401807ae147ae148,
			wantMrg:  0x401807ae147ae148,
			wantFs:   0x0,
		},
		{
			name: "bounds_fail_closed",
			inp: SurgicalInputGo{
				XMM: 12.0, YMM: 0.0, ZMM: 0.0,
				VxMMS: 1.0, VyMMS: 0.0, VzMMS: 0.0,
				TipForceN: 0.5,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: 26.0, CmdVyMMS: 0.0, CmdVzMMS: 0.0,
				PrevVxMMS: 23.0, PrevVyMMS: 0.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: false,
			},
			wantCode: rtFallbackBounds,
			wantInt:  true,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantSvz:  0x0,
			wantNx:   0x4028028f5c28f5c3,
			wantNy:   0x0,
			wantNz:   0x0,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantClr:  0x4018051eb851eb86,
			wantMrg:  0x4018051eb851eb86,
			wantFs:   0x0,
		},
		{
			name: "tremor_rate_fail_closed",
			inp: SurgicalInputGo{
				XMM: 12.0, YMM: 0.0, ZMM: 0.0,
				VxMMS: 1.0, VyMMS: 0.0, VzMMS: 0.0,
				TipForceN: 0.5,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: 8.0, CmdVyMMS: 0.0, CmdVzMMS: 0.0,
				PrevVxMMS: 1.0, PrevVyMMS: 0.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: false,
			},
			wantCode: rtFallbackRate,
			wantInt:  true,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantSvz:  0x0,
			wantNx:   0x4028028f5c28f5c3,
			wantNy:   0x0,
			wantNz:   0x0,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantClr:  0x4018051eb851eb86,
			wantMrg:  0x4018051eb851eb86,
			wantFs:   0x0,
		},
		{
			name: "tip_force_attenuated_filtered",
			inp: SurgicalInputGo{
				XMM: 15.0, YMM: 0.0, ZMM: 0.0,
				VxMMS: 4.0, VyMMS: 2.0, VzMMS: 0.0,
				TipForceN: 4.0,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: 4.0, CmdVyMMS: 2.0, CmdVzMMS: 0.0,
				PrevVxMMS: 4.0, PrevVyMMS: 2.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSvx:  0x4000000000000000,
			wantSvy:  0x3ff0000000000000,
			wantSvz:  0x0,
			wantNx:   0x402e0f5c28f5c28f,
			wantNy:   0x3f8eb851eb851eb8,
			wantNz:   0x0,
			wantNvx:  0x4000000000000000,
			wantNvy:  0x3ff0000000000000,
			wantNvz:  0x0,
			wantClr:  0x40220f5d241da95e,
			wantMrg:  0x40220f5d241da95e,
			wantFs:   0x3fe0000000000000,
		},
		{
			name: "tip_force_blocked_filtered",
			inp: SurgicalInputGo{
				XMM: 15.0, YMM: 0.0, ZMM: 0.0,
				VxMMS: 4.0, VyMMS: 2.0, VzMMS: 0.0,
				TipForceN: 5.2,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: 4.0, CmdVyMMS: 2.0, CmdVzMMS: 0.0,
				PrevVxMMS: 4.0, PrevVyMMS: 2.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantSvz:  0x0,
			wantNx:   0x402e0a3d70a3d70a,
			wantNy:   0x3f847ae147ae147b,
			wantNz:   0x0,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantClr:  0x40220a3de056d353,
			wantMrg:  0x40220a3de056d353,
			wantFs:   0x0,
		},
		{
			name: "vf_cbf_projected_filtered",
			inp: SurgicalInputGo{
				XMM: 6.3, YMM: 0.0, ZMM: 0.0,
				VxMMS: -2.0, VyMMS: 4.0, VzMMS: 0.0,
				TipForceN: 1.0,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: -10.0, CmdVyMMS: 4.0, CmdVzMMS: 0.0,
				PrevVxMMS: -6.0, PrevVyMMS: 4.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSvx:  0x0,
			wantSvy:  0x4010000000000000,
			wantSvz:  0x0,
			wantNx:   0x401928f5c28f5c29,
			wantNy:   0x3fa47ae147ae147b,
			wantNz:   0x0,
			wantNvx:  0x0,
			wantNvy:  0x4010000000000000,
			wantNvz:  0x0,
			wantClr:  0x3fd291719c846760,
			wantMrg:  0x3fd291719c846760,
			wantFs:   0x3ff0000000000000,
		},
		{
			name: "vf_cbf_zeroed_filtered",
			inp: SurgicalInputGo{
				XMM: 6.005, YMM: 0.0, ZMM: 0.0,
				VxMMS: -1.2, VyMMS: 0.0, VzMMS: 0.0,
				TipForceN: 1.0,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: -2.0, CmdVyMMS: 2.0, CmdVzMMS: 0.0,
				PrevVxMMS: -1.2, PrevVyMMS: 0.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantSvz:  0x0,
			wantNx:   0x4017fef9db22d0e5,
			wantNy:   0x0,
			wantNz:   0x0,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantClr:  0xbf50624dd2f1b000,
			wantMrg:  0xbf50624dd2f1b000,
			wantFs:   0x3ff0000000000000,
		},
		{
			name: "recovery_unachievable",
			inp: SurgicalInputGo{
				XMM: 6.05, YMM: 0.0, ZMM: 0.0,
				VxMMS: -10.0, VyMMS: 0.0, VzMMS: 0.0,
				TipForceN: 1.0,
				NfXMM:     0.0, NfYMM: 0.0, NfZMM: 0.0, NfRadiusMM: 5.0,
				CmdVxMMS: -6.0, CmdVyMMS: 0.0, CmdVzMMS: 0.0,
				PrevVxMMS: -10.0, PrevVyMMS: 0.0, PrevVzMMS: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1005.0, EstopTripped: false,
			},
			wantCode: rtRecoveryUnachievable,
			wantInt:  true,
			wantSvx:  0x0,
			wantSvy:  0x0,
			wantSvz:  0x0,
			wantNx:   0x4018000000000000,
			wantNy:   0x0,
			wantNz:   0x0,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantClr:  0x0,
			wantMrg:  0x0,
			wantFs:   0x0,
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
			got := evalSurgicalShield(cfg, tc.inp)
			if got.StatusCode != tc.wantCode || got.Intervened != tc.wantInt {
				t.Fatalf("status/intervened mismatch: got (%d, %v), want (%d, %v)", got.StatusCode, got.Intervened, tc.wantCode, tc.wantInt)
			}
			assertBits(t, "SafeVxMMS", got.SafeVxMMS, tc.wantSvx)
			assertBits(t, "SafeVyMMS", got.SafeVyMMS, tc.wantSvy)
			assertBits(t, "SafeVzMMS", got.SafeVzMMS, tc.wantSvz)
			assertBits(t, "PredictedNextXMM", got.PredictedNextXMM, tc.wantNx)
			assertBits(t, "PredictedNextYMM", got.PredictedNextYMM, tc.wantNy)
			assertBits(t, "PredictedNextZMM", got.PredictedNextZMM, tc.wantNz)
			assertBits(t, "PredictedNextVxMMS", got.PredictedNextVxMMS, tc.wantNvx)
			assertBits(t, "PredictedNextVyMMS", got.PredictedNextVyMMS, tc.wantNvy)
			assertBits(t, "PredictedNextVzMMS", got.PredictedNextVzMMS, tc.wantNvz)
			assertBits(t, "VfClearanceMM", got.VfClearanceMM, tc.wantClr)
			assertBits(t, "VfMarginMM", got.VfMarginMM, tc.wantMrg)
			assertBits(t, "ForceScale", got.ForceScale, tc.wantFs)
		})
	}
}

func TestSurgicalShieldNonFiniteFailClosed(t *testing.T) {
	cfg := defaultSurgicalConfigGo()
	badInputs := []SurgicalInputGo{
		{
			XMM: math.NaN(), NfRadiusMM: 5.0, ObsTimeMs: 1000.0, NowMs: 1005.0,
		},
		{
			XMM: 12.0, TipForceN: math.Inf(1), NfRadiusMM: 5.0, ObsTimeMs: 1000.0, NowMs: 1005.0,
		},
		{
			XMM: 12.0, CmdVxMMS: math.Inf(-1), NfRadiusMM: 5.0, ObsTimeMs: 1000.0, NowMs: 1005.0,
		},
		{
			XMM: 12.0, NfRadiusMM: -1.0, ObsTimeMs: 1000.0, NowMs: 1005.0,
		},
	}

	for idx, inp := range badInputs {
		got := evalSurgicalShield(cfg, inp)
		if got.StatusCode != rtFallbackNonFinite || !got.Intervened ||
			got.SafeVxMMS != 0.0 || got.SafeVyMMS != 0.0 || got.SafeVzMMS != 0.0 ||
			got.ForceScale != 0.0 {
			t.Fatalf("case %d did not fail closed with zero velocity: %+v", idx, got)
		}
	}

	badCfg := cfg
	badCfg.ForceWarnN = 6.0 // >= MaxTipForceN=5.0
	gotCfg := evalSurgicalShield(badCfg, SurgicalInputGo{
		XMM: 12.0, NfRadiusMM: 5.0, ObsTimeMs: 1000.0, NowMs: 1005.0,
	})
	if gotCfg.StatusCode != rtFallbackNonFinite || !gotCfg.Intervened || gotCfg.SafeVxMMS != 0.0 {
		t.Fatalf("invalid config did not fail closed: %+v", gotCfg)
	}
}
