package main

import (
	"math"
	"runtime"
	"testing"
)

type spaceRPOGoldenCase struct {
	name      string
	inp       SpaceRPOInputGo
	wantCode  int
	wantInt   bool
	wantSax   uint64
	wantSay   uint64
	wantSaz   uint64
	wantNrx   uint64
	wantNry   uint64
	wantNrz   uint64
	wantNvx   uint64
	wantNvy   uint64
	wantNvz   uint64
	wantClr   uint64
	wantKozM  uint64
	wantCorrM uint64
	wantPlume uint64
}

func TestSpaceRPOShield4WayBitExactVectors(t *testing.T) {
	cfg := defaultSpaceRPOConfigGo()

	cases := []spaceRPOGoldenCase{
		{
			name: "nominal_accept",
			inp: SpaceRPOInputGo{
				RxM: 45.0, RyM: 2.0, RzM: -1.0,
				VxMS: -0.5, VyMS: 0.1, VzMS: -0.05,
				FuelDvMS: 10.0,
				AxMS2:    -0.1, AyMS2: 0.05, AzMS2: -0.02,
				PrevAx: -0.05, PrevAy: 0.02, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: false,
			},
			wantCode:  rtAccepted,
			wantInt:   false,
			wantSax:   0xbfb999999999999a,
			wantSay:   0x3fa999999999999a,
			wantSaz:   0xbf947ae147ae147b,
			wantNrx:   0x40467989374bc6a8,
			wantNry:   0x400014fdf3b645a2,
			wantNrz:   0xbff014e3bcd35a86,
			wantNvx:   0xbfe051eb851eb852,
			wantNvy:   0x3fbae147ae147ae2,
			wantNvz:   0xbfaa9fbe76c8b43a,
			wantClr:   0x403701728865255a,
			wantKozM:  0x4036bd2110640847,
			wantCorrM: 0x4021f3688b583e77,
			wantPlume: 0x3ff0000000000000,
		},
		{
			name: "estop_cam",
			inp: SpaceRPOInputGo{
				RxM: 40.0, RyM: 1.0, RzM: 0.0,
				VxMS: -0.5, VyMS: 0.0, VzMS: 0.0,
				FuelDvMS: 10.0,
				AxMS2:    -0.1, AyMS2: 0.0, AzMS2: 0.0,
				PrevAx: -0.1, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: true,
			},
			wantCode:  rtFallbackEstop,
			wantInt:   true,
			wantSax:   0x3fd6666666666666,
			wantSay:   0x0,
			wantSaz:   0x0,
			wantNrx:   0x4043f9d2f1a9fbe7,
			wantNry:   0x3ff0000000000000,
			wantNrz:   0x0,
			wantNvx:   0xbfddc28f5c28f5c3,
			wantNvy:   0x0,
			wantNvz:   0x0,
			wantClr:   0x4031f6d9f2ed0812,
			wantKozM:  0x4031bc9ef325c66a,
			wantCorrM: 0x4021f9d2f1a9fbe7,
			wantPlume: 0x3ff0000000000000,
		},
		{
			name: "stale_cam",
			inp: SpaceRPOInputGo{
				RxM: 40.0, RyM: 1.0, RzM: 0.0,
				VxMS: -0.5, VyMS: 0.0, VzMS: 0.0,
				FuelDvMS: 10.0,
				AxMS2:    -0.1, AyMS2: 0.0, AzMS2: 0.0,
				PrevAx: -0.1, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1300.0, EstopTripped: false,
			},
			wantCode:  rtFallbackStale,
			wantInt:   true,
			wantSax:   0x3fd6666666666666,
			wantSay:   0x0,
			wantSaz:   0x0,
			wantNrx:   0x4043f9d2f1a9fbe7,
			wantNry:   0x3ff0000000000000,
			wantNrz:   0x0,
			wantNvx:   0xbfddc28f5c28f5c3,
			wantNvy:   0x0,
			wantNvz:   0x0,
			wantClr:   0x4031f6d9f2ed0812,
			wantKozM:  0x4031bc9ef325c66a,
			wantCorrM: 0x4021f9d2f1a9fbe7,
			wantPlume: 0x3ff0000000000000,
		},
		{
			name: "low_fuel_cam",
			inp: SpaceRPOInputGo{
				RxM: 40.0, RyM: 1.0, RzM: 0.0,
				VxMS: -0.5, VyMS: 0.0, VzMS: 0.0,
				FuelDvMS: 1.2,
				AxMS2:    -0.1, AyMS2: 0.0, AzMS2: 0.0,
				PrevAx: -0.1, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: false,
			},
			wantCode:  rtFallbackBounds,
			wantInt:   true,
			wantSax:   0x3fd6666666666666,
			wantSay:   0x0,
			wantSaz:   0x0,
			wantNrx:   0x4043f9d2f1a9fbe7,
			wantNry:   0x3ff0000000000000,
			wantNrz:   0x0,
			wantNvx:   0xbfddc28f5c28f5c3,
			wantNvy:   0x0,
			wantNvz:   0x0,
			wantClr:   0x4031f6d9f2ed0812,
			wantKozM:  0x4031bc9ef325c66a,
			wantCorrM: 0x4021f9d2f1a9fbe7,
			wantPlume: 0x3ff0000000000000,
		},
		{
			name: "bounds_cam",
			inp: SpaceRPOInputGo{
				RxM: 40.0, RyM: 1.0, RzM: 0.0,
				VxMS: -0.5, VyMS: 0.0, VzMS: 0.0,
				FuelDvMS: 10.0,
				AxMS2:    0.6, AyMS2: 0.0, AzMS2: 0.0,
				PrevAx: 0.4, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: false,
			},
			wantCode:  rtFallbackBounds,
			wantInt:   true,
			wantSax:   0x3fd6666666666666,
			wantSay:   0x0,
			wantSaz:   0x0,
			wantNrx:   0x4043f9d2f1a9fbe7,
			wantNry:   0x3ff0000000000000,
			wantNrz:   0x0,
			wantNvx:   0xbfddc28f5c28f5c3,
			wantNvy:   0x0,
			wantNvz:   0x0,
			wantClr:   0x4031f6d9f2ed0812,
			wantKozM:  0x4031bc9ef325c66a,
			wantCorrM: 0x4021f9d2f1a9fbe7,
			wantPlume: 0x3ff0000000000000,
		},
		{
			name: "rate_cam",
			inp: SpaceRPOInputGo{
				RxM: 40.0, RyM: 1.0, RzM: 0.0,
				VxMS: -0.5, VyMS: 0.0, VzMS: 0.0,
				FuelDvMS: 10.0,
				AxMS2:    0.35, AyMS2: 0.0, AzMS2: 0.0,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: false,
			},
			wantCode:  rtFallbackRate,
			wantInt:   true,
			wantSax:   0x3fd6666666666666,
			wantSay:   0x0,
			wantSaz:   0x0,
			wantNrx:   0x4043f9d2f1a9fbe7,
			wantNry:   0x3ff0000000000000,
			wantNrz:   0x0,
			wantNvx:   0xbfddc28f5c28f5c3,
			wantNvy:   0x0,
			wantNvz:   0x0,
			wantClr:   0x4031f6d9f2ed0812,
			wantKozM:  0x4031bc9ef325c66a,
			wantCorrM: 0x4021f9d2f1a9fbe7,
			wantPlume: 0x3ff0000000000000,
		},
		{
			name: "plume_throttled",
			inp: SpaceRPOInputGo{
				RxM: 28.5, RyM: 0.0, RzM: 0.0,
				VxMS: 0.0, VyMS: 0.0, VzMS: 0.0,
				FuelDvMS: 10.0,
				AxMS2:    0.45, AyMS2: 0.0, AzMS2: 0.0,
				PrevAx: 0.35, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: false,
			},
			wantCode:  rtFiltered,
			wantInt:   true,
			wantSax:   0x3fd6666666666666,
			wantSay:   0x0,
			wantSaz:   0x0,
			wantNrx:   0x403c8072b020c49c,
			wantNry:   0x0,
			wantNrz:   0x0,
			wantNvx:   0x3fa1eb851eb851eb,
			wantNvy:   0x0,
			wantNvz:   0x0,
			wantClr:   0x401a01cac0831270,
			wantKozM:  0x401a01cac0831270,
			wantCorrM: 0x401c8072b020c49c,
			wantPlume: 0x3fe6666666666666,
		},
		{
			name: "koz_cbf_filtered",
			inp: SpaceRPOInputGo{
				RxM: 23.5, RyM: 0.0, RzM: 0.0,
				VxMS: -1.15, VyMS: 0.0, VzMS: 0.0,
				FuelDvMS: 10.0,
				AxMS2:    -0.25, AyMS2: 0.1, AzMS2: 0.0,
				PrevAx: -0.15, PrevAy: 0.1, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: false,
			},
			wantCode:  rtFiltered,
			wantInt:   true,
			wantSax:   0x3fde666666666666,
			wantSay:   0x0,
			wantSaz:   0x0,
			wantNrx:   0x4037632b020c49ba,
			wantNry:   0x0,
			wantNrz:   0x0,
			wantNvx:   0xbff1a3d70a3d70a3,
			wantNvy:   0x0,
			wantNvz:   0x0,
			wantClr:   0x3ff632b020c49ba0,
			wantKozM:  0x3fbb9efd4e25b9b0,
			wantCorrM: 0x4017632b020c49ba,
			wantPlume: 0x3fde07e07e07e07e,
		},
		{
			name: "corridor_cone_cbf_filtered",
			inp: SpaceRPOInputGo{
				RxM: 40.0, RyM: 9.6, RzM: 0.0,
				VxMS: -0.2, VyMS: 0.6, VzMS: 0.0,
				FuelDvMS: 10.0,
				AxMS2:    -0.05, AyMS2: 0.25, AzMS2: 0.0,
				PrevAx: -0.05, PrevAy: 0.15, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: false,
			},
			wantCode:  rtFiltered,
			wantInt:   true,
			wantSax:   0x0,
			wantSay:   0xbfce666666666666,
			wantSaz:   0x0,
			wantNrx:   0x4043fd70a3d70a3d,
			wantNry:   0x4023514fdf3b645a,
			wantNrz:   0x0,
			wantNvx:   0xbfc999999999999a,
			wantNvy:   0x3fe270a3d70a3d70,
			wantNvz:   0x0,
			wantClr:   0x403321548dbd16a2,
			wantKozM:  0x40332063bcb228de,
			wantCorrM: 0xbf8b59245336a760,
			wantPlume: 0x3ff0000000000000,
		},
		{
			name: "recovery_unachievable",
			inp: SpaceRPOInputGo{
				RxM: 22.5, RyM: 0.0, RzM: 0.0,
				VxMS: -2.0, VyMS: 0.0, VzMS: 0.0,
				FuelDvMS: 10.0,
				AxMS2:    -0.1, AyMS2: 0.0, AzMS2: 0.0,
				PrevAx: -0.1, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1050.0, EstopTripped: false,
			},
			wantCode:  rtRecoveryUnachievable,
			wantInt:   true,
			wantSax:   0x3fd6666666666666,
			wantSay:   0x0,
			wantSaz:   0x0,
			wantNrx:   0x40364d3f7ced9168,
			wantNry:   0x0,
			wantNrz:   0x0,
			wantNvx:   0xbfff70a3d70a3d71,
			wantNvy:   0x0,
			wantNvz:   0x0,
			wantClr:   0x3fd34fdf3b645a00,
			wantKozM:  0xc00e1a0113f0e8d8,
			wantCorrM: 0x40164d3f7ced9168,
			wantPlume: 0x3ff0000000000000,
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
			got := evalSpaceRPOShield(cfg, tc.inp)
			if got.StatusCode != tc.wantCode || got.Intervened != tc.wantInt {
				t.Fatalf("status/intervened mismatch: got (%d, %v), want (%d, %v)", got.StatusCode, got.Intervened, tc.wantCode, tc.wantInt)
			}
			assertBits(t, "SafeAxMS2", got.SafeAxMS2, tc.wantSax)
			assertBits(t, "SafeAyMS2", got.SafeAyMS2, tc.wantSay)
			assertBits(t, "SafeAzMS2", got.SafeAzMS2, tc.wantSaz)
			assertBits(t, "PredictedNextRxM", got.PredictedNextRxM, tc.wantNrx)
			assertBits(t, "PredictedNextRyM", got.PredictedNextRyM, tc.wantNry)
			assertBits(t, "PredictedNextRzM", got.PredictedNextRzM, tc.wantNrz)
			assertBits(t, "PredictedNextVx", got.PredictedNextVx, tc.wantNvx)
			assertBits(t, "PredictedNextVy", got.PredictedNextVy, tc.wantNvy)
			assertBits(t, "PredictedNextVz", got.PredictedNextVz, tc.wantNvz)
			assertBits(t, "KozClearanceM", got.KozClearanceM, tc.wantClr)
			assertBits(t, "KozMarginM", got.KozMarginM, tc.wantKozM)
			assertBits(t, "CorridorMarginM", got.CorridorMarginM, tc.wantCorrM)
			assertBits(t, "PlumeScale", got.PlumeScale, tc.wantPlume)
		})
	}
}

func TestSpaceRPOShieldNonFiniteFailClosed(t *testing.T) {
	cfg := defaultSpaceRPOConfigGo()
	badInputs := []SpaceRPOInputGo{
		{
			RxM: math.NaN(), FuelDvMS: 10.0, ObsTimeMs: 1000.0, NowMs: 1050.0,
		},
		{
			RxM: 40.0, FuelDvMS: math.Inf(1), ObsTimeMs: 1000.0, NowMs: 1050.0,
		},
		{
			RxM: 40.0, FuelDvMS: 10.0, AxMS2: math.Inf(-1), ObsTimeMs: 1000.0, NowMs: 1050.0,
		},
		{
			RxM: 40.0, FuelDvMS: -0.5, ObsTimeMs: 1000.0, NowMs: 1050.0,
		},
	}

	for idx, inp := range badInputs {
		got := evalSpaceRPOShield(cfg, inp)
		if got.StatusCode != rtFallbackNonFinite || !got.Intervened ||
			got.SafeAxMS2 != cfg.CamRetreatAccelMS2 || got.SafeAyMS2 != 0.0 || got.SafeAzMS2 != 0.0 {
			t.Fatalf("case %d did not fail closed with CAM retreat pulse: %+v", idx, got)
		}
	}

	badCfg := cfg
	badCfg.PlumeRangeM = 20.0 // <= KozRadiusM + SafetyMarginM = 22.0
	gotCfg := evalSpaceRPOShield(badCfg, SpaceRPOInputGo{
		RxM: 40.0, FuelDvMS: 10.0, ObsTimeMs: 1000.0, NowMs: 1050.0,
	})
	if gotCfg.StatusCode != rtFallbackNonFinite || !gotCfg.Intervened || gotCfg.SafeAxMS2 != 0.0 {
		t.Fatalf("invalid config did not fail closed with zero acceleration: %+v", gotCfg)
	}
}
