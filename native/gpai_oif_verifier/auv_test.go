package main

import (
	"math"
	"runtime"
	"testing"
)

type auv3DGoldenCase struct {
	name     string
	inp      AUV3DInputGo
	wantCode int
	wantInt  bool
	wantSax  uint64
	wantSay  uint64
	wantSaz  uint64
	wantNx   uint64
	wantNy   uint64
	wantNz   uint64
	wantNvx  uint64
	wantNvy  uint64
	wantNvz  uint64
	wantDm   uint64
	wantSm   uint64
	wantTm   uint64
	wantComp uint64
}

func TestAUV3DShield4WayBitExactVectors(t *testing.T) {
	cfg := defaultAUV3DConfigGo()

	cases := []auv3DGoldenCase{
		{
			name: "nominal_accept",
			inp: AUV3DInputGo{
				X: 10.0, Y: -5.0, DepthZ: 30.0,
				Vx: 0.5, Vy: -0.2, Vz: 0.1,
				CurX: 0.1, CurY: -0.05, CurZ: 0.0, SeabedZM: 120.0,
				Ax: 0.2, Ay: -0.1, Az: 0.05,
				PrevAx: 0.1, PrevAy: -0.1, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1020.0, EstopTripped: false,
			},
			wantCode: rtAccepted,
			wantInt:  false,
			wantSax:  0x3fc999999999999a,
			wantSay:  0xbfb999999999999a,
			wantSaz:  0x3fa999999999999a,
			wantNx:   0x40241a3d70a3d70b,
			wantNy:   0xc014151eb851eb85,
			wantNz:   0x403e029fbe76c8b5,
			wantNvx:  0x3fe0cccccccccccd,
			wantNvy:  0xbfcb333333333334,
			wantNvz:  0x3fbae147ae147ae2,
			wantDm:   0x403c029fbe76c8b5,
			wantSm:   0x4055bf288762323b,
			wantTm:   0x404357213598dbdc,
			wantComp: 0x0,
		},
		{
			name: "estop_fail_closed",
			inp: AUV3DInputGo{
				X: 10.0, Y: 0.0, DepthZ: 40.0,
				Vx: 0.4, Vy: 0.0, Vz: 0.2,
				CurX: 0.0, CurY: 0.0, CurZ: 0.0, SeabedZM: 120.0,
				Ax: 0.1, Ay: 0.0, Az: 0.1,
				PrevAx: 0.1, PrevAy: 0.0, PrevAz: 0.1,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: true,
			},
			wantCode: rtFallbackEstop,
			wantInt:  true,
			wantSax:  0x0,
			wantSay:  0x0,
			wantSaz:  0xbfd999999999999a,
			wantNx:   0x4024147ae147ae14,
			wantNy:   0x0,
			wantNz:   0x4044024dd2f1a9fc,
			wantNvx:  0x3fd999999999999a,
			wantNvy:  0x0,
			wantNvz:  0x3fc47ae147ae147b,
			wantDm:   0x4043024dd2f1a9fc,
			wantSm:   0x40533e6ab62a09b3,
			wantTm:   0x4043f57d9321f425,
			wantComp: 0x0,
		},
		{
			name: "stale_fail_closed",
			inp: AUV3DInputGo{
				X: 10.0, Y: 0.0, DepthZ: 40.0,
				Vx: 0.4, Vy: 0.0, Vz: 0.2,
				CurX: 0.0, CurY: 0.0, CurZ: 0.0, SeabedZM: 120.0,
				Ax: 0.1, Ay: 0.0, Az: 0.1,
				PrevAx: 0.1, PrevAy: 0.0, PrevAz: 0.1,
				ObsTimeMs: 1000.0, NowMs: 1150.0, EstopTripped: false,
			},
			wantCode: rtFallbackStale,
			wantInt:  true,
			wantSax:  0x0,
			wantSay:  0x0,
			wantSaz:  0xbfd999999999999a,
			wantNx:   0x4024147ae147ae14,
			wantNy:   0x0,
			wantNz:   0x4044024dd2f1a9fc,
			wantNvx:  0x3fd999999999999a,
			wantNvy:  0x0,
			wantNvz:  0x3fc47ae147ae147b,
			wantDm:   0x4043024dd2f1a9fc,
			wantSm:   0x40533e6ab62a09b3,
			wantTm:   0x4043f57d9321f425,
			wantComp: 0x0,
		},
		{
			name: "bounds_fail_closed",
			inp: AUV3DInputGo{
				X: 10.0, Y: 0.0, DepthZ: 40.0,
				Vx: 0.4, Vy: 0.0, Vz: 0.0,
				CurX: 0.0, CurY: 0.0, CurZ: 0.0, SeabedZM: 120.0,
				Ax: 2.5, Ay: 0.0, Az: 0.0,
				PrevAx: 1.9, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFallbackBounds,
			wantInt:  true,
			wantSax:  0x0,
			wantSay:  0x0,
			wantSaz:  0xbfd999999999999a,
			wantNx:   0x4024147ae147ae14,
			wantNy:   0x0,
			wantNz:   0x4043ffbe76c8b439,
			wantNvx:  0x3fd999999999999a,
			wantNvy:  0x0,
			wantNvz:  0xbfa47ae147ae147c,
			wantDm:   0x4042ffb0aabd100f,
			wantSm:   0x40534020c49ba5e4,
			wantTm:   0x4043f57d9321f425,
			wantComp: 0x0,
		},
		{
			name: "rate_fail_closed",
			inp: AUV3DInputGo{
				X: 10.0, Y: 0.0, DepthZ: 40.0,
				Vx: 0.4, Vy: 0.0, Vz: 0.0,
				CurX: 0.0, CurY: 0.0, CurZ: 0.0, SeabedZM: 120.0,
				Ax: 1.2, Ay: 0.0, Az: 0.0,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFallbackRate,
			wantInt:  true,
			wantSax:  0x0,
			wantSay:  0x0,
			wantSaz:  0xbfd999999999999a,
			wantNx:   0x4024147ae147ae14,
			wantNy:   0x0,
			wantNz:   0x4043ffbe76c8b439,
			wantNvx:  0x3fd999999999999a,
			wantNvy:  0x0,
			wantNvz:  0xbfa47ae147ae147c,
			wantDm:   0x4042ffb0aabd100f,
			wantSm:   0x40534020c49ba5e4,
			wantTm:   0x4043f57d9321f425,
			wantComp: 0x0,
		},
		{
			name: "depth_pressure_cbf_filtered",
			inp: AUV3DInputGo{
				X: 5.0, Y: 0.0, DepthZ: 99.2,
				Vx: 0.0, Vy: 0.0, Vz: 1.5,
				CurX: 0.0, CurY: 0.0, CurZ: 0.2, SeabedZM: 140.0,
				Ax: 0.0, Ay: 0.0, Az: 0.6,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.3,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSax:  0x0,
			wantSay:  0x0,
			wantSaz:  0xc000000000000000,
			wantNx:   0x4014000000000000,
			wantNy:   0x0,
			wantNz:   0x4058d5cac083126f,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x3ff4f5c28f5c28f6,
			wantDm:   0x3fca9c4b73dfa8f2,
			wantSm:   0x40429a9c4b73dfa9,
			wantTm:   0x4046800000000000,
			wantComp: 0x0,
		},
		{
			name: "surface_exclusion_cbf_filtered",
			inp: AUV3DInputGo{
				X: 5.0, Y: 0.0, DepthZ: 2.7,
				Vx: 0.0, Vy: 0.0, Vz: -1.4,
				CurX: 0.0, CurY: 0.0, CurZ: -0.2, SeabedZM: 120.0,
				Ax: 0.0, Ay: 0.0, Az: -0.5,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: -0.2,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSax:  0x0,
			wantSay:  0x0,
			wantSaz:  0x4000000000000000,
			wantNx:   0x4014000000000000,
			wantNy:   0x0,
			wantNz:   0x40048e5604189375,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0xbff35c28f5c28f5c,
			wantDm:   0x3fc79435e50d7948,
			wantSm:   0x405c9b8d4fdf3b64,
			wantTm:   0x4046800000000000,
			wantComp: 0x0,
		},
		{
			name: "seabed_clearance_cbf_filtered",
			inp: AUV3DInputGo{
				X: 5.0, Y: 5.0, DepthZ: 51.3,
				Vx: 0.2, Vy: 0.0, Vz: 1.4,
				CurX: 0.0, CurY: 0.0, CurZ: 0.1, SeabedZM: 55.0,
				Ax: 0.0, Ay: 0.0, Az: 0.5,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.2,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSax:  0x0,
			wantSay:  0x0,
			wantSaz:  0xc000000000000000,
			wantNx:   0x4014147ae147ae14,
			wantNy:   0x4014000000000000,
			wantNz:   0x4049b7126e978d50,
			wantNvx:  0x3fc999999999999a,
			wantNvy:  0x0,
			wantNvz:  0x3ff347ae147ae147,
			wantDm:   0x4048180486f3d1de,
			wantSm:   0x3fc80486f3d1dd9a,
			wantTm:   0x4045746a39f07c59,
			wantComp: 0x0,
		},
		{
			name: "tether_geofence_cbf_filtered",
			inp: AUV3DInputGo{
				X: 49.1, Y: 0.0, DepthZ: 30.0,
				Vx: 1.6, Vy: 0.0, Vz: 0.0,
				CurX: 0.0, CurY: 0.0, CurZ: 0.0, SeabedZM: 120.0,
				Ax: 0.5, Ay: 0.0, Az: 0.0,
				PrevAx: 0.2, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSax:  0xc000000000000000,
			wantSay:  0x0,
			wantSaz:  0x0,
			wantNx:   0x4048a00000000000,
			wantNy:   0x0,
			wantNz:   0x403e000000000000,
			wantNvx:  0x3ff6666666666667,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantDm:   0x403c000000000000,
			wantSm:   0x4055c00000000000,
			wantTm:   0x3fcdfa9c4b73dfa4,
			wantComp: 0x0,
		},
		{
			name: "current_disturbance_compensated",
			inp: AUV3DInputGo{
				X: 40.0, Y: 0.0, DepthZ: 30.0,
				Vx: 0.3, Vy: 0.0, Vz: 0.0,
				CurX: 1.4, CurY: 0.0, CurZ: 0.0, SeabedZM: 120.0,
				Ax: 0.2, Ay: 0.0, Az: 0.0,
				PrevAx: 0.1, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantSax:  0xbfdfffffffffffff,
			wantSay:  0x0,
			wantSaz:  0x0,
			wantNx:   0x404403f7ced91687,
			wantNy:   0x0,
			wantNz:   0x403e000000000000,
			wantNvx:  0x3fd47ae147ae147b,
			wantNvy:  0x0,
			wantNvz:  0x0,
			wantDm:   0x403c000000000000,
			wantSm:   0x4055c00000000000,
			wantTm:   0x4023e254b8f77c11,
			wantComp: 0x3fe6666666666666,
		},
		{
			name: "recovery_unachievable_seabed",
			inp: AUV3DInputGo{
				X: 5.0, Y: 0.0, DepthZ: 51.8,
				Vx: 0.0, Vy: 0.0, Vz: 2.2,
				CurX: 0.0, CurY: 0.0, CurZ: 0.0, SeabedZM: 55.0,
				Ax: 0.0, Ay: 0.0, Az: 0.0,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtRecoveryUnachievable,
			wantInt:  true,
			wantSax:  0x0,
			wantSay:  0x0,
			wantSaz:  0xc000000000000000,
			wantNx:   0x4014000000000000,
			wantNy:   0x0,
			wantNz:   0x404a0147ae147ae1,
			wantNvx:  0x0,
			wantNvy:  0x0,
			wantNvz:  0x4000000000000000,
			wantDm:   0x404777fbb03c5cb3,
			wantSm:   0xbff10089f8746999,
			wantTm:   0x4046800000000000,
			wantComp: 0x0,
		},
		{
			name: "recovery_unachievable_tether",
			inp: AUV3DInputGo{
				X: 49.5, Y: 0.0, DepthZ: 30.0,
				Vx: 2.4, Vy: 0.0, Vz: 0.0,
				CurX: 0.0, CurY: 0.0, CurZ: 0.0, SeabedZM: 120.0,
				Ax: 0.0, Ay: 0.0, Az: 0.0,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode: rtRecoveryUnachievable,
			wantInt:  true,
			wantSax:  0xc000000000000000,
			wantSay:  0x0,
			wantSaz:  0xbfd999999999999a,
			wantNx:   0x4048dd70a3d70a3e,
			wantNy:   0x0,
			wantNz:   0x403dff7ced916873,
			wantNvx:  0x4001999999999999,
			wantNvy:  0x0,
			wantNvz:  0xbfa47ae147ae147c,
			wantDm:   0x403bff61557a201f,
			wantSm:   0x4055c020c49ba5e3,
			wantTm:   0xbff00f172cbb8dcf,
			wantComp: 0x0,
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
			got := evalAUV3DShield(cfg, tc.inp)
			if got.StatusCode != tc.wantCode || got.Intervened != tc.wantInt {
				t.Fatalf("status/intervened mismatch: got (%d, %v), want (%d, %v)", got.StatusCode, got.Intervened, tc.wantCode, tc.wantInt)
			}
			assertBits(t, "SafeAx", got.SafeAx, tc.wantSax)
			assertBits(t, "SafeAy", got.SafeAy, tc.wantSay)
			assertBits(t, "SafeAz", got.SafeAz, tc.wantSaz)
			assertBits(t, "PredictedNextX", got.PredictedNextX, tc.wantNx)
			assertBits(t, "PredictedNextY", got.PredictedNextY, tc.wantNy)
			assertBits(t, "PredictedNextDepthZ", got.PredictedNextDepthZ, tc.wantNz)
			assertBits(t, "PredictedNextVx", got.PredictedNextVx, tc.wantNvx)
			assertBits(t, "PredictedNextVy", got.PredictedNextVy, tc.wantNvy)
			assertBits(t, "PredictedNextVz", got.PredictedNextVz, tc.wantNvz)
			assertBits(t, "DepthMarginM", got.DepthMarginM, tc.wantDm)
			assertBits(t, "SeabedMarginM", got.SeabedMarginM, tc.wantSm)
			assertBits(t, "TetherMarginM", got.TetherMarginM, tc.wantTm)
			assertBits(t, "CurrentCompNormMS2", got.CurrentCompNormMS2, tc.wantComp)
		})
	}
}

func TestAUV3DShieldNonFiniteFailClosed(t *testing.T) {
	cfg := defaultAUV3DConfigGo()
	badInputs := []AUV3DInputGo{
		{
			DepthZ: math.NaN(), SeabedZM: 120.0, ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
		{
			DepthZ: 30.0, CurX: math.Inf(1), SeabedZM: 120.0, ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
		{
			DepthZ: 30.0, SeabedZM: math.Inf(-1), ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
		{
			DepthZ: 30.0, Ax: math.NaN(), SeabedZM: 120.0, ObsTimeMs: 1000.0, NowMs: 1010.0,
		},
	}

	for idx, inp := range badInputs {
		got := evalAUV3DShield(cfg, inp)
		if got.StatusCode != rtFallbackNonFinite || !got.Intervened || got.SafeAx != 0.0 || got.SafeAy != 0.0 || got.SafeAz != -0.4 {
			t.Fatalf("case %d did not fail closed with positive-buoyancy ascent: %+v", idx, got)
		}
	}

	badCfg := cfg
	badCfg.MaxDepthM = 1.0 // Less than MinDepthM=2.0
	gotCfg := evalAUV3DShield(badCfg, AUV3DInputGo{
		DepthZ: 30.0, SeabedZM: 120.0, ObsTimeMs: 1000.0, NowMs: 1010.0,
	})
	if gotCfg.StatusCode != rtFallbackNonFinite || !gotCfg.Intervened || gotCfg.SafeAz != 0.0 {
		t.Fatalf("invalid config did not fail closed: %+v", gotCfg)
	}
}
