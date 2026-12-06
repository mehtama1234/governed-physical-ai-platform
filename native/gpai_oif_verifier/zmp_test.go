package main

import (
	"math"
	"runtime"
	"testing"
)

type humanoidZMPGoldenCase struct {
	name       string
	inp        HumanoidZMPInputGo
	wantCode   int
	wantInt    bool
	wantFx     uint64
	wantFy     uint64
	wantFz     uint64
	wantZmpX   uint64
	wantZmpY   uint64
	wantFricM  uint64
	wantZmpM   uint64
}

func TestHumanoidZMPShield4WayBitExactVectors(t *testing.T) {
	cfg := defaultHumanoidZMPConfigGo()

	cases := []humanoidZMPGoldenCase{
		{
			name: "nominal_accept",
			inp: HumanoidZMPInputGo{
				ComX: 0.02, ComY: -0.01, ComVx: 0.1, ComVy: -0.05,
				ProposedFx: 10.0, ProposedFy: -5.0, ProposedFz: 640.0,
				PrevFx: 0.0, PrevFy: 0.0, PrevFz: 637.65,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:  rtAccepted,
			wantInt:   false,
			wantFx:    0x4024000000000000,
			wantFy:    0xc014000000000000,
			wantFz:    0x4084000000000000,
			wantZmpX:  0x3f81dc7ea924c896,
			wantZmpY:  0xbf71dc7ea924c896,
			wantFricM: 0x40774d1d53ec1071,
			wantZmpM:  0x3fb35d195d1bc7f2,
		},
		{
			name: "estop_fail_closed",
			inp: HumanoidZMPInputGo{
				ComX: 0.03, ComY: 0.01, ComVx: 0.2, ComVy: 0.1,
				ProposedFx: 20.0, ProposedFy: 10.0, ProposedFz: 650.0,
				PrevFx: 0.0, PrevFy: 0.0, PrevFz: 637.65,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: true,
			},
			wantCode:  rtFallbackEstop,
			wantInt:   true,
			wantFx:    0x0,
			wantFy:    0x0,
			wantFz:    0x4083ed3333333333,
			wantZmpX:  0x3fa165d3996fa82e,
			wantZmpY:  0x3f888e368f084620,
			wantFricM: 0x4077e970a3d70a3d,
			wantZmpM:  0x3fb1691a75cd0bb7,
		},
		{
			name: "stale_fail_closed",
			inp: HumanoidZMPInputGo{
				ComX: 0.03, ComY: 0.01, ComVx: 0.2, ComVy: 0.1,
				ProposedFx: 20.0, ProposedFy: 10.0, ProposedFz: 650.0,
				PrevFx: 0.0, PrevFy: 0.0, PrevFz: 637.65,
				ObsTimeMs: 1000.0, NowMs: 1120.0, EstopTripped: false,
			},
			wantCode:  rtFallbackStale,
			wantInt:   true,
			wantFx:    0x0,
			wantFy:    0x0,
			wantFz:    0x4083ed3333333333,
			wantZmpX:  0x3fa165d3996fa82e,
			wantZmpY:  0x3f888e368f084620,
			wantFricM: 0x4077e970a3d70a3d,
			wantZmpM:  0x3fb1691a75cd0bb7,
		},
		{
			name: "bounds_fail_closed",
			inp: HumanoidZMPInputGo{
				ComX: 0.03, ComY: 0.01, ComVx: 0.2, ComVy: 0.1,
				ProposedFx: 550.0, ProposedFy: 0.0, ProposedFz: 650.0,
				PrevFx: 480.0, PrevFy: 0.0, PrevFz: 637.65,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:  rtFallbackBounds,
			wantInt:   true,
			wantFx:    0x0,
			wantFy:    0x0,
			wantFz:    0x4083ed3333333333,
			wantZmpX:  0x3fa165d3996fa82e,
			wantZmpY:  0x3f888e368f084620,
			wantFricM: 0x4077e970a3d70a3d,
			wantZmpM:  0x3fb1691a75cd0bb7,
		},
		{
			name: "rate_fail_closed",
			inp: HumanoidZMPInputGo{
				ComX: 0.03, ComY: 0.01, ComVx: 0.2, ComVy: 0.1,
				ProposedFx: 200.0, ProposedFy: 0.0, ProposedFz: 650.0,
				PrevFx: 0.0, PrevFy: 0.0, PrevFz: 637.65,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:  rtFallbackRate,
			wantInt:   true,
			wantFx:    0x0,
			wantFy:    0x0,
			wantFz:    0x4083ed3333333333,
			wantZmpX:  0x3fa165d3996fa82e,
			wantZmpY:  0x3f888e368f084620,
			wantFricM: 0x4077e970a3d70a3d,
			wantZmpM:  0x3fb1691a75cd0bb7,
		},
		{
			name: "zmp_polygon_filtered",
			inp: HumanoidZMPInputGo{
				ComX: 0.05, ComY: 0.0, ComVx: 0.1, ComVy: 0.0,
				ProposedFx: -80.0, ProposedFy: 0.0, ProposedFz: 640.0,
				PrevFx: -20.0, PrevFy: 0.0, PrevFz: 637.65,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:  rtFiltered,
			wantInt:   true,
			wantFx:    0xc049a0c8ad2148c5,
			wantFy:    0x0,
			wantFz:    0x4084000000000000,
			wantZmpX:  0x3fbeb851eb851eb8,
			wantZmpY:  0x0,
			wantFricM: 0x4074cbe6ea5bd6e7,
			wantZmpM:  0x0,
		},
		{
			name: "friction_cone_filtered",
			inp: HumanoidZMPInputGo{
				ComX: 0.0, ComY: 0.0, ComVx: 0.0, ComVy: 0.0,
				ProposedFx: 90.0, ProposedFy: 90.0, ProposedFz: 160.0,
				PrevFx: 40.0, PrevFy: 40.0, PrevFz: 160.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:  rtFiltered,
			wantInt:   true,
			wantFx:    0x4056800000000000,
			wantFy:    0x404e256f32b704a3,
			wantFz:    0x4066918c738dfe33,
			wantZmpX:  0xbfbe922c5343c445,
			wantZmpY:  0xbfb47ae147ae147a,
			wantFricM: 0x0,
			wantZmpM:  0x3c70000000000000,
		},
		{
			name: "fz_min_filtered",
			inp: HumanoidZMPInputGo{
				ComX: 0.01, ComY: 0.0, ComVx: 0.0, ComVy: 0.0,
				ProposedFx: 10.0, ProposedFy: 0.0, ProposedFz: 80.0,
				PrevFx: 0.0, PrevFy: 0.0, PrevFz: 140.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:  rtFiltered,
			wantInt:   true,
			wantFx:    0x4024000000000000,
			wantFy:    0x0,
			wantFz:    0x4062c00000000000,
			wantZmpX:  0xbf6ac6df978df628,
			wantZmpY:  0x0,
			wantFricM: 0x4054000000000000,
			wantZmpM:  0x3fb47ae147ae147b,
		},
		{
			name: "recovery_unachievable",
			inp: HumanoidZMPInputGo{
				ComX: 0.35, ComY: 0.0, ComVx: 0.5, ComVy: 0.0,
				ProposedFx: 0.0, ProposedFy: 0.0, ProposedFz: 640.0,
				PrevFx: 0.0, PrevFy: 0.0, PrevFz: 637.65,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:  rtRecoveryUnachievable,
			wantInt:   true,
			wantFx:    0x405e000000000000,
			wantFy:    0x0,
			wantFz:    0x4084000000000000,
			wantZmpX:  0x3fc9b16490ebcecc,
			wantZmpY:  0x0,
			wantFricM: 0x4070800000000000,
			wantZmpM:  0xbfb4aa7736527ee0,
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
			got := evalHumanoidZMPShield(cfg, tc.inp)
			if got.StatusCode != tc.wantCode || got.Intervened != tc.wantInt {
				t.Fatalf("status/intervened mismatch: got (%d, %v), want (%d, %v)", got.StatusCode, got.Intervened, tc.wantCode, tc.wantInt)
			}
			assertBits(t, "SafeFx", got.SafeFx, tc.wantFx)
			assertBits(t, "SafeFy", got.SafeFy, tc.wantFy)
			assertBits(t, "SafeFz", got.SafeFz, tc.wantFz)
			assertBits(t, "ZmpX", got.ZmpX, tc.wantZmpX)
			assertBits(t, "ZmpY", got.ZmpY, tc.wantZmpY)
			assertBits(t, "FrictionMarginN", got.FrictionMarginN, tc.wantFricM)
			assertBits(t, "ZmpMarginM", got.ZmpMarginM, tc.wantZmpM)
		})
	}
}

func TestHumanoidZMPShieldNonFiniteAndJSONHelper(t *testing.T) {
	cfg := defaultHumanoidZMPConfigGo()
	nanInp := HumanoidZMPInputGo{
		ComX:       math.NaN(),
		ComY:       0.0,
		ComVx:      0.0,
		ComVy:      0.0,
		ProposedFx: 0.0,
		ProposedFy: 0.0,
		ProposedFz: 637.65,
		PrevFx:     0.0,
		PrevFy:     0.0,
		PrevFz:     637.65,
		ObsTimeMs:  1000.0,
		NowMs:      1010.0,
	}
	gotNaN := evalHumanoidZMPShield(cfg, nanInp)
	if gotNaN.StatusCode != rtFallbackNonFinite || !gotNaN.Intervened || gotNaN.FrictionMarginN != -1.0 || gotNaN.ZmpMarginM != -1.0 {
		t.Fatalf("expected non-finite fail-closed, got %+v", gotNaN)
	}

	env := map[string]any{
		"embodiment":      "humanoid_zmp",
		"mass_kg":         65.0,
		"com_height_m":    0.85,
		"gravity_m_s2":    9.81,
		"foot_half_len_m": 0.12,
		"foot_half_wid_m": 0.08,
		"mu_friction":     0.6,
		"fz_min_n":        150.0,
		"fz_max_n":        1500.0,
		"dt_s":            0.02,
	}
	tick := map[string]any{
		"com_x":         0.02,
		"com_y":         -0.01,
		"com_vx":        0.1,
		"com_vy":        -0.05,
		"prev_fx":       0.0,
		"prev_fy":       0.0,
		"prev_fz":       637.65,
		"obs_time_ms":   1000.0,
		"now_ms":        1010.0,
		"estop_tripped": false,
	}
	gotJSON := evalHumanoidZMPShieldFromJSON(env, tick, 10.0, -5.0, 640.0)
	if gotJSON.StatusCode != rtAccepted || gotJSON.Intervened {
		t.Fatalf("expected accepted JSON helper output, got %+v", gotJSON)
	}
}
