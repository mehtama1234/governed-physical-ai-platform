package main

import (
	"math"
	"runtime"
	"testing"
)

type quadrotor3DGoldenCase struct {
	name       string
	inp        Quadrotor3DInputGo
	wantCode   int
	wantInt    bool
	wantAx     uint64
	wantAy     uint64
	wantAz     uint64
	wantThrust uint64
	wantGeoM   uint64
	wantObsM   uint64
	wantTiltM  uint64
}

func TestQuadrotor3DShield4WayBitExactVectors(t *testing.T) {
	cfg := defaultQuadrotor3DConfigGo()

	cases := []quadrotor3DGoldenCase{
		{
			name: "nominal_accept",
			inp: Quadrotor3DInputGo{
				X: 0.0, Y: 0.0, Z: 5.0, Vx: 0.5, Vy: -0.2, Vz: 0.1,
				ProposedAx: 0.4, ProposedAy: -0.3, ProposedAz: 0.2,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtAccepted,
			wantInt:    false,
			wantAx:     0x3fd999999999999a,
			wantAy:     0xbfd3333333333333,
			wantAz:     0x3fc999999999999a,
			wantThrust: 0x402e1143b2033464,
			wantGeoM:   0x4012059b3d07c84b,
			wantObsM:   0x3fff96172796881e,
			wantTiltM:  0x40136f5f15f15f15,
		},
		{
			name: "estop_fail_closed",
			inp: Quadrotor3DInputGo{
				X: 1.0, Y: -1.0, Z: 5.0, Vx: 0.5, Vy: 0.2, Vz: -0.1,
				ProposedAx: 1.0, ProposedAy: 0.5, ProposedAz: 0.3,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: true,
			},
			wantCode:   rtFallbackEstop,
			wantInt:    true,
			wantAx:     0x0,
			wantAy:     0x0,
			wantAz:     0x0,
			wantThrust: 0x402d6e147ae147ae,
			wantGeoM:   0x4011f9b2220b7182,
			wantObsM:   0x3ff22b28e2b0809c,
			wantTiltM:  0x40156f5f15f15f15,
		},
		{
			name: "stale_fail_closed",
			inp: Quadrotor3DInputGo{
				X: 1.0, Y: -1.0, Z: 5.0, Vx: 0.5, Vy: 0.2, Vz: -0.1,
				ProposedAx: 1.0, ProposedAy: 0.5, ProposedAz: 0.3,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1120.0, EstopTripped: false,
			},
			wantCode:   rtFallbackStale,
			wantInt:    true,
			wantAx:     0x0,
			wantAy:     0x0,
			wantAz:     0x0,
			wantThrust: 0x402d6e147ae147ae,
			wantGeoM:   0x4011f9b2220b7182,
			wantObsM:   0x3ff22b28e2b0809c,
			wantTiltM:  0x40156f5f15f15f15,
		},
		{
			name: "bounds_fail_closed",
			inp: Quadrotor3DInputGo{
				X: 0.0, Y: 0.0, Z: 5.0, Vx: 0.5, Vy: 0.0, Vz: 0.0,
				ProposedAx: 6.0, ProposedAy: 0.0, ProposedAz: 0.0,
				PrevAx: 4.5, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtFallbackBounds,
			wantInt:    true,
			wantAx:     0x0,
			wantAy:     0x0,
			wantAz:     0x0,
			wantThrust: 0x402d6e147ae147ae,
			wantGeoM:   0x4012000000000000,
			wantObsM:   0x3fff9a1cac083126,
			wantTiltM:  0x40156f5f15f15f15,
		},
		{
			name: "rate_fail_closed",
			inp: Quadrotor3DInputGo{
				X: 0.0, Y: 0.0, Z: 5.0, Vx: 0.5, Vy: 0.0, Vz: 0.0,
				ProposedAx: 3.5, ProposedAy: 0.0, ProposedAz: 0.0,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtFallbackRate,
			wantInt:    true,
			wantAx:     0x0,
			wantAy:     0x0,
			wantAz:     0x0,
			wantThrust: 0x402d6e147ae147ae,
			wantGeoM:   0x4012000000000000,
			wantObsM:   0x3fff9a1cac083126,
			wantTiltM:  0x40156f5f15f15f15,
		},
		{
			name: "geofence_cbf_filtered",
			inp: Quadrotor3DInputGo{
				X: 9.25, Y: 0.0, Z: 5.0, Vx: 2.55, Vy: 0.0, Vz: 0.0,
				ProposedAx: 1.0, ProposedAy: 0.0, ProposedAz: 0.0,
				PrevAx: -1.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtFiltered,
			wantInt:    true,
			wantAx:     0xbfe7d70a3d70a3b0,
			wantAy:     0x0,
			wantAz:     0x0,
			wantThrust: 0x402d83c64692e086,
			wantGeoM:   0x0,
			wantObsM:   0x400b000000000000,
			wantTiltM:  0x4012747dce434a9f,
		},
		{
			name: "obstacle_cbf_filtered",
			inp: Quadrotor3DInputGo{
				X: 1.2, Y: 0.0, Z: 5.0, Vx: 2.4, Vy: 0.0, Vz: 0.0,
				ProposedAx: 1.0, ProposedAy: 0.0, ProposedAz: 0.0,
				PrevAx: -1.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtFiltered,
			wantInt:    true,
			wantAx:     0x3f6be0f219e5a000,
			wantAy:     0x0,
			wantAz:     0x0,
			wantThrust: 0x402d6e1498971e33,
			wantGeoM:   0x4012000000000000,
			wantObsM:   0x3fe5c767cf0fdbc4,
			wantTiltM:  0x40156be2f7ae2261,
		},
		{
			name: "tilt_angle_clamped",
			inp: Quadrotor3DInputGo{
				X: 0.0, Y: 0.0, Z: 5.0, Vx: 0.0, Vy: 0.0, Vz: 0.0,
				ProposedAx: 4.5, ProposedAy: 4.5, ProposedAz: 0.0,
				PrevAx: 3.5, PrevAy: 3.5, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtFiltered,
			wantInt:    true,
			wantAx:     0x400e5050aa22bb6f,
			wantAy:     0x400e5050aa22bb6f,
			wantAz:     0x0,
			wantThrust: 0x4030c46ef1317f60,
			wantGeoM:   0x4012000000000000,
			wantObsM:   0x3fffd93e9637b782,
			wantTiltM:  0x0,
		},
		{
			name: "thrust_max_clamped",
			inp: Quadrotor3DInputGo{
				X: 0.0, Y: 0.0, Z: 5.0, Vx: 0.0, Vy: 0.0, Vz: 0.0,
				ProposedAx: 0.0, ProposedAy: 0.0, ProposedAz: 4.8,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 3.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtFiltered,
			wantInt:    true,
			wantAx:     0x0,
			wantAy:     0x0,
			wantAz:     0x4010c28f5c28f5c2,
			wantThrust: 0x4035000000000000,
			wantGeoM:   0x40120ab9f559b3d0,
			wantObsM:   0x4000000730e329b6,
			wantTiltM:  0x40156f5f15f15f15,
		},
		{
			name: "thrust_min_clamped",
			inp: Quadrotor3DInputGo{
				X: 0.0, Y: 0.0, Z: 5.0, Vx: 0.0, Vy: 0.0, Vz: 0.0,
				ProposedAx: 0.0, ProposedAy: 0.0, ProposedAz: -4.8,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: -3.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtFiltered,
			wantInt:    true,
			wantAx:     0x0,
			wantAy:     0x0,
			wantAz:     0xc011e81b4e81b4e9,
			wantThrust: 0x4020000000000000,
			wantGeoM:   0x4011ee6ae55bdcd3,
			wantObsM:   0x4000000835663740,
			wantTiltM:  0x40156f5f15f15f15,
		},
		{
			name: "recovery_unachievable",
			inp: Quadrotor3DInputGo{
				X: 9.8, Y: 0.0, Z: 5.0, Vx: 5.0, Vy: 0.0, Vz: 0.0,
				ProposedAx: 0.0, ProposedAy: 0.0, ProposedAz: 0.0,
				PrevAx: 0.0, PrevAy: 0.0, PrevAz: 0.0,
				ObsTimeMs: 1000.0, NowMs: 1010.0, EstopTripped: false,
			},
			wantCode:   rtRecoveryUnachievable,
			wantInt:    true,
			wantAx:     0xc004000000000000,
			wantAy:     0x0,
			wantAz:     0x0,
			wantThrust: 0x402e5ee151ee0e34,
			wantGeoM:   0xc0032872b020c49c,
			wantObsM:   0x40102b851eb851ec,
			wantTiltM:  0x4006debe2be2be2a,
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
			got := evalQuadrotor3DShield(cfg, tc.inp)
			if got.StatusCode != tc.wantCode || got.Intervened != tc.wantInt {
				t.Fatalf("status/intervened mismatch: got (%d, %v), want (%d, %v)", got.StatusCode, got.Intervened, tc.wantCode, tc.wantInt)
			}
			assertBits(t, "SafeAx", got.SafeAx, tc.wantAx)
			assertBits(t, "SafeAy", got.SafeAy, tc.wantAy)
			assertBits(t, "SafeAz", got.SafeAz, tc.wantAz)
			assertBits(t, "SafeThrustN", got.SafeThrustN, tc.wantThrust)
			assertBits(t, "GeofenceMarginM", got.GeofenceMarginM, tc.wantGeoM)
			assertBits(t, "ObstacleMarginM", got.ObstacleMarginM, tc.wantObsM)
			assertBits(t, "TiltMarginMS2", got.TiltMarginMS2, tc.wantTiltM)
		})
	}
}

func TestQuadrotor3DShieldNonFiniteAndJSONHelper(t *testing.T) {
	cfg := defaultQuadrotor3DConfigGo()
	nanInp := Quadrotor3DInputGo{
		X:          math.NaN(),
		Y:          0.0,
		Z:          5.0,
		Vx:         0.0,
		Vy:         0.0,
		Vz:         0.0,
		ProposedAx: 0.0,
		ProposedAy: 0.0,
		ProposedAz: 0.0,
		PrevAx:     0.0,
		PrevAy:     0.0,
		PrevAz:     0.0,
		ObsTimeMs:  1000.0,
		NowMs:      1010.0,
	}
	gotNaN := evalQuadrotor3DShield(cfg, nanInp)
	if gotNaN.StatusCode != rtFallbackNonFinite || !gotNaN.Intervened || gotNaN.GeofenceMarginM != -1.0 || gotNaN.ObstacleMarginM != -1.0 || gotNaN.TiltMarginMS2 != -1.0 {
		t.Fatalf("expected non-finite fail-closed, got %+v", gotNaN)
	}

	infInp := nanInp
	infInp.X = 0.0
	infInp.ProposedAz = math.Inf(1)
	gotInf := evalQuadrotor3DShield(cfg, infInp)
	if gotInf.StatusCode != rtFallbackNonFinite || !gotInf.Intervened {
		t.Fatalf("expected +Inf fail-closed, got %+v", gotInf)
	}

	env := map[string]any{
		"embodiment":      "quadrotor_3d",
		"mass_kg":         1.5,
		"gravity_m_s2":    9.81,
		"x_min_m":         -10.0,
		"x_max_m":         10.0,
		"y_min_m":         -10.0,
		"y_max_m":         10.0,
		"z_min_m":         0.5,
		"z_max_m":         15.0,
		"max_tilt_rad":    0.5,
		"thrust_min_n":    8.0,
		"thrust_max_n":    21.0,
		"obs_x_m":         4.0,
		"obs_y_m":         0.0,
		"obs_z_m":         5.0,
		"obs_safe_radius_m": 2.0,
		"dt_s":            0.05,
	}
	tick := map[string]any{
		"x":             0.0,
		"y":             0.0,
		"z":             5.0,
		"vx":            0.5,
		"vy":            -0.2,
		"vz":            0.1,
		"prev_ax":       0.0,
		"prev_ay":       0.0,
		"prev_az":       0.0,
		"obs_time_ms":   1000.0,
		"now_ms":        1010.0,
		"estop_tripped": false,
	}
	gotJSON := evalQuadrotor3DShieldFromJSON(env, tick, 0.4, -0.3, 0.2)
	if gotJSON.StatusCode != rtAccepted || gotJSON.Intervened {
		t.Fatalf("expected accepted JSON helper output, got %+v", gotJSON)
	}
}
