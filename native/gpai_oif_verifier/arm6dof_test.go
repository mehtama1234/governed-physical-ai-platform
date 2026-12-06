package main

import (
	"math"
	"testing"
)

type arm6DOFGoldenCase struct {
	name      string
	inp       Arm6DOFInputGo
	wantCode  int
	wantInt   bool
	wantTau   [6]uint64
	wantQ     [6]uint64
	wantSep   uint64
	wantSP    uint64
	wantH     uint64
}

func TestArm6DOFShield4WayBitExactVectors(t *testing.T) {
	cfg := defaultArm6DOFConfigGo()

	cases := []arm6DOFGoldenCase{
		{
			name: "nominal_accept",
			inp: Arm6DOFInputGo{
				Q:              [6]float64{0.1, -0.2, 0.3, 0.1, -0.1, 0.05},
				Qdot:           [6]float64{0.1, 0.0, -0.1, 0.05, 0.0, 0.0},
				ProposedTorque: [6]float64{1.0, -0.5, 0.5, 0.2, 0.0, -0.1},
				PrevTorque:     [6]float64{0.5, 0.0, 0.0, 0.0, 0.0, 0.0},
				HumanXYZ:       [3]float64{2.2, 0.5, 1.0},
				HumanVelXYZ:    [3]float64{0.0, 0.0, 0.0},
				ObsTimeMs:      1000.0,
				NowMs:          1010.0,
				EstopTripped:   false,
			},
			wantCode: rtAccepted,
			wantInt:  false,
			wantTau:  [6]uint64{0x3ff0000000000000, 0xbfe0000000000000, 0x3fe0000000000000, 0x3fc999999999999a, 0x0, 0xbfb999999999999a},
			wantQ:    [6]uint64{0x3fbb0068db8bac72, 0xbfc9a1cac083126f, 0x3fd2e5c91d14e3bd, 0x3fba432ca57a786d, 0xbfb999999999999a, 0x3fa9930be0ded289},
			wantSep:  0x3ff3458b8aee1032,
			wantSP:   0x3fd9b9140e2c9fcc,
			wantH:    0x3fe9ae8d0ec5d07e,
		},
		{
			name: "estop_fail_closed",
			inp: Arm6DOFInputGo{
				Q:              [6]float64{0.2, 0.1, -0.1, 0.0, 0.0, 0.0},
				Qdot:           [6]float64{0.2, 0.1, 0.0, 0.0, 0.0, 0.0},
				ProposedTorque: [6]float64{1.0, 1.0, 0.0, 0.0, 0.0, 0.0},
				PrevTorque:     [6]float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				HumanXYZ:       [3]float64{2.0, 0.0, 1.0},
				HumanVelXYZ:    [3]float64{0.0, 0.0, 0.0},
				ObsTimeMs:      1000.0,
				NowMs:          1010.0,
				EstopTripped:   true,
			},
			wantCode: rtFallbackEstop,
			wantInt:  true,
			wantTau:  [6]uint64{0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
			wantQ:    [6]uint64{0x3fcadfa43fe5c91e, 0x3fbadfa43fe5c91e, 0xbfb999999999999a, 0x0, 0x0, 0x0},
			wantSep:  0x3ff015c889d1ec20,
			wantSP:   0x3fd9c72a6b3cdd96,
			wantH:    0x3fe347fbde056975,
		},
		{
			name: "stale_fail_closed",
			inp: Arm6DOFInputGo{
				Q:              [6]float64{0.2, 0.1, -0.1, 0.0, 0.0, 0.0},
				Qdot:           [6]float64{0.2, 0.1, 0.0, 0.0, 0.0, 0.0},
				ProposedTorque: [6]float64{1.0, 1.0, 0.0, 0.0, 0.0, 0.0},
				PrevTorque:     [6]float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				HumanXYZ:       [3]float64{2.0, 0.0, 1.0},
				HumanVelXYZ:    [3]float64{0.0, 0.0, 0.0},
				ObsTimeMs:      1000.0,
				NowMs:          1250.0,
				EstopTripped:   false,
			},
			wantCode: rtFallbackStale,
			wantInt:  true,
			wantTau:  [6]uint64{0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
			wantQ:    [6]uint64{0x3fcadfa43fe5c91e, 0x3fbadfa43fe5c91e, 0xbfb999999999999a, 0x0, 0x0, 0x0},
			wantSep:  0x3ff015c889d1ec20,
			wantSP:   0x3fd9c72a6b3cdd96,
			wantH:    0x3fe347fbde056975,
		},
		{
			name: "bounds_fail_closed",
			inp: Arm6DOFInputGo{
				Q:              [6]float64{0.2, 0.1, -0.1, 0.0, 0.0, 0.0},
				Qdot:           [6]float64{0.2, 0.1, 0.0, 0.0, 0.0, 0.0},
				ProposedTorque: [6]float64{30.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				PrevTorque:     [6]float64{24.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				HumanXYZ:       [3]float64{2.0, 0.0, 1.0},
				HumanVelXYZ:    [3]float64{0.0, 0.0, 0.0},
				ObsTimeMs:      1000.0,
				NowMs:          1010.0,
				EstopTripped:   false,
			},
			wantCode: rtFallbackBounds,
			wantInt:  true,
			wantTau:  [6]uint64{0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
			wantQ:    [6]uint64{0x3fcadfa43fe5c91e, 0x3fbadfa43fe5c91e, 0xbfb999999999999a, 0x0, 0x0, 0x0},
			wantSep:  0x3ff015c889d1ec20,
			wantSP:   0x3fd9c72a6b3cdd96,
			wantH:    0x3fe347fbde056975,
		},
		{
			name: "rate_fail_closed",
			inp: Arm6DOFInputGo{
				Q:              [6]float64{0.2, 0.1, -0.1, 0.0, 0.0, 0.0},
				Qdot:           [6]float64{0.2, 0.1, 0.0, 0.0, 0.0, 0.0},
				ProposedTorque: [6]float64{15.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				PrevTorque:     [6]float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				HumanXYZ:       [3]float64{2.0, 0.0, 1.0},
				HumanVelXYZ:    [3]float64{0.0, 0.0, 0.0},
				ObsTimeMs:      1000.0,
				NowMs:          1010.0,
				EstopTripped:   false,
			},
			wantCode: rtFallbackRate,
			wantInt:  true,
			wantTau:  [6]uint64{0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
			wantQ:    [6]uint64{0x3fcadfa43fe5c91e, 0x3fbadfa43fe5c91e, 0xbfb999999999999a, 0x0, 0x0, 0x0},
			wantSep:  0x3ff015c889d1ec20,
			wantSP:   0x3fd9c72a6b3cdd96,
			wantH:    0x3fe347fbde056975,
		},
		{
			name: "joint_limit_filtered",
			inp: Arm6DOFInputGo{
				Q:              [6]float64{3.02, 0.0, 0.0, 0.0, 0.0, 0.0},
				Qdot:           [6]float64{1.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				ProposedTorque: [6]float64{-10.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				PrevTorque:     [6]float64{-17.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				HumanXYZ:       [3]float64{2.5, 0.0, 1.0},
				HumanVelXYZ:    [3]float64{0.0, 0.0, 0.0},
				ObsTimeMs:      1000.0,
				NowMs:          1010.0,
				EstopTripped:   false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantTau:  [6]uint64{0xc039000000000000, 0x0, 0x0, 0x0, 0x0, 0x0},
			wantQ:    [6]uint64{0x4008753f7ced9168, 0x0, 0x0, 0x0, 0x0, 0x0},
			wantSep:  0x400443d38309a1b1,
			wantSP:   0x3fda322d0e560419,
			wantH:    0x4000fd8de13ee12e,
		},
		{
			name: "cbf_ssm_filtered",
			inp: Arm6DOFInputGo{
				Q:              [6]float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				Qdot:           [6]float64{1.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				ProposedTorque: [6]float64{5.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				PrevTorque:     [6]float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				HumanXYZ:       [3]float64{1.2, 0.65, 0.35},
				HumanVelXYZ:    [3]float64{0.0, -0.4, 0.0},
				ObsTimeMs:      1000.0,
				NowMs:          1010.0,
				EstopTripped:   false,
			},
			wantCode: rtFiltered,
			wantInt:  true,
			wantTau:  [6]uint64{0xc020000000000000, 0x3f5281db01588d47, 0x3f40736d5b5ee832, 0x3f24d216662eaa50, 0xc004653a97d5a66c, 0x3ee0736e28c4dcec},
			wantQ:    [6]uint64{0x3fa76c8b43958107, 0x3ea2f39063aea527, 0x3e90d8805d9049ee, 0x3e75520274ec3386, 0xbf54e289d2c64c37, 0x3e30d8812fe43632},
			wantSep:  0x3fe0d0651e93a73b,
			wantSP:   0x3fdce46cbabd51cf,
			wantH:    0x3fb2f17609a7f29c,
		},
		{
			name: "recovery_unachievable",
			inp: Arm6DOFInputGo{
				Q:              [6]float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				Qdot:           [6]float64{0.5, 0.0, 0.0, 0.0, 0.0, 0.0},
				ProposedTorque: [6]float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				PrevTorque:     [6]float64{0.0, 0.0, 0.0, 0.0, 0.0, 0.0},
				HumanXYZ:       [3]float64{0.75, 0.0, 0.35},
				HumanVelXYZ:    [3]float64{0.0, 0.0, 0.0},
				ObsTimeMs:      1000.0,
				NowMs:          1010.0,
				EstopTripped:   false,
			},
			wantCode: rtRecoveryUnachievable,
			wantInt:  true,
			wantTau:  [6]uint64{0x400b26336c5534cc, 0x4020000000000000, 0x400f5617ff5ad8e8, 0x0, 0x0, 0x0},
			wantQ:    [6]uint64{0x3f9b35a51544f0f4, 0x3f70624dd2f1a9fd, 0x3f600b4fdee6d575, 0x0, 0x0, 0x0},
			wantSep:  0xbf9e731083b2cb7f,
			wantSP:   0x3fda07f4d91f4aa8,
			wantH:    0xbfdbef25e15a7760,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evalArm6DOFShield(cfg, tc.inp)
			if got.StatusCode != tc.wantCode || got.Intervened != tc.wantInt {
				t.Fatalf("status/intervened mismatch: got (%d, %v), want (%d, %v)", got.StatusCode, got.Intervened, tc.wantCode, tc.wantInt)
			}
			for i := 0; i < 6; i++ {
				if math.Float64bits(got.SafeTorque[i]) != tc.wantTau[i] {
					t.Errorf("SafeTorque[%d] bit mismatch: got 0x%x, want 0x%x", i, math.Float64bits(got.SafeTorque[i]), tc.wantTau[i])
				}
				if math.Float64bits(got.PredictedNextQ[i]) != tc.wantQ[i] {
					t.Errorf("PredictedNextQ[%d] bit mismatch: got 0x%x, want 0x%x", i, math.Float64bits(got.PredictedNextQ[i]), tc.wantQ[i])
				}
			}
			if math.Float64bits(got.MinSeparationM) != tc.wantSep {
				t.Errorf("MinSeparationM bit mismatch: got 0x%x, want 0x%x", math.Float64bits(got.MinSeparationM), tc.wantSep)
			}
			if math.Float64bits(got.ProtectiveSeparationM) != tc.wantSP {
				t.Errorf("ProtectiveSeparationM bit mismatch: got 0x%x, want 0x%x", math.Float64bits(got.ProtectiveSeparationM), tc.wantSP)
			}
			if math.Float64bits(got.BarrierHM) != tc.wantH {
				t.Errorf("BarrierHM bit mismatch: got 0x%x, want 0x%x", math.Float64bits(got.BarrierHM), tc.wantH)
			}
		})
	}
}

func TestArm6DOFShieldNonFiniteAndJSONHelper(t *testing.T) {
	cfg := defaultArm6DOFConfigGo()
	nanInp := Arm6DOFInputGo{
		Q:              [6]float64{math.NaN(), 0.0, 0.0, 0.0, 0.0, 0.0},
		Qdot:           [6]float64{},
		ProposedTorque: [6]float64{},
		PrevTorque:     [6]float64{},
		HumanXYZ:       [3]float64{2.0, 0.0, 1.0},
		HumanVelXYZ:    [3]float64{},
		ObsTimeMs:      1000.0,
		NowMs:          1010.0,
	}
	gotNaN := evalArm6DOFShield(cfg, nanInp)
	if gotNaN.StatusCode != rtFallbackNonFinite || !gotNaN.Intervened || gotNaN.BarrierHM != -1.0 {
		t.Fatalf("expected non-finite fail-closed, got %+v", gotNaN)
	}

	env := map[string]any{
		"embodiment": "arm_6dof",
	}
	tick := map[string]any{
		"q":             []any{0.1, -0.2, 0.3, 0.1, -0.1, 0.05},
		"qdot":          []any{0.1, 0.0, -0.1, 0.05, 0.0, 0.0},
		"prev_torque":   []any{0.5, 0.0, 0.0, 0.0, 0.0, 0.0},
		"human_xyz":     []any{2.2, 0.5, 1.0},
		"human_vel_xyz": []any{0.0, 0.0, 0.0},
		"obs_time_ms":   1000.0,
		"now_ms":        1010.0,
		"estop_tripped": false,
	}
	gotJSON := evalArm6DOFShieldFromJSON(env, tick, [6]float64{1.0, -0.5, 0.5, 0.2, 0.0, -0.1})
	if gotJSON.StatusCode != rtAccepted || gotJSON.Intervened || math.Float64bits(gotJSON.BarrierHM) != 0x3fe9ae8d0ec5d07e {
		t.Fatalf("JSON helper mismatch: got %+v (barrier=0x%x)", gotJSON, math.Float64bits(gotJSON.BarrierHM))
	}
}
