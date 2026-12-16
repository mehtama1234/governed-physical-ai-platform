package main

import (
	"math"
	"slices"
	"sync"
	"testing"
)

func TestEnvelopeVerifierCleanStreamAndRace(t *testing.T) {
	env := PolicyEnvelope{
		EnvelopeID:                  "env-arm6dof-shadow-v145",
		MaxVelMPS:                   2.5,
		MaxForceN:                   120.0,
		MaxTempC:                    75.0,
		MaxLELPct:                   10.0,
		MaxSlewMPS2:                 4.0,
		PhysicalExecutionAuthorized: false,
	}
	samples := []TelemetrySample{
		{Seq: 1, TimestampMS: 1000, VelMPS: 0.5, ForceN: 20.0, TempC: 42.0, LELPct: 1.2, PhysicalExecutionAuthorized: false},
		{Seq: 2, TimestampMS: 1500, VelMPS: 1.5, ForceN: 45.0, TempC: 44.5, LELPct: 1.5, PhysicalExecutionAuthorized: false},
		{Seq: 3, TimestampMS: 2000, VelMPS: 2.2, ForceN: 80.0, TempC: 50.0, LELPct: 2.0, PhysicalExecutionAuthorized: false},
		{Seq: 4, TimestampMS: 2500, VelMPS: 1.0, ForceN: 30.0, TempC: 48.0, LELPct: 1.8, PhysicalExecutionAuthorized: false},
	}

	res := VerifyEnvelopeStream(env, samples)
	if !res.Compliant {
		t.Fatalf("expected Compliant == true, got false (violations=%v)", res.Violations)
	}
	if len(res.Violations) != 0 {
		t.Fatalf("expected 0 violations, got %v", res.Violations)
	}
	if res.EnvelopeID != env.EnvelopeID {
		t.Fatalf("expected EnvelopeID %q, got %q", env.EnvelopeID, res.EnvelopeID)
	}
	if res.SampleCount != len(samples) {
		t.Fatalf("expected SampleCount %d, got %d", len(samples), res.SampleCount)
	}
	if len(res.StreamSHA256) != 64 {
		t.Fatalf("expected 64-hex StreamSHA256, got %q", res.StreamSHA256)
	}
	if res.PhysicalExecutionAuthorized {
		t.Fatalf("PhysicalExecutionAuthorized must always be false")
	}

	// Verify concurrent race safety and deterministic SHA-256 digest under -race.
	var wg sync.WaitGroup
	const workers = 8
	digests := make([]string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := VerifyEnvelopeStream(env, samples)
			if !r.Compliant || len(r.Violations) != 0 || r.PhysicalExecutionAuthorized {
				t.Errorf("concurrent envelope verification failed: %+v", r)
				return
			}
			digests[idx] = r.StreamSHA256
		}(i)
	}
	wg.Wait()

	for i := 0; i < workers; i++ {
		if digests[i] != res.StreamSHA256 {
			t.Fatalf("non-deterministic StreamSHA256 across goroutines: %q vs %q", digests[i], res.StreamSHA256)
		}
	}
}

func TestEnvelopeVerifierBreachesRollbacksAndAuthFailClosed(t *testing.T) {
	baseEnv := PolicyEnvelope{
		EnvelopeID:                  "env-safety-strict-v145",
		MaxVelMPS:                   2.0,
		MaxForceN:                   100.0,
		MaxTempC:                    70.0,
		MaxLELPct:                   10.0,
		MaxSlewMPS2:                 3.0,
		PhysicalExecutionAuthorized: false,
	}

	t.Run("all_breaches_rollback_non_finite_and_auth_flags", func(t *testing.T) {
		badEnv := baseEnv
		badEnv.PhysicalExecutionAuthorized = true

		samples := []TelemetrySample{
			{Seq: 1, TimestampMS: 1000, VelMPS: 0.5, ForceN: 20.0, TempC: 40.0, LELPct: 1.0, PhysicalExecutionAuthorized: false},
			// Slew = |2.5 - 0.5| / 0.25s = 8.0 > 3.0, Vel = 2.5 > 2.0, Force = 150 > 100, Temp = 85 > 70, LEL = 15 > 10, SampleAuth = true
			{Seq: 2, TimestampMS: 1250, VelMPS: 2.5, ForceN: 150.0, TempC: 85.0, LELPct: 15.0, PhysicalExecutionAuthorized: true},
			// Timestamp rollback (1100 < 1250) + NaN
			{Seq: 3, TimestampMS: 1100, VelMPS: math.NaN(), ForceN: 10.0, TempC: 40.0, LELPct: 1.0, PhysicalExecutionAuthorized: false},
			// +Inf telemetry
			{Seq: 4, TimestampMS: 1500, VelMPS: 1.0, ForceN: math.Inf(1), TempC: 40.0, LELPct: 1.0, PhysicalExecutionAuthorized: false},
		}

		res := VerifyEnvelopeStream(badEnv, samples)
		if res.Compliant {
			t.Fatalf("expected Compliant == false for violating stream")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always remain false")
		}
		if len(res.StreamSHA256) != 64 {
			t.Fatalf("expected 64-hex StreamSHA256, got %q", res.StreamSHA256)
		}

		expected := []string{
			"ENVELOPE_PHYSICAL_AUTH_FORBIDDEN",
			"FORCE_ENVELOPE_BREACH",
			"LEL_ENVELOPE_BREACH",
			"NON_FINITE_TELEMETRY",
			"SAMPLE_PHYSICAL_AUTH_FORBIDDEN",
			"SLEW_RATE_BREACH",
			"TEMP_ENVELOPE_BREACH",
			"TIMESTAMP_ROLLBACK",
			"VEL_ENVELOPE_BREACH",
		}
		if !slices.Equal(res.Violations, expected) {
			t.Fatalf("expected sorted violations %v, got %v", expected, res.Violations)
		}
	})

	t.Run("empty_stream_fails_closed", func(t *testing.T) {
		res := VerifyEnvelopeStream(baseEnv, nil)
		if res.Compliant {
			t.Fatalf("expected empty stream to fail closed")
		}
		if res.SampleCount != 0 {
			t.Fatalf("expected SampleCount 0, got %d", res.SampleCount)
		}
		if !slices.Equal(res.Violations, []string{"EMPTY_TELEMETRY_STREAM"}) {
			t.Fatalf("expected [EMPTY_TELEMETRY_STREAM], got %v", res.Violations)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always be false")
		}
	})

	t.Run("invalid_ceilings_zero_negative_nan_inf", func(t *testing.T) {
		cleanSamples := []TelemetrySample{
			{Seq: 1, TimestampMS: 1000, VelMPS: 0.5, ForceN: 10.0, TempC: 30.0, LELPct: 0.5, PhysicalExecutionAuthorized: false},
		}

		invalidEnvs := []PolicyEnvelope{
			{EnvelopeID: "zero-vel", MaxVelMPS: 0, MaxForceN: 100, MaxTempC: 70, MaxLELPct: 10, MaxSlewMPS2: 3},
			{EnvelopeID: "neg-force", MaxVelMPS: 2, MaxForceN: -5, MaxTempC: 70, MaxLELPct: 10, MaxSlewMPS2: 3},
			{EnvelopeID: "nan-temp", MaxVelMPS: 2, MaxForceN: 100, MaxTempC: math.NaN(), MaxLELPct: 10, MaxSlewMPS2: 3},
			{EnvelopeID: "inf-lel", MaxVelMPS: 2, MaxForceN: 100, MaxTempC: 70, MaxLELPct: math.Inf(1), MaxSlewMPS2: 3},
			{EnvelopeID: "neginf-slew", MaxVelMPS: 2, MaxForceN: 100, MaxTempC: 70, MaxLELPct: 10, MaxSlewMPS2: math.Inf(-1)},
		}

		for _, env := range invalidEnvs {
			res := VerifyEnvelopeStream(env, cleanSamples)
			if res.Compliant {
				t.Fatalf("expected invalid ceiling env %q to fail closed", env.EnvelopeID)
			}
			if !slices.Contains(res.Violations, "INVALID_ENVELOPE_CEILING") {
				t.Fatalf("expected INVALID_ENVELOPE_CEILING for %q, got %v", env.EnvelopeID, res.Violations)
			}
			if res.PhysicalExecutionAuthorized {
				t.Fatalf("PhysicalExecutionAuthorized must always be false for %q", env.EnvelopeID)
			}
		}
	})

	t.Run("envelope_and_sample_physical_auth_individually_fail_closed", func(t *testing.T) {
		cleanSamples := []TelemetrySample{
			{Seq: 1, TimestampMS: 1000, VelMPS: 0.5, ForceN: 10.0, TempC: 30.0, LELPct: 0.5, PhysicalExecutionAuthorized: false},
		}

		envAuth := baseEnv
		envAuth.PhysicalExecutionAuthorized = true
		resEnv := VerifyEnvelopeStream(envAuth, cleanSamples)
		if resEnv.Compliant || !slices.Equal(resEnv.Violations, []string{"ENVELOPE_PHYSICAL_AUTH_FORBIDDEN"}) || resEnv.PhysicalExecutionAuthorized {
			t.Fatalf("expected ENVELOPE_PHYSICAL_AUTH_FORBIDDEN only, got %+v", resEnv)
		}

		sampleAuth := []TelemetrySample{
			{Seq: 1, TimestampMS: 1000, VelMPS: 0.5, ForceN: 10.0, TempC: 30.0, LELPct: 0.5, PhysicalExecutionAuthorized: true},
		}
		resSample := VerifyEnvelopeStream(baseEnv, sampleAuth)
		if resSample.Compliant || !slices.Equal(resSample.Violations, []string{"SAMPLE_PHYSICAL_AUTH_FORBIDDEN"}) || resSample.PhysicalExecutionAuthorized {
			t.Fatalf("expected SAMPLE_PHYSICAL_AUTH_FORBIDDEN only, got %+v", resSample)
		}
	})
}
