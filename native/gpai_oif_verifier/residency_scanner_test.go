package main

import (
	"slices"
	"sync"
	"testing"
)

func TestResidencyScannerCleanCompliantPayload(t *testing.T) {
	cleanEU := []byte(`{
		"telemetry_id": "task-eu-001",
		"robot_id": "arm6dof-eu-07",
		"physical_execution_authorized": false,
		"kinematics": {
			"joint_angles_rad": [0.12, -0.45, 0.88, 0.0, 0.31, -0.19],
			"joint_torques_nm": [1.4, 2.1, 0.9, 0.3, 0.5, 0.2],
			"mode": "SHADOW_ONLY"
		}
	}`)

	res := ScanTelemetryPayload("EU", "eu-central-1", cleanEU)
	if !res.Compliant {
		t.Fatalf("expected Compliant == true, got false (findings=%v)", res.Findings)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings, got %v", res.Findings)
	}
	if res.OriginJurisdiction != "EU" || res.DestinationRegion != "eu-central-1" {
		t.Fatalf("unexpected jurisdiction/region: %q -> %q", res.OriginJurisdiction, res.DestinationRegion)
	}
	if len(res.PayloadSHA256) != 64 {
		t.Fatalf("expected 64-hex PayloadSHA256, got %q", res.PayloadSHA256)
	}
	if res.PhysicalExecutionAuthorized {
		t.Fatalf("PhysicalExecutionAuthorized must always be false")
	}

	// Verify US and JP jurisdiction-region bindings also pass when clean.
	usRes := ScanTelemetryPayload("US", "us-east-1", cleanEU)
	if !usRes.Compliant || len(usRes.Findings) != 0 || usRes.PhysicalExecutionAuthorized {
		t.Fatalf("expected US clean payload to be compliant, got %+v", usRes)
	}
	jpRes := ScanTelemetryPayload("JP", "ap-northeast-1", cleanEU)
	if !jpRes.Compliant || len(jpRes.Findings) != 0 || jpRes.PhysicalExecutionAuthorized {
		t.Fatalf("expected JP clean payload to be compliant, got %+v", jpRes)
	}

	// Verify concurrent race safety and deterministic SHA-256 digest.
	var wg sync.WaitGroup
	const workers = 8
	digests := make([]string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := ScanTelemetryPayload("EU", "eu-central-1", cleanEU)
			if !r.Compliant || len(r.Findings) != 0 || r.PhysicalExecutionAuthorized {
				t.Errorf("concurrent scan failed: %+v", r)
				return
			}
			digests[idx] = r.PayloadSHA256
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if digests[i] != res.PayloadSHA256 {
			t.Fatalf("non-deterministic PayloadSHA256 across goroutines: %q vs %q", digests[i], res.PayloadSHA256)
		}
	}
}

func TestResidencyScannerCrossBorderPIISecretAndAuthFailClosed(t *testing.T) {
	t.Run("combined_violations_sorted_and_fail_closed", func(t *testing.T) {
		badPayload := []byte(`{
			"robot_id": "humanoid-eu-01",
			"physical_execution_authorized": true,
			"operator_note": "contact ops.lead@example.org immediately",
			"nested": {
				"biometric_id": "bio-99421",
				"face_embedding": [0.1, 0.2, 0.3],
				"home_gps": "48.1351,11.5820",
				"api_key": "redacted-placeholder",
				"bearer_token": "redacted-placeholder",
				"credentials": [
					{"note": "ghp_1234567890abcdef123456"}
				]
			}
		}`)

		res := ScanTelemetryPayload("EU", "us-east-1", badPayload)
		if res.Compliant {
			t.Fatalf("expected Compliant == false for violating payload")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always remain false")
		}
		if len(res.PayloadSHA256) != 64 {
			t.Fatalf("expected 64-hex PayloadSHA256, got %q", res.PayloadSHA256)
		}

		expectedFindings := []string{
			"CROSS_BORDER_RESIDENCY_VIOLATION",
			"FORBIDDEN_PII_KEY:api_key",
			"FORBIDDEN_PII_KEY:bearer_token",
			"FORBIDDEN_PII_KEY:biometric_id",
			"FORBIDDEN_PII_KEY:face_embedding",
			"FORBIDDEN_PII_KEY:home_gps",
			"LEAKED_EMAIL_PII",
			"LEAKED_SECRET_TOKEN",
			"UNAUTHORIZED_PHYSICAL_ACTUATION_FLAG",
		}
		if !slices.Equal(res.Findings, expectedFindings) {
			t.Fatalf("expected sorted findings %v, got %v", expectedFindings, res.Findings)
		}
	})

	t.Run("secret_prefixes_sk_and_akia", func(t *testing.T) {
		skPayload := []byte(`{"debug": "Bearer sk-proj-9876543210"}`)
		skRes := ScanTelemetryPayload("US", "us-east-1", skPayload)
		if skRes.Compliant || !slices.Contains(skRes.Findings, "LEAKED_SECRET_TOKEN") || skRes.PhysicalExecutionAuthorized {
			t.Fatalf("expected LEAKED_SECRET_TOKEN for sk- prefix, got %+v", skRes)
		}

		akiaPayload := []byte(`{"aws_ref": "AKIAIOSFODNN7EXAMPLE"}`)
		akiaRes := ScanTelemetryPayload("JP", "ap-northeast-1", akiaPayload)
		if akiaRes.Compliant || !slices.Contains(akiaRes.Findings, "LEAKED_SECRET_TOKEN") || akiaRes.PhysicalExecutionAuthorized {
			t.Fatalf("expected LEAKED_SECRET_TOKEN for AKIA prefix, got %+v", akiaRes)
		}
	})

	t.Run("malformed_json_and_unknown_jurisdiction", func(t *testing.T) {
		malformed := []byte(`{"telemetry_id": "bad",`)
		res := ScanTelemetryPayload("EU", "eu-central-1", malformed)
		if res.Compliant {
			t.Fatalf("expected malformed JSON to fail closed")
		}
		if !slices.Equal(res.Findings, []string{"MALFORMED_JSON"}) {
			t.Fatalf("expected [MALFORMED_JSON], got %v", res.Findings)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always be false on malformed JSON")
		}

		emptyRes := ScanTelemetryPayload("UK", "eu-west-2", []byte("   "))
		if emptyRes.Compliant {
			t.Fatalf("expected empty JSON + unknown jurisdiction to fail closed")
		}
		expected := []string{"CROSS_BORDER_RESIDENCY_VIOLATION", "MALFORMED_JSON"}
		if !slices.Equal(emptyRes.Findings, expected) {
			t.Fatalf("expected %v, got %v", expected, emptyRes.Findings)
		}
		if emptyRes.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always be false")
		}
	})
}
