// Native Go Zero-Dep Telemetry PII/Secret & Residency Compliance Scanner (GPAI v140.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every scan path.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	residencyViolationCrossBorder       = "CROSS_BORDER_RESIDENCY_VIOLATION"
	residencyViolationMalformedJSON     = "MALFORMED_JSON"
	residencyViolationLeakedEmailPII    = "LEAKED_EMAIL_PII"
	residencyViolationLeakedSecretToken = "LEAKED_SECRET_TOKEN"
	residencyViolationUnauthorizedAct   = "UNAUTHORIZED_PHYSICAL_ACTUATION_FLAG"
	residencyAuthFlagFieldName          = "physical_execution_authorized"
)

var (
	residencyJurisdictionBindings = map[string]string{
		"EU": "eu-central-1",
		"US": "us-east-1",
		"JP": "ap-northeast-1",
	}

	residencyForbiddenPIIKeys = map[string]struct{}{
		"face_embedding": {},
		"biometric_id":   {},
		"home_gps":       {},
		"api_key":        {},
		"bearer_token":   {},
	}

	residencyEmailRegex = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

	residencySecretTokenRegex = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(?:sk-|ghp_|AKIA)[A-Za-z0-9_-]+`)
)

// ResidencyScanResult reports the deterministic compliance, PII/secret, and
// jurisdiction residency verdict for a telemetry JSON payload.
// PhysicalExecutionAuthorized is unconditionally false.
type ResidencyScanResult struct {
	Compliant                   bool     `json:"compliant"`
	OriginJurisdiction          string   `json:"origin_jurisdiction"`
	DestinationRegion           string   `json:"destination_region"`
	Findings                    []string `json:"findings"`
	PayloadSHA256               string   `json:"payload_sha256"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

func residencyScanStringValue(val string, findingSet map[string]struct{}) {
	if residencyEmailRegex.MatchString(val) {
		findingSet[residencyViolationLeakedEmailPII] = struct{}{}
	}
	if residencySecretTokenRegex.MatchString(val) {
		findingSet[residencyViolationLeakedSecretToken] = struct{}{}
	}
}

func residencyScanJSONValue(val any, findingSet map[string]struct{}) {
	switch typed := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for k := range typed {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, k := range keys {
			normalizedKey := strings.ToLower(strings.TrimSpace(k))
			if _, forbidden := residencyForbiddenPIIKeys[normalizedKey]; forbidden {
				findingSet[fmt.Sprintf("FORBIDDEN_PII_KEY:%s", normalizedKey)] = struct{}{}
			}
			residencyScanStringValue(k, findingSet)

			child := typed[k]
			if normalizedKey == residencyAuthFlagFieldName {
				switch authVal := child.(type) {
				case bool:
					if authVal {
						findingSet[residencyViolationUnauthorizedAct] = struct{}{}
					}
				case string:
					if strings.EqualFold(strings.TrimSpace(authVal), "true") {
						findingSet[residencyViolationUnauthorizedAct] = struct{}{}
					}
				}
			}

			residencyScanJSONValue(child, findingSet)
		}
	case []any:
		for _, elem := range typed {
			residencyScanJSONValue(elem, findingSet)
		}
	case string:
		residencyScanStringValue(typed, findingSet)
	}
}

// ScanTelemetryPayload validates jurisdiction-region residency binding,
// JSON syntax, and recursively scans all keys and string values for forbidden
// biometric/PII keys, leaked email addresses, secret token prefixes, and
// unauthorized physical actuation flags. Findings are sorted deterministically
// and PhysicalExecutionAuthorized is unconditionally false.
func ScanTelemetryPayload(originJurisdiction, destinationRegion string, rawJSON []byte) ResidencyScanResult {
	sum := sha256.Sum256(rawJSON)
	payloadSHA := hex.EncodeToString(sum[:])

	findingSet := make(map[string]struct{})

	normOrigin := strings.ToUpper(strings.TrimSpace(originJurisdiction))
	normDest := strings.TrimSpace(destinationRegion)
	expectedRegion, knownJurisdiction := residencyJurisdictionBindings[normOrigin]
	if !knownJurisdiction || normDest != expectedRegion {
		findingSet[residencyViolationCrossBorder] = struct{}{}
	}

	if len(strings.TrimSpace(string(rawJSON))) == 0 {
		findingSet[residencyViolationMalformedJSON] = struct{}{}
	} else {
		var parsed any
		if err := json.Unmarshal(rawJSON, &parsed); err != nil {
			findingSet[residencyViolationMalformedJSON] = struct{}{}
		} else {
			residencyScanJSONValue(parsed, findingSet)
		}
	}

	findings := make([]string, 0, len(findingSet))
	for f := range findingSet {
		findings = append(findings, f)
	}
	sort.Strings(findings)

	return ResidencyScanResult{
		Compliant:                   len(findings) == 0,
		OriginJurisdiction:          originJurisdiction,
		DestinationRegion:           destinationRegion,
		Findings:                    findings,
		PayloadSHA256:               payloadSHA,
		PhysicalExecutionAuthorized: false,
	}
}
