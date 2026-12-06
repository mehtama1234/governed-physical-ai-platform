// Native Go SARIF v2.1.0 & JUnit XML CI Reporters (GPAI v50.0.0).
//
// Zero-dependency stdlib encoders emitting:
//   - SARIF v2.1.0 JSON (`$schema: https://json.schemastore.org/sarif-2.1.0.json`,
//     `version: 2.1.0`, tool driver `gpai-oif-verify`, one error-level result per
//     regression, plus `properties.physical_execution_authorized: false` and
//     `properties.report_sha256`), and
//   - JUnit XML (`encoding/xml`) `<testsuite>` with `<testcase>` entries and
//     `<failure>` elements for each regression, preserving
//     `physical_execution_authorized=false`.
package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	sarifSchemaURI  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion    = "2.1.0"
	sarifDriverName = "gpai-oif-verify"
	sarifDriverURI  = "https://github.com/mehtama1234/governed-physical-ai-platform"
)

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifRuleDefaultConfig struct {
	Level string `json:"level"`
}

type sarifReportingDescriptor struct {
	ID                   string                 `json:"id"`
	Name                 string                 `json:"name"`
	ShortDescription     sarifMessage           `json:"shortDescription"`
	DefaultConfiguration sarifRuleDefaultConfig `json:"defaultConfiguration"`
}

type sarifToolDriver struct {
	Name           string                     `json:"name"`
	InformationURI string                     `json:"informationUri"`
	Rules          []sarifReportingDescriptor `json:"rules"`
}

type sarifTool struct {
	Driver sarifToolDriver `json:"driver"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifMessage    `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties"`
}

type sarifLog struct {
	Schema     string         `json:"$schema"`
	Version    string         `json:"version"`
	Runs       []sarifRun     `json:"runs"`
	Properties map[string]any `json:"properties"`
}

func sarifRuleIDForRegression(reg string) string {
	trimmed := strings.TrimSpace(reg)
	if trimmed == "" {
		return "gpai.policy_diff.regression"
	}
	prefix := trimmed
	if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
		prefix = trimmed[:idx]
	}
	var sb strings.Builder
	for _, r := range prefix {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	id := strings.Trim(sb.String(), "._-")
	if id == "" {
		return "gpai.policy_diff.regression"
	}
	return "gpai.policy_diff." + id
}

func normalizeCIReportInputs(embodiment string, passed bool, regressions []string) (string, bool, []string) {
	emb := strings.TrimSpace(embodiment)
	if emb == "" {
		emb = "unknown"
	}
	effRegs := make([]string, 0, len(regressions))
	for _, r := range regressions {
		if s := strings.TrimSpace(r); s != "" {
			effRegs = append(effRegs, s)
		}
	}
	// Fail closed: any regression forces passed=false, and passed=false with no
	// explicit regression message synthesizes a fail-closed regression entry.
	effPassed := passed && len(effRegs) == 0
	if !effPassed && len(effRegs) == 0 {
		effRegs = append(effRegs, "unspecified_policy_diff_regression")
	}
	return emb, effPassed, effRegs
}

// WriteSARIFv210Report writes a valid SARIF v2.1.0 JSON report to outPath.
// Always preserves `physical_execution_authorized: false` and `report_sha256`
// in both run-level and root-level properties.
func WriteSARIFv210Report(
	outPath string,
	embodiment string,
	passed bool,
	regressions []string,
	reportSHA256 string,
	baselinePath string,
	candidatePath string,
) error {
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("sarif output path must be non-empty")
	}
	emb, effPassed, effRegs := normalizeCIReportInputs(embodiment, passed, regressions)

	ruleSeen := make(map[string]bool)
	rules := make([]sarifReportingDescriptor, 0, len(effRegs))
	results := make([]sarifResult, 0, len(effRegs))

	for _, reg := range effRegs {
		ruleID := sarifRuleIDForRegression(reg)
		if !ruleSeen[ruleID] {
			ruleSeen[ruleID] = true
			rules = append(rules, sarifReportingDescriptor{
				ID:   ruleID,
				Name: ruleID,
				ShortDescription: sarifMessage{
					Text: fmt.Sprintf("GPAI policy-diff safety regression (%s)", emb),
				},
				DefaultConfiguration: sarifRuleDefaultConfig{Level: "error"},
			})
		}
		var locs []sarifLocation
		if strings.TrimSpace(candidatePath) != "" {
			locs = []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: candidatePath},
					},
				},
			}
		}
		results = append(results, sarifResult{
			RuleID: ruleID,
			Level:  "error",
			Message: sarifMessage{
				Text: fmt.Sprintf("[%s] policy-diff regression: %s", emb, reg),
			},
			Locations: locs,
			Properties: map[string]any{
				"embodiment":                    emb,
				"regression":                    reg,
				"baseline_path":                 baselinePath,
				"candidate_path":                candidatePath,
				"report_sha256":                 reportSHA256,
				"physical_execution_authorized": false,
			},
		})
	}

	props := map[string]any{
		"physical_execution_authorized": false,
		"report_sha256":                 reportSHA256,
		"embodiment":                    emb,
		"passed":                        effPassed,
		"regression_count":              len(results),
		"baseline_path":                 baselinePath,
		"candidate_path":                candidatePath,
	}

	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifToolDriver{
						Name:           sarifDriverName,
						InformationURI: sarifDriverURI,
						Rules:          rules,
					},
				},
				Results:    results,
				Properties: props,
			},
		},
		Properties: map[string]any{
			"physical_execution_authorized": false,
			"report_sha256":                 reportSHA256,
			"embodiment":                    emb,
			"passed":                        effPassed,
		},
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal SARIF v2.1.0 report: %w", err)
	}
	raw = append(raw, '\n')
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create SARIF output directory %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		return fmt.Errorf("write SARIF v2.1.0 report %s: %w", outPath, err)
	}
	return nil
}

type junitProperty struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type junitProperties struct {
	Items []junitProperty `xml:"property"`
}

type junitFailure struct {
	Type    string `xml:"type,attr"`
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

type junitTestCase struct {
	Classname string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitTestSuite struct {
	XMLName    xml.Name        `xml:"testsuite"`
	Name       string          `xml:"name,attr"`
	Tests      int             `xml:"tests,attr"`
	Failures   int             `xml:"failures,attr"`
	Errors     int             `xml:"errors,attr"`
	Skipped    int             `xml:"skipped,attr"`
	Properties junitProperties `xml:"properties"`
	TestCases  []junitTestCase `xml:"testcase"`
}

// WriteJUnitXMLReport writes a valid JUnit XML `<testsuite>` report to outPath
// with `<testcase>` entries and `<failure>` elements for each regression.
// Always preserves `physical_execution_authorized=false` and `report_sha256`.
func WriteJUnitXMLReport(
	outPath string,
	embodiment string,
	passed bool,
	regressions []string,
	reportSHA256 string,
) error {
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("junit output path must be non-empty")
	}
	emb, effPassed, effRegs := normalizeCIReportInputs(embodiment, passed, regressions)

	classname := fmt.Sprintf("gpai.oif.policy_diff.%s", emb)
	cases := make([]junitTestCase, 0, maxInt(1, len(effRegs)))
	failures := 0
	if effPassed {
		cases = append(cases, junitTestCase{
			Classname: classname,
			Name:      "policy_diff_gate",
		})
	} else {
		for idx, reg := range effRegs {
			ruleID := sarifRuleIDForRegression(reg)
			failures++
			cases = append(cases, junitTestCase{
				Classname: classname,
				Name:      fmt.Sprintf("%s_%d", ruleID, idx),
				Failure: &junitFailure{
					Type:    ruleID,
					Message: reg,
					Body: fmt.Sprintf(
						"embodiment=%s regression=%s report_sha256=%s physical_execution_authorized=false",
						emb, reg, reportSHA256,
					),
				},
			})
		}
	}

	suite := junitTestSuite{
		Name:     fmt.Sprintf("%s.%s", sarifDriverName, emb),
		Tests:    len(cases),
		Failures: failures,
		Errors:   0,
		Skipped:  0,
		Properties: junitProperties{
			Items: []junitProperty{
				{Name: "physical_execution_authorized", Value: "false"},
				{Name: "report_sha256", Value: reportSHA256},
				{Name: "embodiment", Value: emb},
				{Name: "passed", Value: fmt.Sprintf("%t", effPassed)},
			},
		},
		TestCases: cases,
	}

	body, err := xml.MarshalIndent(suite, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal JUnit XML report: %w", err)
	}
	raw := append([]byte(xml.Header), body...)
	raw = append(raw, '\n')
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create JUnit output directory %s: %w", dir, err)
		}
	}
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		return fmt.Errorf("write JUnit XML report %s: %w", outPath, err)
	}
	return nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
