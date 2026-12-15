// Native Go Zero-Dep OIF-v2 Structural Bundle Diff & Tamper-Field Locator (GPAI v135.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every diff path.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

const (
	bundleDiffCanonicalDomain = "gpai.v135.bundle_diff.v1"
	criticalAuthFieldName     = "physical_execution_authorized"

	DiffKindAdded    = "ADDED"
	DiffKindRemoved  = "REMOVED"
	DiffKindModified = "MODIFIED"
)

// FieldDiffEntry records a single deterministic structural difference at a canonical JSON path.
type FieldDiffEntry struct {
	Path               string `json:"path"`
	Kind               string `json:"kind"`
	BaselineJSON       string `json:"baseline_json"`
	CandidateJSON      string `json:"candidate_json"`
	CriticalAuthTamper bool   `json:"critical_auth_tamper"`
}

// BundleDiffResult reports the deterministic structural diff between two JSON bundles.
// PhysicalExecutionAuthorized is unconditionally false.
type BundleDiffResult struct {
	Identical                   bool             `json:"identical"`
	DiffCount                   int              `json:"diff_count"`
	CriticalAuthTamperDetected  bool             `json:"critical_auth_tamper_detected"`
	Diffs                       []FieldDiffEntry `json:"diffs"`
	DiffDigestSHA256            string           `json:"diff_digest_sha256"`
	PhysicalExecutionAuthorized bool             `json:"physical_execution_authorized"`
}

func isCriticalAuthPath(path string) bool {
	return path == criticalAuthFieldName || strings.HasSuffix(path, "."+criticalAuthFieldName)
}

func canonicalMarshalJSON(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "null"
	}
	return string(encoded)
}

func diffJSONValues(path string, baselineVal, candidateVal any, diffs *[]FieldDiffEntry) {
	if reflect.DeepEqual(baselineVal, candidateVal) {
		return
	}

	baseMap, baseIsMap := baselineVal.(map[string]any)
	candMap, candIsMap := candidateVal.(map[string]any)
	if baseIsMap && candIsMap {
		keySet := make(map[string]struct{}, len(baseMap)+len(candMap))
		for k := range baseMap {
			keySet[k] = struct{}{}
		}
		for k := range candMap {
			keySet[k] = struct{}{}
		}
		keys := make([]string, 0, len(keySet))
		for k := range keySet {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, key := range keys {
			childPath := fmt.Sprintf("%s.%s", path, key)
			bChild, inBase := baseMap[key]
			cChild, inCand := candMap[key]
			if !inBase && inCand {
				*diffs = append(*diffs, FieldDiffEntry{
					Path:               childPath,
					Kind:               DiffKindAdded,
					BaselineJSON:       "",
					CandidateJSON:      canonicalMarshalJSON(cChild),
					CriticalAuthTamper: isCriticalAuthPath(childPath),
				})
				continue
			}
			if inBase && !inCand {
				*diffs = append(*diffs, FieldDiffEntry{
					Path:               childPath,
					Kind:               DiffKindRemoved,
					BaselineJSON:       canonicalMarshalJSON(bChild),
					CandidateJSON:      "",
					CriticalAuthTamper: isCriticalAuthPath(childPath),
				})
				continue
			}
			diffJSONValues(childPath, bChild, cChild, diffs)
		}
		return
	}

	baseSlice, baseIsSlice := baselineVal.([]any)
	candSlice, candIsSlice := candidateVal.([]any)
	if baseIsSlice && candIsSlice {
		maxLen := len(baseSlice)
		if len(candSlice) > maxLen {
			maxLen = len(candSlice)
		}
		for i := 0; i < maxLen; i++ {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			if i >= len(baseSlice) {
				*diffs = append(*diffs, FieldDiffEntry{
					Path:               childPath,
					Kind:               DiffKindAdded,
					BaselineJSON:       "",
					CandidateJSON:      canonicalMarshalJSON(candSlice[i]),
					CriticalAuthTamper: isCriticalAuthPath(childPath),
				})
				continue
			}
			if i >= len(candSlice) {
				*diffs = append(*diffs, FieldDiffEntry{
					Path:               childPath,
					Kind:               DiffKindRemoved,
					BaselineJSON:       canonicalMarshalJSON(baseSlice[i]),
					CandidateJSON:      "",
					CriticalAuthTamper: isCriticalAuthPath(childPath),
				})
				continue
			}
			diffJSONValues(childPath, baseSlice[i], candSlice[i], diffs)
		}
		return
	}

	*diffs = append(*diffs, FieldDiffEntry{
		Path:               path,
		Kind:               DiffKindModified,
		BaselineJSON:       canonicalMarshalJSON(baselineVal),
		CandidateJSON:      canonicalMarshalJSON(candidateVal),
		CriticalAuthTamper: isCriticalAuthPath(path),
	})
}

func computeBundleDiffDigest(diffs []FieldDiffEntry) string {
	type canonicalDigestPayload struct {
		Domain                      string           `json:"domain"`
		Diffs                       []FieldDiffEntry `json:"diffs"`
		PhysicalExecutionAuthorized bool             `json:"physical_execution_authorized"`
	}
	payload := canonicalDigestPayload{
		Domain:                      bundleDiffCanonicalDomain,
		Diffs:                       diffs,
		PhysicalExecutionAuthorized: false,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		encoded = []byte(bundleDiffCanonicalDomain + "|physical_execution_authorized=false")
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// DiffCanonicalJSON recursively diffs two JSON documents in deterministic sorted key order
// (e.g. $.a.b[0]), flags any addition, removal, or modification on a path ending with
// physical_execution_authorized as CriticalAuthTamper, computes a canonical SHA-256 digest
// over the sorted diff entries, and unconditionally enforces PhysicalExecutionAuthorized: false.
func DiffCanonicalJSON(baselineRaw, candidateRaw []byte) (BundleDiffResult, error) {
	if len(strings.TrimSpace(string(baselineRaw))) == 0 {
		return BundleDiffResult{
			Diffs:                       make([]FieldDiffEntry, 0),
			PhysicalExecutionAuthorized: false,
		}, fmt.Errorf("invalid baseline JSON: empty input")
	}
	if len(strings.TrimSpace(string(candidateRaw))) == 0 {
		return BundleDiffResult{
			Diffs:                       make([]FieldDiffEntry, 0),
			PhysicalExecutionAuthorized: false,
		}, fmt.Errorf("invalid candidate JSON: empty input")
	}

	var baselineVal any
	if err := json.Unmarshal(baselineRaw, &baselineVal); err != nil {
		return BundleDiffResult{
			Diffs:                       make([]FieldDiffEntry, 0),
			PhysicalExecutionAuthorized: false,
		}, fmt.Errorf("invalid baseline JSON: %w", err)
	}

	var candidateVal any
	if err := json.Unmarshal(candidateRaw, &candidateVal); err != nil {
		return BundleDiffResult{
			Diffs:                       make([]FieldDiffEntry, 0),
			PhysicalExecutionAuthorized: false,
		}, fmt.Errorf("invalid candidate JSON: %w", err)
	}

	diffs := make([]FieldDiffEntry, 0)
	diffJSONValues("$", baselineVal, candidateVal, &diffs)

	sort.Slice(diffs, func(i, j int) bool {
		if diffs[i].Path != diffs[j].Path {
			return diffs[i].Path < diffs[j].Path
		}
		if diffs[i].Kind != diffs[j].Kind {
			return diffs[i].Kind < diffs[j].Kind
		}
		if diffs[i].BaselineJSON != diffs[j].BaselineJSON {
			return diffs[i].BaselineJSON < diffs[j].BaselineJSON
		}
		return diffs[i].CandidateJSON < diffs[j].CandidateJSON
	})

	criticalAuthTamperDetected := false
	for _, entry := range diffs {
		if entry.CriticalAuthTamper {
			criticalAuthTamperDetected = true
			break
		}
	}

	return BundleDiffResult{
		Identical:                   len(diffs) == 0,
		DiffCount:                   len(diffs),
		CriticalAuthTamperDetected:  criticalAuthTamperDetected,
		Diffs:                       diffs,
		DiffDigestSHA256:            computeBundleDiffDigest(diffs),
		PhysicalExecutionAuthorized: false,
	}, nil
}
