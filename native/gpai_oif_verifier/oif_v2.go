// Independent Zero-Dependency Go Verifier for Open Incident Format v2 (OIF-v2).
//
// Supports gpai.incident_bundle.manifest.v2 multi-agent / multi-sensor bundles
// (and backward-compatible delegation for OIF-v1 bundles), matching the exact
// schema, RFC-8785 JCS canonical hashing, per-agent and per-sensor SHA-256 hash
// chains, non-actuation claim boundary, and Ed25519 signature verification of
// src/gpai/release/oif_v2_ingest.py without sharing any code or runtime.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	oifV2ManifestSchema = "gpai.incident_bundle.manifest.v2"
	oifV1ManifestSchema = "gpai.incident_bundle.manifest.v1"
)

var validProvenanceValues = map[string]bool{
	"recorded": true,
	"derived":  true,
	"unknown":  true,
}

// jsonExactInt extracts an integer from a json.Number (rejecting booleans, floats, strings).
func jsonExactInt(v any) (int, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	raw := num.String()
	if strings.ContainsAny(raw, ".eE") {
		return 0, false
	}
	iv, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return int(iv), true
}

// verifyHashChainJSONL validates a SHA-256 hash-chained JSONL stream identically
// to Python's _verify_hash_chain_jsonl in src/gpai/release/oif_v2_ingest.py.
func verifyHashChainJSONL(data []byte, label string, expectedCountAny any, expectedTipAny any) (bool, int, []string) {
	if !utf8.Valid(data) {
		return false, 0, []string{label + "_utf8_error:invalid_utf8"}
	}
	rawLines := strings.Split(string(data), "\n")
	lines := make([]string, 0, len(rawLines))
	for _, ln := range rawLines {
		trimmed := strings.TrimRight(ln, "\r")
		if strings.TrimSpace(trimmed) != "" {
			lines = append(lines, trimmed)
		}
	}

	prevHash := strings.Repeat("0", 64)
	count := 0
	for idx, ln := range lines {
		rec, err := decodeJSONObject([]byte(ln))
		if err != nil {
			return false, count, []string{fmt.Sprintf("%s_json_error_at_line_%d:%v", label, idx, err)}
		}
		recHash, hasEntryHash := rec["entry_hash"].(string)
		recPrev, hasPrevHash := rec["prev_hash"].(string)
		if !hasPrevHash || recPrev != prevHash {
			return false, count, []string{fmt.Sprintf("%s_prev_hash_mismatch_at_line_%d", label, idx)}
		}
		delete(rec, "entry_hash")
		actualHash, err := canonicalSHA256(rec)
		if err != nil || !hasEntryHash || actualHash != recHash {
			return false, count, []string{fmt.Sprintf("%s_entry_hash_mismatch_at_line_%d", label, idx)}
		}
		prevHash = actualHash
		count++
	}

	expectedCount, countOK := jsonExactInt(expectedCountAny)
	if !countOK || expectedCount != count {
		return false, count, []string{label + "_count_mismatch"}
	}
	expectedTip, tipOK := expectedTipAny.(string)
	if !tipOK || prevHash != expectedTip {
		return false, count, []string{label + "_tip_sha256_mismatch"}
	}
	return true, count, nil
}

// verifyOIFv2Bundle performs offline fail-closed verification of an OIF-v2
// multi-agent / multi-sensor bundle (with backward-compatible OIF-v1 delegation).
func verifyOIFv2Bundle(bundlePath, pubKeyPath string) VerifyResult {
	res := VerifyResult{
		Verifier:       "go-independent-oif-v2",
		Reasons:        []string{},
		SignerTrust:    "unchecked",
		SignatureCheck: pubKeyPath != "",
	}

	members, err := readTarGz(bundlePath)
	if err != nil {
		res.Reasons = append(res.Reasons, fmt.Sprintf("tar_read_error:%v", err))
		return res
	}

	manifestBytes, hasManifest := members["MANIFEST.sha256.json"]
	if !hasManifest {
		res.Reasons = append(res.Reasons, "missing_manifest")
		return res
	}

	manifestObj, err := decodeJSONObject(manifestBytes)
	if err != nil {
		res.Reasons = append(res.Reasons, fmt.Sprintf("manifest_json_error:%v", err))
		return res
	}

	// Backward compatibility: delegate OIF-v1 bundles cleanly.
	schemaStr, _ := manifestObj["schema"].(string)
	if schemaStr == oifV1ManifestSchema {
		return verifyBundle(bundlePath, pubKeyPath)
	}

	schemaOK := schemaStr == oifV2ManifestSchema
	if !schemaOK {
		res.Reasons = append(res.Reasons, "invalid_manifest_schema")
	}

	claimOK := false
	if cb, ok := manifestObj["claim_boundary"].(map[string]any); ok {
		if auth, exists := cb["physical_execution_authorized"].(bool); exists && !auth {
			claimOK = true
		}
	}
	if !claimOK {
		res.Reasons = append(res.Reasons, "invalid_claim_boundary")
	}

	formatOK := schemaOK && claimOK
	for _, reqField := range []string{"envelope_sha256", "trace_tip_sha256", "tick_count", "agents", "sensors", "files"} {
		if _, exists := manifestObj[reqField]; !exists {
			formatOK = false
			res.Reasons = append(res.Reasons, "missing_required_manifest_field:"+reqField)
		}
	}

	if fpRaw, hasFP := manifestObj["field_provenance"]; hasFP {
		fpMap, ok := fpRaw.(map[string]any)
		if !ok {
			formatOK = false
			res.Reasons = append(res.Reasons, "invalid_field_provenance")
		} else {
			fpValid := true
			for _, v := range fpMap {
				vs, isStr := v.(string)
				if !isStr || !validProvenanceValues[vs] {
					fpValid = false
					break
				}
			}
			if !fpValid {
				formatOK = false
				res.Reasons = append(res.Reasons, "invalid_field_provenance")
			}
		}
	}

	recordedManifestSHA, _ := manifestObj["manifest_sha256"].(string)
	manifestBody := make(map[string]any, len(manifestObj))
	for k, v := range manifestObj {
		if k != "manifest_sha256" {
			manifestBody[k] = v
		}
	}
	expectedManifestSHA, err := canonicalSHA256(manifestBody)
	archiveOK := (err == nil) && (recordedManifestSHA == expectedManifestSHA)
	if !archiveOK {
		res.Reasons = append(res.Reasons, "manifest_digest_mismatch")
	}

	envSHA, _ := manifestObj["envelope_sha256"].(string)
	res.EnvelopeSHA256 = envSHA

	filesMap, filesIsMap := manifestObj["files"].(map[string]any)
	if !filesIsMap {
		filesMap = map[string]any{}
		formatOK = false
		res.Reasons = append(res.Reasons, "invalid_files_map")
	}

	// Verify required core OIF-v1-compatible members.
	for _, req := range []string{"envelope.json", "trace.jsonl"} {
		if _, exists := members[req]; !exists {
			archiveOK = false
			res.Reasons = append(res.Reasons, "missing_member:"+req)
		} else if _, declared := filesMap[req]; !declared {
			archiveOK = false
			res.Reasons = append(res.Reasons, "undeclared_required_member:"+req)
		}
	}

	// Verify every declared member's SHA-256 and byte length in sorted order.
	declaredNames := make([]string, 0, len(filesMap))
	for name := range filesMap {
		declaredNames = append(declaredNames, name)
	}
	sort.Strings(declaredNames)

	for _, memberName := range declaredNames {
		actualBytes, exists := members[memberName]
		if !exists {
			archiveOK = false
			res.Reasons = append(res.Reasons, "missing_member:"+memberName)
			continue
		}
		meta, ok := filesMap[memberName].(map[string]any)
		if !ok {
			archiveOK = false
			res.Reasons = append(res.Reasons, "invalid_member_metadata:"+memberName)
			continue
		}
		expectedHash, _ := meta["sha256"].(string)
		if sha256Hex(actualBytes) != expectedHash {
			archiveOK = false
			res.Reasons = append(res.Reasons, "member_hash_mismatch:"+memberName)
		}
		declaredBytes, bytesOK := jsonExactInt(meta["bytes"])
		if !bytesOK || len(actualBytes) != declaredBytes {
			archiveOK = false
			res.Reasons = append(res.Reasons, "member_size_mismatch:"+memberName)
		}
	}

	// Fail closed on unexpected extra members not declared in manifest.files.
	archiveNames := make([]string, 0, len(members))
	for name := range members {
		archiveNames = append(archiveNames, name)
	}
	sort.Strings(archiveNames)
	for _, memberName := range archiveNames {
		if memberName == "MANIFEST.sha256.json" || memberName == "MANIFEST.sig" {
			continue
		}
		if _, declared := filesMap[memberName]; !declared {
			archiveOK = false
			res.Reasons = append(res.Reasons, "undeclared_archive_member:"+memberName)
		}
	}

	// Verify envelope.json canonical digest matches manifest envelope_sha256.
	if envBytes, hasEnv := members["envelope.json"]; hasEnv {
		envObj, err := decodeJSONObject(envBytes)
		if err != nil {
			formatOK = false
			res.Reasons = append(res.Reasons, "envelope_json_error")
		} else {
			recEnvSHA, _ := envObj["envelope_sha256"].(string)
			envBody := make(map[string]any, len(envObj))
			for k, v := range envObj {
				if k != "envelope_sha256" {
					envBody[k] = v
				}
			}
			calcEnvSHA, err := canonicalSHA256(envBody)
			if err != nil || recEnvSHA != calcEnvSHA || recEnvSHA != envSHA {
				archiveOK = false
				res.Reasons = append(res.Reasons, "envelope_digest_mismatch")
			}
		}
	}

	manifestOK := formatOK && archiveOK

	// Verify primary trace.jsonl hash chain.
	traceOK := false
	tickCount := 0
	if traceBytes, hasTrace := members["trace.jsonl"]; hasTrace {
		var tReasons []string
		traceOK, tickCount, tReasons = verifyHashChainJSONL(
			traceBytes,
			"trace",
			manifestObj["tick_count"],
			manifestObj["trace_tip_sha256"],
		)
		res.Reasons = append(res.Reasons, tReasons...)
	}

	// Verify all declared agents.
	agentsList, agentsIsList := manifestObj["agents"].([]any)
	agentChainsOK := agentsIsList && len(agentsList) >= 1
	declaredAgentIDs := map[string]bool{}
	if !agentChainsOK {
		res.Reasons = append(res.Reasons, "missing_or_empty_agents_list")
	} else {
		for _, agRaw := range agentsList {
			ag, ok := agRaw.(map[string]any)
			if !ok {
				agentChainsOK = false
				res.Reasons = append(res.Reasons, "invalid_agent_descriptor")
				continue
			}
			agIDStr, _ := ag["agent_id"].(string)
			agID := strings.TrimSpace(agIDStr)
			if agID == "" || declaredAgentIDs[agID] {
				agentChainsOK = false
				res.Reasons = append(res.Reasons, "invalid_or_duplicate_agent_id:"+agID)
				continue
			}
			declaredAgentIDs[agID] = true
			tMem, hasTMem := ag["trace_member"].(string)
			agBytes, memExists := members[tMem]
			if !hasTMem || !memExists {
				agentChainsOK = false
				res.Reasons = append(res.Reasons, "missing_agent_trace:"+agID)
				continue
			}
			okChain, _, aReasons := verifyHashChainJSONL(
				agBytes,
				"agent:"+agID,
				ag["tick_count"],
				ag["trace_tip_sha256"],
			)
			if !okChain {
				agentChainsOK = false
				res.Reasons = append(res.Reasons, aReasons...)
			}
		}
	}

	// Verify all declared sensors.
	sensorsList, sensorsIsList := manifestObj["sensors"].([]any)
	sensorChainsOK := sensorsIsList
	seenSensorIDs := map[string]bool{}
	if !sensorChainsOK {
		res.Reasons = append(res.Reasons, "invalid_sensors_list")
	} else {
		for _, snRaw := range sensorsList {
			sn, ok := snRaw.(map[string]any)
			if !ok {
				sensorChainsOK = false
				res.Reasons = append(res.Reasons, "invalid_sensor_descriptor")
				continue
			}
			sIDStr, _ := sn["sensor_id"].(string)
			sID := strings.TrimSpace(sIDStr)
			sAgentStr, _ := sn["agent_id"].(string)
			sAgent := strings.TrimSpace(sAgentStr)
			if sID == "" || seenSensorIDs[sID] {
				sensorChainsOK = false
				res.Reasons = append(res.Reasons, "invalid_or_duplicate_sensor_id:"+sID)
				continue
			}
			seenSensorIDs[sID] = true
			if !declaredAgentIDs[sAgent] {
				sensorChainsOK = false
				res.Reasons = append(res.Reasons, "sensor_undeclared_agent:"+sID+":"+sAgent)
			}
			sMem, hasSMem := sn["stream_member"].(string)
			sBytes, memExists := members[sMem]
			if !hasSMem || !memExists {
				sensorChainsOK = false
				res.Reasons = append(res.Reasons, "missing_sensor_stream:"+sID)
				continue
			}
			okChain, _, sReasons := verifyHashChainJSONL(
				sBytes,
				"sensor:"+sID,
				sn["sample_count"],
				sn["stream_tip_sha256"],
			)
			if !okChain {
				sensorChainsOK = false
				res.Reasons = append(res.Reasons, sReasons...)
			}
		}
	}

	// Optional external Ed25519 signature verification.
	if pubKeyPath != "" {
		res.SignatureCheck = true
		pubPEM, err := os.ReadFile(pubKeyPath)
		if err != nil {
			res.SignerTrust = "untrusted_or_invalid"
			res.Reasons = append(res.Reasons, fmt.Sprintf("pubkey_read_error:%v", err))
		} else if sigBytes, hasSig := members["MANIFEST.sig"]; !hasSig {
			res.SignerTrust = "untrusted_or_invalid"
			res.Reasons = append(res.Reasons, "missing_manifest_signature")
		} else if verifyEd25519(manifestBytes, string(sigBytes), pubPEM) {
			res.SignatureValid = true
			res.SignatureValidity = true
			res.SignerTrust = "trusted_root"
		} else {
			res.SignerTrust = "untrusted_or_invalid"
			res.Reasons = append(res.Reasons, "invalid_ed25519_manifest_signature")
		}
	}

	allChainsOK := traceOK && agentChainsOK && sensorChainsOK
	res.ManifestValid = manifestOK
	res.FormatValidity = formatOK
	res.TraceChainValid = allChainsOK
	res.ArchiveIntegrity = archiveOK && allChainsOK
	res.TickCount = tickCount
	res.Verified = manifestOK && allChainsOK && (!res.SignatureCheck || res.SignatureValid)
	return res
}
