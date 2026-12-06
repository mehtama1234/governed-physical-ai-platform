//go:build js && wasm

// WebAssembly (`GOOS=js GOARCH=wasm`) Verifier Entrypoint (GPAI v65.0.0).
//
// Guarded strictly with `//go:build js && wasm` so native Linux/macOS/Windows
// builds and `go test -race ./...` are 100% unaffected.
//
// Registers JS global callbacks (`gpaiVerifyOIFv2Bytes`, `gpaiEvalSpaceRPOJSON`,
// `gpaiCanonicalSHA256`) via `syscall/js` reusing the exact same zero-dependency
// Go OIF-v2 verifier, RFC-8785 JCS canonical hasher, and Orbital RPO safety
// shield. Always enforces `physical_execution_authorized: false`.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"syscall/js"
)

type wasmOIFv2VerifyResult struct {
	VerifyResult
	PhysicalExecutionAuthorized bool `json:"physical_execution_authorized"`
}

func readTarGzBytes(raw []byte) (map[string][]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	members := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeReg {
			data, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			members[hdr.Name] = data
		}
	}
	return members, nil
}

func verifyOIFv2BytesInMemory(raw []byte, pubKeyPEM []byte) wasmOIFv2VerifyResult {
	res := wasmOIFv2VerifyResult{
		VerifyResult: VerifyResult{
			Verifier:       "go-independent-oif-v2-wasm",
			Reasons:        []string{},
			SignerTrust:    "unchecked",
			SignatureCheck: len(pubKeyPEM) > 0,
		},
		PhysicalExecutionAuthorized: false,
	}

	members, err := readTarGzBytes(raw)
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

	schemaStr, _ := manifestObj["schema"].(string)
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

	for _, req := range []string{"envelope.json", "trace.jsonl"} {
		if _, exists := members[req]; !exists {
			archiveOK = false
			res.Reasons = append(res.Reasons, "missing_member:"+req)
		} else if _, declared := filesMap[req]; !declared {
			archiveOK = false
			res.Reasons = append(res.Reasons, "undeclared_required_member:"+req)
		}
	}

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

	if len(pubKeyPEM) > 0 {
		res.SignatureCheck = true
		if sigBytes, hasSig := members["MANIFEST.sig"]; !hasSig {
			res.SignerTrust = "untrusted_or_invalid"
			res.Reasons = append(res.Reasons, "missing_manifest_signature")
		} else if verifyEd25519(manifestBytes, string(sigBytes), pubKeyPEM) {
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
	res.PhysicalExecutionAuthorized = false
	return res
}

func wasmMarshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"error":"json_marshal_failed","physical_execution_authorized":false}`
	}
	return string(b)
}

func jsVerifyOIFv2Bytes(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return wasmMarshalJSON(map[string]any{
			"verifier":                      "go-independent-oif-v2-wasm",
			"verified":                      false,
			"reasons":                       []string{"missing_bundle_bytes_argument"},
			"physical_execution_authorized": false,
		})
	}
	var raw []byte
	switch args[0].Type() {
	case js.TypeString:
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(args[0].String()))
		if err != nil {
			return wasmMarshalJSON(map[string]any{
				"verifier":                      "go-independent-oif-v2-wasm",
				"verified":                      false,
				"reasons":                       []string{fmt.Sprintf("invalid_base64:%v", err)},
				"physical_execution_authorized": false,
			})
		}
		raw = decoded
	case js.TypeObject:
		n := args[0].Get("byteLength").Int()
		raw = make([]byte, n)
		js.CopyBytesToGo(raw, args[0])
	default:
		return wasmMarshalJSON(map[string]any{
			"verifier":                      "go-independent-oif-v2-wasm",
			"verified":                      false,
			"reasons":                       []string{"unsupported_bundle_argument_type"},
			"physical_execution_authorized": false,
		})
	}
	var pubKeyPEM []byte
	if len(args) >= 2 && args[1].Type() == js.TypeString {
		if s := strings.TrimSpace(args[1].String()); s != "" {
			pubKeyPEM = []byte(s)
		}
	}
	res := verifyOIFv2BytesInMemory(raw, pubKeyPEM)
	return wasmMarshalJSON(res)
}

func jsEvalSpaceRPOJSON(_ js.Value, args []js.Value) any {
	if len(args) < 1 || args[0].Type() != js.TypeString {
		return wasmMarshalJSON(map[string]any{
			"verifier":                      "gpai-oif-verify-go-wasm",
			"error":                         "expected JSON string argument",
			"physical_execution_authorized": false,
		})
	}
	root, err := decodeJSONObject([]byte(args[0].String()))
	if err != nil {
		return wasmMarshalJSON(map[string]any{
			"verifier":                      "gpai-oif-verify-go-wasm",
			"error":                         fmt.Sprintf("invalid JSON: %v", err),
			"physical_execution_authorized": false,
		})
	}
	cfg := defaultSpaceRPOConfigGo()
	if rawCfg, ok := root["config"].(map[string]any); ok {
		cfg, err = rpoConfigFromJSONStrict(rawCfg)
		if err != nil {
			return wasmMarshalJSON(map[string]any{
				"verifier":                      "gpai-oif-verify-go-wasm",
				"error":                         err.Error(),
				"physical_execution_authorized": false,
			})
		}
	} else if rawEnv, ok := root["envelope"].(map[string]any); ok {
		cfg, err = rpoConfigFromJSONStrict(rawEnv)
		if err != nil {
			return wasmMarshalJSON(map[string]any{
				"verifier":                      "gpai-oif-verify-go-wasm",
				"error":                         err.Error(),
				"physical_execution_authorized": false,
			})
		}
	}
	tickObj := root
	if rawIn, ok := root["input"].(map[string]any); ok {
		tickObj = rawIn
	}
	parsed, err := parseRPOTickObject(tickObj, 0)
	if err != nil {
		return wasmMarshalJSON(map[string]any{
			"verifier":                      "gpai-oif-verify-go-wasm",
			"error":                         err.Error(),
			"physical_execution_authorized": false,
		})
	}
	out := evalSpaceRPOShield(cfg, parsed.Input)
	return wasmMarshalJSON(map[string]any{
		"verifier":                      "gpai-oif-verify-go-wasm",
		"embodiment":                    "rpo",
		"reason":                        rtStatusReason(out.StatusCode),
		"output":                        out,
		"physical_execution_authorized": false,
	})
}

func jsCanonicalSHA256(_ js.Value, args []js.Value) any {
	if len(args) < 1 || args[0].Type() != js.TypeString {
		return wasmMarshalJSON(map[string]any{
			"verifier":                      "gpai-oif-verify-go-wasm",
			"error":                         "expected JSON object string argument",
			"physical_execution_authorized": false,
		})
	}
	obj, err := decodeJSONObject([]byte(args[0].String()))
	if err != nil {
		return wasmMarshalJSON(map[string]any{
			"verifier":                      "gpai-oif-verify-go-wasm",
			"error":                         fmt.Sprintf("invalid JSON object: %v", err),
			"physical_execution_authorized": false,
		})
	}
	digest, err := canonicalSHA256(obj)
	if err != nil {
		return wasmMarshalJSON(map[string]any{
			"verifier":                      "gpai-oif-verify-go-wasm",
			"error":                         err.Error(),
			"physical_execution_authorized": false,
		})
	}
	return wasmMarshalJSON(map[string]any{
		"verifier":                      "gpai-oif-verify-go-wasm",
		"sha256":                        digest,
		"physical_execution_authorized": false,
	})
}

func init() {
	global := js.Global()
	global.Set("gpaiVerifyOIFv2Bytes", js.FuncOf(jsVerifyOIFv2Bytes))
	global.Set("gpaiEvalSpaceRPOJSON", js.FuncOf(jsEvalSpaceRPOJSON))
	global.Set("gpaiCanonicalSHA256", js.FuncOf(jsCanonicalSHA256))
}
