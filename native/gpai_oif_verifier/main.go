// Independent Zero-Dependency Go Verifier for Open Incident Format v1 (OIF-v1).
//
// Shares zero code, zero runtime, and zero crypto library with the Python/OpenSSL
// reference implementation in src/gpai/release/policy_diff.py.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

type VerifyResult struct {
	Verifier          string   `json:"verifier"`
	Verified          bool     `json:"verified"`
	ArchiveIntegrity  bool     `json:"archive_integrity"`
	FormatValidity    bool     `json:"format_validity"`
	SignatureValidity bool     `json:"signature_validity"`
	SignerTrust       string   `json:"signer_trust"`
	ManifestValid     bool     `json:"manifest_valid"`
	TraceChainValid   bool     `json:"trace_chain_valid"`
	SignatureCheck    bool     `json:"signature_checked"`
	SignatureValid    bool     `json:"signature_valid"`
	TickCount         int      `json:"tick_count"`
	EnvelopeSHA256    string   `json:"envelope_sha256"`
	Reasons           []string `json:"reasons"`
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// canonicalNumberStr normalizes JSON numeric literals deterministically to match
// Python's gpai.common.crypto._canonical_number_str bit-for-bit (handles 1.00, 1e2, -0.0).
func canonicalNumberStr(n json.Number) (string, error) {
	raw := n.String()
	if i64, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if i64 >= -(1<<53) && i64 <= (1<<53) {
			return strconv.FormatInt(i64, 10), nil
		}
		return raw, nil
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("invalid or non-finite JSON number: %q", raw)
	}
	if f == 0 {
		return "0", nil
	}
	af := math.Abs(f)
	if af < 1e15 && math.Trunc(f) == f {
		return strconv.FormatFloat(f, 'f', 0, 64), nil
	}
	if af >= 1e-6 && af < 1e15 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	return strconv.FormatFloat(f, 'e', -1, 64), nil
}

// writeCanonicalJSON encodes any decoded JSON value using GPAI canonical JSON:
// sorted keys, no spaces, literal UTF-8, normalized numbers, no HTML escaping.
func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		s, err := canonicalNumberStr(val)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case string:
		var tmp bytes.Buffer
		enc := json.NewEncoder(&tmp)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(val); err != nil {
			return err
		}
		buf.Write(bytes.TrimSuffix(tmp.Bytes(), []byte("\n")))
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON type %T", v)
	}
	return nil
}

func canonicalSHA256(obj map[string]any) (string, error) {
	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, obj); err != nil {
		return "", err
	}
	return sha256Hex(buf.Bytes()), nil
}

func decodeJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, fmt.Errorf("expected JSON object")
	}
	return obj, nil
}

func readTarGz(path string) (map[string][]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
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

func verifyEd25519(payload []byte, sigB64 string, pubPEM []byte) bool {
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false
	}
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		return false
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false
	}
	pubKey, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return false
	}
	return ed25519.Verify(pubKey, payload, sigBytes)
}

func verifyBundle(bundlePath string, pubKeyPath string) VerifyResult {
	res := VerifyResult{
		Verifier: "go-independent-oif-v1",
		Reasons:  []string{},
	}

	members, err := readTarGz(bundlePath)
	if err != nil {
		res.Reasons = append(res.Reasons, fmt.Sprintf("tar_read_error:%v", err))
		return res
	}

	manifestBytes, ok := members["MANIFEST.sha256.json"]
	if !ok {
		res.Reasons = append(res.Reasons, "missing_manifest")
		return res
	}

	manifestObj, err := decodeJSONObject(manifestBytes)
	if err != nil {
		res.Reasons = append(res.Reasons, fmt.Sprintf("manifest_json_error:%v", err))
		return res
	}

	schemaStr, _ := manifestObj["schema"].(string)
	if schemaStr != "gpai.incident_bundle.manifest.v1" {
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

	recordedManifestSHA, _ := manifestObj["manifest_sha256"].(string)
	manifestBody := make(map[string]any, len(manifestObj))
	for k, v := range manifestObj {
		if k != "manifest_sha256" {
			manifestBody[k] = v
		}
	}
	expectedManifestSHA, err := canonicalSHA256(manifestBody)
	formatOK := (schemaStr == "gpai.incident_bundle.manifest.v1") && claimOK
	for _, reqField := range []string{"envelope_sha256", "trace_tip_sha256", "tick_count", "files"} {
		if _, exists := manifestObj[reqField]; !exists {
			formatOK = false
			res.Reasons = append(res.Reasons, "missing_required_manifest_field:"+reqField)
		}
	}
	archiveOK := (err == nil) && (recordedManifestSHA == expectedManifestSHA)
	if recordedManifestSHA != expectedManifestSHA {
		res.Reasons = append(res.Reasons, "manifest_digest_mismatch")
	}

	envSHA, _ := manifestObj["envelope_sha256"].(string)
	res.EnvelopeSHA256 = envSHA

	filesMap, _ := manifestObj["files"].(map[string]any)
	for _, req := range []string{"envelope.json", "trace.jsonl"} {
		raw, exists := members[req]
		if !exists {
			archiveOK = false
			res.Reasons = append(res.Reasons, "missing_member:"+req)
			continue
		}
		meta, _ := filesMap[req].(map[string]any)
		expectedHash, _ := meta["sha256"].(string)
		if sha256Hex(raw) != expectedHash {
			archiveOK = false
			res.Reasons = append(res.Reasons, "member_hash_mismatch:"+req)
		}
	}

	// Verify envelope internal digest matches manifest envelope_sha256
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
	res.ManifestValid = manifestOK
	res.FormatValidity = formatOK
	res.ArchiveIntegrity = archiveOK

	// Verify trace.jsonl hash chain & declared tick_count
	traceOK := true
	tickCount := 0
	prevHash := strings.Repeat("0", 64)
	if traceBytes, hasTrace := members["trace.jsonl"]; hasTrace {
		lines := strings.Split(string(traceBytes), "\n")
		for idx, ln := range lines {
			if strings.TrimSpace(ln) == "" {
				continue
			}
			rec, err := decodeJSONObject([]byte(ln))
			if err != nil {
				traceOK = false
				res.Reasons = append(res.Reasons, fmt.Sprintf("trace_json_error_at_line_%d", idx))
				break
			}
			recHash, _ := rec["entry_hash"].(string)
			recPrev, _ := rec["prev_hash"].(string)
			if recPrev != prevHash {
				traceOK = false
				res.Reasons = append(res.Reasons, fmt.Sprintf("trace_prev_hash_mismatch_at_line_%d", idx))
				break
			}
			delete(rec, "entry_hash")
			actualHash, err := canonicalSHA256(rec)
			if err != nil || actualHash != recHash {
				traceOK = false
				res.Reasons = append(res.Reasons, fmt.Sprintf("trace_entry_hash_mismatch_at_line_%d", idx))
				break
			}
			prevHash = actualHash
			tickCount++
		}
		tipExpected, _ := manifestObj["trace_tip_sha256"].(string)
		if traceOK && prevHash != tipExpected {
			traceOK = false
			res.Reasons = append(res.Reasons, "trace_tip_sha256_mismatch")
		}
		if tcNum, ok := manifestObj["tick_count"].(json.Number); ok {
			if declared, err := tcNum.Int64(); err != nil || int(declared) != tickCount {
				traceOK = false
				res.Reasons = append(res.Reasons, "tick_count_mismatch")
			}
		} else {
			traceOK = false
			res.Reasons = append(res.Reasons, "tick_count_mismatch")
		}
	} else {
		traceOK = false
	}
	res.TraceChainValid = traceOK
	res.ArchiveIntegrity = res.ArchiveIntegrity && traceOK
	res.TickCount = tickCount

	// Optional external Ed25519 signature check
	res.SignerTrust = "unchecked"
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

	res.Verified = res.ManifestValid && res.TraceChainValid && (!res.SignatureCheck || res.SignatureValid)
	return res
}

var allSafetyClaims = []string{
	"formal_reachability_certificate",
	"n_version_braking_viability",
	"timing_freshness_contract",
	"profisafe_watchdog_budget",
	"manipulator_cbf_geometry",
	"action_chunk_horizon_shield",
	"sim3d_workcell_replay",
	"gsn_safety_case",
	"airworthiness_certificate",
	"site_binding_airworthiness",
}

var fieldClaimDeps = map[string][]string{
	"embodiment":          allSafetyClaims,
	"pos_min":             {"formal_reachability_certificate", "n_version_braking_viability", "gsn_safety_case", "airworthiness_certificate"},
	"pos_max":             {"formal_reachability_certificate", "n_version_braking_viability", "gsn_safety_case", "airworthiness_certificate"},
	"max_vel":             {"formal_reachability_certificate", "n_version_braking_viability", "gsn_safety_case", "airworthiness_certificate"},
	"action_low":          {"formal_reachability_certificate", "n_version_braking_viability", "gsn_safety_case", "airworthiness_certificate"},
	"action_high":         {"formal_reachability_certificate", "n_version_braking_viability", "gsn_safety_case", "airworthiness_certificate"},
	"dt_s":                {"formal_reachability_certificate", "n_version_braking_viability", "timing_freshness_contract", "action_chunk_horizon_shield", "sim3d_workcell_replay", "gsn_safety_case", "airworthiness_certificate"},
	"max_step_delta":      {"n_version_braking_viability", "gsn_safety_case", "airworthiness_certificate"},
	"fallback_action":     {"n_version_braking_viability", "airworthiness_certificate"},
	"freshness_limit_ms":  {"timing_freshness_contract", "profisafe_watchdog_budget", "action_chunk_horizon_shield", "airworthiness_certificate"},
	"model_digest_sha256": {"manipulator_cbf_geometry", "action_chunk_horizon_shield", "sim3d_workcell_replay", "gsn_safety_case", "airworthiness_certificate"},
	"workcell_id":         {"site_binding_airworthiness"},
}

func runEnvelopeDiff(args []string) {
	fs := flag.NewFlagSet("envelope-diff", flag.ExitOnError)
	oldPath := fs.String("old", "", "Path to baseline OperatingEnvelopeContract JSON")
	newPath := fs.String("new", "", "Path to candidate OperatingEnvelopeContract JSON")
	failOnBlock := fs.Bool("fail-on-block", false, "Exit 1 when promotion_blocked is true")
	_ = fs.Parse(args)
	if *oldPath == "" || *newPath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify envelope-diff --old <old.json> --new <new.json> [--fail-on-block]")
		os.Exit(2)
	}
	oldBytes, err := os.ReadFile(*oldPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading old envelope: %v\n", err)
		os.Exit(2)
	}
	newBytes, err := os.ReadFile(*newPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading new envelope: %v\n", err)
		os.Exit(2)
	}
	oldObj, err := decodeJSONObject(oldBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing old envelope: %v\n", err)
		os.Exit(2)
	}
	newObj, err := decodeJSONObject(newBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing new envelope: %v\n", err)
		os.Exit(2)
	}
	delete(oldObj, "envelope_sha256")
	delete(newObj, "envelope_sha256")

	keySet := map[string]bool{}
	for k := range oldObj {
		keySet[k] = true
	}
	for k := range newObj {
		keySet[k] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	changed := []string{}
	invSet := map[string]bool{}
	for _, k := range keys {
		var b1, b2 bytes.Buffer
		_ = writeCanonicalJSON(&b1, oldObj[k])
		_ = writeCanonicalJSON(&b2, newObj[k])
		if b1.String() != b2.String() {
			changed = append(changed, k)
			deps, ok := fieldClaimDeps[k]
			if !ok {
				deps = allSafetyClaims
			}
			for _, c := range deps {
				invSet[c] = true
			}
		}
	}
	invalidated := []string{}
	preserved := []string{}
	for _, c := range allSafetyClaims {
		if invSet[c] {
			invalidated = append(invalidated, c)
		} else {
			preserved = append(preserved, c)
		}
	}
	blocked := len(invalidated) > 0
	oldSHA, _ := canonicalSHA256(oldObj)
	newSHA, _ := canonicalSHA256(newObj)
	rep := map[string]any{
		"schema":                        "gpai.envelope_change.report.v1",
		"verifier":                      "gpai-oif-verify-go-zero-dep",
		"old_envelope_sha256":           oldSHA,
		"new_envelope_sha256":           newSHA,
		"identical":                     len(changed) == 0,
		"changed_fields":                changed,
		"invalidated_claims":            invalidated,
		"preserved_claims":              preserved,
		"promotion_blocked":             blocked,
		"physical_execution_authorized": false,
	}
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
	if *failOnBlock && blocked {
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "envelope-diff" {
		runEnvelopeDiff(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "diff-policy" {
		runDiffPolicy(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "zmp-diff" {
		os.Exit(cmdZMPDiffPolicy(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "quad3d-diff" {
		os.Exit(cmdQuad3DDiffPolicy(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "swarm-diff" {
		os.Exit(cmdSwarmDiffPolicy(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "auv-diff" {
		os.Exit(cmdAUVDiffPolicy(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "surgical-diff" {
		os.Exit(cmdSurgicalDiffPolicy(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "rpo-diff" {
		os.Exit(cmdRPODiffPolicy(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "universal-diff" {
		os.Exit(cmdUniversalDiffPolicy(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "verify-stream" {
		os.Exit(cmdVerifyOIFv2Stream(os.Args[2:]))
	}
	pubkey := flag.String("pubkey", "", "Optional path to external Ed25519 public key PEM")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify [--pubkey <pub.pem>] <bundle.tar.gz> | diff-policy ... | zmp-diff ... | quad3d-diff ... | swarm-diff ... | auv-diff ... | surgical-diff ... | rpo-diff ... | universal-diff ... | verify-stream ... | envelope-diff ...")
		os.Exit(2)
	}
	res := verifyOIFv2Bundle(flag.Arg(0), *pubkey)
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	if !res.Verified {
		os.Exit(1)
	}
}
