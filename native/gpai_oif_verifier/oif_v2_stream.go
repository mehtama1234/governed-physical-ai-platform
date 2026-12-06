// Native Go Bounded-Memory Streaming OIF-v2 Telemetry Verifier (GPAI v40.0.0).
//
// Verifies an NDJSON stream of OIF-v2 multi-sensor telemetry frames and periodic
// Ed25519-signed checkpoint frames in O(1) memory per sensor stream (no full-stream
// buffering). Mirrors oif_v2.go conventions: RFC-8785 JCS canonical JSON hashing,
// per-sensor rolling SHA-256 hash chains starting from 64 zero hex digits,
// monotonic sequence & timestamp checks, Ed25519 checkpoint verification, and
// fail-closed non-actuation claim boundary (`physical_execution_authorized: false`).
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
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
	"sync"
	"unicode/utf8"
)

const (
	oifV2StreamSchema       = "gpai.oif_v2_stream.report.v1"
	oifV2StreamMaxLineBytes = 1024 * 1024 // 1 MiB bounded line buffer
)

type sensorStreamState struct {
	tipHash         string
	lastSeq         int64
	lastTimestampMs float64
	frameCount      int64
	initialized     bool
}

// SensorStreamSummary summarizes the verified final state of one sensor stream.
type SensorStreamSummary struct {
	SensorID        string  `json:"sensor_id"`
	FrameCount      int64   `json:"frame_count"`
	LastSeq         int64   `json:"last_seq"`
	LastTimestampMs float64 `json:"last_timestamp_ms"`
	TipSHA256       string  `json:"tip_sha256"`
}

// OIFv2StreamReport is the deterministic, fail-closed verification report for
// a bounded-memory OIF-v2 NDJSON telemetry stream.
type OIFv2StreamReport struct {
	Schema                      string                `json:"schema"`
	Verifier                    string                `json:"verifier"`
	Verified                    bool                  `json:"verified"`
	TotalLines                  int64                 `json:"total_lines"`
	TotalTelemetryFrames        int64                 `json:"total_telemetry_frames"`
	TotalCheckpoints            int64                 `json:"total_checkpoints"`
	SignedCheckpointsVerified   int64                 `json:"signed_checkpoints_verified"`
	SignatureRequired           bool                  `json:"signature_required"`
	SensorCount                 int                   `json:"sensor_count"`
	Sensors                     []SensorStreamSummary `json:"sensors"`
	Reasons                     []string              `json:"reasons"`
	ReportSHA256                string                `json:"report_sha256"`
	PhysicalExecutionAuthorized bool                  `json:"physical_execution_authorized"`
}

// OIFv2StreamVerifier maintains O(1) rolling cryptographic state per sensor
// stream and verifies telemetry and checkpoint frames incrementally.
type OIFv2StreamVerifier struct {
	mu                        sync.Mutex
	pubKey                    ed25519.PublicKey
	requireSig                bool
	sensors                   map[string]*sensorStreamState
	totalLines                int64
	totalTelemetryFrames      int64
	totalCheckpoints          int64
	signedCheckpointsVerified int64
	lastCheckpointIndex       int64
	hasCheckpoint             bool
	failed                    bool
	reasons                   []string
}

// NewOIFv2StreamVerifier creates a bounded-memory streaming OIF-v2 verifier.
func NewOIFv2StreamVerifier(pubKey ed25519.PublicKey, requireSig bool) *OIFv2StreamVerifier {
	var pkCopy ed25519.PublicKey
	if len(pubKey) > 0 {
		pkCopy = make(ed25519.PublicKey, len(pubKey))
		copy(pkCopy, pubKey)
	}
	return &OIFv2StreamVerifier{
		pubKey:     pkCopy,
		requireSig: requireSig,
		sensors:    make(map[string]*sensorStreamState),
		reasons:    []string{},
	}
}

func jsonExactInt64(v any) (int64, bool) {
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
	return iv, true
}

func jsonFiniteFloat64(v any) (float64, bool) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := num.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func (v *OIFv2StreamVerifier) failReasonLocked(reason string) error {
	v.failed = true
	v.reasons = append(v.reasons, reason)
	return fmt.Errorf("%s", reason)
}

// VerifyLine verifies a single NDJSON line (telemetry frame or checkpoint frame)
// in O(1) memory per sensor stream. Empty/whitespace-only lines are ignored.
func (v *OIFv2StreamVerifier) VerifyLine(line []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.failed {
		return fmt.Errorf("verifier_already_failed")
	}
	if !utf8.Valid(line) {
		return v.failReasonLocked(fmt.Sprintf("utf8_error_at_line_%d", v.totalLines+1))
	}
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}
	v.totalLines++
	lineNo := v.totalLines

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var rec map[string]any
	if err := dec.Decode(&rec); err != nil || rec == nil {
		return v.failReasonLocked(fmt.Sprintf("json_error_at_line_%d", lineNo))
	}
	if err := ensureEOF(dec); err != nil {
		return v.failReasonLocked(fmt.Sprintf("trailing_json_at_line_%d", lineNo))
	}

	frameType := "telemetry"
	if rawFT, exists := rec["frame_type"]; exists {
		ft, ok := rawFT.(string)
		if !ok || strings.TrimSpace(ft) == "" {
			return v.failReasonLocked(fmt.Sprintf("invalid_frame_type_at_line_%d", lineNo))
		}
		frameType = ft
	}

	switch frameType {
	case "telemetry":
		return v.verifyTelemetryFrameLocked(rec, lineNo)
	case "checkpoint":
		return v.verifyCheckpointFrameLocked(rec, lineNo)
	default:
		return v.failReasonLocked(fmt.Sprintf("unknown_frame_type_at_line_%d:%s", lineNo, frameType))
	}
}

func (v *OIFv2StreamVerifier) verifyTelemetryFrameLocked(rec map[string]any, lineNo int64) error {
	rawSID, ok := rec["sensor_id"].(string)
	sid := strings.TrimSpace(rawSID)
	if !ok || sid == "" {
		return v.failReasonLocked(fmt.Sprintf("missing_sensor_id_at_line_%d", lineNo))
	}

	seq, seqOK := jsonExactInt64(rec["seq"])
	if !seqOK || seq < 0 {
		return v.failReasonLocked(fmt.Sprintf("invalid_sequence_at_line_%d:sensor=%s", lineNo, sid))
	}

	tsMs, tsOK := jsonFiniteFloat64(rec["timestamp_ms"])
	if !tsOK || tsMs < 0.0 {
		return v.failReasonLocked(fmt.Sprintf("invalid_timestamp_at_line_%d:sensor=%s", lineNo, sid))
	}

	recPrev, hasPrev := rec["prev_hash"].(string)
	recEntry, hasEntry := rec["entry_hash"].(string)
	if !hasPrev || !hasEntry {
		return v.failReasonLocked(fmt.Sprintf("missing_hash_fields_at_line_%d:sensor=%s", lineNo, sid))
	}

	state, exists := v.sensors[sid]
	if !exists {
		state = &sensorStreamState{
			tipHash: strings.Repeat("0", 64),
		}
		v.sensors[sid] = state
	}

	if state.initialized {
		if seq != state.lastSeq+1 {
			return v.failReasonLocked(fmt.Sprintf("out_of_order_sequence_at_line_%d:sensor=%s:got=%d:want=%d", lineNo, sid, seq, state.lastSeq+1))
		}
		if tsMs < state.lastTimestampMs {
			return v.failReasonLocked(fmt.Sprintf("out_of_order_timestamp_at_line_%d:sensor=%s", lineNo, sid))
		}
	}

	if recPrev != state.tipHash {
		return v.failReasonLocked(fmt.Sprintf("broken_hash_chain_prev_mismatch_at_line_%d:sensor=%s", lineNo, sid))
	}

	delete(rec, "entry_hash")
	actualHash, err := canonicalSHA256(rec)
	if err != nil || actualHash != recEntry {
		return v.failReasonLocked(fmt.Sprintf("tampered_payload_entry_hash_mismatch_at_line_%d:sensor=%s", lineNo, sid))
	}

	state.tipHash = actualHash
	state.lastSeq = seq
	state.lastTimestampMs = tsMs
	state.frameCount++
	state.initialized = true
	v.totalTelemetryFrames++
	return nil
}

func (v *OIFv2StreamVerifier) verifyCheckpointFrameLocked(rec map[string]any, lineNo int64) error {
	cpIdx, idxOK := jsonExactInt64(rec["checkpoint_index"])
	if !idxOK || cpIdx < 0 {
		return v.failReasonLocked(fmt.Sprintf("invalid_checkpoint_index_at_line_%d", lineNo))
	}
	if v.hasCheckpoint && cpIdx <= v.lastCheckpointIndex {
		return v.failReasonLocked(fmt.Sprintf("out_of_order_checkpoint_index_at_line_%d:got=%d:last=%d", lineNo, cpIdx, v.lastCheckpointIndex))
	}

	tsMs, tsOK := jsonFiniteFloat64(rec["timestamp_ms"])
	if !tsOK || tsMs < 0.0 {
		return v.failReasonLocked(fmt.Sprintf("invalid_checkpoint_timestamp_at_line_%d", lineNo))
	}

	tipsMap, tipsOK := rec["sensor_tips"].(map[string]any)
	if !tipsOK || len(tipsMap) == 0 {
		return v.failReasonLocked(fmt.Sprintf("missing_or_empty_checkpoint_sensor_tips_at_line_%d", lineNo))
	}
	if len(tipsMap) != len(v.sensors) {
		return v.failReasonLocked(fmt.Sprintf("checkpoint_sensor_coverage_mismatch_at_line_%d", lineNo))
	}
	for sid, tipAny := range tipsMap {
		tipStr, ok := tipAny.(string)
		st, exists := v.sensors[sid]
		if !ok || !exists || tipStr != st.tipHash {
			return v.failReasonLocked(fmt.Sprintf("checkpoint_tip_mismatch_at_line_%d:sensor=%s", lineNo, sid))
		}
	}

	if countsRaw, hasCounts := rec["sensor_counts"]; hasCounts {
		countsMap, ok := countsRaw.(map[string]any)
		if !ok || len(countsMap) != len(v.sensors) {
			return v.failReasonLocked(fmt.Sprintf("checkpoint_sensor_counts_invalid_at_line_%d", lineNo))
		}
		for sid, cAny := range countsMap {
			cnt, cOK := jsonExactInt64(cAny)
			st, exists := v.sensors[sid]
			if !cOK || !exists || cnt != st.frameCount {
				return v.failReasonLocked(fmt.Sprintf("checkpoint_count_mismatch_at_line_%d:sensor=%s", lineNo, sid))
			}
		}
	}

	// Build canonical checkpoint body excluding "signature".
	sigRaw, hasSig := rec["signature"]
	sigStr := ""
	if hasSig {
		s, ok := sigRaw.(string)
		if !ok {
			return v.failReasonLocked(fmt.Sprintf("invalid_checkpoint_signature_type_at_line_%d", lineNo))
		}
		sigStr = strings.TrimSpace(s)
	}

	bodyForSign := make(map[string]any, len(rec))
	for k, val := range rec {
		if k != "signature" {
			bodyForSign[k] = val
		}
	}

	// If checkpoint_hash is present, verify it matches canonical SHA-256 of body without signature/checkpoint_hash.
	if cpHashRaw, hasCPHash := bodyForSign["checkpoint_hash"]; hasCPHash {
		cpHashStr, ok := cpHashRaw.(string)
		if !ok {
			return v.failReasonLocked(fmt.Sprintf("invalid_checkpoint_hash_type_at_line_%d", lineNo))
		}
		bodyNoHash := make(map[string]any, len(bodyForSign))
		for k, val := range bodyForSign {
			if k != "checkpoint_hash" {
				bodyNoHash[k] = val
			}
		}
		calcHash, err := canonicalSHA256(bodyNoHash)
		if err != nil || calcHash != cpHashStr {
			return v.failReasonLocked(fmt.Sprintf("checkpoint_hash_mismatch_at_line_%d", lineNo))
		}
	}

	var canonicalBuf bytes.Buffer
	if err := writeCanonicalJSON(&canonicalBuf, bodyForSign); err != nil {
		return v.failReasonLocked(fmt.Sprintf("checkpoint_canonicalization_error_at_line_%d", lineNo))
	}

	if v.requireSig {
		if len(v.pubKey) != ed25519.PublicKeySize {
			return v.failReasonLocked(fmt.Sprintf("missing_or_invalid_public_key_at_line_%d", lineNo))
		}
		if sigStr == "" {
			return v.failReasonLocked(fmt.Sprintf("missing_checkpoint_signature_at_line_%d", lineNo))
		}
		sigBytes, err := base64.StdEncoding.DecodeString(sigStr)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return v.failReasonLocked(fmt.Sprintf("invalid_checkpoint_signature_encoding_at_line_%d", lineNo))
		}
		if !ed25519.Verify(v.pubKey, canonicalBuf.Bytes(), sigBytes) {
			return v.failReasonLocked(fmt.Sprintf("invalid_ed25519_checkpoint_signature_at_line_%d", lineNo))
		}
		v.signedCheckpointsVerified++
	} else if sigStr != "" && len(v.pubKey) == ed25519.PublicKeySize {
		sigBytes, err := base64.StdEncoding.DecodeString(sigStr)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			return v.failReasonLocked(fmt.Sprintf("invalid_checkpoint_signature_encoding_at_line_%d", lineNo))
		}
		if !ed25519.Verify(v.pubKey, canonicalBuf.Bytes(), sigBytes) {
			return v.failReasonLocked(fmt.Sprintf("invalid_ed25519_checkpoint_signature_at_line_%d", lineNo))
		}
		v.signedCheckpointsVerified++
	}

	v.lastCheckpointIndex = cpIdx
	v.hasCheckpoint = true
	v.totalCheckpoints++
	return nil
}

func finalizeOIFv2StreamReport(rep *OIFv2StreamReport) {
	rep.PhysicalExecutionAuthorized = false
	if rep.Reasons == nil {
		rep.Reasons = []string{}
	}
	if rep.Sensors == nil {
		rep.Sensors = []SensorStreamSummary{}
	}
	rep.ReportSHA256 = ""
	raw, err := json.Marshal(rep)
	if err != nil {
		return
	}
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return
	}
	delete(obj, "report_sha256")
	digest, err := canonicalSHA256(obj)
	if err == nil {
		rep.ReportSHA256 = digest
	}
}

// Finalize completes verification of the stream, enforces end-of-stream
// invariants (non-empty stream, required signed checkpoints), and computes a
// deterministic report digest.
func (v *OIFv2StreamVerifier) Finalize() (OIFv2StreamReport, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.failed {
		if v.totalTelemetryFrames == 0 {
			_ = v.failReasonLocked("empty_telemetry_stream")
		} else if v.requireSig && v.signedCheckpointsVerified == 0 {
			_ = v.failReasonLocked("missing_required_signed_checkpoint")
		}
	}

	sids := make([]string, 0, len(v.sensors))
	for sid := range v.sensors {
		sids = append(sids, sid)
	}
	sort.Strings(sids)

	summaries := make([]SensorStreamSummary, 0, len(sids))
	for _, sid := range sids {
		st := v.sensors[sid]
		summaries = append(summaries, SensorStreamSummary{
			SensorID:        sid,
			FrameCount:      st.frameCount,
			LastSeq:         st.lastSeq,
			LastTimestampMs: st.lastTimestampMs,
			TipSHA256:       st.tipHash,
		})
	}

	reasonsCopy := make([]string, len(v.reasons))
	copy(reasonsCopy, v.reasons)

	rep := OIFv2StreamReport{
		Schema:                      oifV2StreamSchema,
		Verifier:                    "gpai-oif-verify-go-zero-dep-oif-v2-stream",
		Verified:                    !v.failed && len(reasonsCopy) == 0,
		TotalLines:                  v.totalLines,
		TotalTelemetryFrames:        v.totalTelemetryFrames,
		TotalCheckpoints:            v.totalCheckpoints,
		SignedCheckpointsVerified:   v.signedCheckpointsVerified,
		SignatureRequired:           v.requireSig,
		SensorCount:                 len(summaries),
		Sensors:                     summaries,
		Reasons:                     reasonsCopy,
		PhysicalExecutionAuthorized: false,
	}
	finalizeOIFv2StreamReport(&rep)
	if !rep.Verified {
		return rep, fmt.Errorf("stream verification failed: %s", strings.Join(rep.Reasons, "; "))
	}
	return rep, nil
}

// VerifyOIFv2NDJSONStream streams an NDJSON reader line-by-line in bounded
// memory (O(1) per sensor stream), verifying per-sensor hash chains, monotonic
// sequence numbers and timestamps, payload integrity, and optional Ed25519
// checkpoint signatures.
func VerifyOIFv2NDJSONStream(r io.Reader, pubKey ed25519.PublicKey, requireSig bool) (OIFv2StreamReport, error) {
	v := NewOIFv2StreamVerifier(pubKey, requireSig)
	if r == nil {
		_ = v.failReasonLocked("nil_stream_reader")
		return v.Finalize()
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), oifV2StreamMaxLineBytes)
	for sc.Scan() {
		if err := v.VerifyLine(sc.Bytes()); err != nil {
			return v.Finalize()
		}
	}
	if err := sc.Err(); err != nil {
		v.mu.Lock()
		_ = v.failReasonLocked(fmt.Sprintf("stream_read_error:%v", err))
		v.mu.Unlock()
		return v.Finalize()
	}
	return v.Finalize()
}

func loadEd25519PublicKeyPEM(path string) (ed25519.PublicKey, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM public key")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pk, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not Ed25519")
	}
	return pk, nil
}

// cmdVerifyOIFv2Stream is a CLI entry helper that can be wired into main.go as
// `gpai-oif-verify verify-stream ...`. Returns 0 on verified, 1 on failure, 2 on usage/I/O error.
func cmdVerifyOIFv2Stream(args []string) int {
	fs := flag.NewFlagSet("verify-stream", flag.ContinueOnError)
	streamPath := fs.String("stream", "", "Path to OIF-v2 NDJSON stream (or '-' for stdin)")
	pubKeyPath := fs.String("pubkey", "", "Optional Ed25519 public key PEM path")
	requireSig := fs.Bool("require-sig", false, "Require valid Ed25519 signed checkpoints")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *streamPath == "" {
		fmt.Fprintln(os.Stderr, "usage: gpai-oif-verify verify-stream --stream <stream.ndjson|-> [--pubkey <pub.pem>] [--require-sig]")
		return 2
	}

	var pk ed25519.PublicKey
	if *pubKeyPath != "" {
		var err error
		pk, err = loadEd25519PublicKeyPEM(*pubKeyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pubkey error: %v\n", err)
			return 2
		}
	}

	var reader io.Reader
	if *streamPath == "-" {
		reader = os.Stdin
	} else {
		f, err := os.Open(*streamPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open stream error: %v\n", err)
			return 2
		}
		defer f.Close()
		reader = f
	}

	rep, err := VerifyOIFv2NDJSONStream(reader, pk, *requireSig)
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
	if err != nil || !rep.Verified {
		return 1
	}
	return 0
}
