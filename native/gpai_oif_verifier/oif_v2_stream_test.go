package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
)

type streamTestBuilder struct {
	t           *testing.T
	tips        map[string]string
	counts      map[string]int64
	seqs        map[string]int64
	cpIndex     int64
	lines       [][]byte
}

func newStreamTestBuilder(t *testing.T) *streamTestBuilder {
	t.Helper()
	return &streamTestBuilder{
		t:      t,
		tips:   make(map[string]string),
		counts: make(map[string]int64),
		seqs:   make(map[string]int64),
	}
}

func (b *streamTestBuilder) addTelemetry(sensorID string, seq int64, tsMs float64, payload map[string]any) []byte {
	b.t.Helper()
	prev, ok := b.tips[sensorID]
	if !ok {
		prev = strings.Repeat("0", 64)
	}
	rec := map[string]any{
		"frame_type":   "telemetry",
		"sensor_id":    sensorID,
		"seq":          seq,
		"timestamp_ms": tsMs,
		"prev_hash":    prev,
		"payload":      payload,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		b.t.Fatalf("marshal telemetry: %v", err)
	}
	decObj, err := decodeJSONObject(raw)
	if err != nil {
		b.t.Fatalf("decode telemetry: %v", err)
	}
	entryHash, err := canonicalSHA256(decObj)
	if err != nil {
		b.t.Fatalf("canonicalSHA256 telemetry: %v", err)
	}
	rec["entry_hash"] = entryHash
	line, err := json.Marshal(rec)
	if err != nil {
		b.t.Fatalf("marshal signed telemetry: %v", err)
	}
	b.tips[sensorID] = entryHash
	b.counts[sensorID]++
	b.seqs[sensorID] = seq
	b.lines = append(b.lines, line)
	return line
}

func (b *streamTestBuilder) addCheckpoint(tsMs float64, privKey ed25519.PrivateKey) []byte {
	b.t.Helper()
	tipsCopy := make(map[string]any, len(b.tips))
	countsCopy := make(map[string]any, len(b.counts))
	for sid, tip := range b.tips {
		tipsCopy[sid] = tip
		countsCopy[sid] = b.counts[sid]
	}
	rec := map[string]any{
		"frame_type":       "checkpoint",
		"checkpoint_index": b.cpIndex,
		"timestamp_ms":     tsMs,
		"sensor_tips":      tipsCopy,
		"sensor_counts":    countsCopy,
	}
	rawNoHash, err := json.Marshal(rec)
	if err != nil {
		b.t.Fatalf("marshal cp: %v", err)
	}
	decNoHash, err := decodeJSONObject(rawNoHash)
	if err != nil {
		b.t.Fatalf("decode cp: %v", err)
	}
	cpHash, err := canonicalSHA256(decNoHash)
	if err != nil {
		b.t.Fatalf("canonicalSHA256 cp: %v", err)
	}
	rec["checkpoint_hash"] = cpHash

	if privKey != nil {
		rawWithHash, err := json.Marshal(rec)
		if err != nil {
			b.t.Fatalf("marshal cp with hash: %v", err)
		}
		decWithHash, err := decodeJSONObject(rawWithHash)
		if err != nil {
			b.t.Fatalf("decode cp with hash: %v", err)
		}
		var canonicalBuf bytes.Buffer
		if err := writeCanonicalJSON(&canonicalBuf, decWithHash); err != nil {
			b.t.Fatalf("canonicalize cp: %v", err)
		}
		sig := ed25519.Sign(privKey, canonicalBuf.Bytes())
		rec["signature"] = base64.StdEncoding.EncodeToString(sig)
	}

	line, err := json.Marshal(rec)
	if err != nil {
		b.t.Fatalf("marshal final cp: %v", err)
	}
	b.cpIndex++
	b.lines = append(b.lines, line)
	return line
}

func (b *streamTestBuilder) ndjsonBytes() []byte {
	var buf bytes.Buffer
	for _, ln := range b.lines {
		buf.Write(ln)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func TestOIFv2StreamValidMultiSensorWithSignedCheckpoints(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	sb := newStreamTestBuilder(t)
	sb.addTelemetry("imu-0", 0, 1000.0, map[string]any{"ax": 0.1, "az": 9.81})
	sb.addTelemetry("ft-foot-l", 0, 1001.0, map[string]any{"fz": 320.5})
	sb.addTelemetry("imu-0", 1, 1020.0, map[string]any{"ax": 0.2, "az": 9.80})
	sb.addCheckpoint(1025.0, priv)
	sb.addTelemetry("ft-foot-l", 1, 1030.0, map[string]any{"fz": 318.0})
	sb.addTelemetry("imu-0", 2, 1040.0, map[string]any{"ax": -0.1, "az": 9.82})
	sb.addCheckpoint(1045.0, priv)

	streamBytes := sb.ndjsonBytes()
	rep, err := VerifyOIFv2NDJSONStream(bytes.NewReader(streamBytes), pub, true)
	if err != nil {
		t.Fatalf("expected valid stream, got err=%v rep=%+v", err, rep)
	}
	if !rep.Verified || rep.PhysicalExecutionAuthorized {
		t.Fatalf("unexpected verification flags: %+v", rep)
	}
	if rep.TotalTelemetryFrames != 5 || rep.TotalCheckpoints != 2 || rep.SignedCheckpointsVerified != 2 {
		t.Fatalf("unexpected counts: %+v", rep)
	}
	if rep.SensorCount != 2 || len(rep.Sensors) != 2 {
		t.Fatalf("expected 2 sensors, got %+v", rep.Sensors)
	}
	if rep.Sensors[0].SensorID != "ft-foot-l" || rep.Sensors[1].SensorID != "imu-0" {
		t.Fatalf("expected deterministically sorted sensors, got %+v", rep.Sensors)
	}
	if len(rep.ReportSHA256) != 64 {
		t.Fatalf("expected 64-hex report_sha256, got %q", rep.ReportSHA256)
	}

	// Verify deterministic report_sha256 on repeat run.
	rep2, err := VerifyOIFv2NDJSONStream(bytes.NewReader(streamBytes), pub, true)
	if err != nil || rep2.ReportSHA256 != rep.ReportSHA256 {
		t.Fatalf("non-deterministic report digest: %v %s vs %s", err, rep2.ReportSHA256, rep.ReportSHA256)
	}
}

func TestOIFv2StreamFailClosedConditions(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}

	t.Run("broken_per_sensor_hash_chain", func(t *testing.T) {
		sb := newStreamTestBuilder(t)
		sb.addTelemetry("imu-0", 0, 1000.0, map[string]any{"ax": 0.1})
		sb.tips["imu-0"] = strings.Repeat("a", 64) // corrupt prev_hash for next frame
		sb.addTelemetry("imu-0", 1, 1020.0, map[string]any{"ax": 0.2})

		rep, err := VerifyOIFv2NDJSONStream(bytes.NewReader(sb.ndjsonBytes()), nil, false)
		if err == nil || rep.Verified || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected broken hash chain to fail closed, err=%v rep=%+v", err, rep)
		}
		if len(rep.Reasons) == 0 || !strings.HasPrefix(rep.Reasons[0], "broken_hash_chain_prev_mismatch") {
			t.Fatalf("expected broken_hash_chain_prev_mismatch, got %v", rep.Reasons)
		}
	})

	t.Run("tampered_payload", func(t *testing.T) {
		sb := newStreamTestBuilder(t)
		sb.addTelemetry("imu-0", 0, 1000.0, map[string]any{"ax": 0.1})
		tampered := bytes.Replace(sb.ndjsonBytes(), []byte(`0.1`), []byte(`9.9`), 1)

		rep, err := VerifyOIFv2NDJSONStream(bytes.NewReader(tampered), nil, false)
		if err == nil || rep.Verified || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected tampered payload to fail closed, err=%v rep=%+v", err, rep)
		}
		if len(rep.Reasons) == 0 || !strings.HasPrefix(rep.Reasons[0], "tampered_payload_entry_hash_mismatch") {
			t.Fatalf("expected tampered_payload_entry_hash_mismatch, got %v", rep.Reasons)
		}
	})

	t.Run("out_of_order_sequence", func(t *testing.T) {
		sb := newStreamTestBuilder(t)
		sb.addTelemetry("imu-0", 0, 1000.0, map[string]any{"ax": 0.1})
		sb.addTelemetry("imu-0", 2, 1020.0, map[string]any{"ax": 0.2}) // skipped seq 1

		rep, err := VerifyOIFv2NDJSONStream(bytes.NewReader(sb.ndjsonBytes()), nil, false)
		if err == nil || rep.Verified {
			t.Fatalf("expected out-of-order sequence to fail closed, err=%v rep=%+v", err, rep)
		}
		if len(rep.Reasons) == 0 || !strings.HasPrefix(rep.Reasons[0], "out_of_order_sequence") {
			t.Fatalf("expected out_of_order_sequence, got %v", rep.Reasons)
		}
	})

	t.Run("out_of_order_timestamp", func(t *testing.T) {
		sb := newStreamTestBuilder(t)
		sb.addTelemetry("imu-0", 0, 1050.0, map[string]any{"ax": 0.1})
		sb.addTelemetry("imu-0", 1, 1040.0, map[string]any{"ax": 0.2}) // timestamp went backward

		rep, err := VerifyOIFv2NDJSONStream(bytes.NewReader(sb.ndjsonBytes()), nil, false)
		if err == nil || rep.Verified {
			t.Fatalf("expected out-of-order timestamp to fail closed, err=%v rep=%+v", err, rep)
		}
		if len(rep.Reasons) == 0 || !strings.HasPrefix(rep.Reasons[0], "out_of_order_timestamp") {
			t.Fatalf("expected out_of_order_timestamp, got %v", rep.Reasons)
		}
	})

	t.Run("invalid_ed25519_checkpoint_signature", func(t *testing.T) {
		sb := newStreamTestBuilder(t)
		sb.addTelemetry("imu-0", 0, 1000.0, map[string]any{"ax": 0.1})
		sb.addCheckpoint(1010.0, priv)

		// Verify with wrong public key.
		rep, err := VerifyOIFv2NDJSONStream(bytes.NewReader(sb.ndjsonBytes()), otherPub, true)
		if err == nil || rep.Verified || rep.PhysicalExecutionAuthorized {
			t.Fatalf("expected invalid signature to fail closed, err=%v rep=%+v", err, rep)
		}
		if len(rep.Reasons) == 0 || !strings.HasPrefix(rep.Reasons[0], "invalid_ed25519_checkpoint_signature") {
			t.Fatalf("expected invalid_ed25519_checkpoint_signature, got %v", rep.Reasons)
		}
	})

	t.Run("missing_signature_when_required", func(t *testing.T) {
		// Case A: checkpoint present without signature.
		sb := newStreamTestBuilder(t)
		sb.addTelemetry("imu-0", 0, 1000.0, map[string]any{"ax": 0.1})
		sb.addCheckpoint(1010.0, nil) // unsigned checkpoint

		rep, err := VerifyOIFv2NDJSONStream(bytes.NewReader(sb.ndjsonBytes()), pub, true)
		if err == nil || rep.Verified {
			t.Fatalf("expected unsigned checkpoint to fail closed when requireSig=true, err=%v rep=%+v", err, rep)
		}
		if len(rep.Reasons) == 0 || !strings.HasPrefix(rep.Reasons[0], "missing_checkpoint_signature") {
			t.Fatalf("expected missing_checkpoint_signature, got %v", rep.Reasons)
		}

		// Case B: no checkpoints at all when requireSig=true.
		sbNoCP := newStreamTestBuilder(t)
		sbNoCP.addTelemetry("imu-0", 0, 1000.0, map[string]any{"ax": 0.1})
		rep2, err2 := VerifyOIFv2NDJSONStream(bytes.NewReader(sbNoCP.ndjsonBytes()), pub, true)
		if err2 == nil || rep2.Verified {
			t.Fatalf("expected stream without signed checkpoint to fail closed when requireSig=true, err=%v rep=%+v", err2, rep2)
		}
		if len(rep2.Reasons) == 0 || rep2.Reasons[0] != "missing_required_signed_checkpoint" {
			t.Fatalf("expected missing_required_signed_checkpoint, got %v", rep2.Reasons)
		}
	})
}

func TestOIFv2StreamBoundedMemoryPipeAndConcurrentRace(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	// Stream 2,000 interleaved frames across 4 sensors through an io.Pipe
	// (zero full-stream buffering) with periodic signed checkpoints every 200 frames.
	pr, pw := io.Pipe()
	sensorNames := []string{"imu-torso", "ft-left", "ft-right", "joint-enc"}

	go func() {
		defer pw.Close()
		sb := newStreamTestBuilder(t)
		seqs := make(map[string]int64, len(sensorNames))
		for i := 0; i < 2000; i++ {
			sid := sensorNames[i%len(sensorNames)]
			seq := seqs[sid]
			seqs[sid] = seq + 1
			line := sb.addTelemetry(sid, seq, float64(1000+i), map[string]any{"val": float64(i) * 0.01})
			_, _ = pw.Write(append(line, '\n'))
			if (i+1)%200 == 0 {
				cpLine := sb.addCheckpoint(float64(1000+i), priv)
				_, _ = pw.Write(append(cpLine, '\n'))
			}
		}
	}()

	rep, err := VerifyOIFv2NDJSONStream(pr, pub, true)
	if err != nil {
		t.Fatalf("pipe streaming verification failed: %v (rep=%+v)", err, rep)
	}
	if !rep.Verified || rep.TotalTelemetryFrames != 2000 || rep.SignedCheckpointsVerified != 10 || rep.SensorCount != 4 {
		t.Fatalf("unexpected pipe stream report: %+v", rep)
	}
	if rep.PhysicalExecutionAuthorized {
		t.Fatalf("expected physical_execution_authorized=false")
	}

	// Concurrent verification race check.
	sb := newStreamTestBuilder(t)
	sb.addTelemetry("imu-0", 0, 100.0, map[string]any{"ax": 0.0})
	sb.addTelemetry("imu-0", 1, 110.0, map[string]any{"ax": 0.1})
	sb.addCheckpoint(115.0, priv)
	payload := sb.ndjsonBytes()

	const workers = 8
	var wg sync.WaitGroup
	digests := make([]string, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, err := VerifyOIFv2NDJSONStream(bytes.NewReader(payload), pub, true)
			if err != nil || !r.Verified {
				t.Errorf("worker %d failed: err=%v rep=%+v", idx, err, r)
				return
			}
			digests[idx] = r.ReportSHA256
		}(w)
	}
	wg.Wait()
	for w := 1; w < workers; w++ {
		if digests[w] != digests[0] || len(digests[w]) != 64 {
			t.Fatalf("worker %d digest mismatch: %q vs %q", w, digests[w], digests[0])
		}
	}
}
