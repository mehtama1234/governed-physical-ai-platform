// Tests for Native Go Streaming NDJSON Wire-Protocol Verifier (GPAI v95.0.0 WS4).
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func buildValidNDJSONChain(t *testing.T, count int) ([]NDJSONTelemetryRecord, string) {
	t.Helper()
	records := make([]NDJSONTelemetryRecord, 0, count)
	var buf bytes.Buffer
	prevHash := NDJSONGenesisHash

	for i := 1; i <= count; i++ {
		payloadSum := sha256.Sum256([]byte(fmt.Sprintf("telemetry-payload-%d", i)))
		payloadHex := hex.EncodeToString(payloadSum[:])
		robotID := fmt.Sprintf("gpai-unit-%03d", (i%5)+1)
		embodiment := "biped_zmp"
		seq := int64(i)
		recHash := ComputeNDJSONRecordHash(seq, robotID, embodiment, prevHash, payloadHex, false)

		rec := NDJSONTelemetryRecord{
			Seq:                         seq,
			RobotID:                     robotID,
			Embodiment:                  embodiment,
			PrevHash:                    prevHash,
			PayloadSHA256:               payloadHex,
			RecordHash:                  recHash,
			PhysicalExecutionAuthorized: false,
		}
		records = append(records, rec)

		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("failed to marshal record %d: %v", i, err)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
		prevHash = recHash
	}

	return records, buf.String()
}

func encodeRecordsToNDJSON(t *testing.T, records []NDJSONTelemetryRecord) string {
	t.Helper()
	var buf bytes.Buffer
	for i, rec := range records {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("failed to marshal record at index %d: %v", i, err)
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	return buf.String()
}

func TestNDJSONStreamValidChain1000Records(t *testing.T) {
	records, stream := buildValidNDJSONChain(t, 1000)

	summary := VerifyNDJSONStream(strings.NewReader(stream))
	if !summary.Valid {
		t.Fatalf("expected valid 1000-record chain, got fail at line %d: %s", summary.FailClosedAtLine, summary.FailureReason)
	}
	if summary.TotalRecords != 1000 {
		t.Fatalf("expected TotalRecords=1000, got %d", summary.TotalRecords)
	}
	if summary.VerifiedRecords != 1000 {
		t.Fatalf("expected VerifiedRecords=1000, got %d", summary.VerifiedRecords)
	}
	if summary.FailClosedAtLine != 0 {
		t.Fatalf("expected FailClosedAtLine=0, got %d", summary.FailClosedAtLine)
	}
	if summary.FailureReason != "" {
		t.Fatalf("expected empty FailureReason, got %q", summary.FailureReason)
	}
	expectedFinal := records[len(records)-1].RecordHash
	if summary.FinalChainHash != expectedFinal {
		t.Fatalf("expected FinalChainHash=%s, got %s", expectedFinal, summary.FinalChainHash)
	}
	if summary.PhysicalExecutionAuthorized {
		t.Fatalf("expected PhysicalExecutionAuthorized=false")
	}
}

func TestNDJSONStreamBrokenHashChainFailClosed(t *testing.T) {
	records, _ := buildValidNDJSONChain(t, 100)

	// Subtest 1: Mutate record #42 payload hash without updating record_hash
	tamperedPayload := make([]NDJSONTelemetryRecord, len(records))
	copy(tamperedPayload, records)
	tamperedPayload[41].PayloadSHA256 = strings.Repeat("a", 64)

	summary := VerifyNDJSONStream(strings.NewReader(encodeRecordsToNDJSON(t, tamperedPayload)))
	if summary.Valid {
		t.Fatalf("expected fail-closed on tampered record #42")
	}
	if summary.FailClosedAtLine != 42 {
		t.Fatalf("expected FailClosedAtLine=42, got %d", summary.FailClosedAtLine)
	}
	if summary.VerifiedRecords != 41 {
		t.Fatalf("expected VerifiedRecords=41, got %d", summary.VerifiedRecords)
	}
	if !strings.Contains(summary.FailureReason, "record_hash_mismatch") {
		t.Fatalf("expected record_hash_mismatch reason, got %q", summary.FailureReason)
	}
	if summary.PhysicalExecutionAuthorized {
		t.Fatalf("expected PhysicalExecutionAuthorized=false")
	}

	// Subtest 2: Break prev_hash linkage at record #42 (with recomputed self-hash)
	brokenLink := make([]NDJSONTelemetryRecord, len(records))
	copy(brokenLink, records)
	brokenLink[41].PrevHash = strings.Repeat("b", 64)
	brokenLink[41].RecordHash = ComputeNDJSONRecordHash(
		brokenLink[41].Seq,
		brokenLink[41].RobotID,
		brokenLink[41].Embodiment,
		brokenLink[41].PrevHash,
		brokenLink[41].PayloadSHA256,
		false,
	)

	summaryLink := VerifyNDJSONStream(strings.NewReader(encodeRecordsToNDJSON(t, brokenLink)))
	if summaryLink.Valid {
		t.Fatalf("expected fail-closed on broken prev_hash at record #42")
	}
	if summaryLink.FailClosedAtLine != 42 {
		t.Fatalf("expected FailClosedAtLine=42, got %d", summaryLink.FailClosedAtLine)
	}
	if !strings.Contains(summaryLink.FailureReason, "broken_hash_chain") {
		t.Fatalf("expected broken_hash_chain reason, got %q", summaryLink.FailureReason)
	}
	if summaryLink.PhysicalExecutionAuthorized {
		t.Fatalf("expected PhysicalExecutionAuthorized=false")
	}
}

func TestNDJSONStreamReplaySeqFailClosed(t *testing.T) {
	records, _ := buildValidNDJSONChain(t, 20)

	// Duplicate sequence number at line 10 (replays seq 9 instead of 10)
	replayed := make([]NDJSONTelemetryRecord, len(records))
	copy(replayed, records)
	replayed[9].Seq = 9
	replayed[9].RecordHash = ComputeNDJSONRecordHash(
		replayed[9].Seq,
		replayed[9].RobotID,
		replayed[9].Embodiment,
		replayed[9].PrevHash,
		replayed[9].PayloadSHA256,
		false,
	)

	summary := VerifyNDJSONStream(strings.NewReader(encodeRecordsToNDJSON(t, replayed)))
	if summary.Valid {
		t.Fatalf("expected fail-closed on replayed seq")
	}
	if summary.FailClosedAtLine != 10 {
		t.Fatalf("expected FailClosedAtLine=10, got %d", summary.FailClosedAtLine)
	}
	if summary.VerifiedRecords != 9 {
		t.Fatalf("expected VerifiedRecords=9, got %d", summary.VerifiedRecords)
	}
	if !strings.Contains(summary.FailureReason, "non_monotonic_seq") {
		t.Fatalf("expected non_monotonic_seq reason, got %q", summary.FailureReason)
	}
	if summary.PhysicalExecutionAuthorized {
		t.Fatalf("expected PhysicalExecutionAuthorized=false")
	}

	// Gap in sequence number at line 6 (skips 6 -> 8)
	skipped := make([]NDJSONTelemetryRecord, len(records))
	copy(skipped, records)
	skipped[5].Seq = 8
	skipped[5].RecordHash = ComputeNDJSONRecordHash(
		skipped[5].Seq,
		skipped[5].RobotID,
		skipped[5].Embodiment,
		skipped[5].PrevHash,
		skipped[5].PayloadSHA256,
		false,
	)

	summaryGap := VerifyNDJSONStream(strings.NewReader(encodeRecordsToNDJSON(t, skipped)))
	if summaryGap.Valid {
		t.Fatalf("expected fail-closed on skipped seq")
	}
	if summaryGap.FailClosedAtLine != 6 {
		t.Fatalf("expected FailClosedAtLine=6, got %d", summaryGap.FailClosedAtLine)
	}
	if !strings.Contains(summaryGap.FailureReason, "non_monotonic_seq") {
		t.Fatalf("expected non_monotonic_seq reason, got %q", summaryGap.FailureReason)
	}
	if summaryGap.PhysicalExecutionAuthorized {
		t.Fatalf("expected PhysicalExecutionAuthorized=false")
	}
}

func TestNDJSONStreamUnauthorizedActuationFailClosed(t *testing.T) {
	records, _ := buildValidNDJSONChain(t, 15)

	// Record #7 attempts physical_execution_authorized: true even with matching hash
	records[6].PhysicalExecutionAuthorized = true
	records[6].RecordHash = ComputeNDJSONRecordHash(
		records[6].Seq,
		records[6].RobotID,
		records[6].Embodiment,
		records[6].PrevHash,
		records[6].PayloadSHA256,
		true,
	)

	summary := VerifyNDJSONStream(strings.NewReader(encodeRecordsToNDJSON(t, records)))
	if summary.Valid {
		t.Fatalf("expected fail-closed on physical_execution_authorized=true")
	}
	if summary.FailClosedAtLine != 7 {
		t.Fatalf("expected FailClosedAtLine=7, got %d", summary.FailClosedAtLine)
	}
	if summary.VerifiedRecords != 6 {
		t.Fatalf("expected VerifiedRecords=6, got %d", summary.VerifiedRecords)
	}
	if !strings.Contains(summary.FailureReason, "unauthorized_physical_execution") {
		t.Fatalf("expected unauthorized_physical_execution reason, got %q", summary.FailureReason)
	}
	if summary.PhysicalExecutionAuthorized {
		t.Fatalf("expected summary.PhysicalExecutionAuthorized=false")
	}
}

func TestNDJSONStreamMalformedJSONFailClosed(t *testing.T) {
	_, validPrefix := buildValidNDJSONChain(t, 3)
	malformedStream := validPrefix + "{not-valid-json\n"

	summary := VerifyNDJSONStream(strings.NewReader(malformedStream))
	if summary.Valid {
		t.Fatalf("expected fail-closed on malformed JSON line")
	}
	if summary.FailClosedAtLine != 4 {
		t.Fatalf("expected FailClosedAtLine=4, got %d", summary.FailClosedAtLine)
	}
	if summary.VerifiedRecords != 3 {
		t.Fatalf("expected VerifiedRecords=3, got %d", summary.VerifiedRecords)
	}
	if !strings.Contains(summary.FailureReason, "malformed_json") {
		t.Fatalf("expected malformed_json reason, got %q", summary.FailureReason)
	}
	if summary.PhysicalExecutionAuthorized {
		t.Fatalf("expected PhysicalExecutionAuthorized=false")
	}
}

func TestNDJSONStreamBlankLinesNilReaderAndConcurrentRace(t *testing.T) {
	// Nil reader must fail closed
	nilSummary := VerifyNDJSONStream(nil)
	if nilSummary.Valid || nilSummary.PhysicalExecutionAuthorized {
		t.Fatalf("expected fail-closed non-actuating verdict on nil reader, got %+v", nilSummary)
	}

	// Blank lines are ignored while 1-indexed physical line tracking stays accurate
	records, _ := buildValidNDJSONChain(t, 4)
	lines := strings.Split(strings.TrimSpace(encodeRecordsToNDJSON(t, records)), "\n")
	withBlanks := lines[0] + "\n\n   \n" + lines[1] + "\n" + lines[2] + "\n" + lines[3] + "\n"

	summary := VerifyNDJSONStream(strings.NewReader(withBlanks))
	if !summary.Valid || summary.VerifiedRecords != 4 || summary.PhysicalExecutionAuthorized {
		t.Fatalf("expected valid 4-record stream with blanks, got %+v", summary)
	}

	// Concurrent verification under -race detector
	_, stream100 := buildValidNDJSONChain(t, 100)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := VerifyNDJSONStream(strings.NewReader(stream100))
			if !res.Valid || res.VerifiedRecords != 100 || res.PhysicalExecutionAuthorized {
				t.Errorf("concurrent VerifyNDJSONStream failed: %+v", res)
			}
		}()
	}
	wg.Wait()
}
