// Native Go Streaming NDJSON Wire-Protocol Verifier & Batch Audit Engine (GPAI v95.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every stream verdict and report.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

const (
	// NDJSONGenesisHash is the required prev_hash for sequence number 1.
	NDJSONGenesisHash = "GENESIS"
	// NDJSONMaxLineBytes caps single NDJSON record line size at 1 MiB for O(1) streaming memory.
	NDJSONMaxLineBytes = 1 << 20
	// ndjsonInitialScannerBuf is the initial reusable line buffer allocated by bufio.Scanner.
	ndjsonInitialScannerBuf = 64 * 1024
)

// NDJSONTelemetryRecord represents one wire-protocol telemetry frame in an NDJSON audit stream.
type NDJSONTelemetryRecord struct {
	Seq                         int64  `json:"seq"`
	RobotID                     string `json:"robot_id"`
	Embodiment                  string `json:"embodiment"`
	PrevHash                    string `json:"prev_hash"`
	PayloadSHA256               string `json:"payload_sha256"`
	RecordHash                  string `json:"record_hash"`
	PhysicalExecutionAuthorized bool   `json:"physical_execution_authorized"`
}

// StreamAuditSummary reports the deterministic, fail-closed verification verdict for an NDJSON stream.
type StreamAuditSummary struct {
	TotalRecords                int    `json:"total_records"`
	VerifiedRecords             int    `json:"verified_records"`
	Valid                       bool   `json:"valid"`
	FailClosedAtLine            int    `json:"fail_closed_at_line"`
	FailureReason               string `json:"failure_reason"`
	FinalChainHash              string `json:"final_chain_hash"`
	PhysicalExecutionAuthorized bool   `json:"physical_execution_authorized"`
}

// ComputeNDJSONRecordHash computes the deterministic SHA-256 hex digest over
// canonical pipe-delimited telemetry record fields.
func ComputeNDJSONRecordHash(
	seq int64,
	robotID string,
	embodiment string,
	prevHash string,
	payloadSHA256 string,
	physAuth bool,
) string {
	canonical := fmt.Sprintf(
		"%d|%s|%s|%s|%s|%t",
		seq,
		robotID,
		embodiment,
		prevHash,
		payloadSHA256,
		physAuth,
	)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// VerifyNDJSONStream performs O(1)-memory streaming verification of an NDJSON telemetry stream.
//
// Invariants enforced fail-closed on every non-empty line:
//  1. Valid JSON object decoding into NDJSONTelemetryRecord.
//  2. Unconditional PhysicalExecutionAuthorized == false (actuation boundary).
//  3. Strictly monotonic sequence number: Seq == prevSeq + 1 (starting at 1).
//  4. Exact hash-chain linkage: PrevHash == expectedPrevHash (genesis "GENESIS").
//  5. Exact RecordHash == ComputeNDJSONRecordHash(...).
//
// Verification halts immediately on the first violation, returning the 1-indexed
// FailClosedAtLine, FailureReason, and PhysicalExecutionAuthorized: false.
func VerifyNDJSONStream(r io.Reader) StreamAuditSummary {
	if r == nil {
		return StreamAuditSummary{
			TotalRecords:                0,
			VerifiedRecords:             0,
			Valid:                       false,
			FailClosedAtLine:            0,
			FailureReason:               "nil_reader",
			FinalChainHash:              NDJSONGenesisHash,
			PhysicalExecutionAuthorized: false,
		}
	}

	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, ndjsonInitialScannerBuf)
	scanner.Buffer(buf, NDJSONMaxLineBytes)

	var (
		lineNum          int
		totalRecords     int
		verifiedRecords  int
		prevSeq          int64
		expectedPrevHash = NDJSONGenesisHash
	)

	failClosed := func(line int, reason string) StreamAuditSummary {
		return StreamAuditSummary{
			TotalRecords:                totalRecords,
			VerifiedRecords:             verifiedRecords,
			Valid:                       false,
			FailClosedAtLine:            line,
			FailureReason:               reason,
			FinalChainHash:              expectedPrevHash,
			PhysicalExecutionAuthorized: false,
		}
	}

	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" {
			continue
		}
		totalRecords++

		var rec NDJSONTelemetryRecord
		if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
			return failClosed(lineNum, fmt.Sprintf("malformed_json: %v", err))
		}

		if rec.PhysicalExecutionAuthorized {
			return failClosed(lineNum, "unauthorized_physical_execution: physical_execution_authorized must be false")
		}

		expectedSeq := prevSeq + 1
		if rec.Seq != expectedSeq {
			return failClosed(lineNum, fmt.Sprintf("non_monotonic_seq: expected %d got %d", expectedSeq, rec.Seq))
		}

		if rec.PrevHash != expectedPrevHash {
			return failClosed(lineNum, fmt.Sprintf("broken_hash_chain: expected prev_hash %s got %s", expectedPrevHash, rec.PrevHash))
		}

		expectedRecordHash := ComputeNDJSONRecordHash(
			rec.Seq,
			rec.RobotID,
			rec.Embodiment,
			rec.PrevHash,
			rec.PayloadSHA256,
			rec.PhysicalExecutionAuthorized,
		)
		if rec.RecordHash != expectedRecordHash {
			return failClosed(lineNum, fmt.Sprintf("record_hash_mismatch: expected %s got %s", expectedRecordHash, rec.RecordHash))
		}

		prevSeq = rec.Seq
		expectedPrevHash = rec.RecordHash
		verifiedRecords++
	}

	if err := scanner.Err(); err != nil {
		return failClosed(lineNum+1, fmt.Sprintf("stream_scan_error: %v", err))
	}

	return StreamAuditSummary{
		TotalRecords:                totalRecords,
		VerifiedRecords:             verifiedRecords,
		Valid:                       true,
		FailClosedAtLine:            0,
		FailureReason:               "",
		FinalChainHash:              expectedPrevHash,
		PhysicalExecutionAuthorized: false,
	}
}
