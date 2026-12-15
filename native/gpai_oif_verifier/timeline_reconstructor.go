// Native Go Zero-Dep OIF-v2 Timeline & Hash-Chain Gap Reconstructor (GPAI v120.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every timeline frame and audit result.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

const (
	// TimelineGenesisPrevHash is the required PrevHash for Seq == 1 of every robot timeline.
	TimelineGenesisPrevHash = "GENESIS"
)

// TimelineFrame represents a single OIF-v2 telemetry/audit frame in a robot's hash chain.
// PhysicalExecutionAuthorized MUST be false on every frame.
type TimelineFrame struct {
	RobotID                     string `json:"robot_id"`
	Seq                         int64  `json:"seq"`
	TimestampMs                 int64  `json:"timestamp_ms"`
	PrevHash                    string `json:"prev_hash"`
	PayloadDigest               string `json:"payload_digest"`
	FrameHash                   string `json:"frame_hash"`
	PhysicalExecutionAuthorized bool   `json:"physical_execution_authorized"`
}

// TimelineAuditResult summarizes the fail-closed reconstruction and audit of a multi-robot timeline.
// PhysicalExecutionAuthorized is unconditionally false.
type TimelineAuditResult struct {
	Valid                       bool     `json:"valid"`
	RobotCount                  int      `json:"robot_count"`
	FrameCount                  int      `json:"frame_count"`
	GapsDetected                int      `json:"gaps_detected"`
	ClockRollbacks              int      `json:"clock_rollbacks"`
	HashForksOrTampers          int      `json:"hash_forks_or_tampers"`
	TimelineDigestSHA256        string   `json:"timeline_digest_sha256"`
	FailureReasons              []string `json:"failure_reasons"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

// ComputeTimelineFrameHash computes the deterministic SHA-256 hex digest for a TimelineFrame.
func ComputeTimelineFrameHash(
	robotID string,
	seq int64,
	tsMs int64,
	prevHash, payloadDigest string,
	physAuth bool,
) string {
	canonical := fmt.Sprintf(
		"oif-v2-timeline-frame|robot=%s|seq=%d|ts_ms=%d|prev=%s|payload=%s|phys_auth=%t",
		robotID,
		seq,
		tsMs,
		prevHash,
		payloadDigest,
		physAuth,
	)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// ReconstructAndAuditTimeline groups out-of-order OIF-v2 frames by RobotID, sorts each robot's
// timeline deterministically by Seq, and enforces fail-closed invariants:
//  1. Non-empty input (empty fails closed).
//  2. Unconditional PhysicalExecutionAuthorized == false on every frame.
//  3. No duplicate Seq (hash-chain fork detection) and no missing Seq gaps (Seq == prevSeq + 1, starting at 1).
//  4. Monotonic non-decreasing TimestampMs >= prevTs (clock rollback detection).
//  5. Exact PrevHash linkage ("GENESIS" for Seq == 1) and exact FrameHash == ComputeTimelineFrameHash(...).
//
// Computes a canonical TimelineDigestSHA256 across all sorted verified frame hashes when valid,
// and unconditionally sets PhysicalExecutionAuthorized: false.
func ReconstructAndAuditTimeline(frames []TimelineFrame) TimelineAuditResult {
	result := TimelineAuditResult{
		Valid:                       false,
		RobotCount:                  0,
		FrameCount:                  len(frames),
		GapsDetected:                0,
		ClockRollbacks:              0,
		HashForksOrTampers:          0,
		TimelineDigestSHA256:        "",
		FailureReasons:              []string{},
		PhysicalExecutionAuthorized: false,
	}

	if len(frames) == 0 {
		result.FailureReasons = append(result.FailureReasons, "empty_timeline")
		result.PhysicalExecutionAuthorized = false
		return result
	}

	byRobot := make(map[string][]TimelineFrame)
	for _, frame := range frames {
		byRobot[frame.RobotID] = append(byRobot[frame.RobotID], frame)
	}

	robotIDs := make([]string, 0, len(byRobot))
	for robotID := range byRobot {
		robotIDs = append(robotIDs, robotID)
	}
	sort.Strings(robotIDs)
	result.RobotCount = len(robotIDs)

	verifiedEntries := make([]string, 0, len(frames))

	for _, robotID := range robotIDs {
		robotFrames := byRobot[robotID]
		if strings.TrimSpace(robotID) == "" {
			result.HashForksOrTampers++
			result.FailureReasons = append(result.FailureReasons, "empty_robot_id")
		}

		sort.SliceStable(robotFrames, func(i, j int) bool {
			if robotFrames[i].Seq != robotFrames[j].Seq {
				return robotFrames[i].Seq < robotFrames[j].Seq
			}
			if robotFrames[i].TimestampMs != robotFrames[j].TimestampMs {
				return robotFrames[i].TimestampMs < robotFrames[j].TimestampMs
			}
			if robotFrames[i].FrameHash != robotFrames[j].FrameHash {
				return robotFrames[i].FrameHash < robotFrames[j].FrameHash
			}
			if robotFrames[i].PayloadDigest != robotFrames[j].PayloadDigest {
				return robotFrames[i].PayloadDigest < robotFrames[j].PayloadDigest
			}
			return robotFrames[i].PrevHash < robotFrames[j].PrevHash
		})

		var prevSeq int64
		var highWaterTs int64
		var prevFrameHash string

		for idx, frame := range robotFrames {
			if frame.PhysicalExecutionAuthorized {
				result.FailureReasons = append(
					result.FailureReasons,
					fmt.Sprintf("robot=%s seq=%d: unauthorized_physical_execution", robotID, frame.Seq),
				)
			}

			expectedHash := ComputeTimelineFrameHash(
				frame.RobotID,
				frame.Seq,
				frame.TimestampMs,
				frame.PrevHash,
				frame.PayloadDigest,
				frame.PhysicalExecutionAuthorized,
			)
			if frame.FrameHash != expectedHash {
				result.HashForksOrTampers++
				result.FailureReasons = append(
					result.FailureReasons,
					fmt.Sprintf("robot=%s seq=%d: frame_hash_mismatch", robotID, frame.Seq),
				)
			}

			if idx == 0 {
				if frame.Seq < 1 {
					result.HashForksOrTampers++
					result.FailureReasons = append(
						result.FailureReasons,
						fmt.Sprintf("robot=%s seq=%d: invalid_initial_seq", robotID, frame.Seq),
					)
				} else if frame.Seq > 1 {
					missing := int(frame.Seq - 1)
					result.GapsDetected += missing
					result.FailureReasons = append(
						result.FailureReasons,
						fmt.Sprintf("robot=%s seq=%d: missing_initial_seq_gap(%d)", robotID, frame.Seq, missing),
					)
				}

				if frame.Seq == 1 && frame.PrevHash != TimelineGenesisPrevHash {
					result.HashForksOrTampers++
					result.FailureReasons = append(
						result.FailureReasons,
						fmt.Sprintf("robot=%s seq=%d: genesis_prev_hash_mismatch", robotID, frame.Seq),
					)
				}

				prevSeq = frame.Seq
				highWaterTs = frame.TimestampMs
				prevFrameHash = frame.FrameHash
			} else {
				if frame.Seq == prevSeq {
					result.HashForksOrTampers++
					result.FailureReasons = append(
						result.FailureReasons,
						fmt.Sprintf("robot=%s seq=%d: duplicate_seq_fork", robotID, frame.Seq),
					)
				} else if frame.Seq > prevSeq+1 {
					missing := int(frame.Seq - prevSeq - 1)
					result.GapsDetected += missing
					result.FailureReasons = append(
						result.FailureReasons,
						fmt.Sprintf("robot=%s seq=%d: seq_gap_after_%d(missing=%d)", robotID, frame.Seq, prevSeq, missing),
					)
				}

				if frame.TimestampMs < highWaterTs {
					result.ClockRollbacks++
					result.FailureReasons = append(
						result.FailureReasons,
						fmt.Sprintf("robot=%s seq=%d: clock_rollback(%d<%d)", robotID, frame.Seq, frame.TimestampMs, highWaterTs),
					)
				} else {
					highWaterTs = frame.TimestampMs
				}

				if frame.Seq == prevSeq+1 && frame.PrevHash != prevFrameHash {
					result.HashForksOrTampers++
					result.FailureReasons = append(
						result.FailureReasons,
						fmt.Sprintf("robot=%s seq=%d: prev_hash_mismatch", robotID, frame.Seq),
					)
				}

				if frame.Seq > prevSeq {
					prevSeq = frame.Seq
					prevFrameHash = frame.FrameHash
				}
			}

			verifiedEntries = append(
				verifiedEntries,
				fmt.Sprintf("%s|%d|%s", frame.RobotID, frame.Seq, frame.FrameHash),
			)
		}
	}

	if len(result.FailureReasons) == 0 {
		canonicalTimeline := strings.Join(verifiedEntries, "\n")
		digest := sha256.Sum256([]byte(canonicalTimeline))
		result.TimelineDigestSHA256 = hex.EncodeToString(digest[:])
		result.Valid = true
	} else {
		result.TimelineDigestSHA256 = ""
		result.Valid = false
	}

	result.PhysicalExecutionAuthorized = false
	return result
}
