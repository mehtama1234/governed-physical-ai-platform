package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"sync"
	"testing"
)

func buildValidRobotChain(robotID string, count int, startTsMs int64, stepMs int64) []TimelineFrame {
	frames := make([]TimelineFrame, 0, count)
	prevHash := TimelineGenesisPrevHash
	for i := 1; i <= count; i++ {
		seq := int64(i)
		tsMs := startTsMs + int64(i-1)*stepMs
		payloadSum := sha256.Sum256([]byte(fmt.Sprintf("%s-payload-%d", robotID, seq)))
		payloadDigest := hex.EncodeToString(payloadSum[:])
		frameHash := ComputeTimelineFrameHash(robotID, seq, tsMs, prevHash, payloadDigest, false)
		frames = append(frames, TimelineFrame{
			RobotID:                     robotID,
			Seq:                         seq,
			TimestampMs:                 tsMs,
			PrevHash:                    prevHash,
			PayloadDigest:               payloadDigest,
			FrameHash:                   frameHash,
			PhysicalExecutionAuthorized: false,
		})
		prevHash = frameHash
	}
	return frames
}

func buildMultiRobotDataset() []TimelineFrame {
	robots := []struct {
		id      string
		startTs int64
		stepMs  int64
	}{
		{id: "robot-alpha", startTs: 1700000000000, stepMs: 25},
		{id: "robot-bravo", startTs: 1700000001000, stepMs: 40},
		{id: "robot-charlie", startTs: 1700000002000, stepMs: 15},
	}

	all := make([]TimelineFrame, 0, 60)
	for _, r := range robots {
		all = append(all, buildValidRobotChain(r.id, 20, r.startTs, r.stepMs)...)
	}
	return all
}

func TestTimelineReconstructorMultiRobotShuffledValid(t *testing.T) {
	ordered := buildMultiRobotDataset()
	if len(ordered) != 60 {
		t.Fatalf("expected 60 frames, got %d", len(ordered))
	}

	baseline := ReconstructAndAuditTimeline(ordered)
	if !baseline.Valid {
		t.Fatalf("expected baseline valid, got failures: %v", baseline.FailureReasons)
	}
	if baseline.PhysicalExecutionAuthorized {
		t.Fatalf("PhysicalExecutionAuthorized must always be false")
	}
	if baseline.RobotCount != 3 || baseline.FrameCount != 60 {
		t.Fatalf("unexpected counts: robots=%d frames=%d", baseline.RobotCount, baseline.FrameCount)
	}
	if baseline.GapsDetected != 0 || baseline.ClockRollbacks != 0 || baseline.HashForksOrTampers != 0 {
		t.Fatalf("unexpected anomalies: gaps=%d rollbacks=%d forks=%d",
			baseline.GapsDetected, baseline.ClockRollbacks, baseline.HashForksOrTampers)
	}
	if len(baseline.TimelineDigestSHA256) != 64 {
		t.Fatalf("expected 64-char SHA-256 digest, got %q", baseline.TimelineDigestSHA256)
	}

	// Shuffle with two independent deterministic seeds and verify identical digest.
	for _, seed := range []int64{42, 120000} {
		shuffled := make([]TimelineFrame, len(ordered))
		copy(shuffled, ordered)
		rng := rand.New(rand.NewSource(seed))
		rng.Shuffle(len(shuffled), func(i, j int) {
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		})

		res := ReconstructAndAuditTimeline(shuffled)
		if !res.Valid {
			t.Fatalf("seed=%d: expected valid reconstruction, got failures: %v", seed, res.FailureReasons)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("seed=%d: PhysicalExecutionAuthorized must be false", seed)
		}
		if res.RobotCount != 3 || res.FrameCount != 60 {
			t.Fatalf("seed=%d: unexpected counts: robots=%d frames=%d", seed, res.RobotCount, res.FrameCount)
		}
		if res.TimelineDigestSHA256 != baseline.TimelineDigestSHA256 {
			t.Fatalf("seed=%d: non-deterministic digest: got %s, want %s",
				seed, res.TimelineDigestSHA256, baseline.TimelineDigestSHA256)
		}
	}

	// Concurrent verification on a shared shuffled slice to confirm race-freedom under -race.
	shared := make([]TimelineFrame, len(ordered))
	copy(shared, ordered)
	rng := rand.New(rand.NewSource(99))
	rng.Shuffle(len(shared), func(i, j int) {
		shared[i], shared[j] = shared[j], shared[i]
	})

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := ReconstructAndAuditTimeline(shared)
			if !res.Valid || res.PhysicalExecutionAuthorized || res.TimelineDigestSHA256 != baseline.TimelineDigestSHA256 {
				t.Errorf("concurrent audit mismatch: valid=%v auth=%v digest=%s",
					res.Valid, res.PhysicalExecutionAuthorized, res.TimelineDigestSHA256)
			}
		}()
	}
	wg.Wait()
}

func TestTimelineReconstructorGapClockRollbackForkAndAuthFailClosed(t *testing.T) {
	t.Run("empty_input_fails_closed", func(t *testing.T) {
		res := ReconstructAndAuditTimeline(nil)
		if res.Valid {
			t.Fatalf("expected empty input to fail closed")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must be false")
		}
		if len(res.FailureReasons) == 0 {
			t.Fatalf("expected failure reasons for empty input")
		}
	})

	t.Run("missing_seq_gap_fails_closed", func(t *testing.T) {
		frames := buildValidRobotChain("robot-gap", 10, 1700000000000, 10)
		// Drop seq 5 (index 4).
		withGap := append(append([]TimelineFrame{}, frames[:4]...), frames[5:]...)

		res := ReconstructAndAuditTimeline(withGap)
		if res.Valid {
			t.Fatalf("expected missing seq gap to fail closed")
		}
		if res.GapsDetected < 1 {
			t.Fatalf("expected GapsDetected >= 1, got %d", res.GapsDetected)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must be false")
		}
		if res.TimelineDigestSHA256 != "" {
			t.Fatalf("expected empty digest on invalid timeline, got %q", res.TimelineDigestSHA256)
		}
	})

	t.Run("clock_rollback_fails_closed", func(t *testing.T) {
		frames := buildValidRobotChain("robot-clock", 8, 1700000000000, 100)
		// Introduce a timestamp rollback at seq 5 (index 4) and re-chain hashes so only clock rollback triggers.
		frames[4].TimestampMs = frames[3].TimestampMs - 50
		prevHash := frames[3].FrameHash
		for i := 4; i < len(frames); i++ {
			frames[i].PrevHash = prevHash
			frames[i].FrameHash = ComputeTimelineFrameHash(
				frames[i].RobotID,
				frames[i].Seq,
				frames[i].TimestampMs,
				frames[i].PrevHash,
				frames[i].PayloadDigest,
				false,
			)
			prevHash = frames[i].FrameHash
		}

		res := ReconstructAndAuditTimeline(frames)
		if res.Valid {
			t.Fatalf("expected clock rollback to fail closed")
		}
		if res.ClockRollbacks < 1 {
			t.Fatalf("expected ClockRollbacks >= 1, got %d", res.ClockRollbacks)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must be false")
		}
	})

	t.Run("duplicate_seq_fork_fails_closed", func(t *testing.T) {
		frames := buildValidRobotChain("robot-fork", 6, 1700000000000, 20)
		forkFrame := frames[2] // Seq 3
		altSum := sha256.Sum256([]byte("forked-payload"))
		forkFrame.PayloadDigest = hex.EncodeToString(altSum[:])
		forkFrame.FrameHash = ComputeTimelineFrameHash(
			forkFrame.RobotID,
			forkFrame.Seq,
			forkFrame.TimestampMs,
			forkFrame.PrevHash,
			forkFrame.PayloadDigest,
			false,
		)
		frames = append(frames, forkFrame)

		res := ReconstructAndAuditTimeline(frames)
		if res.Valid {
			t.Fatalf("expected duplicate seq fork to fail closed")
		}
		if res.HashForksOrTampers < 1 {
			t.Fatalf("expected HashForksOrTampers >= 1, got %d", res.HashForksOrTampers)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must be false")
		}
	})

	t.Run("mutated_payload_hash_fails_closed", func(t *testing.T) {
		frames := buildValidRobotChain("robot-tamper", 6, 1700000000000, 20)
		tamperedSum := sha256.Sum256([]byte("tampered-payload"))
		frames[3].PayloadDigest = hex.EncodeToString(tamperedSum[:])

		res := ReconstructAndAuditTimeline(frames)
		if res.Valid {
			t.Fatalf("expected mutated payload digest to fail closed")
		}
		if res.HashForksOrTampers < 1 {
			t.Fatalf("expected HashForksOrTampers >= 1, got %d", res.HashForksOrTampers)
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must be false")
		}
	})

	t.Run("physical_execution_authorized_true_fails_closed", func(t *testing.T) {
		frames := buildValidRobotChain("robot-auth", 5, 1700000000000, 20)
		// Even with a valid recomputed hash chain, PhysicalExecutionAuthorized: true must fail closed.
		frames[2].PhysicalExecutionAuthorized = true
		prevHash := frames[1].FrameHash
		for i := 2; i < len(frames); i++ {
			frames[i].PrevHash = prevHash
			frames[i].FrameHash = ComputeTimelineFrameHash(
				frames[i].RobotID,
				frames[i].Seq,
				frames[i].TimestampMs,
				frames[i].PrevHash,
				frames[i].PayloadDigest,
				frames[i].PhysicalExecutionAuthorized,
			)
			prevHash = frames[i].FrameHash
		}

		res := ReconstructAndAuditTimeline(frames)
		if res.Valid {
			t.Fatalf("expected PhysicalExecutionAuthorized: true to fail closed")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("result PhysicalExecutionAuthorized must always be false")
		}
		if len(res.FailureReasons) == 0 {
			t.Fatalf("expected failure reasons when PhysicalExecutionAuthorized is true")
		}
	})
}
