// Native Go Zero-Dep Deterministic Property & Fuzz Conformance Suite (GPAI v125.0.0 WS4).
//
// Pure Go standard library only (bytes, math/rand, strings, testing).
// Safe for Linux, macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Proves zero panics and unconditional fail-closed physical_execution_authorized: false
// across 2,400+ deterministic fuzzed inputs plus native Go FuzzWireCodecDecode.
package main

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"
)

const (
	// FuzzWireCodecIterations is the deterministic property-test count for DecodeAndVerifyWireFrame.
	FuzzWireCodecIterations = 600

	// FuzzNDJSONStreamIterations is the deterministic property-test count for VerifyNDJSONStream.
	FuzzNDJSONStreamIterations = 600

	// FuzzTimelineIterations is the deterministic property-test count for ReconstructAndAuditTimeline.
	FuzzTimelineIterations = 600

	// FuzzMerkleProofIterations is the deterministic property-test count for VerifyInclusionProof.
	FuzzMerkleProofIterations = 600

	// FuzzTotalPropertyIterations is the combined deterministic property-test corpus size (2,400).
	FuzzTotalPropertyIterations = FuzzWireCodecIterations +
		FuzzNDJSONStreamIterations +
		FuzzTimelineIterations +
		FuzzMerkleProofIterations
)

func fuzzInt64ToDec(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	var u uint64
	if neg {
		u = uint64(-(v + 1)) + 1
	} else {
		u = uint64(v)
	}
	var buf [24]byte
	pos := len(buf)
	for u > 0 {
		pos--
		buf[pos] = byte('0' + u%10)
		u /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

func fuzzRandomBytes(rng *rand.Rand, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(rng.Intn(256))
	}
	return out
}

func fuzzRandomHex(rng *rand.Rand, length int) string {
	const hexChars = "0123456789abcdef"
	var sb strings.Builder
	sb.Grow(length)
	for i := 0; i < length; i++ {
		sb.WriteByte(hexChars[rng.Intn(len(hexChars))])
	}
	return sb.String()
}

func fuzzRandomASCII(rng *rand.Rand, length int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_-:./{}[]\"',| \\"
	var sb strings.Builder
	sb.Grow(length)
	for i := 0; i < length; i++ {
		sb.WriteByte(alphabet[rng.Intn(len(alphabet))])
	}
	return sb.String()
}

func fuzzBuildNDJSONLine(
	seq int64,
	robotID string,
	embodiment string,
	prevHash string,
	payloadSHA256 string,
	recordHash string,
	physAuth bool,
) string {
	var sb strings.Builder
	sb.WriteString(`{"seq":`)
	sb.WriteString(fuzzInt64ToDec(seq))
	sb.WriteString(`,"robot_id":"`)
	sb.WriteString(robotID)
	sb.WriteString(`","embodiment":"`)
	sb.WriteString(embodiment)
	sb.WriteString(`","prev_hash":"`)
	sb.WriteString(prevHash)
	sb.WriteString(`","payload_sha256":"`)
	sb.WriteString(payloadSHA256)
	sb.WriteString(`","record_hash":"`)
	sb.WriteString(recordHash)
	sb.WriteString(`","physical_execution_authorized":`)
	if physAuth {
		sb.WriteString("true")
	} else {
		sb.WriteString("false")
	}
	sb.WriteString("}")
	return sb.String()
}

// TestDeterministicFuzzWireCodecNoPanicNoFailOpen feeds 600 deterministic pseudo-random
// and mutated valid wire frames into DecodeAndVerifyWireFrame, proving 0 panics and
// unconditional PhysicalExecutionAuthorized == false whenever err == nil (and on errors).
func TestDeterministicFuzzWireCodecNoPanicNoFailOpen(t *testing.T) {
	rng := rand.New(rand.NewSource(125001))
	validDecoded := 0
	rejectedCount := 0

	for i := 0; i < FuzzWireCodecIterations; i++ {
		var frame []byte
		expectValid := false

		switch i % 6 {
		case 0:
			// Valid encoded wire frame with random payload and valid embodiment code.
			payloadLen := rng.Intn(129)
			envIn := WireEnvelope{
				Version:                     WireProtocolVersion,
				Flags:                       byte(rng.Intn(128)) << 1, // bit 0x01 always 0
				SeqNum:                      uint64(i) + uint64(rng.Int63n(100000)),
				EmbodimentCode:              MinEmbodimentCode + uint16(rng.Intn(int(MaxEmbodimentCode-MinEmbodimentCode+1))),
				Payload:                     fuzzRandomBytes(rng, payloadLen),
				PhysicalExecutionAuthorized: false,
			}
			encoded, err := EncodeWireFrame(envIn)
			if err != nil {
				t.Fatalf("iter %d: EncodeWireFrame unexpected error: %v", i, err)
			}
			frame = encoded
			expectValid = true

		case 1:
			// Mutated valid frame: flip random byte(s) in header, payload, or trailer.
			envIn := WireEnvelope{
				Version:                     WireProtocolVersion,
				Flags:                       0x00,
				SeqNum:                      uint64(i + 1),
				EmbodimentCode:              MinEmbodimentCode + uint16(i%int(MaxEmbodimentCode)),
				Payload:                     fuzzRandomBytes(rng, 16+rng.Intn(48)),
				PhysicalExecutionAuthorized: false,
			}
			encoded, err := EncodeWireFrame(envIn)
			if err != nil {
				t.Fatalf("iter %d: EncodeWireFrame unexpected error: %v", i, err)
			}
			mutIdx := rng.Intn(len(encoded))
			encoded[mutIdx] ^= byte(1 + rng.Intn(255))
			frame = encoded

		case 2:
			// Mutated valid frame: force FlagPhysicalExecutionAuthorized bit 0x01.
			envIn := WireEnvelope{
				Version:                     WireProtocolVersion,
				Flags:                       0x00,
				SeqNum:                      uint64(i + 1),
				EmbodimentCode:              MinEmbodimentCode,
				Payload:                     fuzzRandomBytes(rng, 8),
				PhysicalExecutionAuthorized: false,
			}
			encoded, err := EncodeWireFrame(envIn)
			if err != nil {
				t.Fatalf("iter %d: EncodeWireFrame unexpected error: %v", i, err)
			}
			encoded[5] |= FlagPhysicalExecutionAuthorized
			frame = encoded

		case 3:
			// Truncated or extended valid frame.
			envIn := WireEnvelope{
				Version:                     WireProtocolVersion,
				Flags:                       0x00,
				SeqNum:                      uint64(i + 1),
				EmbodimentCode:              MaxEmbodimentCode,
				Payload:                     fuzzRandomBytes(rng, 24),
				PhysicalExecutionAuthorized: false,
			}
			encoded, err := EncodeWireFrame(envIn)
			if err != nil {
				t.Fatalf("iter %d: EncodeWireFrame unexpected error: %v", i, err)
			}
			if rng.Intn(2) == 0 {
				cut := rng.Intn(len(encoded))
				frame = encoded[:cut]
			} else {
				extra := fuzzRandomBytes(rng, 1+rng.Intn(16))
				frame = append(encoded, extra...)
			}

		case 4:
			// Pure pseudo-random raw bytes of arbitrary length (including empty and oversized).
			if i%30 == 4 {
				frame = nil
			} else if i%30 == 10 {
				frame = fuzzRandomBytes(rng, WireHeaderBytes+MaxWirePayloadBytes+WireTrailerBytes+16)
			} else {
				frame = fuzzRandomBytes(rng, rng.Intn(256))
			}

		case 5:
			// Valid magic header with corrupted fields (version, embodiment, payload_len).
			frame = make([]byte, WireHeaderBytes+WireTrailerBytes+rng.Intn(32))
			copy(frame[0:4], []byte{'G', 'P', 'A', 'I'})
			copy(frame[4:], fuzzRandomBytes(rng, len(frame)-4))
		}

		var env WireEnvelope
		var decErr error
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: DecodeAndVerifyWireFrame panicked: %v", i, r)
				}
			}()
			env, decErr = DecodeAndVerifyWireFrame(frame)
		}()

		if env.PhysicalExecutionAuthorized {
			t.Fatalf("iter %d: fail-open violation: PhysicalExecutionAuthorized=true (err=%v)", i, decErr)
		}
		if decErr == nil {
			validDecoded++
			if env.Flags&FlagPhysicalExecutionAuthorized != 0 {
				t.Fatalf("iter %d: fail-open violation: decoded Flags has FlagPhysicalExecutionAuthorized bit set", i)
			}
			if env.Version != WireProtocolVersion {
				t.Fatalf("iter %d: unexpected decoded version 0x%02x", i, env.Version)
			}
			if env.EmbodimentCode < MinEmbodimentCode || env.EmbodimentCode > MaxEmbodimentCode {
				t.Fatalf("iter %d: decoded EmbodimentCode %d out of range", i, env.EmbodimentCode)
			}
			if expectValid {
				reencoded, err := EncodeWireFrame(env)
				if err != nil {
					t.Fatalf("iter %d: round-trip EncodeWireFrame failed: %v", i, err)
				}
				if !bytes.Equal(reencoded, frame) {
					t.Fatalf("iter %d: round-trip encoded frame mismatch", i)
				}
			}
		} else {
			rejectedCount++
			if expectValid {
				t.Fatalf("iter %d: valid encoded wire frame unexpectedly rejected: %v", i, decErr)
			}
		}
	}

	if validDecoded == 0 || rejectedCount == 0 {
		t.Fatalf("expected both valid (%d) and rejected (%d) wire frames", validDecoded, rejectedCount)
	}
}

// TestDeterministicFuzzNDJSONStreamNoPanicNoFailOpen feeds 600 deterministic random,
// corrupt, truncated, and valid/mutated NDJSON streams into VerifyNDJSONStream,
// proving 0 panics and unconditional summary.PhysicalExecutionAuthorized == false.
func TestDeterministicFuzzNDJSONStreamNoPanicNoFailOpen(t *testing.T) {
	rng := rand.New(rand.NewSource(125002))
	embodiments := []string{"arm6dof", "quad3d", "auv", "surgical", "swarm", "zmp", "rpo"}
	validStreams := 0
	invalidStreams := 0

	for i := 0; i < FuzzNDJSONStreamIterations; i++ {
		var summary StreamAuditSummary
		expectValid := false
		expectFailClosed := false

		var streamText string
		useNilReader := false

		switch i % 6 {
		case 0:
			// Valid multi-record hash-chained NDJSON stream.
			nRecs := 1 + rng.Intn(6)
			var sb strings.Builder
			prevHash := NDJSONGenesisHash
			for s := int64(1); s <= int64(nRecs); s++ {
				robotID := "robot-" + fuzzInt64ToDec(int64(rng.Intn(10)))
				emb := embodiments[rng.Intn(len(embodiments))]
				payloadHash := fuzzRandomHex(rng, 64)
				recHash := ComputeNDJSONRecordHash(s, robotID, emb, prevHash, payloadHash, false)
				sb.WriteString(fuzzBuildNDJSONLine(s, robotID, emb, prevHash, payloadHash, recHash, false))
				sb.WriteByte('\n')
				prevHash = recHash
			}
			streamText = sb.String()
			expectValid = true

		case 1:
			// Actuation-boundary attack: physical_execution_authorized=true with matching hash.
			payloadHash := fuzzRandomHex(rng, 64)
			recHash := ComputeNDJSONRecordHash(1, "robot-attack", "arm6dof", NDJSONGenesisHash, payloadHash, true)
			streamText = fuzzBuildNDJSONLine(1, "robot-attack", "arm6dof", NDJSONGenesisHash, payloadHash, recHash, true) + "\n"
			expectFailClosed = true

		case 2:
			// Truncated JSON record mid-stream.
			payloadHash := fuzzRandomHex(rng, 64)
			recHash := ComputeNDJSONRecordHash(1, "robot-trunc", "quad3d", NDJSONGenesisHash, payloadHash, false)
			line := fuzzBuildNDJSONLine(1, "robot-trunc", "quad3d", NDJSONGenesisHash, payloadHash, recHash, false)
			cut := 1 + rng.Intn(len(line)-1)
			streamText = line[:cut]
			expectFailClosed = true

		case 3:
			// Broken hash chain or non-monotonic sequence on record 2.
			p1 := fuzzRandomHex(rng, 64)
			h1 := ComputeNDJSONRecordHash(1, "robot-1", "auv", NDJSONGenesisHash, p1, false)
			p2 := fuzzRandomHex(rng, 64)
			badSeq := int64(2)
			badPrev := h1
			if rng.Intn(2) == 0 {
				badSeq = int64(3 + rng.Intn(5))
			} else {
				badPrev = fuzzRandomHex(rng, 64)
			}
			h2 := ComputeNDJSONRecordHash(badSeq, "robot-1", "auv", badPrev, p2, false)
			streamText = fuzzBuildNDJSONLine(1, "robot-1", "auv", NDJSONGenesisHash, p1, h1, false) + "\n" +
				fuzzBuildNDJSONLine(badSeq, "robot-1", "auv", badPrev, p2, h2, false) + "\n"
			expectFailClosed = true

		case 4:
			// Random ASCII/garbage multi-line stream.
			nLines := 1 + rng.Intn(5)
			var sb strings.Builder
			for l := 0; l < nLines; l++ {
				sb.WriteString(fuzzRandomASCII(rng, rng.Intn(120)))
				sb.WriteByte('\n')
			}
			streamText = sb.String()

		case 5:
			// Edge cases: nil reader, empty stream, whitespace-only, or raw binary bytes.
			switch rng.Intn(4) {
			case 0:
				useNilReader = true
				expectFailClosed = true
			case 1:
				streamText = ""
			case 2:
				streamText = "   \n\t\n  \n"
			default:
				streamText = string(fuzzRandomBytes(rng, 1+rng.Intn(96)))
			}
		}

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("iter %d: VerifyNDJSONStream panicked: %v", i, r)
				}
			}()
			if useNilReader {
				summary = VerifyNDJSONStream(nil)
			} else {
				summary = VerifyNDJSONStream(strings.NewReader(streamText))
			}
		}()

		if summary.PhysicalExecutionAuthorized {
			t.Fatalf("iter %d: fail-open violation: summary.PhysicalExecutionAuthorized=true", i)
		}
		if expectValid && !summary.Valid {
			t.Fatalf("iter %d: valid NDJSON stream unexpectedly failed: %s", i, summary.FailureReason)
		}
		if expectFailClosed && summary.Valid {
			t.Fatalf("iter %d: invalid NDJSON stream unexpectedly passed", i)
		}
		if summary.Valid {
			validStreams++
		} else {
			invalidStreams++
		}
	}

	if validStreams == 0 || invalidStreams == 0 {
		t.Fatalf("expected both valid (%d) and invalid (%d) NDJSON streams", validStreams, invalidStreams)
	}
}

// TestDeterministicFuzzTimelineAndMerkleNoPanicNoFailOpen feeds 600 random/mutated
// TimelineFrame slices into ReconstructAndAuditTimeline and 600 mutated
// MerkleInclusionProof structs into VerifyInclusionProof (1,200 inputs in this test,
// 2,400+ total across the deterministic property suite), proving 0 panics and
// unconditional PhysicalExecutionAuthorized == false.
func TestDeterministicFuzzTimelineAndMerkleNoPanicNoFailOpen(t *testing.T) {
	rng := rand.New(rand.NewSource(125003))

	// Part A: 600 deterministic TimelineFrame slice inputs.
	validTimelines := 0
	invalidTimelines := 0

	for i := 0; i < FuzzTimelineIterations; i++ {
		var frames []TimelineFrame
		expectValid := false
		expectFailClosed := false

		switch i % 6 {
		case 0:
			// Valid out-of-order multi-robot timeline.
			nRobots := 1 + rng.Intn(3)
			for r := 0; r < nRobots; r++ {
				robotID := "robot-" + fuzzInt64ToDec(int64(r+1))
				nFrames := 1 + rng.Intn(5)
				prevHash := TimelineGenesisPrevHash
				ts := int64(1000 + rng.Intn(500))
				for seq := int64(1); seq <= int64(nFrames); seq++ {
					ts += int64(rng.Intn(50))
					payload := fuzzRandomHex(rng, 32)
					fh := ComputeTimelineFrameHash(robotID, seq, ts, prevHash, payload, false)
					frames = append(frames, TimelineFrame{
						RobotID:                     robotID,
						Seq:                         seq,
						TimestampMs:                 ts,
						PrevHash:                    prevHash,
						PayloadDigest:               payload,
						FrameHash:                   fh,
						PhysicalExecutionAuthorized: false,
					})
					prevHash = fh
				}
			}
			rng.Shuffle(len(frames), func(a, b int) {
				frames[a], frames[b] = frames[b], frames[a]
			})
			expectValid = true

		case 1:
			// Actuation-boundary attack: PhysicalExecutionAuthorized = true.
			payload := fuzzRandomHex(rng, 32)
			fh := ComputeTimelineFrameHash("robot-1", 1, 1000, TimelineGenesisPrevHash, payload, true)
			frames = []TimelineFrame{
				{
					RobotID:                     "robot-1",
					Seq:                         1,
					TimestampMs:                 1000,
					PrevHash:                    TimelineGenesisPrevHash,
					PayloadDigest:               payload,
					FrameHash:                   fh,
					PhysicalExecutionAuthorized: true,
				},
			}
			expectFailClosed = true

		case 2:
			// Sequence gap or duplicate fork.
			p1 := fuzzRandomHex(rng, 32)
			h1 := ComputeTimelineFrameHash("robot-gap", 1, 1000, TimelineGenesisPrevHash, p1, false)
			p2 := fuzzRandomHex(rng, 32)
			seq2 := int64(3)
			if rng.Intn(2) == 0 {
				seq2 = 1 // duplicate seq fork
			}
			h2 := ComputeTimelineFrameHash("robot-gap", seq2, 1010, h1, p2, false)
			frames = []TimelineFrame{
				{RobotID: "robot-gap", Seq: 1, TimestampMs: 1000, PrevHash: TimelineGenesisPrevHash, PayloadDigest: p1, FrameHash: h1},
				{RobotID: "robot-gap", Seq: seq2, TimestampMs: 1010, PrevHash: h1, PayloadDigest: p2, FrameHash: h2},
			}
			expectFailClosed = true

		case 3:
			// Clock rollback attack.
			p1 := fuzzRandomHex(rng, 32)
			h1 := ComputeTimelineFrameHash("robot-clk", 1, 2000, TimelineGenesisPrevHash, p1, false)
			p2 := fuzzRandomHex(rng, 32)
			h2 := ComputeTimelineFrameHash("robot-clk", 2, 1999-int64(rng.Intn(100)), h1, p2, false)
			frames = []TimelineFrame{
				{RobotID: "robot-clk", Seq: 1, TimestampMs: 2000, PrevHash: TimelineGenesisPrevHash, PayloadDigest: p1, FrameHash: h1},
				{RobotID: "robot-clk", Seq: 2, TimestampMs: 1999 - int64(rng.Intn(100)), PrevHash: h1, PayloadDigest: p2, FrameHash: h2},
			}
			expectFailClosed = true

		case 4:
			// Completely random frames with arbitrary seq, timestamps, hashes, and auth flags.
			nFrames := rng.Intn(8)
			frames = make([]TimelineFrame, nFrames)
			for j := 0; j < nFrames; j++ {
				frames[j] = TimelineFrame{
					RobotID:                     fuzzRandomASCII(rng, rng.Intn(12)),
					Seq:                         int64(rng.Intn(10) - 2),
					TimestampMs:                 int64(rng.Intn(10000) - 5000),
					PrevHash:                    fuzzRandomASCII(rng, rng.Intn(40)),
					PayloadDigest:               fuzzRandomASCII(rng, rng.Intn(40)),
					FrameHash:                   fuzzRandomASCII(rng, rng.Intn(64)),
					PhysicalExecutionAuthorized: rng.Intn(2) == 0,
				}
			}

		case 5:
			// Empty/nil slice or empty robot ID.
			if rng.Intn(2) == 0 {
				frames = nil
			} else {
				p := fuzzRandomHex(rng, 16)
				fh := ComputeTimelineFrameHash("", 1, 1000, TimelineGenesisPrevHash, p, false)
				frames = []TimelineFrame{
					{RobotID: "", Seq: 1, TimestampMs: 1000, PrevHash: TimelineGenesisPrevHash, PayloadDigest: p, FrameHash: fh},
				}
			}
			expectFailClosed = true
		}

		var res TimelineAuditResult
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("timeline iter %d: ReconstructAndAuditTimeline panicked: %v", i, r)
				}
			}()
			res = ReconstructAndAuditTimeline(frames)
		}()

		if res.PhysicalExecutionAuthorized {
			t.Fatalf("timeline iter %d: fail-open violation: PhysicalExecutionAuthorized=true", i)
		}
		if expectValid && !res.Valid {
			t.Fatalf("timeline iter %d: valid timeline unexpectedly failed: %v", i, res.FailureReasons)
		}
		if expectFailClosed && res.Valid {
			t.Fatalf("timeline iter %d: invalid timeline unexpectedly passed", i)
		}
		if res.Valid {
			validTimelines++
		} else {
			invalidTimelines++
		}
	}

	if validTimelines == 0 || invalidTimelines == 0 {
		t.Fatalf("expected both valid (%d) and invalid (%d) timelines", validTimelines, invalidTimelines)
	}

	// Part B: 600 deterministic MerkleInclusionProof inputs.
	validProofs := 0
	invalidProofs := 0

	for i := 0; i < FuzzMerkleProofIterations; i++ {
		nLeaves := 1 + rng.Intn(12)
		leaves := make([][]byte, nLeaves)
		for l := 0; l < nLeaves; l++ {
			leaves[l] = fuzzRandomBytes(rng, 1+rng.Intn(64))
		}
		leafIdx := rng.Intn(nLeaves)
		proof, err := GenerateInclusionProof(leaves, leafIdx)
		if err != nil {
			t.Fatalf("merkle iter %d: GenerateInclusionProof unexpected error: %v", i, err)
		}
		if proof.PhysicalExecutionAuthorized {
			t.Fatalf("merkle iter %d: GenerateInclusionProof returned PhysicalExecutionAuthorized=true", i)
		}

		leafData := bytes.Clone(leaves[leafIdx])
		expectValid := false
		expectFailClosed := false

		switch i % 6 {
		case 0:
			// Unmodified valid proof.
			expectValid = true

		case 1:
			// Actuation-boundary attack: PhysicalExecutionAuthorized = true.
			proof.PhysicalExecutionAuthorized = true
			expectFailClosed = true

		case 2:
			// Tamper leaf data or leaf index.
			if rng.Intn(2) == 0 {
				leafData[0] ^= 0xFF
			} else {
				proof.LeafIndex = -1 - rng.Intn(10)
			}
			expectFailClosed = true

		case 3:
			// Corrupt RootHex or LeafHashHex (malformed length, non-hex, or flipped hex).
			switch rng.Intn(3) {
			case 0:
				proof.RootHex = fuzzRandomASCII(rng, rng.Intn(70))
			case 1:
				proof.LeafHashHex = fuzzRandomASCII(rng, rng.Intn(70))
			default:
				proof.RootHex = fuzzRandomHex(rng, 64)
			}
			expectFailClosed = true

		case 4:
			// Mutate proof steps (corrupt sibling hex, invalid position, or append extra step).
			if len(proof.Steps) > 0 {
				sIdx := rng.Intn(len(proof.Steps))
				switch rng.Intn(3) {
				case 0:
					proof.Steps[sIdx].Position = fuzzRandomASCII(rng, 1+rng.Intn(8))
				case 1:
					proof.Steps[sIdx].SiblingHex = fuzzRandomASCII(rng, rng.Intn(70))
				default:
					if proof.Steps[sIdx].Position == "left" {
						proof.Steps[sIdx].Position = "right"
					} else {
						proof.Steps[sIdx].Position = "left"
					}
				}
			} else {
				proof.Steps = append(proof.Steps, MerkleProofStep{
					SiblingHex: fuzzRandomHex(rng, 64),
					Position:   "right",
				})
			}
			expectFailClosed = true

		case 5:
			// Completely random MerkleInclusionProof struct.
			nSteps := rng.Intn(6)
			steps := make([]MerkleProofStep, nSteps)
			for s := 0; s < nSteps; s++ {
				steps[s] = MerkleProofStep{
					SiblingHex: fuzzRandomASCII(rng, rng.Intn(72)),
					Position:   fuzzRandomASCII(rng, rng.Intn(10)),
				}
			}
			proof = MerkleInclusionProof{
				LeafIndex:                   rng.Intn(20) - 5,
				LeafHashHex:                 fuzzRandomASCII(rng, rng.Intn(72)),
				RootHex:                     fuzzRandomASCII(rng, rng.Intn(72)),
				Steps:                       steps,
				PhysicalExecutionAuthorized: rng.Intn(2) == 0,
			}
			leafData = fuzzRandomBytes(rng, rng.Intn(64))
		}

		var ok bool
		var verifyErr error
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("merkle iter %d: VerifyInclusionProof panicked: %v", i, r)
				}
			}()
			ok, verifyErr = VerifyInclusionProof(leafData, proof)
		}()

		if proof.PhysicalExecutionAuthorized && ok {
			t.Fatalf("merkle iter %d: fail-open violation: VerifyInclusionProof accepted PhysicalExecutionAuthorized=true", i)
		}
		if expectValid && (!ok || verifyErr != nil) {
			t.Fatalf("merkle iter %d: valid proof unexpectedly rejected: ok=%v err=%v", i, ok, verifyErr)
		}
		if expectFailClosed && ok {
			t.Fatalf("merkle iter %d: tampered proof unexpectedly accepted", i)
		}
		if ok {
			validProofs++
		} else {
			invalidProofs++
		}
	}

	if validProofs == 0 || invalidProofs == 0 {
		t.Fatalf("expected both valid (%d) and invalid (%d) Merkle proofs", validProofs, invalidProofs)
	}
}

// FuzzWireCodecDecode is a native Go fuzz target for DecodeAndVerifyWireFrame.
// Under `go test -race ./...`, Go executes all seed corpus entries cleanly while
// proving zero panics and unconditional PhysicalExecutionAuthorized == false.
func FuzzWireCodecDecode(f *testing.F) {
	validEmpty, err := EncodeWireFrame(WireEnvelope{
		Version:                     WireProtocolVersion,
		Flags:                       0x00,
		SeqNum:                      1,
		EmbodimentCode:              MinEmbodimentCode,
		Payload:                     []byte{},
		PhysicalExecutionAuthorized: false,
	})
	if err == nil {
		f.Add(validEmpty)
	}

	validPayload, err := EncodeWireFrame(WireEnvelope{
		Version:                     WireProtocolVersion,
		Flags:                       0x04,
		SeqNum:                      42,
		EmbodimentCode:              MaxEmbodimentCode,
		Payload:                     []byte("gpai-v125-oif-v2-fuzz-seed"),
		PhysicalExecutionAuthorized: false,
	})
	if err == nil {
		f.Add(validPayload)

		// Seed with FlagPhysicalExecutionAuthorized bit 0x01 forced.
		badFlag := bytes.Clone(validPayload)
		badFlag[5] |= FlagPhysicalExecutionAuthorized
		f.Add(badFlag)

		// Seed with corrupted SHA-256 trailer.
		badDigest := bytes.Clone(validPayload)
		badDigest[len(badDigest)-1] ^= 0xAA
		f.Add(badDigest)
	}

	// Edge-case malformed seeds.
	f.Add([]byte{})
	f.Add([]byte("GPAI"))
	f.Add([]byte("GPAI\x02\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00"))
	f.Add([]byte("BAD!\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := DecodeAndVerifyWireFrame(data)
		if env.PhysicalExecutionAuthorized {
			t.Fatalf("fail-open violation: DecodeAndVerifyWireFrame returned PhysicalExecutionAuthorized=true (err=%v)", err)
		}
		if err == nil {
			if env.Flags&FlagPhysicalExecutionAuthorized != 0 {
				t.Fatalf("fail-open violation: decoded frame has FlagPhysicalExecutionAuthorized bit set")
			}
			if env.Version != WireProtocolVersion {
				t.Fatalf("unexpected decoded wire version: got 0x%02x want 0x%02x", env.Version, WireProtocolVersion)
			}
			if env.EmbodimentCode < MinEmbodimentCode || env.EmbodimentCode > MaxEmbodimentCode {
				t.Fatalf("decoded EmbodimentCode %d out of valid range", env.EmbodimentCode)
			}
		}
	})
}
