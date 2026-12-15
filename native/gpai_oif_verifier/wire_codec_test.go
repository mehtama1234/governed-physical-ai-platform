package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
)

func TestWireCodecRoundTripAll9Embodiments(t *testing.T) {
	for code := MinEmbodimentCode; code <= MaxEmbodimentCode; code++ {
		payload := []byte(fmt.Sprintf(`{"embodiment_code":%d,"seq":%d,"physical_execution_authorized":false}`, code, uint64(code)*1000))
		in := WireEnvelope{
			Version:                     WireProtocolVersion,
			Flags:                       0x02, // non-authorization flag bit permitted
			SeqNum:                      uint64(code)*1000 + 7,
			EmbodimentCode:              code,
			Payload:                     payload,
			PhysicalExecutionAuthorized: false,
		}

		frame, err := EncodeWireFrame(in)
		if err != nil {
			t.Fatalf("embodiment %d: EncodeWireFrame failed: %v", code, err)
		}

		expectedLen := WireHeaderBytes + len(payload) + WireTrailerBytes
		if len(frame) != expectedLen {
			t.Fatalf("embodiment %d: unexpected frame length: got %d, want %d", code, len(frame), expectedLen)
		}
		if !bytes.Equal(frame[0:4], []byte("GPAI")) {
			t.Fatalf("embodiment %d: unexpected magic: %q", code, frame[0:4])
		}
		if frame[4] != WireProtocolVersion {
			t.Fatalf("embodiment %d: unexpected version: got 0x%02x, want 0x%02x", code, frame[4], WireProtocolVersion)
		}

		out, err := DecodeAndVerifyWireFrame(frame)
		if err != nil {
			t.Fatalf("embodiment %d: DecodeAndVerifyWireFrame failed: %v", code, err)
		}

		if out.Version != WireProtocolVersion {
			t.Fatalf("embodiment %d: version mismatch: got 0x%02x, want 0x%02x", code, out.Version, WireProtocolVersion)
		}
		if out.Flags != in.Flags {
			t.Fatalf("embodiment %d: flags mismatch: got 0x%02x, want 0x%02x", code, out.Flags, in.Flags)
		}
		if out.SeqNum != in.SeqNum {
			t.Fatalf("embodiment %d: seq_num mismatch: got %d, want %d", code, out.SeqNum, in.SeqNum)
		}
		if out.EmbodimentCode != code {
			t.Fatalf("embodiment %d: embodiment_code mismatch: got %d, want %d", code, out.EmbodimentCode, code)
		}
		if !bytes.Equal(out.Payload, payload) {
			t.Fatalf("embodiment %d: payload mismatch: got %q, want %q", code, out.Payload, payload)
		}
		if out.PhysicalExecutionAuthorized {
			t.Fatalf("embodiment %d: PhysicalExecutionAuthorized must be false", code)
		}
	}

	// Verify empty payload round-trip and default version 0 -> 0x02.
	emptyFrame, err := EncodeWireFrame(WireEnvelope{
		SeqNum:         42,
		EmbodimentCode: 1,
		Payload:        nil,
	})
	if err != nil {
		t.Fatalf("empty payload EncodeWireFrame failed: %v", err)
	}
	emptyOut, err := DecodeAndVerifyWireFrame(emptyFrame)
	if err != nil {
		t.Fatalf("empty payload DecodeAndVerifyWireFrame failed: %v", err)
	}
	if len(emptyOut.Payload) != 0 || emptyOut.Version != WireProtocolVersion || emptyOut.PhysicalExecutionAuthorized {
		t.Fatalf("unexpected empty payload decode result: %+v", emptyOut)
	}
}

func TestWireCodecBitFlipAndAuthFlagFailClosed(t *testing.T) {
	validEnv := WireEnvelope{
		Version:                     WireProtocolVersion,
		Flags:                       0x00,
		SeqNum:                      9001,
		EmbodimentCode:              5,
		Payload:                     []byte("oif-v2-telemetry-sample-payload"),
		PhysicalExecutionAuthorized: false,
	}
	validFrame, err := EncodeWireFrame(validEnv)
	if err != nil {
		t.Fatalf("EncodeWireFrame failed: %v", err)
	}

	// 1. Mutate 1 payload byte -> rejected.
	payloadFlip := append([]byte(nil), validFrame...)
	payloadFlip[WireHeaderBytes+3] ^= 0x01
	if env, err := DecodeAndVerifyWireFrame(payloadFlip); err == nil || env.PhysicalExecutionAuthorized {
		t.Fatalf("expected payload bit-flip to be rejected, got env=%+v err=%v", env, err)
	}

	// 2. Mutate 1 trailer byte -> rejected.
	trailerFlip := append([]byte(nil), validFrame...)
	trailerFlip[len(trailerFlip)-1] ^= 0x80
	if env, err := DecodeAndVerifyWireFrame(trailerFlip); err == nil || env.PhysicalExecutionAuthorized {
		t.Fatalf("expected trailer bit-flip to be rejected, got env=%+v err=%v", env, err)
	}

	// 3. Set flag bit 0x01 AND recompute valid SHA-256 -> MUST still be rejected fail-closed!
	authFlagFrame := append([]byte(nil), validFrame...)
	authFlagFrame[5] |= FlagPhysicalExecutionAuthorized
	bodyLen := len(authFlagFrame) - WireTrailerBytes
	recomputed := sha256.Sum256(authFlagFrame[:bodyLen])
	copy(authFlagFrame[bodyLen:], recomputed[:])
	if env, err := DecodeAndVerifyWireFrame(authFlagFrame); err == nil || env.PhysicalExecutionAuthorized {
		t.Fatalf("expected FlagPhysicalExecutionAuthorized bit 0x01 to fail closed even with valid SHA-256, got env=%+v err=%v", env, err)
	}

	// 4. Reject PhysicalExecutionAuthorized: true and Flags & 0x01 != 0 at encode time.
	if _, err := EncodeWireFrame(WireEnvelope{
		Version:                     WireProtocolVersion,
		SeqNum:                      1,
		EmbodimentCode:              1,
		Payload:                     []byte("x"),
		PhysicalExecutionAuthorized: true,
	}); err == nil {
		t.Fatalf("expected EncodeWireFrame to reject PhysicalExecutionAuthorized=true")
	}
	if _, err := EncodeWireFrame(WireEnvelope{
		Version:        WireProtocolVersion,
		Flags:          FlagPhysicalExecutionAuthorized,
		SeqNum:         1,
		EmbodimentCode: 1,
		Payload:        []byte("x"),
	}); err == nil {
		t.Fatalf("expected EncodeWireFrame to reject FlagPhysicalExecutionAuthorized bit")
	}

	// 5. Bad magic -> rejected (even with recomputed SHA-256).
	badMagic := append([]byte(nil), validFrame...)
	copy(badMagic[0:4], []byte("BAD!"))
	badMagicDigest := sha256.Sum256(badMagic[:bodyLen])
	copy(badMagic[bodyLen:], badMagicDigest[:])
	if env, err := DecodeAndVerifyWireFrame(badMagic); err == nil || env.PhysicalExecutionAuthorized {
		t.Fatalf("expected bad magic to be rejected, got env=%+v err=%v", env, err)
	}

	// 6. Bad version -> rejected (even with recomputed SHA-256).
	badVersion := append([]byte(nil), validFrame...)
	badVersion[4] = 0x01
	badVerDigest := sha256.Sum256(badVersion[:bodyLen])
	copy(badVersion[bodyLen:], badVerDigest[:])
	if env, err := DecodeAndVerifyWireFrame(badVersion); err == nil || env.PhysicalExecutionAuthorized {
		t.Fatalf("expected bad version to be rejected, got env=%+v err=%v", env, err)
	}

	// 7. Truncated frame -> rejected.
	if env, err := DecodeAndVerifyWireFrame(validFrame[:len(validFrame)-1]); err == nil || env.PhysicalExecutionAuthorized {
		t.Fatalf("expected truncated frame to be rejected, got env=%+v err=%v", env, err)
	}
	if env, err := DecodeAndVerifyWireFrame(validFrame[:10]); err == nil || env.PhysicalExecutionAuthorized {
		t.Fatalf("expected short frame to be rejected, got env=%+v err=%v", env, err)
	}

	// 8. Oversized payload -> rejected on both encode and decode.
	oversizedPayload := make([]byte, MaxWirePayloadBytes+1)
	if _, err := EncodeWireFrame(WireEnvelope{
		Version:        WireProtocolVersion,
		SeqNum:         2,
		EmbodimentCode: 3,
		Payload:        oversizedPayload,
	}); err == nil {
		t.Fatalf("expected EncodeWireFrame to reject oversized payload")
	}

	oversizedFrame := make([]byte, WireHeaderBytes+MaxWirePayloadBytes+1+WireTrailerBytes)
	copy(oversizedFrame[0:4], []byte("GPAI"))
	oversizedFrame[4] = WireProtocolVersion
	binary.BigEndian.PutUint16(oversizedFrame[14:16], 3)
	binary.BigEndian.PutUint32(oversizedFrame[16:20], uint32(MaxWirePayloadBytes+1))
	if env, err := DecodeAndVerifyWireFrame(oversizedFrame); err == nil || env.PhysicalExecutionAuthorized {
		t.Fatalf("expected DecodeAndVerifyWireFrame to reject oversized frame, got env=%+v err=%v", env, err)
	}

	// 9. Invalid embodiment code -> rejected on encode and decode.
	for _, badCode := range []uint16{0, 10, 65535} {
		if _, err := EncodeWireFrame(WireEnvelope{
			Version:        WireProtocolVersion,
			SeqNum:         3,
			EmbodimentCode: badCode,
			Payload:        []byte("ok"),
		}); err == nil {
			t.Fatalf("expected EncodeWireFrame to reject invalid embodiment code %d", badCode)
		}
	}
}

func TestWireCodecConcurrentRoundTrip(t *testing.T) {
	var wg sync.WaitGroup
	errCh := make(chan error, 18)

	for i := 0; i < 18; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			code := uint16((idx % int(MaxEmbodimentCode)) + 1)
			env := WireEnvelope{
				Version:        WireProtocolVersion,
				SeqNum:         uint64(idx + 1),
				EmbodimentCode: code,
				Payload:        []byte(fmt.Sprintf("worker-%d-embodiment-%d", idx, code)),
			}
			raw, err := EncodeWireFrame(env)
			if err != nil {
				errCh <- err
				return
			}
			decoded, err := DecodeAndVerifyWireFrame(raw)
			if err != nil {
				errCh <- err
				return
			}
			if decoded.PhysicalExecutionAuthorized || decoded.EmbodimentCode != code || decoded.SeqNum != env.SeqNum {
				errCh <- fmt.Errorf("unexpected decoded envelope: %+v", decoded)
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent round-trip failed: %v", err)
	}
}
