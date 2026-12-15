// Native Go Zero-Dep Compact Binary OIF-v2 Wire Codec & Verifier (GPAI v115.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every encode and decode path.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// WireProtocolVersion is the compact binary OIF-v2 wire format version.
	WireProtocolVersion uint8 = 0x02

	// FlagPhysicalExecutionAuthorized is bit 0x01 of the Flags byte.
	// It MUST be 0 on every encoded and decoded frame (fail-closed if set).
	FlagPhysicalExecutionAuthorized uint8 = 0x01

	// MinEmbodimentCode and MaxEmbodimentCode bound the 9 supported OIF-v2 embodiments.
	MinEmbodimentCode uint16 = 1
	MaxEmbodimentCode uint16 = 9

	// MaxWirePayloadBytes caps the payload size at 64 KiB.
	MaxWirePayloadBytes = 65536

	// WireHeaderBytes is the fixed binary header size:
	// 4 (magic) + 1 (version) + 1 (flags) + 8 (seq_num) + 2 (embodiment_code) + 4 (payload_len).
	WireHeaderBytes = 20

	// WireTrailerBytes is the trailing SHA-256 integrity digest size.
	WireTrailerBytes = sha256.Size
)

var wireMagic = [4]byte{'G', 'P', 'A', 'I'}

// WireEnvelope is the decoded representation of a compact binary OIF-v2 wire frame.
// PhysicalExecutionAuthorized is unconditionally false.
type WireEnvelope struct {
	Version                     uint8  `json:"version"`
	Flags                       uint8  `json:"flags"`
	SeqNum                      uint64 `json:"seq_num"`
	EmbodimentCode              uint16 `json:"embodiment_code"`
	Payload                     []byte `json:"payload"`
	PhysicalExecutionAuthorized bool   `json:"physical_execution_authorized"`
}

// EncodeWireFrame serializes a WireEnvelope into the compact binary OIF-v2 wire format:
//   - [0:4]   Magic ("GPAI")
//   - [4]     Version (0x02)
//   - [5]     Flags (bit 0x01 MUST be 0)
//   - [6:14]  SeqNum (uint64 big-endian)
//   - [14:16] EmbodimentCode (uint16 big-endian, 1..9)
//   - [16:20] PayloadLen (uint32 big-endian, <= 65536)
//   - [20:20+PayloadLen] Payload bytes
//   - [20+PayloadLen:52+PayloadLen] SHA-256 over header + payload
func EncodeWireFrame(env WireEnvelope) ([]byte, error) {
	if env.PhysicalExecutionAuthorized {
		return nil, errors.New("unauthorized physical execution: physical_execution_authorized must be false")
	}
	if env.Flags&FlagPhysicalExecutionAuthorized != 0 {
		return nil, errors.New("unauthorized physical execution: FlagPhysicalExecutionAuthorized bit 0x01 must be 0")
	}

	version := env.Version
	if version == 0 {
		version = WireProtocolVersion
	}
	if version != WireProtocolVersion {
		return nil, fmt.Errorf("unsupported wire version: got 0x%02x, want 0x%02x", version, WireProtocolVersion)
	}

	if env.EmbodimentCode < MinEmbodimentCode || env.EmbodimentCode > MaxEmbodimentCode {
		return nil, fmt.Errorf("invalid embodiment code: got %d, want %d..%d", env.EmbodimentCode, MinEmbodimentCode, MaxEmbodimentCode)
	}

	payloadLen := len(env.Payload)
	if payloadLen > MaxWirePayloadBytes {
		return nil, fmt.Errorf("payload exceeds MaxWirePayloadBytes: got %d, max %d", payloadLen, MaxWirePayloadBytes)
	}

	headerAndPayloadLen := WireHeaderBytes + payloadLen
	frame := make([]byte, headerAndPayloadLen+WireTrailerBytes)

	copy(frame[0:4], wireMagic[:])
	frame[4] = version
	frame[5] = env.Flags
	binary.BigEndian.PutUint64(frame[6:14], env.SeqNum)
	binary.BigEndian.PutUint16(frame[14:16], env.EmbodimentCode)
	binary.BigEndian.PutUint32(frame[16:20], uint32(payloadLen))
	copy(frame[WireHeaderBytes:headerAndPayloadLen], env.Payload)

	digest := sha256.Sum256(frame[:headerAndPayloadLen])
	copy(frame[headerAndPayloadLen:], digest[:])

	return frame, nil
}

// DecodeAndVerifyWireFrame validates and decodes a compact binary OIF-v2 wire frame.
// It performs fail-closed validation of frame bounds, magic, version, flags, embodiment code,
// payload length, and constant-time SHA-256 integrity verification.
// Always returns PhysicalExecutionAuthorized: false.
func DecodeAndVerifyWireFrame(raw []byte) (WireEnvelope, error) {
	zeroEnv := WireEnvelope{
		PhysicalExecutionAuthorized: false,
	}

	minFrameBytes := WireHeaderBytes + WireTrailerBytes
	maxFrameBytes := WireHeaderBytes + MaxWirePayloadBytes + WireTrailerBytes
	if len(raw) < minFrameBytes {
		return zeroEnv, fmt.Errorf("truncated wire frame: got %d bytes, minimum %d", len(raw), minFrameBytes)
	}
	if len(raw) > maxFrameBytes {
		return zeroEnv, fmt.Errorf("oversized wire frame: got %d bytes, maximum %d", len(raw), maxFrameBytes)
	}

	if !bytes.Equal(raw[0:4], wireMagic[:]) {
		return zeroEnv, fmt.Errorf("invalid wire magic: got %x", raw[0:4])
	}

	version := raw[4]
	if version != WireProtocolVersion {
		return zeroEnv, fmt.Errorf("unsupported wire version: got 0x%02x, want 0x%02x", version, WireProtocolVersion)
	}

	flags := raw[5]
	if flags&FlagPhysicalExecutionAuthorized != 0 {
		return zeroEnv, errors.New("unauthorized physical execution: FlagPhysicalExecutionAuthorized bit 0x01 is set")
	}

	seqNum := binary.BigEndian.Uint64(raw[6:14])
	embodimentCode := binary.BigEndian.Uint16(raw[14:16])
	if embodimentCode < MinEmbodimentCode || embodimentCode > MaxEmbodimentCode {
		return zeroEnv, fmt.Errorf("invalid embodiment code: got %d, want %d..%d", embodimentCode, MinEmbodimentCode, MaxEmbodimentCode)
	}

	payloadLen := binary.BigEndian.Uint32(raw[16:20])
	if payloadLen > MaxWirePayloadBytes {
		return zeroEnv, fmt.Errorf("declared payload length exceeds MaxWirePayloadBytes: got %d, max %d", payloadLen, MaxWirePayloadBytes)
	}

	expectedFrameLen := WireHeaderBytes + int(payloadLen) + WireTrailerBytes
	if len(raw) != expectedFrameLen {
		return zeroEnv, fmt.Errorf("wire frame length mismatch: got %d bytes, expected %d", len(raw), expectedFrameLen)
	}

	headerAndPayloadLen := WireHeaderBytes + int(payloadLen)
	expectedDigest := sha256.Sum256(raw[:headerAndPayloadLen])
	recordedDigest := raw[headerAndPayloadLen:]
	if subtle.ConstantTimeCompare(expectedDigest[:], recordedDigest) != 1 {
		return zeroEnv, errors.New("wire frame SHA-256 integrity mismatch")
	}

	payload := make([]byte, payloadLen)
	copy(payload, raw[WireHeaderBytes:headerAndPayloadLen])

	return WireEnvelope{
		Version:                     version,
		Flags:                       flags,
		SeqNum:                      seqNum,
		EmbodimentCode:              embodimentCode,
		Payload:                     payload,
		PhysicalExecutionAuthorized: false,
	}, nil
}
