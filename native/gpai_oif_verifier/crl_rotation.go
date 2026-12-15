// Native Go Zero-Dep Ed25519 Trust-Root Rotation & CRL Verifier (GPAI v110.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every signing and verification path.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const crlCanonicalDomain = "gpai.v110.crl_rotation.v1"

// FleetKeyRecord describes a fleet signing key and its validity window.
type FleetKeyRecord struct {
	KeyID         string `json:"key_id"`
	PublicKeyHex  string `json:"public_key_hex"`
	NotBeforeUnix int64  `json:"not_before_unix"`
	NotAfterUnix  int64  `json:"not_after_unix"`
	Role          string `json:"role"`
}

// SignedCRLDocument is a trust-root signed Certificate Revocation List bound to a monotonic epoch.
// PhysicalExecutionAuthorized is unconditionally false.
type SignedCRLDocument struct {
	Epoch                       int64    `json:"epoch"`
	IssuedAtUnix                int64    `json:"issued_at_unix"`
	RevokedKeyIDs               []string `json:"revoked_key_ids"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
	RootSignatureHex            string   `json:"root_signature_hex"`
}

// KeyRotationVerdict reports the outcome of verifying a fleet key payload against a signed CRL.
// PhysicalExecutionAuthorized is unconditionally false.
type KeyRotationVerdict struct {
	KeyID                       string `json:"key_id"`
	Valid                       bool   `json:"valid"`
	Reason                      string `json:"reason"`
	CRLEpoch                    int64  `json:"crl_epoch"`
	PhysicalExecutionAuthorized bool   `json:"physical_execution_authorized"`
}

type canonicalCRLBody struct {
	Domain                      string   `json:"domain"`
	Epoch                       int64    `json:"epoch"`
	IssuedAtUnix                int64    `json:"issued_at_unix"`
	RevokedKeyIDs               []string `json:"revoked_key_ids"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

func normalizeRevokedKeyIDs(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return []string{}, nil
	}
	copied := make([]string, 0, len(ids))
	for _, id := range ids {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			return nil, errors.New("revoked key ID must not be empty")
		}
		copied = append(copied, trimmed)
	}
	sort.Strings(copied)
	dedup := make([]string, 0, len(copied))
	for _, id := range copied {
		if len(dedup) == 0 || dedup[len(dedup)-1] != id {
			dedup = append(dedup, id)
		}
	}
	return dedup, nil
}

func canonicalCRLDigest(crl SignedCRLDocument) ([32]byte, []string, error) {
	var zero [32]byte
	if crl.PhysicalExecutionAuthorized {
		return zero, nil, errors.New("unauthorized physical execution: physical_execution_authorized must be false")
	}
	if crl.Epoch < 0 {
		return zero, nil, fmt.Errorf("invalid negative CRL epoch: %d", crl.Epoch)
	}
	sortedIDs, err := normalizeRevokedKeyIDs(crl.RevokedKeyIDs)
	if err != nil {
		return zero, nil, err
	}
	body := canonicalCRLBody{
		Domain:                      crlCanonicalDomain,
		Epoch:                       crl.Epoch,
		IssuedAtUnix:                crl.IssuedAtUnix,
		RevokedKeyIDs:               sortedIDs,
		PhysicalExecutionAuthorized: false,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return zero, nil, fmt.Errorf("failed to marshal canonical CRL body: %w", err)
	}
	return sha256.Sum256(raw), sortedIDs, nil
}

// SignCRLDocument canonicalizes epoch, issued_at_unix, sorted revoked_key_ids, and
// physical_execution_authorized: false, then signs the canonical digest with Ed25519.
func SignCRLDocument(rootPriv ed25519.PrivateKey, crl SignedCRLDocument) (SignedCRLDocument, error) {
	if len(rootPriv) != ed25519.PrivateKeySize {
		return SignedCRLDocument{
			PhysicalExecutionAuthorized: false,
		}, fmt.Errorf("invalid Ed25519 private key length: got %d, want %d", len(rootPriv), ed25519.PrivateKeySize)
	}
	if crl.PhysicalExecutionAuthorized {
		return SignedCRLDocument{
			PhysicalExecutionAuthorized: false,
		}, errors.New("unauthorized physical execution: physical_execution_authorized must be false")
	}

	digest, sortedIDs, err := canonicalCRLDigest(crl)
	if err != nil {
		return SignedCRLDocument{
			PhysicalExecutionAuthorized: false,
		}, err
	}

	sig := ed25519.Sign(rootPriv, digest[:])
	return SignedCRLDocument{
		Epoch:                       crl.Epoch,
		IssuedAtUnix:                crl.IssuedAtUnix,
		RevokedKeyIDs:               sortedIDs,
		PhysicalExecutionAuthorized: false,
		RootSignatureHex:            hex.EncodeToString(sig),
	}, nil
}

// VerifySignedCRL fails closed on invalid root public key, PhysicalExecutionAuthorized == true,
// CRL epoch rollback (crl.Epoch < minEpoch), malformed signature hex, or invalid Ed25519 signature.
func VerifySignedCRL(rootPub ed25519.PublicKey, crl SignedCRLDocument, minEpoch int64) error {
	if crl.PhysicalExecutionAuthorized {
		return errors.New("unauthorized physical execution: physical_execution_authorized must be false")
	}
	if len(rootPub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key length: got %d, want %d", len(rootPub), ed25519.PublicKeySize)
	}
	if crl.Epoch < 0 {
		return fmt.Errorf("invalid negative CRL epoch: %d", crl.Epoch)
	}
	if crl.Epoch < minEpoch {
		return fmt.Errorf("crl epoch rollback detected: epoch %d < min_epoch %d", crl.Epoch, minEpoch)
	}

	sig, err := decodeEd25519Hex(crl.RootSignatureHex, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("invalid root_signature_hex: %w", err)
	}

	digest, _, err := canonicalCRLDigest(crl)
	if err != nil {
		return err
	}

	if !ed25519.Verify(rootPub, digest[:], sig) {
		return errors.New("invalid CRL Ed25519 root signature")
	}
	return nil
}

// VerifyRotatedKeyPayload verifies the signed CRL (including rollback and physical execution bounds),
// checks that keyRec.KeyID is not revoked, validates the key's [NotBeforeUnix, NotAfterUnix] window,
// and verifies the Ed25519 signature over payload. Always returns PhysicalExecutionAuthorized: false.
func VerifyRotatedKeyPayload(
	rootPub ed25519.PublicKey,
	keyRec FleetKeyRecord,
	crl SignedCRLDocument,
	minEpoch int64,
	nowUnix int64,
	payload []byte,
	sigHex string,
) KeyRotationVerdict {
	fail := func(reason string) KeyRotationVerdict {
		return KeyRotationVerdict{
			KeyID:                       keyRec.KeyID,
			Valid:                       false,
			Reason:                      reason,
			CRLEpoch:                    crl.Epoch,
			PhysicalExecutionAuthorized: false,
		}
	}

	if err := VerifySignedCRL(rootPub, crl, minEpoch); err != nil {
		return fail(fmt.Sprintf("crl_verification_failed: %v", err))
	}

	keyID := strings.TrimSpace(keyRec.KeyID)
	if keyID == "" {
		return fail("empty_key_id")
	}

	for _, revoked := range crl.RevokedKeyIDs {
		if strings.TrimSpace(revoked) == keyID {
			return fail("key_revoked_in_crl")
		}
	}

	if keyRec.NotBeforeUnix > keyRec.NotAfterUnix {
		return fail("invalid_key_validity_window")
	}
	if nowUnix < keyRec.NotBeforeUnix {
		return fail("key_not_yet_valid")
	}
	if nowUnix > keyRec.NotAfterUnix {
		return fail("key_expired")
	}

	fleetPub, err := decodeEd25519Hex(keyRec.PublicKeyHex, ed25519.PublicKeySize)
	if err != nil {
		return fail(fmt.Sprintf("invalid_fleet_public_key: %v", err))
	}

	sig, err := decodeEd25519Hex(sigHex, ed25519.SignatureSize)
	if err != nil {
		return fail(fmt.Sprintf("invalid_payload_signature: %v", err))
	}

	if !ed25519.Verify(ed25519.PublicKey(fleetPub), payload, sig) {
		return fail("payload_signature_invalid")
	}

	return KeyRotationVerdict{
		KeyID:                       keyID,
		Valid:                       true,
		Reason:                      "verified",
		CRLEpoch:                    crl.Epoch,
		PhysicalExecutionAuthorized: false,
	}
}

func decodeEd25519Hex(raw string, expectedBytes int) ([]byte, error) {
	if len(raw) != expectedBytes*2 {
		return nil, fmt.Errorf("expected %d hex chars, got %d", expectedBytes*2, len(raw))
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	if len(decoded) != expectedBytes {
		return nil, fmt.Errorf("expected %d bytes, got %d", expectedBytes, len(decoded))
	}
	return decoded, nil
}
