package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
)

func deterministicEd25519Key(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("gpai-v110-crl-test-seed:" + label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

func TestCRLRotationGraceWindowAndRevocation(t *testing.T) {
	rootPub, rootPriv := deterministicEd25519Key("trust-root")
	pubA, privA := deterministicEd25519Key("fleet-key-a")
	pubB, privB := deterministicEd25519Key("fleet-key-b")

	keyA := FleetKeyRecord{
		KeyID:         "fleet-key-A",
		PublicKeyHex:  hex.EncodeToString(pubA),
		NotBeforeUnix: 1_700_000_000,
		NotAfterUnix:  1_700_010_000,
		Role:          "telemetry-signer",
	}
	keyB := FleetKeyRecord{
		KeyID:         "fleet-key-B",
		PublicKeyHex:  hex.EncodeToString(pubB),
		NotBeforeUnix: 1_700_004_000,
		NotAfterUnix:  1_700_020_000,
		Role:          "telemetry-signer",
	}

	payloadA := []byte(`{"seq":1,"key":"A","physical_execution_authorized":false}`)
	sigA := hex.EncodeToString(ed25519.Sign(privA, payloadA))

	payloadB := []byte(`{"seq":2,"key":"B","physical_execution_authorized":false}`)
	sigB := hex.EncodeToString(ed25519.Sign(privB, payloadB))

	// Epoch 1: Grace window where both key A and rotated key B are active and unrevoked.
	crlEpoch1, err := SignCRLDocument(rootPriv, SignedCRLDocument{
		Epoch:                       1,
		IssuedAtUnix:                1_700_005_000,
		RevokedKeyIDs:               []string{},
		PhysicalExecutionAuthorized: false,
	})
	if err != nil {
		t.Fatalf("SignCRLDocument(epoch=1) unexpected error: %v", err)
	}
	if crlEpoch1.PhysicalExecutionAuthorized {
		t.Fatalf("crlEpoch1.PhysicalExecutionAuthorized must be false")
	}

	graceNow := int64(1_700_006_000)
	verdictA1 := VerifyRotatedKeyPayload(rootPub, keyA, crlEpoch1, 1, graceNow, payloadA, sigA)
	if !verdictA1.Valid || verdictA1.CRLEpoch != 1 || verdictA1.PhysicalExecutionAuthorized {
		t.Fatalf("expected key A valid in grace window, got %+v", verdictA1)
	}

	verdictB1 := VerifyRotatedKeyPayload(rootPub, keyB, crlEpoch1, 1, graceNow, payloadB, sigB)
	if !verdictB1.Valid || verdictB1.CRLEpoch != 1 || verdictB1.PhysicalExecutionAuthorized {
		t.Fatalf("expected key B valid in grace window, got %+v", verdictB1)
	}

	// Epoch 2: Revoke key A (include unsorted/duplicate entries to test canonicalization).
	crlEpoch2, err := SignCRLDocument(rootPriv, SignedCRLDocument{
		Epoch:                       2,
		IssuedAtUnix:                1_700_007_000,
		RevokedKeyIDs:               []string{"fleet-key-Z", "fleet-key-A", "fleet-key-A"},
		PhysicalExecutionAuthorized: false,
	})
	if err != nil {
		t.Fatalf("SignCRLDocument(epoch=2) unexpected error: %v", err)
	}
	if len(crlEpoch2.RevokedKeyIDs) != 2 || crlEpoch2.RevokedKeyIDs[0] != "fleet-key-A" || crlEpoch2.RevokedKeyIDs[1] != "fleet-key-Z" {
		t.Fatalf("expected sorted deduplicated revoked IDs, got %v", crlEpoch2.RevokedKeyIDs)
	}

	postRevokeNow := int64(1_700_007_500)
	verdictA2 := VerifyRotatedKeyPayload(rootPub, keyA, crlEpoch2, 2, postRevokeNow, payloadA, sigA)
	if verdictA2.Valid {
		t.Fatalf("expected revoked key A to be rejected in epoch 2, got %+v", verdictA2)
	}
	if verdictA2.Reason != "key_revoked_in_crl" {
		t.Fatalf("expected reason key_revoked_in_crl, got %q", verdictA2.Reason)
	}
	if verdictA2.PhysicalExecutionAuthorized {
		t.Fatalf("verdictA2.PhysicalExecutionAuthorized must be false")
	}

	verdictB2 := VerifyRotatedKeyPayload(rootPub, keyB, crlEpoch2, 2, postRevokeNow, payloadB, sigB)
	if !verdictB2.Valid || verdictB2.CRLEpoch != 2 || verdictB2.PhysicalExecutionAuthorized {
		t.Fatalf("expected key B valid in epoch 2, got %+v", verdictB2)
	}

	// Concurrent verification check for go test -race safety.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			vA := VerifyRotatedKeyPayload(rootPub, keyA, crlEpoch2, 2, postRevokeNow, payloadA, sigA)
			vB := VerifyRotatedKeyPayload(rootPub, keyB, crlEpoch2, 2, postRevokeNow, payloadB, sigB)
			if vA.Valid || !vB.Valid || vA.PhysicalExecutionAuthorized || vB.PhysicalExecutionAuthorized {
				t.Errorf("concurrent verification mismatch: vA=%+v vB=%+v", vA, vB)
			}
		}()
	}
	wg.Wait()
}

func TestCRLRollbackAndExpiredKeyFailClosed(t *testing.T) {
	rootPub, rootPriv := deterministicEd25519Key("trust-root-failclosed")
	otherRootPub, _ := deterministicEd25519Key("other-root")
	pubA, privA := deterministicEd25519Key("fleet-key-exp")

	keyA := FleetKeyRecord{
		KeyID:         "fleet-key-exp",
		PublicKeyHex:  hex.EncodeToString(pubA),
		NotBeforeUnix: 1_700_000_000,
		NotAfterUnix:  1_700_005_000,
		Role:          "telemetry-signer",
	}
	payload := []byte(`{"seq":99,"physical_execution_authorized":false}`)
	sigHex := hex.EncodeToString(ed25519.Sign(privA, payload))

	crlEpoch2, err := SignCRLDocument(rootPriv, SignedCRLDocument{
		Epoch:                       2,
		IssuedAtUnix:                1_700_001_000,
		RevokedKeyIDs:               []string{},
		PhysicalExecutionAuthorized: false,
	})
	if err != nil {
		t.Fatalf("SignCRLDocument unexpected error: %v", err)
	}

	// 1. CRL epoch rollback rejected (minEpoch=3 > crl.Epoch=2).
	if err := VerifySignedCRL(rootPub, crlEpoch2, 3); err == nil {
		t.Fatalf("expected VerifySignedCRL to reject rollback epoch 2 < minEpoch 3")
	}
	rollbackVerdict := VerifyRotatedKeyPayload(rootPub, keyA, crlEpoch2, 3, 1_700_002_000, payload, sigHex)
	if rollbackVerdict.Valid || !strings.Contains(rollbackVerdict.Reason, "rollback") || rollbackVerdict.PhysicalExecutionAuthorized {
		t.Fatalf("expected rollback rejection, got %+v", rollbackVerdict)
	}

	// 2. Expired key rejected (nowUnix > NotAfterUnix) and not-yet-valid key rejected.
	expiredVerdict := VerifyRotatedKeyPayload(rootPub, keyA, crlEpoch2, 2, 1_700_005_001, payload, sigHex)
	if expiredVerdict.Valid || expiredVerdict.Reason != "key_expired" || expiredVerdict.PhysicalExecutionAuthorized {
		t.Fatalf("expected key_expired rejection, got %+v", expiredVerdict)
	}
	earlyVerdict := VerifyRotatedKeyPayload(rootPub, keyA, crlEpoch2, 2, 1_699_999_999, payload, sigHex)
	if earlyVerdict.Valid || earlyVerdict.Reason != "key_not_yet_valid" || earlyVerdict.PhysicalExecutionAuthorized {
		t.Fatalf("expected key_not_yet_valid rejection, got %+v", earlyVerdict)
	}

	// 3. Forged CRL signature rejected (flipped byte, wrong root key, tampered revoked list).
	forgedSigCRL := crlEpoch2
	sigBytes, _ := hex.DecodeString(crlEpoch2.RootSignatureHex)
	sigBytes[0] ^= 0xff
	forgedSigCRL.RootSignatureHex = hex.EncodeToString(sigBytes)
	if err := VerifySignedCRL(rootPub, forgedSigCRL, 2); err == nil {
		t.Fatalf("expected VerifySignedCRL to reject forged CRL signature")
	}
	forgedVerdict := VerifyRotatedKeyPayload(rootPub, keyA, forgedSigCRL, 2, 1_700_002_000, payload, sigHex)
	if forgedVerdict.Valid || forgedVerdict.PhysicalExecutionAuthorized {
		t.Fatalf("expected forged CRL verdict invalid, got %+v", forgedVerdict)
	}

	if err := VerifySignedCRL(otherRootPub, crlEpoch2, 2); err == nil {
		t.Fatalf("expected VerifySignedCRL to reject CRL signed by different root")
	}

	tamperedRevokedCRL := crlEpoch2
	tamperedRevokedCRL.RevokedKeyIDs = []string{"injected-key"}
	if err := VerifySignedCRL(rootPub, tamperedRevokedCRL, 2); err == nil {
		t.Fatalf("expected VerifySignedCRL to reject tampered RevokedKeyIDs")
	}

	// 4. PhysicalExecutionAuthorized: true rejected across SignCRLDocument, VerifySignedCRL, and VerifyRotatedKeyPayload.
	if _, err := SignCRLDocument(rootPriv, SignedCRLDocument{
		Epoch:                       3,
		IssuedAtUnix:                1_700_002_000,
		RevokedKeyIDs:               []string{},
		PhysicalExecutionAuthorized: true,
	}); err == nil {
		t.Fatalf("expected SignCRLDocument to reject PhysicalExecutionAuthorized=true")
	}

	authTrueCRL := crlEpoch2
	authTrueCRL.PhysicalExecutionAuthorized = true
	if err := VerifySignedCRL(rootPub, authTrueCRL, 2); err == nil {
		t.Fatalf("expected VerifySignedCRL to reject PhysicalExecutionAuthorized=true")
	}
	authVerdict := VerifyRotatedKeyPayload(rootPub, keyA, authTrueCRL, 2, 1_700_002_000, payload, sigHex)
	if authVerdict.Valid || authVerdict.PhysicalExecutionAuthorized {
		t.Fatalf("expected PhysicalExecutionAuthorized=true CRL rejected, got %+v", authVerdict)
	}

	// 5. Tampered payload signature rejected.
	tamperedPayload := []byte(`{"seq":100,"physical_execution_authorized":false}`)
	badPayloadVerdict := VerifyRotatedKeyPayload(rootPub, keyA, crlEpoch2, 2, 1_700_002_000, tamperedPayload, sigHex)
	if badPayloadVerdict.Valid || badPayloadVerdict.Reason != "payload_signature_invalid" || badPayloadVerdict.PhysicalExecutionAuthorized {
		t.Fatalf("expected payload_signature_invalid, got %+v", badPayloadVerdict)
	}
}
