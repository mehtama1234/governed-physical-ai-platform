package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func deterministicQuorumKeypair(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("gpai.v130.test.quorum.seed|" + label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

func makeQuorumTestFixture(t *testing.T) (
	map[string]ed25519.PublicKey,
	map[string]ed25519.PrivateKey,
	string,
	string,
) {
	t.Helper()
	trusted := make(map[string]ed25519.PublicKey, 5)
	privs := make(map[string]ed25519.PrivateKey, 5)
	for i := 1; i <= 5; i++ {
		signerID := fmt.Sprintf("auditor-%d", i)
		pub, priv := deterministicQuorumKeypair(signerID)
		trusted[signerID] = pub
		privs[signerID] = priv
	}
	payloadSum := sha256.Sum256([]byte("gpai.v130.oif_release_bundle.payload.v1"))
	payloadHex := hex.EncodeToString(payloadSum[:])
	return trusted, privs, "rcpt-v130-0001", payloadHex
}

func containsReasonPrefix(reasons []string, prefix string) bool {
	for _, r := range reasons {
		if strings.HasPrefix(r, prefix) || strings.Contains(r, prefix) {
			return true
		}
	}
	return false
}

func TestQuorumReceipt3Of5ValidAndConcurrent(t *testing.T) {
	trusted, privs, receiptID, payloadHex := makeQuorumTestFixture(t)

	selectedSigners := []string{"auditor-5", "auditor-1", "auditor-3"}
	entries := make([]QuorumSignatureEntry, 0, len(selectedSigners))
	for _, signerID := range selectedSigners {
		entry, err := SignQuorumReceiptEntry(privs[signerID], receiptID, payloadHex, signerID)
		if err != nil {
			t.Fatalf("SignQuorumReceiptEntry(%s) unexpected error: %v", signerID, err)
		}
		entries = append(entries, entry)
	}

	receipt := QuorumReceipt{
		ReceiptID:                   receiptID,
		PayloadSHA256:               payloadHex,
		Threshold:                   3,
		Signatures:                  entries,
		PhysicalExecutionAuthorized: false,
	}

	res := VerifyQuorumReceipt(trusted, receipt)
	if !res.Valid {
		t.Fatalf("expected valid 3-of-5 quorum receipt, got failure reasons: %v", res.FailureReasons)
	}
	if res.PhysicalExecutionAuthorized {
		t.Fatalf("PhysicalExecutionAuthorized must always be false")
	}
	if len(res.ValidSigners) != 3 {
		t.Fatalf("expected 3 valid signers, got %d (%v)", len(res.ValidSigners), res.ValidSigners)
	}
	if res.ValidSigners[0] != "auditor-1" || res.ValidSigners[1] != "auditor-3" || res.ValidSigners[2] != "auditor-5" {
		t.Fatalf("expected sorted valid signers [auditor-1 auditor-3 auditor-5], got %v", res.ValidSigners)
	}
	if len(res.RejectedSigners) != 0 || len(res.FailureReasons) != 0 {
		t.Fatalf("expected no rejections or failures, got rejected=%v reasons=%v", res.RejectedSigners, res.FailureReasons)
	}

	const goroutines = 32
	const iterations = 10
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*iterations)

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				out := VerifyQuorumReceipt(trusted, receipt)
				if !out.Valid {
					errCh <- fmt.Errorf("worker %d iter %d: expected valid, got %v", worker, i, out.FailureReasons)
					return
				}
				if out.PhysicalExecutionAuthorized {
					errCh <- fmt.Errorf("worker %d iter %d: PhysicalExecutionAuthorized must be false", worker, i)
					return
				}
				if len(out.ValidSigners) != 3 {
					errCh <- fmt.Errorf("worker %d iter %d: expected 3 valid signers, got %d", worker, i, len(out.ValidSigners))
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent verification failure: %v", err)
	}
}

func TestQuorumReceiptSybilInsufficientTamperAndAuthFailClosed(t *testing.T) {
	trusted, privs, receiptID, payloadHex := makeQuorumTestFixture(t)

	sig1, err := SignQuorumReceiptEntry(privs["auditor-1"], receiptID, payloadHex, "auditor-1")
	if err != nil {
		t.Fatalf("SignQuorumReceiptEntry(auditor-1) failed: %v", err)
	}
	sig2, err := SignQuorumReceiptEntry(privs["auditor-2"], receiptID, payloadHex, "auditor-2")
	if err != nil {
		t.Fatalf("SignQuorumReceiptEntry(auditor-2) failed: %v", err)
	}
	sig3, err := SignQuorumReceiptEntry(privs["auditor-3"], receiptID, payloadHex, "auditor-3")
	if err != nil {
		t.Fatalf("SignQuorumReceiptEntry(auditor-3) failed: %v", err)
	}

	t.Run("duplicate_signer_sybil_attack_rejected", func(t *testing.T) {
		receipt := QuorumReceipt{
			ReceiptID:                   receiptID,
			PayloadSHA256:               payloadHex,
			Threshold:                   3,
			Signatures:                  []QuorumSignatureEntry{sig1, sig1, sig1},
			PhysicalExecutionAuthorized: false,
		}
		res := VerifyQuorumReceipt(trusted, receipt)
		if res.Valid {
			t.Fatalf("expected Sybil duplicate-signer receipt to be rejected")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always be false")
		}
		if len(res.ValidSigners) != 1 {
			t.Fatalf("expected only 1 unique valid signer, got %d (%v)", len(res.ValidSigners), res.ValidSigners)
		}
		if !containsReasonPrefix(res.FailureReasons, "duplicate_signer_sybil:auditor-1") {
			t.Fatalf("expected duplicate_signer_sybil reason, got %v", res.FailureReasons)
		}
		if !containsReasonPrefix(res.FailureReasons, "insufficient_quorum") {
			t.Fatalf("expected insufficient_quorum reason, got %v", res.FailureReasons)
		}
	})

	t.Run("insufficient_2_of_3_threshold_rejected", func(t *testing.T) {
		receipt := QuorumReceipt{
			ReceiptID:                   receiptID,
			PayloadSHA256:               payloadHex,
			Threshold:                   3,
			Signatures:                  []QuorumSignatureEntry{sig1, sig2},
			PhysicalExecutionAuthorized: false,
		}
		res := VerifyQuorumReceipt(trusted, receipt)
		if res.Valid {
			t.Fatalf("expected 2-of-3 insufficient receipt to be rejected")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always be false")
		}
		if len(res.ValidSigners) != 2 {
			t.Fatalf("expected 2 valid signers, got %d", len(res.ValidSigners))
		}
		if !containsReasonPrefix(res.FailureReasons, "insufficient_quorum") {
			t.Fatalf("expected insufficient_quorum reason, got %v", res.FailureReasons)
		}
	})

	t.Run("mutated_payload_digest_rejected", func(t *testing.T) {
		tamperedSum := sha256.Sum256([]byte("gpai.v130.oif_release_bundle.tampered.v1"))
		tamperedHex := hex.EncodeToString(tamperedSum[:])
		receipt := QuorumReceipt{
			ReceiptID:                   receiptID,
			PayloadSHA256:               tamperedHex,
			Threshold:                   3,
			Signatures:                  []QuorumSignatureEntry{sig1, sig2, sig3},
			PhysicalExecutionAuthorized: false,
		}
		res := VerifyQuorumReceipt(trusted, receipt)
		if res.Valid {
			t.Fatalf("expected mutated payload digest receipt to be rejected")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always be false")
		}
		if len(res.ValidSigners) != 0 {
			t.Fatalf("expected 0 valid signers for mutated payload, got %v", res.ValidSigners)
		}
		if len(res.RejectedSigners) != 3 {
			t.Fatalf("expected 3 rejected signers, got %v", res.RejectedSigners)
		}
		if !containsReasonPrefix(res.FailureReasons, "invalid_ed25519_signature") {
			t.Fatalf("expected invalid_ed25519_signature reason, got %v", res.FailureReasons)
		}
	})

	t.Run("unknown_signer_rejected", func(t *testing.T) {
		_, roguePriv := deterministicQuorumKeypair("rogue-auditor")
		rogueSig, err := SignQuorumReceiptEntry(roguePriv, receiptID, payloadHex, "rogue-auditor")
		if err != nil {
			t.Fatalf("SignQuorumReceiptEntry(rogue-auditor) failed: %v", err)
		}
		receipt := QuorumReceipt{
			ReceiptID:                   receiptID,
			PayloadSHA256:               payloadHex,
			Threshold:                   3,
			Signatures:                  []QuorumSignatureEntry{sig1, sig2, rogueSig},
			PhysicalExecutionAuthorized: false,
		}
		res := VerifyQuorumReceipt(trusted, receipt)
		if res.Valid {
			t.Fatalf("expected receipt with unknown signer to be rejected")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("PhysicalExecutionAuthorized must always be false")
		}
		if !containsReasonPrefix(res.FailureReasons, "unknown_signer:rogue-auditor") {
			t.Fatalf("expected unknown_signer:rogue-auditor reason, got %v", res.FailureReasons)
		}
	})

	t.Run("physical_execution_authorized_true_rejected", func(t *testing.T) {
		receipt := QuorumReceipt{
			ReceiptID:                   receiptID,
			PayloadSHA256:               payloadHex,
			Threshold:                   3,
			Signatures:                  []QuorumSignatureEntry{sig1, sig2, sig3},
			PhysicalExecutionAuthorized: true,
		}
		res := VerifyQuorumReceipt(trusted, receipt)
		if res.Valid {
			t.Fatalf("expected receipt with PhysicalExecutionAuthorized=true to fail closed")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("result PhysicalExecutionAuthorized must always be false")
		}
		if !containsReasonPrefix(res.FailureReasons, "unauthorized_physical_execution") {
			t.Fatalf("expected unauthorized_physical_execution reason, got %v", res.FailureReasons)
		}
	})

	t.Run("invalid_threshold_and_malformed_digest_rejected", func(t *testing.T) {
		receipt := QuorumReceipt{
			ReceiptID:                   receiptID,
			PayloadSHA256:               "not-a-valid-sha256",
			Threshold:                   0,
			Signatures:                  []QuorumSignatureEntry{sig1},
			PhysicalExecutionAuthorized: false,
		}
		res := VerifyQuorumReceipt(trusted, receipt)
		if res.Valid {
			t.Fatalf("expected receipt with threshold=0 and malformed digest to fail closed")
		}
		if res.PhysicalExecutionAuthorized {
			t.Fatalf("result PhysicalExecutionAuthorized must always be false")
		}
		if !containsReasonPrefix(res.FailureReasons, "invalid_threshold:0") {
			t.Fatalf("expected invalid_threshold:0 reason, got %v", res.FailureReasons)
		}
		if !containsReasonPrefix(res.FailureReasons, "invalid_payload_sha256") {
			t.Fatalf("expected invalid_payload_sha256 reason, got %v", res.FailureReasons)
		}
	})
}
