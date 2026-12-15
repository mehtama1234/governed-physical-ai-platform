// Native Go Zero-Dep M-of-N Ed25519 Quorum Receipt & Multi-Signature Verifier (GPAI v130.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every signing and verification path.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

const quorumReceiptCanonicalDomain = "gpai.v130.quorum_receipt.v1"

// QuorumSignatureEntry binds a signer identifier to its hex-encoded Ed25519 signature.
type QuorumSignatureEntry struct {
	SignerID     string `json:"signer_id"`
	SignatureHex string `json:"signature_hex"`
}

// QuorumReceipt represents an M-of-N Ed25519 multi-signature receipt over a payload digest.
// PhysicalExecutionAuthorized is unconditionally false.
type QuorumReceipt struct {
	ReceiptID                   string                 `json:"receipt_id"`
	PayloadSHA256               string                 `json:"payload_sha256"`
	Threshold                   int                    `json:"threshold"`
	Signatures                  []QuorumSignatureEntry `json:"signatures"`
	PhysicalExecutionAuthorized bool                   `json:"physical_execution_authorized"`
}

// QuorumVerifyResult reports the deterministic fail-closed outcome of verifying a QuorumReceipt.
// PhysicalExecutionAuthorized is unconditionally false.
type QuorumVerifyResult struct {
	Valid                       bool     `json:"valid"`
	ValidSigners                []string `json:"valid_signers"`
	RejectedSigners             []string `json:"rejected_signers"`
	FailureReasons              []string `json:"failure_reasons"`
	PhysicalExecutionAuthorized bool     `json:"physical_execution_authorized"`
}

func isValidQuorumSHA256Hex(raw string) bool {
	if len(raw) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(raw)
	return err == nil && len(decoded) == sha256.Size
}

func canonicalQuorumReceiptDigest(receiptID, payloadSHA256, signerID string) [sha256.Size]byte {
	canonical := fmt.Sprintf(
		"%s|%s|%s|%s|physical_execution_authorized=false",
		quorumReceiptCanonicalDomain,
		receiptID,
		payloadSHA256,
		signerID,
	)
	return sha256.Sum256([]byte(canonical))
}

// SignQuorumReceiptEntry signs the canonical domain-separated SHA-256 digest binding
// gpai.v130.quorum_receipt.v1|receiptID|payloadSHA256|signerID|physical_execution_authorized=false
// with an Ed25519 private key.
func SignQuorumReceiptEntry(
	priv ed25519.PrivateKey,
	receiptID, payloadSHA256, signerID string,
) (QuorumSignatureEntry, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return QuorumSignatureEntry{}, fmt.Errorf(
			"invalid Ed25519 private key length: got %d, want %d",
			len(priv),
			ed25519.PrivateKeySize,
		)
	}
	trimmedReceiptID := strings.TrimSpace(receiptID)
	if trimmedReceiptID == "" || trimmedReceiptID != receiptID {
		return QuorumSignatureEntry{}, fmt.Errorf("invalid receipt_id: must be non-empty without surrounding whitespace")
	}
	if strings.Contains(receiptID, "|") {
		return QuorumSignatureEntry{}, fmt.Errorf("invalid receipt_id: must not contain '|'")
	}
	trimmedSignerID := strings.TrimSpace(signerID)
	if trimmedSignerID == "" || trimmedSignerID != signerID {
		return QuorumSignatureEntry{}, fmt.Errorf("invalid signer_id: must be non-empty without surrounding whitespace")
	}
	if strings.Contains(signerID, "|") {
		return QuorumSignatureEntry{}, fmt.Errorf("invalid signer_id: must not contain '|'")
	}
	if !isValidQuorumSHA256Hex(payloadSHA256) {
		return QuorumSignatureEntry{}, fmt.Errorf("invalid payload_sha256: expected 64 hex characters")
	}

	digest := canonicalQuorumReceiptDigest(receiptID, payloadSHA256, signerID)
	sig := ed25519.Sign(priv, digest[:])
	return QuorumSignatureEntry{
		SignerID:     signerID,
		SignatureHex: hex.EncodeToString(sig),
	}, nil
}

// VerifyQuorumReceipt verifies an M-of-N Ed25519 QuorumReceipt against trustedSigners.
// It fails closed on unauthorized physical execution, Threshold <= 0, invalid 64-hex
// PayloadSHA256, unknown signer, duplicate SignerID (anti-Sybil), or invalid Ed25519
// signature. It is read-only over its inputs and safe for concurrent invocation.
// Always returns PhysicalExecutionAuthorized: false.
func VerifyQuorumReceipt(
	trustedSigners map[string]ed25519.PublicKey,
	receipt QuorumReceipt,
) QuorumVerifyResult {
	validSigners := make([]string, 0, len(receipt.Signatures))
	rejectedSigners := make([]string, 0)
	failureReasons := make([]string, 0)

	if receipt.PhysicalExecutionAuthorized {
		failureReasons = append(
			failureReasons,
			"unauthorized_physical_execution: physical_execution_authorized must be false",
		)
	}
	trimmedReceiptID := strings.TrimSpace(receipt.ReceiptID)
	if trimmedReceiptID == "" || trimmedReceiptID != receipt.ReceiptID || strings.Contains(receipt.ReceiptID, "|") {
		failureReasons = append(failureReasons, "invalid_receipt_id")
	}
	if receipt.Threshold <= 0 {
		failureReasons = append(failureReasons, fmt.Sprintf("invalid_threshold:%d", receipt.Threshold))
	}
	payloadDigestValid := isValidQuorumSHA256Hex(receipt.PayloadSHA256)
	if !payloadDigestValid {
		failureReasons = append(failureReasons, "invalid_payload_sha256: expected 64 hex characters")
	}
	if len(trustedSigners) == 0 {
		failureReasons = append(failureReasons, "empty_trusted_signers")
	}
	if len(receipt.Signatures) == 0 {
		failureReasons = append(failureReasons, "no_signatures_provided")
	}

	seenSigners := make(map[string]struct{}, len(receipt.Signatures))
	for _, entry := range receipt.Signatures {
		signerID := strings.TrimSpace(entry.SignerID)
		if signerID == "" || signerID != entry.SignerID || strings.Contains(signerID, "|") {
			rejectedSigners = append(rejectedSigners, entry.SignerID)
			failureReasons = append(failureReasons, "invalid_signer_id")
			continue
		}

		if _, duplicate := seenSigners[signerID]; duplicate {
			rejectedSigners = append(rejectedSigners, signerID)
			failureReasons = append(failureReasons, fmt.Sprintf("duplicate_signer_sybil:%s", signerID))
			continue
		}
		seenSigners[signerID] = struct{}{}

		pub, trusted := trustedSigners[signerID]
		if !trusted {
			rejectedSigners = append(rejectedSigners, signerID)
			failureReasons = append(failureReasons, fmt.Sprintf("unknown_signer:%s", signerID))
			continue
		}
		if len(pub) != ed25519.PublicKeySize {
			rejectedSigners = append(rejectedSigners, signerID)
			failureReasons = append(failureReasons, fmt.Sprintf("invalid_public_key:%s", signerID))
			continue
		}

		if len(entry.SignatureHex) != ed25519.SignatureSize*2 {
			rejectedSigners = append(rejectedSigners, signerID)
			failureReasons = append(failureReasons, fmt.Sprintf("invalid_signature_hex:%s", signerID))
			continue
		}
		sigBytes, err := hex.DecodeString(entry.SignatureHex)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			rejectedSigners = append(rejectedSigners, signerID)
			failureReasons = append(failureReasons, fmt.Sprintf("invalid_signature_hex:%s", signerID))
			continue
		}

		if !payloadDigestValid {
			rejectedSigners = append(rejectedSigners, signerID)
			continue
		}

		digest := canonicalQuorumReceiptDigest(receipt.ReceiptID, receipt.PayloadSHA256, signerID)
		if !ed25519.Verify(pub, digest[:], sigBytes) {
			rejectedSigners = append(rejectedSigners, signerID)
			failureReasons = append(failureReasons, fmt.Sprintf("invalid_ed25519_signature:%s", signerID))
			continue
		}

		validSigners = append(validSigners, signerID)
	}

	sort.Strings(validSigners)
	sort.Strings(rejectedSigners)

	if receipt.Threshold > 0 && len(validSigners) < receipt.Threshold {
		failureReasons = append(
			failureReasons,
			fmt.Sprintf("insufficient_quorum: got %d valid signers, threshold %d", len(validSigners), receipt.Threshold),
		)
	}

	valid := receipt.Threshold > 0 &&
		len(validSigners) >= receipt.Threshold &&
		len(failureReasons) == 0 &&
		!receipt.PhysicalExecutionAuthorized

	return QuorumVerifyResult{
		Valid:                       valid,
		ValidSigners:                validSigners,
		RejectedSigners:             rejectedSigners,
		FailureReasons:              failureReasons,
		PhysicalExecutionAuthorized: false,
	}
}
