package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type oifV2ExpectedMatrix struct {
	Schema string `json:"schema"`
	Cases  []struct {
		Bundle           string  `json:"bundle"`
		CheckSig         bool    `json:"check_sig"`
		ExpectedVerified bool    `json:"expected_verified"`
		ExpectedRule     *string `json:"expected_rule"`
	} `json:"cases"`
}

func containsReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}

func TestOIFv2ConformanceCorpusMatrix(t *testing.T) {
	corpusDir := filepath.Join("..", "..", "corpus", "oif_v2_conformance")
	matrixPath := filepath.Join(corpusDir, "expected_verdicts.json")
	raw, err := os.ReadFile(matrixPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", matrixPath, err)
	}
	var matrix oifV2ExpectedMatrix
	if err := json.Unmarshal(raw, &matrix); err != nil {
		t.Fatalf("failed to parse expected_verdicts.json: %v", err)
	}
	if len(matrix.Cases) != 4 {
		t.Fatalf("expected 4 conformance cases, got %d", len(matrix.Cases))
	}

	pubKeyPath := filepath.Join(corpusDir, "trusted_root.pub.pem")
	results := make(map[string]VerifyResult, len(matrix.Cases))
	for _, tc := range matrix.Cases {
		bundlePath := filepath.Join(corpusDir, tc.Bundle)
		pk := ""
		if tc.CheckSig {
			pk = pubKeyPath
		}
		res := verifyOIFv2Bundle(bundlePath, pk)
		results[tc.Bundle] = res

		t.Run(tc.Bundle, func(t *testing.T) {
			if res.Verified != tc.ExpectedVerified {
				t.Fatalf("bundle %s: got verified=%v want %v (reasons=%v)", tc.Bundle, res.Verified, tc.ExpectedVerified, res.Reasons)
			}
			if tc.ExpectedVerified {
				if !res.ManifestValid || !res.FormatValidity || !res.ArchiveIntegrity || !res.TraceChainValid {
					t.Fatalf("bundle %s expected all validity flags true, got %+v", tc.Bundle, res)
				}
				if res.TickCount != 5 {
					t.Fatalf("bundle %s expected tick_count=5, got %d", tc.Bundle, res.TickCount)
				}
				if tc.CheckSig {
					if !res.SignatureCheck || !res.SignatureValid || !res.SignatureValidity || res.SignerTrust != "trusted_root" {
						t.Fatalf("bundle %s expected trusted Ed25519 signature, got %+v", tc.Bundle, res)
					}
				}
			} else {
				if tc.ExpectedRule != nil && !containsReason(res.Reasons, *tc.ExpectedRule) {
					t.Fatalf("bundle %s: expected reason %q in %v", tc.Bundle, *tc.ExpectedRule, res.Reasons)
				}
			}
		})
	}

	if outPath := os.Getenv("GPAI_OIF_V2_VERDICT_OUT"); outPath != "" {
		payload, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatalf("failed to marshal Go OIF-v2 verdicts: %v", err)
		}
		if err := os.WriteFile(outPath, payload, 0o644); err != nil {
			t.Fatalf("failed to write Go OIF-v2 verdicts to %s: %v", outPath, err)
		}
	}
}

func TestOIFv2UnsignedRejectedWhenSigRequiredAndV1Compat(t *testing.T) {
	corpusDir := filepath.Join("..", "..", "corpus", "oif_v2_conformance")
	unsignedBundle := filepath.Join(corpusDir, "01_valid_unsigned_multisensor.tar.gz")
	pubKeyPath := filepath.Join(corpusDir, "trusted_root.pub.pem")

	res := verifyOIFv2Bundle(unsignedBundle, pubKeyPath)
	if res.Verified {
		t.Fatalf("expected unsigned OIF-v2 bundle to fail when pubkey is provided, got %+v", res)
	}
	if !containsReason(res.Reasons, "missing_manifest_signature") {
		t.Fatalf("expected missing_manifest_signature, got %v", res.Reasons)
	}
	if res.SignerTrust != "untrusted_or_invalid" {
		t.Fatalf("expected signer_trust=untrusted_or_invalid, got %q", res.SignerTrust)
	}

	// Backward compatibility with OIF-v1 bundle.
	v1Bundle := filepath.Join("..", "..", "corpus", "oif_v1_conformance", "01_valid_unsigned.tar.gz")
	v1Res := verifyOIFv2Bundle(v1Bundle, "")
	if !v1Res.Verified || !v1Res.ManifestValid || !v1Res.TraceChainValid {
		t.Fatalf("expected backward-compatible OIF-v1 verification to succeed, got %+v", v1Res)
	}
}
