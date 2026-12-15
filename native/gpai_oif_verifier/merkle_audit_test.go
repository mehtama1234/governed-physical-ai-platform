package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

func makeTestLeaves(n int) [][]byte {
	leaves := make([][]byte, n)
	for i := 0; i < n; i++ {
		leaves[i] = []byte(fmt.Sprintf(`{"seq":%d,"embodiment":"quadruped","physical_execution_authorized":false}`, i+1))
	}
	return leaves
}

func TestMerkleTreePowerAndNonPowerOfTwo(t *testing.T) {
	sizes := []int{1, 2, 5, 16, 64}
	for _, n := range sizes {
		t.Run(fmt.Sprintf("leaves_%d", n), func(t *testing.T) {
			leaves := makeTestLeaves(n)
			rootHex, levels, err := BuildMerkleTree(leaves)
			if err != nil {
				t.Fatalf("BuildMerkleTree(%d) unexpected error: %v", n, err)
			}
			if len(rootHex) != 64 {
				t.Fatalf("expected 64-char hex root, got %d", len(rootHex))
			}
			if len(levels) == 0 || len(levels[0]) != n {
				t.Fatalf("expected level 0 to have %d leaves, got %d levels", n, len(levels))
			}
			if len(levels[len(levels)-1]) != 1 {
				t.Fatalf("expected top level to have 1 root node, got %d", len(levels[len(levels)-1]))
			}

			// Verify every leaf index produces a valid O(log N) inclusion proof.
			maxSteps := len(levels) - 1
			for idx := 0; idx < n; idx++ {
				proof, err := GenerateInclusionProof(leaves, idx)
				if err != nil {
					t.Fatalf("GenerateInclusionProof(n=%d, idx=%d) error: %v", n, idx, err)
				}
				if proof.PhysicalExecutionAuthorized {
					t.Fatalf("proof.PhysicalExecutionAuthorized must be false for n=%d idx=%d", n, idx)
				}
				if proof.LeafIndex != idx {
					t.Fatalf("expected LeafIndex=%d, got %d", idx, proof.LeafIndex)
				}
				if proof.RootHex != rootHex {
					t.Fatalf("expected RootHex=%s, got %s", rootHex, proof.RootHex)
				}
				if len(proof.Steps) > maxSteps {
					t.Fatalf("expected at most %d proof steps, got %d", maxSteps, len(proof.Steps))
				}

				ok, err := VerifyInclusionProof(leaves[idx], proof)
				if err != nil {
					t.Fatalf("VerifyInclusionProof(n=%d, idx=%d) unexpected error: %v", n, idx, err)
				}
				if !ok {
					t.Fatalf("VerifyInclusionProof(n=%d, idx=%d) expected true, got false", n, idx)
				}
			}
		})
	}

	// Verify domain separation prevents second-preimage confusion between leaf and internal nodes.
	left := HashMerkleLeaf([]byte("left-leaf"))
	right := HashMerkleLeaf([]byte("right-leaf"))
	internal := HashMerkleNode(left, right)

	concat := append(append([]byte{}, left[:]...), right[:]...)
	leafOfConcat := HashMerkleLeaf(concat)
	if internal == leafOfConcat {
		t.Fatalf("domain separation violated: internal node hash collided with leaf hash of concatenated children")
	}

	rawSum := sha256.Sum256([]byte("left-leaf"))
	if left == rawSum {
		t.Fatalf("domain separation violated: leaf hash matched unprefixed SHA-256")
	}
}

func TestMerkleProofTamperFailClosed(t *testing.T) {
	leaves := makeTestLeaves(5)
	proof, err := GenerateInclusionProof(leaves, 2)
	if err != nil {
		t.Fatalf("GenerateInclusionProof unexpected error: %v", err)
	}

	// Sanity check unmodified proof verifies true.
	ok, err := VerifyInclusionProof(leaves[2], proof)
	if err != nil || !ok {
		t.Fatalf("baseline proof failed: ok=%v err=%v", ok, err)
	}

	// 1. Mutating leaf data must return false.
	tamperedLeaf := append([]byte{}, leaves[2]...)
	tamperedLeaf[0] ^= 0xff
	ok, err = VerifyInclusionProof(tamperedLeaf, proof)
	if err != nil {
		t.Fatalf("unexpected error on tampered leaf data: %v", err)
	}
	if ok {
		t.Fatalf("expected false on tampered leaf data")
	}

	// 2. Mutating sibling hash in proof steps must return false.
	tamperedSibling := proof
	tamperedSibling.Steps = append([]MerkleProofStep(nil), proof.Steps...)
	rawSib, _ := hex.DecodeString(tamperedSibling.Steps[0].SiblingHex)
	rawSib[0] ^= 0x01
	tamperedSibling.Steps[0].SiblingHex = hex.EncodeToString(rawSib)
	ok, err = VerifyInclusionProof(leaves[2], tamperedSibling)
	if err != nil {
		t.Fatalf("unexpected error on tampered sibling hash: %v", err)
	}
	if ok {
		t.Fatalf("expected false on tampered sibling hash")
	}

	// 3. Mutating root hash must return false.
	tamperedRoot := proof
	rawRoot, _ := hex.DecodeString(proof.RootHex)
	rawRoot[31] ^= 0x80
	tamperedRoot.RootHex = hex.EncodeToString(rawRoot)
	ok, err = VerifyInclusionProof(leaves[2], tamperedRoot)
	if err != nil {
		t.Fatalf("unexpected error on tampered root hash: %v", err)
	}
	if ok {
		t.Fatalf("expected false on tampered root hash")
	}

	// 4. Setting PhysicalExecutionAuthorized: true must fail closed with false and error.
	tamperedAuth := proof
	tamperedAuth.PhysicalExecutionAuthorized = true
	ok, err = VerifyInclusionProof(leaves[2], tamperedAuth)
	if err == nil || ok {
		t.Fatalf("expected fail-closed (false, err) when PhysicalExecutionAuthorized=true, got ok=%v err=%v", ok, err)
	}

	// 5. Invalid hex in sibling step must fail closed with false and error.
	badHexProof := proof
	badHexProof.Steps = append([]MerkleProofStep(nil), proof.Steps...)
	badHexProof.Steps[0].SiblingHex = "not-valid-hex"
	ok, err = VerifyInclusionProof(leaves[2], badHexProof)
	if err == nil || ok {
		t.Fatalf("expected fail-closed (false, err) on invalid sibling hex, got ok=%v err=%v", ok, err)
	}

	// 6. Invalid step position must fail closed with false and error.
	badPosProof := proof
	badPosProof.Steps = append([]MerkleProofStep(nil), proof.Steps...)
	badPosProof.Steps[0].Position = "center"
	ok, err = VerifyInclusionProof(leaves[2], badPosProof)
	if err == nil || ok {
		t.Fatalf("expected fail-closed (false, err) on invalid step position, got ok=%v err=%v", ok, err)
	}
}

func TestMerkleEmptyAndOutOfBoundsFailClosed(t *testing.T) {
	if _, _, err := BuildMerkleTree(nil); err == nil {
		t.Fatalf("expected error for nil leaves in BuildMerkleTree")
	}
	if _, _, err := BuildMerkleTree([][]byte{}); err == nil {
		t.Fatalf("expected error for empty leaves in BuildMerkleTree")
	}

	proof, err := GenerateInclusionProof(nil, 0)
	if err == nil {
		t.Fatalf("expected error for nil leaves in GenerateInclusionProof")
	}
	if proof.PhysicalExecutionAuthorized {
		t.Fatalf("expected PhysicalExecutionAuthorized=false on error return")
	}

	leaves := makeTestLeaves(4)
	for _, badIdx := range []int{-10, -1, 4, 5, 100} {
		p, err := GenerateInclusionProof(leaves, badIdx)
		if err == nil {
			t.Fatalf("expected out-of-bounds error for index %d", badIdx)
		}
		if p.PhysicalExecutionAuthorized {
			t.Fatalf("expected PhysicalExecutionAuthorized=false for out-of-bounds index %d", badIdx)
		}
	}
}
