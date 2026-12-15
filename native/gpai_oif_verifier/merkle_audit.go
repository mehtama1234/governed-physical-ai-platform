// Native Go Signed OIF-v2 Selective-Disclosure Merkle Audit Engine (GPAI v105.0.0 WS4).
//
// Pure Go standard library only (zero external dependencies). Safe for Linux,
// macOS (amd64/arm64), Windows, and GOOS=js GOARCH=wasm compilation.
// Always enforces PhysicalExecutionAuthorized: false on every proof and verification path.
package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// MerkleLeafDomainPrefix is the 0x00 domain-separation prefix for SHA-256 leaf hashes,
	// preventing second-preimage attacks between leaf and internal Merkle nodes.
	MerkleLeafDomainPrefix byte = 0x00

	// MerkleNodeDomainPrefix is the 0x01 domain-separation prefix for SHA-256 internal node hashes.
	MerkleNodeDomainPrefix byte = 0x01
)

// MerkleProofStep represents a single sibling hash hop in an O(log N) Merkle inclusion proof.
type MerkleProofStep struct {
	SiblingHex string `json:"sibling_hex"`
	Position   string `json:"position"` // "left" or "right"
}

// MerkleInclusionProof carries a selective-disclosure inclusion proof for a single leaf
// against a committed Merkle root. PhysicalExecutionAuthorized is unconditionally false.
type MerkleInclusionProof struct {
	LeafIndex                   int               `json:"leaf_index"`
	LeafHashHex                 string            `json:"leaf_hash_hex"`
	RootHex                     string            `json:"root_hex"`
	Steps                       []MerkleProofStep `json:"steps"`
	PhysicalExecutionAuthorized bool              `json:"physical_execution_authorized"`
}

// HashMerkleLeaf computes the domain-separated leaf hash SHA-256(0x00 || data).
func HashMerkleLeaf(data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{MerkleLeafDomainPrefix})
	h.Write(data)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// HashMerkleNode computes the domain-separated internal node hash SHA-256(0x01 || left || right).
func HashMerkleNode(left, right [32]byte) [32]byte {
	var buf [1 + sha256.Size*2]byte
	buf[0] = MerkleNodeDomainPrefix
	copy(buf[1:1+sha256.Size], left[:])
	copy(buf[1+sha256.Size:], right[:])
	return sha256.Sum256(buf[:])
}

// BuildMerkleTree constructs a domain-separated SHA-256 Merkle tree from the supplied leaves.
// Fails closed if leaves is empty. Odd trailing nodes at any level are promoted without
// duplication, avoiding duplicate-node malleability while preserving minimal O(log N) proofs.
func BuildMerkleTree(leaves [][]byte) (rootHex string, levels [][][32]byte, err error) {
	if len(leaves) == 0 {
		return "", nil, errors.New("merkle tree requires at least one leaf")
	}

	leafLevel := make([][32]byte, len(leaves))
	for i, leaf := range leaves {
		leafLevel[i] = HashMerkleLeaf(leaf)
	}

	levels = append(levels, leafLevel)
	current := leafLevel

	for len(current) > 1 {
		nextLen := (len(current) + 1) / 2
		next := make([][32]byte, nextLen)
		for i := 0; i < len(current); i += 2 {
			if i+1 < len(current) {
				next[i/2] = HashMerkleNode(current[i], current[i+1])
			} else {
				next[i/2] = current[i]
			}
		}
		levels = append(levels, next)
		current = next
	}

	root := current[0]
	return hex.EncodeToString(root[:]), levels, nil
}

// GenerateInclusionProof builds a minimal O(log N) selective-disclosure inclusion proof
// for the leaf at index. Fails closed on empty leaves or out-of-bounds index, and always
// sets PhysicalExecutionAuthorized: false.
func GenerateInclusionProof(leaves [][]byte, index int) (MerkleInclusionProof, error) {
	rootHex, levels, err := BuildMerkleTree(leaves)
	if err != nil {
		return MerkleInclusionProof{
			PhysicalExecutionAuthorized: false,
		}, err
	}
	if index < 0 || index >= len(leaves) {
		return MerkleInclusionProof{
			PhysicalExecutionAuthorized: false,
		}, fmt.Errorf("leaf index %d out of bounds for %d leaves", index, len(leaves))
	}

	steps := make([]MerkleProofStep, 0, len(levels)-1)
	idx := index
	for lvl := 0; lvl < len(levels)-1; lvl++ {
		nodes := levels[lvl]
		if idx%2 == 0 {
			if idx+1 < len(nodes) {
				sibling := nodes[idx+1]
				steps = append(steps, MerkleProofStep{
					SiblingHex: hex.EncodeToString(sibling[:]),
					Position:   "right",
				})
			}
		} else {
			sibling := nodes[idx-1]
			steps = append(steps, MerkleProofStep{
				SiblingHex: hex.EncodeToString(sibling[:]),
				Position:   "left",
			})
		}
		idx /= 2
	}

	leafHash := levels[0][index]
	return MerkleInclusionProof{
		LeafIndex:                   index,
		LeafHashHex:                 hex.EncodeToString(leafHash[:]),
		RootHex:                     rootHex,
		Steps:                       steps,
		PhysicalExecutionAuthorized: false,
	}, nil
}

// VerifyInclusionProof verifies a selective-disclosure Merkle inclusion proof in constant time.
// Fails closed if proof.PhysicalExecutionAuthorized is true, if any hex field or step position
// is invalid, or if the recomputed leaf hash or root does not match in constant time.
func VerifyInclusionProof(leafData []byte, proof MerkleInclusionProof) (bool, error) {
	if proof.PhysicalExecutionAuthorized {
		return false, errors.New("unauthorized physical execution: physical_execution_authorized must be false")
	}
	if proof.LeafIndex < 0 {
		return false, fmt.Errorf("invalid negative leaf index: %d", proof.LeafIndex)
	}

	expectedRoot, err := decodeSHA256Hex(proof.RootHex)
	if err != nil {
		return false, fmt.Errorf("invalid root_hex: %w", err)
	}

	claimedLeafHash, err := decodeSHA256Hex(proof.LeafHashHex)
	if err != nil {
		return false, fmt.Errorf("invalid leaf_hash_hex: %w", err)
	}

	computedLeaf := HashMerkleLeaf(leafData)
	if subtle.ConstantTimeCompare(computedLeaf[:], claimedLeafHash[:]) != 1 {
		return false, nil
	}

	current := computedLeaf
	for i, step := range proof.Steps {
		sibling, err := decodeSHA256Hex(step.SiblingHex)
		if err != nil {
			return false, fmt.Errorf("invalid sibling_hex at step %d: %w", i, err)
		}
		switch step.Position {
		case "left":
			current = HashMerkleNode(sibling, current)
		case "right":
			current = HashMerkleNode(current, sibling)
		default:
			return false, fmt.Errorf("invalid position %q at step %d: must be \"left\" or \"right\"", step.Position, i)
		}
	}

	if subtle.ConstantTimeCompare(current[:], expectedRoot[:]) != 1 {
		return false, nil
	}
	return true, nil
}

func decodeSHA256Hex(raw string) ([32]byte, error) {
	var out [32]byte
	if len(raw) != sha256.Size*2 {
		return out, fmt.Errorf("expected %d hex chars, got %d", sha256.Size*2, len(raw))
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil {
		return out, err
	}
	if len(decoded) != sha256.Size {
		return out, fmt.Errorf("expected %d bytes, got %d", sha256.Size, len(decoded))
	}
	copy(out[:], decoded)
	return out, nil
}
