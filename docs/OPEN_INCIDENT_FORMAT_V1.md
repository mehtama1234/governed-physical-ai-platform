# Open Incident Format for Physical AI (OIF-v1) — Normative Specification

**Schema Version:** `gpai.incident_bundle.manifest.v1`  
**Status:** Normative (Dual-Implementation Conformance Verified: Python + Independent Go CLI)  
**Claim Boundary:** `physical_execution_authorized` is always `false`. OIF-v1 is a read-only forensic, replay, and CI regression interchange format.

---

## 1. Container Format

An OIF-v1 bundle is a gzip-compressed POSIX tar archive (`.tar.gz`) containing:

| Archive Member | Required | Description |
|---|---|---|
| `MANIFEST.sha256.json` | Yes | Canonical JSON inventory of member digests, trace tip hash, envelope digest, and self-digest `manifest_sha256`. |
| `envelope.json` | Yes | Versioned `OperatingEnvelopeContract` (`gpai.operating_envelope.v1`) defining actuator, velocity, position, slew, timestep, and freshness limits + `envelope_sha256`. |
| `trace.jsonl` | Yes | Newline-delimited JSON (NDJSON) sequence of recorded ticks, SHA-256 hash-chained from genesis `"0"*64`. |
| `MANIFEST.sig` | Optional | Base64-encoded raw 64-byte Ed25519 signature over the exact raw bytes of `MANIFEST.sha256.json`. |

---

## 2. Canonical JSON Serialization

All SHA-256 digests over JSON objects MUST be computed over UTF-8 canonical JSON:
1. Object keys sorted lexicographically by Unicode code point.
2. No insignificant whitespace (`","` between items, `":"` between key and value).
3. No HTML escaping (`<`, `>`, `&` emitted literally).
4. Numeric literals preserved verbatim as serialized in the JSON document.

---

## 3. Verification Rules (Fail-Closed)

A conformant OIF-v1 verifier MUST return `verified: true` **if and only if** all of the following hold:

1. **Archive Integrity:** The `.tar.gz` archive opens cleanly without read/decompression errors and contains `MANIFEST.sha256.json`, `envelope.json`, and `trace.jsonl`.
2. **Manifest Self-Digest:** Removing `manifest_sha256` from `MANIFEST.sha256.json` and hashing its canonical JSON equals `manifest_sha256`.
3. **Member Hashes:** For both `envelope.json` and `trace.jsonl`, `SHA256(raw_member_bytes)` equals `files[name].sha256`.
4. **Envelope Digest:** Removing `envelope_sha256` from `envelope.json` and hashing its canonical JSON equals both `envelope.json.envelope_sha256` and `MANIFEST.sha256.json.envelope_sha256`.
5. **Hash-Chained Trace:** Starting with `prev_hash = "0" * 64`, for every non-empty line in `trace.jsonl`:
   - `record.prev_hash == prev_hash`,
   - removing `entry_hash` from `record` and hashing its canonical JSON equals `record.entry_hash`,
   - `prev_hash` advances to `record.entry_hash`.
   - After the final line, `prev_hash == MANIFEST.sha256.json.trace_tip_sha256` and line count equals `MANIFEST.sha256.json.tick_count`.
6. **External Root-of-Trust Signature (when `--pubkey` is provided):** `MANIFEST.sig` MUST be present and MUST verify as a valid Ed25519 signature over the exact raw bytes of `MANIFEST.sha256.json` using the verifier's pre-enrolled external public key.

---

## 4. Independent Implementations & Conformance Corpus

- **Reference Python implementation:** `src/gpai/release/policy_diff.py` (`verify_incident_bundle`)
- **Independent Go implementation (0 shared code, 0 third-party deps):** `native/gpai_oif_verifier/main.go` (`gpai-oif-verify`)
- **Conformance Corpus:** `corpus/oif_v1_conformance/` (6 golden valid and adversarial bundles verified identically by both implementations in CI).
