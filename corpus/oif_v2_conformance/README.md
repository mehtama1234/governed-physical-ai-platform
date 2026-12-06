# OIF-v2 Multi-Agent & Multi-Sensor Conformance Corpus

This directory contains deterministic conformance test bundles for the **Open Incident Format v2 (OIF-v2)** specification (`schemas/oif_v2_manifest.schema.json`), implemented in `src/gpai/release/oif_v2_ingest.py`.

Every bundle preserves the non-actuation claim boundary (`claim_boundary.physical_execution_authorized = false`), RFC-8785 JCS canonical hashing, and OIF-v1 core member compatibility (`envelope.json` + `trace.jsonl`).

## Corpus Contents

| File | Description | Signature Checked | Expected Verdict | Expected Failure Rule |
| :--- | :--- | :---: | :---: | :--- |
| `01_valid_unsigned_multisensor.tar.gz` | Valid unsigned OIF-v2 bundle with 2 agents (`arm-left`, `arm-right`) and 3 hash-chained sensor streams (`imu_0`, `wrist_cam_0`, `ft_sensor_right`). | No | `PASS` | `null` |
| `02_valid_signed_multisensor.tar.gz` | Valid Ed25519-signed OIF-v2 multi-agent / multi-sensor bundle signed by `trusted_root.pub.pem`. | Yes | `PASS` | `null` |
| `03_tampered_multisensor_stream.tar.gz` | Single-byte tamper in `sensors/imu_0.jsonl` (`9.81` -> `9.82`). | No | `FAIL` | `member_hash_mismatch:sensors/imu_0.jsonl` |
| `04_broken_sensor_hash_chain.tar.gz` | Recomputed manifest hash with broken `prev_hash` link inside `sensors/imu_0.jsonl` at line 1. | No | `FAIL` | `sensor:imu_0_prev_hash_mismatch_at_line_1` |
| `trusted_root.pub.pem` | Public Ed25519 verification key for signed conformance bundles. | — | — | — |
| `expected_verdicts.json` | Machine-readable conformance matrix verified by `tests/test_v30_ws2_oif_v2_and_mcap.py`. | — | — | — |

## Verification

Run the conformance suite with zero third-party runtime dependencies:

```bash
PYTHONPATH=src pytest tests/test_v30_ws2_oif_v2_and_mcap.py -v
```
