"""Aviation-Grade Flight-Recorder Black-Box Archive & Offline Verifier (V3 Epic 9).

Packages all cryptographic release evidence into a single deterministic,
tamper-evident `.tar.gz` archive (using stdlib `tarfile`):
  - `MANIFEST.sha256.json` (canonical member SHA-256 inventory + archive digest)
  - `release_readiness.json`
  - `benchmarks.json`
  - `conformity_dossier.json`
  - `audit_ledger.jsonl`
  - `sbom_cyclonedx.json`

`verify_flight_recorder_archive(path)` independently verifies every member's
SHA-256 hash, the embedded Conformity Dossier HMAC/Merkle attestation, and the
full SHA-256 hash chain of `audit_ledger.jsonl` in memory.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import io
import json
from pathlib import Path
import tarfile
import tempfile
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.harness import AuditLedger
from gpai.release.conformity_dossier import (
    DEFAULT_DOSSIER_CONTEXT,
    generate_conformity_dossier,
    verify_conformity_dossier,
)
from gpai.release.streams.supply_chain_sbom import audit_supply_chain


REQUIRED_MEMBERS = (
    "release_readiness.json",
    "benchmarks.json",
    "conformity_dossier.json",
    "audit_ledger.jsonl",
    "sbom_cyclonedx.json",
)


@dataclass(frozen=True)
class BlackBoxVerificationResult:
    verified: bool
    manifest_valid: bool
    dossier_valid: bool
    ledger_chain_valid: bool
    ledger_entries: int
    member_count: int
    reasons: tuple[str, ...]


def _add_bytes(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = "gpai"
    info.gname = "gpai"
    info.mode = 0o644
    tf.addfile(info, io.BytesIO(data))


def export_flight_recorder_archive(
    *,
    repo_root: Path,
    output_path: Path,
    signing_context: bytes = DEFAULT_DOSSIER_CONTEXT,
) -> dict[str, Any]:
    """Export a deterministic tamper-evident Black-Box .tar.gz archive."""
    artifacts = repo_root / "artifacts"
    readiness_path = artifacts / "release_readiness.json"
    benchmarks_path = artifacts / "benchmarks.json"
    ledger_path = artifacts / "audit_ledger.jsonl"
    dossier_path = artifacts / "conformity_dossier.json"

    for p in (readiness_path, benchmarks_path, ledger_path):
        if not p.is_file():
            raise FileNotFoundError(f"Required evidence artifact missing: {p}")

    if dossier_path.is_file():
        dossier_bytes = dossier_path.read_bytes()
    else:
        dossier_obj = generate_conformity_dossier(repo_root=repo_root, signing_context=signing_context)
        dossier_bytes = (json.dumps(dossier_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")

    sbom = audit_supply_chain(repo_root).sbom
    sbom_bytes = (json.dumps(sbom, indent=2, sort_keys=True) + "\n").encode("utf-8")

    members: dict[str, bytes] = {
        "release_readiness.json": readiness_path.read_bytes(),
        "benchmarks.json": benchmarks_path.read_bytes(),
        "conformity_dossier.json": dossier_bytes,
        "audit_ledger.jsonl": ledger_path.read_bytes(),
        "sbom_cyclonedx.json": sbom_bytes,
    }

    manifest_body = {
        "schema": "gpai.blackbox.manifest.v1",
        "claim_boundary": {"physical_execution_authorized": False},
        "files": {name: {"sha256": sha256_bytes(data), "bytes": len(data)} for name, data in sorted(members.items())},
    }
    manifest_sha = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest_bytes = (json.dumps({**manifest_body, "manifest_sha256": manifest_sha}, indent=2, sort_keys=True) + "\n").encode("utf-8")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_path, mode="w:gz", compresslevel=6) as tf:
        _add_bytes(tf, "MANIFEST.sha256.json", manifest_bytes)
        for name in sorted(members):
            _add_bytes(tf, name, members[name])

    archive_sha = sha256_bytes(output_path.read_bytes())
    return {
        "schema": "gpai.blackbox.export.v1",
        "output_path": str(output_path),
        "archive_sha256": archive_sha,
        "manifest_sha256": manifest_sha,
        "member_count": len(members),
    }


def verify_flight_recorder_archive(
    archive_path: Path,
    *,
    signing_context: bytes = DEFAULT_DOSSIER_CONTEXT,
) -> BlackBoxVerificationResult:
    """Independently verify every member hash, dossier attestation, and ledger hash chain."""
    reasons: list[str] = []
    extracted: dict[str, bytes] = {}

    try:
        with tarfile.open(archive_path, mode="r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile():
                    f = tf.extractfile(member)
                    if f is not None:
                        extracted[member.name] = f.read()
    except (tarfile.TarError, OSError) as exc:
        return BlackBoxVerificationResult(False, False, False, False, 0, 0, (f"tar_read_error:{exc}",))

    if "MANIFEST.sha256.json" not in extracted:
        return BlackBoxVerificationResult(False, False, False, False, 0, len(extracted), ("missing_manifest",))

    manifest_raw = json.loads(extracted["MANIFEST.sha256.json"].decode("utf-8"))
    manifest_files = manifest_raw.get("files", {})
    manifest_body = {k: v for k, v in manifest_raw.items() if k != "manifest_sha256"}
    expected_m_sha = sha256_bytes(canonical_json_bytes(manifest_body))

    manifest_ok = manifest_raw.get("manifest_sha256") == expected_m_sha
    if not manifest_ok:
        reasons.append("manifest_digest_mismatch")

    for req in REQUIRED_MEMBERS:
        if req not in extracted:
            manifest_ok = False
            reasons.append(f"missing_member:{req}")
            continue
        meta = manifest_files.get(req, {})
        actual_sha = sha256_bytes(extracted[req])
        if actual_sha != meta.get("sha256"):
            manifest_ok = False
            reasons.append(f"member_hash_mismatch:{req}")

    dossier_ok = False
    if "conformity_dossier.json" in extracted:
        dossier_obj = json.loads(extracted["conformity_dossier.json"].decode("utf-8"))
        d_res = verify_conformity_dossier(dossier_obj, signing_context=signing_context)
        dossier_ok = d_res.verified
        if not dossier_ok:
            reasons.extend(f"dossier:{r}" for r in d_res.reasons)

    ledger_ok = False
    ledger_entries = 0
    if "audit_ledger.jsonl" in extracted:
        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / "audit_ledger.jsonl"
            lp.write_bytes(extracted["audit_ledger.jsonl"])
            try:
                ledger_entries = AuditLedger(lp).verify()
                ledger_ok = ledger_entries > 0
            except Exception as exc:
                reasons.append(f"ledger_tampered:{exc}")

    verified = manifest_ok and dossier_ok and ledger_ok
    return BlackBoxVerificationResult(
        verified=verified,
        manifest_valid=manifest_ok,
        dossier_valid=dossier_ok,
        ledger_chain_valid=ledger_ok,
        ledger_entries=ledger_entries,
        member_count=len(extracted) - 1,
        reasons=tuple(reasons),
    )


def verify_flight_recorder_archive_dict(archive_path: Path) -> dict[str, Any]:
    return asdict(verify_flight_recorder_archive(archive_path))
