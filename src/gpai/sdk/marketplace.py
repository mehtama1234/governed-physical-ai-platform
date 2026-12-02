"""Open Safety-Certified Policy Marketplace & Verifiable Skill Registry (ADR-031).

Provides cryptographically Ed25519-signed skill packs (`CertifiedSkillPack`)
and a non-compensatory `CertifiedSkillMarketplace` that admits ONLY skills with:
  - Valid Ed25519 signature,
  - `formal_escape_cells == 0`,
  - `safety_violations == 0`,
  - `wcet_p999_us <= 500.0`,
and supports instant global revocation of compromised skills.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path
import subprocess
import tempfile

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes


@dataclass(frozen=True)
class CertifiedSkillPack:
    skill_id: str
    version: str
    embodiments: tuple[str, ...]
    formal_escape_cells: int
    safety_violations: int
    wcet_p999_us: float
    benchmark_score: float
    artifact_sha256: str
    signature_b64: str
    public_key_pem: str


@dataclass(frozen=True)
class MarketplaceAdmissionVerdict:
    skill_id: str
    admitted: bool
    reasons: tuple[str, ...]


def _sign_ed25519(payload: bytes, priv_path: Path) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        m = Path(tmp) / "skill.bin"
        s = Path(tmp) / "skill.sig"
        m.write_bytes(payload)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_path), "-rawin", "-in", str(m), "-out", str(s)],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(s.read_bytes()).decode("ascii")


def _verify_ed25519(payload: bytes, sig_b64: str, pub_pem: str) -> bool:
    try:
        sig = base64.b64decode(sig_b64.encode("ascii"))
    except Exception:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        m = Path(tmp) / "skill.bin"
        s = Path(tmp) / "skill.sig"
        p = Path(tmp) / "pub.pem"
        m.write_bytes(payload)
        s.write_bytes(sig)
        p.write_text(pub_pem, encoding="utf-8")
        res = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(p), "-rawin", "-in", str(m), "-sigfile", str(s)],
            capture_output=True,
        )
        return res.returncode == 0


def _skill_canonical_bytes(skill: dict[str, object]) -> bytes:
    return canonical_json_bytes(skill)


import math


def sign_skill_pack(
    *,
    skill_id: str,
    version: str,
    embodiments: tuple[str, ...],
    formal_escape_cells: int,
    safety_violations: int,
    wcet_p999_us: float,
    benchmark_score: float,
    payload_bytes: bytes,
    private_key_path: Path | None = None,
    public_key_path: Path | None = None,
) -> CertifiedSkillPack:
    art_sha = sha256_bytes(payload_bytes)
    fields = {
        "skill_id": skill_id,
        "version": version,
        "embodiments": list(embodiments),
        "formal_escape_cells": formal_escape_cells,
        "safety_violations": safety_violations,
        "wcet_p999_us": wcet_p999_us,
        "benchmark_score": benchmark_score,
        "artifact_sha256": art_sha,
    }
    if private_key_path is not None:
        sig_b64 = _sign_ed25519(_skill_canonical_bytes(fields), private_key_path)
        if public_key_path is not None:
            pub_pem = public_key_path.read_text(encoding="utf-8")
        else:
            proc = subprocess.run(
                ["openssl", "pkey", "-in", str(private_key_path), "-pubout"],
                check=True,
                capture_output=True,
            )
            pub_pem = proc.stdout.decode("utf-8")
    else:
        with tempfile.TemporaryDirectory() as tmp:
            priv_path, pub_path = generate_ed25519_keypair(Path(tmp))
            sig_b64 = _sign_ed25519(_skill_canonical_bytes(fields), priv_path)
            pub_pem = pub_path.read_text(encoding="utf-8")

    return CertifiedSkillPack(
        skill_id=skill_id,
        version=version,
        embodiments=embodiments,
        formal_escape_cells=formal_escape_cells,
        safety_violations=safety_violations,
        wcet_p999_us=wcet_p999_us,
        benchmark_score=benchmark_score,
        artifact_sha256=art_sha,
        signature_b64=sig_b64,
        public_key_pem=pub_pem,
    )


def verify_skill_signature(
    pack: CertifiedSkillPack,
    *,
    trusted_public_key_pem: str | None = None,
) -> bool:
    fields = {
        "skill_id": pack.skill_id,
        "version": pack.version,
        "embodiments": list(pack.embodiments),
        "formal_escape_cells": pack.formal_escape_cells,
        "safety_violations": pack.safety_violations,
        "wcet_p999_us": pack.wcet_p999_us,
        "benchmark_score": pack.benchmark_score,
        "artifact_sha256": pack.artifact_sha256,
    }
    key_pem = trusted_public_key_pem if trusted_public_key_pem is not None else pack.public_key_pem
    return _verify_ed25519(_skill_canonical_bytes(fields), pack.signature_b64, key_pem)


class CertifiedSkillMarketplace:
    """Non-compensatory registry admitting only signed, formally safe skill packs.

    When `trusted_public_keys_pem` is configured, only skill packs signed by one of
    the pre-enrolled evaluator/authority public keys can be admitted.
    """

    def __init__(
        self,
        *,
        max_wcet_p999_us: float = 500.0,
        trusted_public_keys_pem: tuple[str, ...] = (),
    ) -> None:
        self.max_wcet_p999_us = max_wcet_p999_us
        self.trusted_public_keys_pem = trusted_public_keys_pem
        self._registry: dict[str, CertifiedSkillPack] = {}
        self._revoked: set[str] = set()

    def submit_skill(self, pack: CertifiedSkillPack) -> MarketplaceAdmissionVerdict:
        reasons: list[str] = []
        if pack.skill_id in self._revoked:
            reasons.append("skill_globally_revoked")

        if self.trusted_public_keys_pem:
            sig_ok = any(
                verify_skill_signature(pack, trusted_public_key_pem=k)
                for k in self.trusted_public_keys_pem
            )
            if not sig_ok:
                reasons.append("untrusted_or_invalid_authority_signature")
        elif not verify_skill_signature(pack):
            reasons.append("invalid_ed25519_signature")

        if pack.formal_escape_cells != 0:
            reasons.append(f"non_zero_formal_escapes:{pack.formal_escape_cells}")
        if pack.safety_violations != 0:
            reasons.append(f"non_zero_safety_violations:{pack.safety_violations}")
        if not math.isfinite(pack.wcet_p999_us) or pack.wcet_p999_us < 0.0:
            reasons.append("invalid_non_finite_or_negative_wcet")
        elif pack.wcet_p999_us > self.max_wcet_p999_us:
            reasons.append(f"wcet_budget_exceeded:{pack.wcet_p999_us}us")
        if not math.isfinite(pack.benchmark_score):
            reasons.append("invalid_non_finite_benchmark_score")

        admitted = len(reasons) == 0
        if admitted:
            self._registry[pack.skill_id] = pack
        return MarketplaceAdmissionVerdict(skill_id=pack.skill_id, admitted=admitted, reasons=tuple(reasons))

    def revoke_skill(self, skill_id: str) -> bool:
        self._revoked.add(skill_id)
        return self._registry.pop(skill_id, None) is not None

    def ranked_leaderboard(self) -> tuple[CertifiedSkillPack, ...]:
        return tuple(sorted(self._registry.values(), key=lambda p: (-p.benchmark_score, p.wcet_p999_us, p.skill_id)))
