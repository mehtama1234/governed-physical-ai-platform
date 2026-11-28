"""Tests for Flight-Recorder Black-Box Archive & Offline Verifier (V3 Epic 9)."""

from __future__ import annotations

import io
from pathlib import Path
import tarfile
import tempfile
import unittest

from gpai.release.blackbox import (
    export_flight_recorder_archive,
    verify_flight_recorder_archive,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


class TestFlightRecorderBlackBox(unittest.TestCase):
    def test_export_verify_and_detect_single_byte_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "blackbox.tar.gz"
            meta = export_flight_recorder_archive(repo_root=REPO_ROOT, output_path=archive)
            self.assertTrue(archive.is_file())
            self.assertEqual(len(meta["archive_sha256"]), 64)
            self.assertEqual(meta["member_count"], 5)

            res = verify_flight_recorder_archive(archive)
            self.assertTrue(res.verified, f"Verification failed: {res}")
            self.assertTrue(res.manifest_valid)
            self.assertTrue(res.dossier_valid)
            self.assertTrue(res.ledger_chain_valid)
            self.assertGreater(res.ledger_entries, 0)

            # Tamper 1 byte inside audit_ledger.jsonl and repackage -> must FAIL
            tampered = Path(tmp) / "tampered.tar.gz"
            with tarfile.open(archive, "r:gz") as src, tarfile.open(tampered, "w:gz") as dst:
                for m in src.getmembers():
                    f = src.extractfile(m)
                    assert f is not None
                    data = f.read()
                    if m.name == "audit_ledger.jsonl":
                        data = data + b" "
                    info = tarfile.TarInfo(name=m.name)
                    info.size = len(data)
                    dst.addfile(info, io.BytesIO(data))

            bad = verify_flight_recorder_archive(tampered)
            self.assertFalse(bad.verified)
            self.assertFalse(bad.manifest_valid)
            self.assertIn("member_hash_mismatch:audit_ledger.jsonl", bad.reasons)


if __name__ == "__main__":
    unittest.main()
