"""Unit tests for Stream 50: Zero-Dependency PII, IP, Local-Path & Secret CI Gate."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gpai.release.streams.pii_secret_gate import (
    RULE_API_KEY,
    RULE_AWS_KEY,
    RULE_GITHUB_TOKEN,
    RULE_LOCAL_PATH,
    RULE_PEM_PRIVATE_KEY,
    RULE_PERSONAL_EMAIL,
    RULE_PRIVATE_URL,
    RULE_QUERY_IPV4,
    scan_directory,
    scan_text,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestPIISecretGate(unittest.TestCase):
    def test_actual_repository_passes_with_zero_findings(self) -> None:
        report = scan_directory(
            REPO_ROOT,
            targets=("src", "docs", "site", "artifacts", "README.md"),
        )
        self.assertGreater(report.files_scanned, 0)
        self.assertTrue(
            report.passed,
            msg=f"Unexpected PII/secret findings in repo: {report.findings}",
        )
        self.assertEqual(report.finding_count, 0)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.findings_by_rule(), {})

    def test_synthetic_fixtures_catch_all_leak_classes_with_exact_location(
        self,
    ) -> None:
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        ghp_token = "ghp_" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"
        gh_pat = "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnop"
        openai_key = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        anthropic_key = "sk-ant-api03-" + "ZzYyXxWwVvUuTtSsRrQqPpOoNnMm1234"
        pem_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        private_url = "https://claude.ai" + "/code/artifact/9f8e7d6c"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            (root / "logs").mkdir()
            (root / "logs" / "network.txt").write_text(
                "clean line 1\n"
                "GET /telemetry?env=prod&ip=52.94.236.248 HTTP/1.1\n"
                "clean line 3\n"
                "GET /status?ip=8.8.8.8 HTTP/1.1\n",
                encoding="utf-8",
            )

            (root / "configs").mkdir()
            (root / "configs" / "paths.ini").write_text(
                "[paths]\n"
                "linux=/home/jdoe/workspace/project\n"
                "macos=/Users/mchen/dev/repo\n"
                r"windows=C:\Users\mchen\code\app" + "\n",
                encoding="utf-8",
            )

            (root / "docs").mkdir()
            (root / "docs" / "contacts.md").write_text(
                "# Contacts\n"
                "Lead: jane.doe@gmail.com\n"
                f"Draft: {private_url}\n",
                encoding="utf-8",
            )

            (root / "secrets").mkdir()
            (root / "secrets" / "env.txt").write_text(
                f"AWS_ACCESS_KEY_ID={aws_key}\n"
                f"GITHUB_TOKEN={ghp_token}\n"
                f"GITHUB_FINE_GRAINED={gh_pat}\n"
                f"OPENAI_API_KEY={openai_key}\n"
                f"ANTHROPIC_API_KEY={anthropic_key}\n"
                f"{pem_header}\n",
                encoding="utf-8",
            )

            report = scan_directory(root)
            self.assertFalse(report.passed)
            self.assertEqual(report.files_scanned, 4)

            observed = [
                (f.file_path, f.line_number, f.rule_id) for f in report.findings
            ]
            expected = sorted(
                [
                    ("logs/network.txt", 2, RULE_QUERY_IPV4),
                    ("logs/network.txt", 4, RULE_QUERY_IPV4),
                    ("configs/paths.ini", 2, RULE_LOCAL_PATH),
                    ("configs/paths.ini", 3, RULE_LOCAL_PATH),
                    ("configs/paths.ini", 4, RULE_LOCAL_PATH),
                    ("docs/contacts.md", 2, RULE_PERSONAL_EMAIL),
                    ("docs/contacts.md", 3, RULE_PRIVATE_URL),
                    ("secrets/env.txt", 1, RULE_AWS_KEY),
                    ("secrets/env.txt", 2, RULE_GITHUB_TOKEN),
                    ("secrets/env.txt", 3, RULE_GITHUB_TOKEN),
                    ("secrets/env.txt", 4, RULE_API_KEY),
                    ("secrets/env.txt", 5, RULE_API_KEY),
                    ("secrets/env.txt", 6, RULE_PEM_PRIVATE_KEY),
                ]
            )
            self.assertEqual(observed, expected)

            # Verify raw secrets are redacted in findings.
            serialized = str(report.to_dict())
            for raw_secret in (aws_key, ghp_token, gh_pat, openai_key, anthropic_key):
                self.assertNotIn(raw_secret, serialized)

    def test_allowlisted_examples_and_private_ips_do_not_false_positive(
        self,
    ) -> None:
        sample = (
            "Contact: developer@example.com or ops@example.org\n"
            "Subdomain: alerts@ci.example.com\n"
            "Bot: noreply@acme-robotics.io\n"
            "GitHub: 123456+builder@users.noreply.github.com\n"
            "Linux template: /home/example/workspace/gpai\n"
            "macOS template: /Users/your-user/projects/gpai\n"
            r"Windows template: C:\Users\username\gpai" + "\n"
            "Loopback: http://localhost:8080/health?ip=127.0.0.1\n"
            "RFC1918 A: http://internal/ping?ip=10.0.0.5\n"
            "RFC1918 C: http://internal/ping?mode=hil&ip=192.168.1.25\n"
            "TEST-NET-1 doc IP: http://docs.example.org/demo?ip=192.0.2.42\n"
        )
        findings = scan_text(sample, file_path="README.md")
        self.assertEqual(findings, [])

    def test_scan_directory_skips_binary_and_excluded_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pycache = root / "__pycache__"
            pycache.mkdir()
            (pycache / "leak.py").write_text(
                "email = 'real.person@gmail.com'\n",
                encoding="utf-8",
            )
            (root / "blob.bin").write_bytes(b"\x00\x01real.person@gmail.com\x00")
            (root / "clean.txt").write_text("ok\n", encoding="utf-8")

            report = scan_directory(root)
            self.assertTrue(report.passed)
            self.assertEqual(report.files_scanned, 1)


if __name__ == "__main__":
    unittest.main()
