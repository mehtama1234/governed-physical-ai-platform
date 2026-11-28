"""Zero-dependency PII, IP, local-path, and secret CI gate (Stream 50)."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
from typing import Iterable, Sequence

RULE_QUERY_IPV4 = "PII-QUERY-IPV4"
RULE_LOCAL_PATH = "PII-LOCAL-PATH"
RULE_PERSONAL_EMAIL = "PII-EMAIL"
RULE_PRIVATE_URL = "SEC-PRIVATE-URL"
RULE_AWS_KEY = "SEC-AWS-KEY"
RULE_GITHUB_TOKEN = "SEC-GITHUB-TOKEN"
RULE_API_KEY = "SEC-API-KEY"
RULE_PEM_PRIVATE_KEY = "SEC-PEM-PRIVATE-KEY"

DEFAULT_ALLOWLISTED_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "localhost",
        "invalid",
        "test",
        "users.noreply.github.com",
    }
)

DEFAULT_ALLOWLISTED_EMAIL_LOCAL_PREFIXES: frozenset[str] = frozenset(
    {
        "noreply",
        "no-reply",
        "donotreply",
        "do-not-reply",
    }
)

DEFAULT_ALLOWLISTED_PATH_USERS: frozenset[str] = frozenset(
    {
        "example",
        "example-user",
        "example_user",
        "your-user",
        "your_user",
        "username",
        "user",
        "placeholder",
    }
)

DEFAULT_EXCLUDE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        ".eggs",
    }
)

BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pyc",
        ".pyo",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".whl",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
    }
)

_QUERY_IPV4_RE = re.compile(
    r"[?&]ip=(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])",
    re.IGNORECASE,
)

_UNIX_LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])/(?:home|Users)/([A-Za-z0-9._-]+)/"
)

_WINDOWS_LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])[A-Za-z]:[\\/]Users[\\/]([A-Za-z0-9._-]+)[\\/]"
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._%+-])"
)

# Split literal fragments so this module does not self-match during repo scans.
_PRIVATE_ARTIFACT_URL_RE = re.compile(
    r"claude\.ai" + r"/code/artifact/",
    re.IGNORECASE,
)

_AWS_KEY_RE = re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Z0-9])")

_GITHUB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"
)

_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(sk-(?:proj-|ant-(?:api\d+-)?)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"
)

_PEM_PRIVATE_KEY_RE = re.compile(
    "-----BEGIN " + r"(?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)


@dataclass(frozen=True)
class PIISecretFinding:
    """Single PII, IP, local-path, or secret finding produced by the CI gate."""

    file_path: str
    line_number: int
    rule_id: str
    severity: str
    description: str
    match_redacted: str

    def to_dict(self) -> dict[str, object]:
        return {
            "file_path": self.file_path,
            "line_number": self.line_number,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "description": self.description,
            "match_redacted": self.match_redacted,
        }


@dataclass(frozen=True)
class ScanReport:
    """Aggregated result of scanning one or more files or directories."""

    root_path: str
    files_scanned: int
    findings: tuple[PIISecretFinding, ...]

    @property
    def passed(self) -> bool:
        return len(self.findings) == 0

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def findings_by_rule(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
        return counts

    def to_dict(self) -> dict[str, object]:
        return {
            "root_path": self.root_path,
            "files_scanned": self.files_scanned,
            "passed": self.passed,
            "finding_count": self.finding_count,
            "findings_by_rule": self.findings_by_rule(),
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _redact(value: str, *, keep_prefix: int = 4, keep_suffix: int = 2) -> str:
    if len(value) <= keep_prefix + keep_suffix + 2:
        return "*" * len(value)
    return f"{value[:keep_prefix]}...{value[-keep_suffix:]}"


def _is_public_ipv4(raw_ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(raw_ip)
    except ValueError:
        return False
    return bool(addr.is_global)


def _is_allowlisted_email(
    email: str,
    allowlisted_domains: frozenset[str],
    allowlisted_local_prefixes: frozenset[str],
) -> bool:
    local_part, _, domain = email.lower().partition("@")
    if any(
        local_part == prefix or local_part.startswith(f"{prefix}+")
        for prefix in allowlisted_local_prefixes
    ):
        return True
    for allowed_domain in allowlisted_domains:
        if domain == allowed_domain or domain.endswith(f".{allowed_domain}"):
            return True
    return False


def scan_text(
    text: str,
    *,
    file_path: str = "<memory>",
    allowlisted_email_domains: Iterable[str] | None = None,
    allowlisted_email_local_prefixes: Iterable[str] | None = None,
    allowlisted_path_users: Iterable[str] | None = None,
) -> list[PIISecretFinding]:
    """Scan UTF-8 text line by line and return deterministic PII/secret findings."""
    email_domains = (
        DEFAULT_ALLOWLISTED_EMAIL_DOMAINS
        if allowlisted_email_domains is None
        else frozenset(d.lower() for d in allowlisted_email_domains)
    )
    email_prefixes = (
        DEFAULT_ALLOWLISTED_EMAIL_LOCAL_PREFIXES
        if allowlisted_email_local_prefixes is None
        else frozenset(p.lower() for p in allowlisted_email_local_prefixes)
    )
    path_users = (
        DEFAULT_ALLOWLISTED_PATH_USERS
        if allowlisted_path_users is None
        else frozenset(u.lower() for u in allowlisted_path_users)
    )

    findings: list[PIISecretFinding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        for match in _QUERY_IPV4_RE.finditer(line):
            ip_str = match.group(1)
            if _is_public_ipv4(ip_str):
                findings.append(
                    PIISecretFinding(
                        file_path=file_path,
                        line_number=line_number,
                        rule_id=RULE_QUERY_IPV4,
                        severity="high",
                        description="Leaked public IPv4 address in URL query string",
                        match_redacted=_redact(match.group(0), keep_prefix=5, keep_suffix=2),
                    )
                )

        for pattern in (_UNIX_LOCAL_PATH_RE, _WINDOWS_LOCAL_PATH_RE):
            for match in pattern.finditer(line):
                username = match.group(1).lower()
                if username not in path_users:
                    findings.append(
                        PIISecretFinding(
                            file_path=file_path,
                            line_number=line_number,
                            rule_id=RULE_LOCAL_PATH,
                            severity="medium",
                            description="Hardcoded local workstation user path",
                            match_redacted=_redact(match.group(0), keep_prefix=6, keep_suffix=1),
                        )
                    )

        for match in _EMAIL_RE.finditer(line):
            email = match.group(1)
            if not _is_allowlisted_email(email, email_domains, email_prefixes):
                findings.append(
                    PIISecretFinding(
                        file_path=file_path,
                        line_number=line_number,
                        rule_id=RULE_PERSONAL_EMAIL,
                        severity="medium",
                        description="Personal or non-allowlisted email address",
                        match_redacted=_redact(email, keep_prefix=2, keep_suffix=4),
                    )
                )

        for match in _PRIVATE_ARTIFACT_URL_RE.finditer(line):
            findings.append(
                PIISecretFinding(
                    file_path=file_path,
                    line_number=line_number,
                    rule_id=RULE_PRIVATE_URL,
                    severity="high",
                    description="Private auth-gated artifact URL",
                    match_redacted=_redact(match.group(0), keep_prefix=9, keep_suffix=4),
                )
            )

        for match in _AWS_KEY_RE.finditer(line):
            findings.append(
                PIISecretFinding(
                    file_path=file_path,
                    line_number=line_number,
                    rule_id=RULE_AWS_KEY,
                    severity="critical",
                    description="AWS access key identifier detected",
                    match_redacted=_redact(match.group(1), keep_prefix=4, keep_suffix=2),
                )
            )

        for match in _GITHUB_TOKEN_RE.finditer(line):
            findings.append(
                PIISecretFinding(
                    file_path=file_path,
                    line_number=line_number,
                    rule_id=RULE_GITHUB_TOKEN,
                    severity="critical",
                    description="GitHub personal access token detected",
                    match_redacted=_redact(match.group(1), keep_prefix=4, keep_suffix=2),
                )
            )

        for match in _API_KEY_RE.finditer(line):
            findings.append(
                PIISecretFinding(
                    file_path=file_path,
                    line_number=line_number,
                    rule_id=RULE_API_KEY,
                    severity="critical",
                    description="API secret key detected",
                    match_redacted=_redact(match.group(1), keep_prefix=5, keep_suffix=2),
                )
            )

        for match in _PEM_PRIVATE_KEY_RE.finditer(line):
            findings.append(
                PIISecretFinding(
                    file_path=file_path,
                    line_number=line_number,
                    rule_id=RULE_PEM_PRIVATE_KEY,
                    severity="critical",
                    description="PEM private key block header detected",
                    match_redacted=_redact(match.group(0), keep_prefix=11, keep_suffix=5),
                )
            )

    return findings


def _collect_files(
    root: Path,
    targets: Sequence[str] | None,
    excluded_dirs: frozenset[str],
) -> list[Path]:
    candidates: list[Path] = []
    roots_to_walk: list[Path] = (
        [root] if targets is None else [root / target for target in targets]
    )

    for entry in roots_to_walk:
        if not entry.exists():
            continue
        if entry.is_file():
            candidates.append(entry)
            continue
        for path in sorted(entry.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(root).parts
            if any(part in excluded_dirs for part in rel_parts[:-1]):
                continue
            if path.suffix.lower() in BINARY_EXTENSIONS:
                continue
            candidates.append(path)

    # Deduplicate while preserving sorted deterministic order.
    return sorted(set(candidates))


def scan_directory(
    root: Path | str,
    *,
    targets: Sequence[str] | None = None,
    exclude_dirs: Iterable[str] | None = None,
    allowlisted_email_domains: Iterable[str] | None = None,
    allowlisted_email_local_prefixes: Iterable[str] | None = None,
    allowlisted_path_users: Iterable[str] | None = None,
) -> ScanReport:
    """Scan a directory tree (or specific relative targets) for PII/IP/secret leaks."""
    root_path = Path(root).resolve()
    excluded = (
        DEFAULT_EXCLUDE_DIRS
        if exclude_dirs is None
        else frozenset(exclude_dirs)
    )

    files = _collect_files(root_path, targets, excluded)
    all_findings: list[PIISecretFinding] = []
    scanned_count = 0

    for file_path in files:
        try:
            raw = file_path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue

        scanned_count += 1
        rel_path = file_path.relative_to(root_path).as_posix()
        all_findings.extend(
            scan_text(
                text,
                file_path=rel_path,
                allowlisted_email_domains=allowlisted_email_domains,
                allowlisted_email_local_prefixes=allowlisted_email_local_prefixes,
                allowlisted_path_users=allowlisted_path_users,
            )
        )

    all_findings.sort(key=lambda f: (f.file_path, f.line_number, f.rule_id))
    return ScanReport(
        root_path=root_path.as_posix(),
        files_scanned=scanned_count,
        findings=tuple(all_findings),
    )
