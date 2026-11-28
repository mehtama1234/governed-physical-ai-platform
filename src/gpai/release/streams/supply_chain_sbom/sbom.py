"""Deterministic CycloneDX 1.5 JSON SBOM generator and supply-chain compliance checker.

Pure Python 3.12 standard library implementation (``tomllib``, ``hashlib``, ``json``,
``pathlib``, ``uuid``) inspecting ``pyproject.toml``, ``LICENSE``, and all Python
source modules under ``src/``.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import tomllib
from typing import Any
import uuid

CYCLONEDX_BOM_FORMAT = "CycloneDX"
CYCLONEDX_SPEC_VERSION = "1.5"
TOOL_NAME = "gpai-supply-chain-sbom"
TOOL_VERSION = "1.0.0"

_PEP508_NAME_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\[(?P<extras>[^\]]*)\])?"
    r"\s*(?P<rest>.*)$"
)
_PEP440_SPEC_RE = re.compile(
    r"(?:===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9.*_+!-]+"
)
_EXACT_PIN_RE = re.compile(r"^==\s*([A-Za-z0-9._+!-]+)$")

_SPDX_ALIASES: dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0-or-later": "GPL-3.0-or-later",
    "isc": "ISC",
    "mpl-2.0": "MPL-2.0",
}


@dataclass(frozen=True)
class SourceModuleRecord:
    """Deterministic metadata and SHA-256 digest for a tracked Python module."""

    relative_path: str
    module_name: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class DependencySpec:
    """Parsed PEP 508 runtime dependency specification."""

    raw: str
    name: str
    normalized_name: str
    specifier: str
    is_pinned: bool


@dataclass(frozen=True)
class ComplianceFinding:
    """Single compliance check finding."""

    code: str
    severity: str
    message: str
    target: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "target": self.target,
        }


@dataclass(frozen=True)
class SupplyChainAuditReport:
    """Result of supply-chain compliance auditing and SBOM generation."""

    compliant: bool
    project_name: str
    project_version: str
    license_id: str | None
    module_count: int
    dependency_count: int
    unpinned_dependencies: tuple[str, ...]
    findings: tuple[ComplianceFinding, ...]
    sbom: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "compliant": self.compliant,
            "project_name": self.project_name,
            "project_version": self.project_version,
            "license_id": self.license_id,
            "module_count": self.module_count,
            "dependency_count": self.dependency_count,
            "unpinned_dependencies": list(self.unpinned_dependencies),
            "findings": [f.to_dict() for f in self.findings],
            "sbom": self.sbom,
        }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _normalize_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_dependency_spec(raw: str) -> DependencySpec:
    """Parse a PEP 508 dependency string and determine whether it is version-pinned.

    Environment markers (after ``;``) are excluded before checking for PEP 440
    version specifiers so markers like ``python_version >= '3.11'`` are never
    mistaken for a package version pin.
    """
    cleaned = raw.strip()
    req_without_marker = cleaned.split(";", 1)[0].strip()
    match = _PEP508_NAME_RE.match(req_without_marker)
    if not match:
        return DependencySpec(
            raw=cleaned,
            name=req_without_marker,
            normalized_name=_normalize_pkg_name(req_without_marker),
            specifier="",
            is_pinned=False,
        )

    name = match.group("name")
    rest = match.group("rest").strip()
    # Direct URL references (@ https://...) lack a PEP 440 version specifier.
    if rest.startswith("@"):
        return DependencySpec(
            raw=cleaned,
            name=name,
            normalized_name=_normalize_pkg_name(name),
            specifier=rest,
            is_pinned=False,
        )

    is_pinned = bool(_PEP440_SPEC_RE.search(rest))
    return DependencySpec(
        raw=cleaned,
        name=name,
        normalized_name=_normalize_pkg_name(name),
        specifier=rest,
        is_pinned=is_pinned,
    )


def detect_spdx_license(license_text: str) -> str | None:
    """Detect a canonical SPDX license identifier from license text."""
    stripped = license_text.strip()
    if not stripped:
        return None
    lower = stripped.lower()
    if lower in _SPDX_ALIASES:
        return _SPDX_ALIASES[lower]
    if "mit license" in lower or (
        "permission is hereby granted, free of charge" in lower
        and 'the software is provided "as is"' in lower
    ):
        return "MIT"
    if "apache license" in lower and "version 2.0" in lower:
        return "Apache-2.0"
    if "gnu general public license" in lower and "version 3" in lower:
        return "GPL-3.0-only"
    if "bsd 3-clause" in lower or "neither the name of" in lower:
        return "BSD-3-Clause"
    if "bsd 2-clause" in lower:
        return "BSD-2-Clause"
    if "isc license" in lower:
        return "ISC"
    if "mozilla public license" in lower and "2.0" in lower:
        return "MPL-2.0"
    return None


def _normalize_license_id(value: str) -> str:
    key = value.strip().lower()
    return _SPDX_ALIASES.get(key, value.strip())


def _module_name_from_src_rel(rel_path: Path) -> str:
    """Convert a ``src/``-relative ``.py`` path to a dotted Python module name."""
    parts = list(rel_path.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) if parts else rel_path.stem


def _collect_source_modules(repo_root: Path) -> list[SourceModuleRecord]:
    src_dir = repo_root / "src"
    if not src_dir.is_dir():
        return []

    records: list[SourceModuleRecord] = []
    for path in sorted(src_dir.rglob("*.py"), key=lambda p: p.relative_to(repo_root).as_posix()):
        rel_repo = path.relative_to(repo_root)
        if any(part == "__pycache__" or part.startswith(".") for part in rel_repo.parts):
            continue
        if not path.is_file():
            continue
        raw_bytes = path.read_bytes()
        rel_src = path.relative_to(src_dir)
        records.append(
            SourceModuleRecord(
                relative_path=rel_repo.as_posix(),
                module_name=_module_name_from_src_rel(rel_src),
                sha256=_sha256_bytes(raw_bytes),
                size_bytes=len(raw_bytes),
            )
        )
    return records


def _load_pyproject(repo_root: Path) -> tuple[dict[str, Any], str]:
    pyproject_path = repo_root / "pyproject.toml"
    if not pyproject_path.is_file():
        raise FileNotFoundError(f"pyproject.toml not found at {pyproject_path}")
    raw = pyproject_path.read_bytes()
    return tomllib.loads(raw.decode("utf-8")), _sha256_bytes(raw)


def _deterministic_serial_number(
    project_name: str,
    project_version: str,
    pyproject_sha256: str,
    components: list[dict[str, Any]],
) -> str:
    canonical = json.dumps(
        {
            "project_name": project_name,
            "project_version": project_version,
            "pyproject_sha256": pyproject_sha256,
            "components": components,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = _sha256_bytes(canonical.encode("utf-8"))
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'gpai:sbom:{digest}')}"


def _build_license_entries(license_id: str | None) -> list[dict[str, Any]]:
    if not license_id:
        return []
    return [{"license": {"id": license_id}}]


def serialize_sbom(sbom: dict[str, Any]) -> str:
    """Serialize a CycloneDX SBOM dict to deterministic canonical JSON."""
    return json.dumps(sbom, indent=2, sort_keys=True) + "\n"


def generate_cyclonedx_sbom(
    repo_root: str | Path,
    *,
    output_path: str | Path | None = None,
) -> dict[str, Any]:
    """Generate a deterministic CycloneDX 1.5 JSON SBOM for ``repo_root``.

    Inspects ``pyproject.toml``, ``LICENSE``, and all Python modules under ``src/``.
    Running twice against an unchanged repository tree yields byte-for-byte
    identical JSON output (deterministic ``serialNumber``, sorted components,
    and SHA-256 digests for every source module).
    """
    root = Path(repo_root).resolve()
    pyproject, pyproject_sha256 = _load_pyproject(root)
    project = pyproject.get("project", {})
    project_name = str(project.get("name", root.name))
    project_version = str(project.get("version", "0.0.0"))
    project_description = str(project.get("description", ""))

    license_path = root / "LICENSE"
    detected_license = (
        detect_spdx_license(license_path.read_text(encoding="utf-8"))
        if license_path.is_file()
        else None
    )
    if detected_license is None:
        raw_license = project.get("license")
        if isinstance(raw_license, str):
            detected_license = _normalize_license_id(raw_license)
        elif isinstance(raw_license, dict) and isinstance(raw_license.get("text"), str):
            detected_license = _normalize_license_id(raw_license["text"])

    modules = _collect_source_modules(root)
    raw_deps = [str(d) for d in project.get("dependencies", [])]
    parsed_deps = sorted(
        (parse_dependency_spec(d) for d in raw_deps),
        key=lambda d: (d.normalized_name, d.raw),
    )

    root_bom_ref = f"pkg:pypi/{_normalize_pkg_name(project_name)}@{project_version}"
    components: list[dict[str, Any]] = []
    depends_on: list[str] = []

    for mod in modules:
        bom_ref = f"module:{mod.relative_path}"
        depends_on.append(bom_ref)
        components.append(
            {
                "bom-ref": bom_ref,
                "hashes": [{"alg": "SHA-256", "content": mod.sha256}],
                "name": mod.relative_path,
                "properties": [
                    {"name": "gpai:module", "value": mod.module_name},
                    {"name": "gpai:path", "value": mod.relative_path},
                    {"name": "gpai:size_bytes", "value": str(mod.size_bytes)},
                ],
                "type": "file",
                "version": project_version,
            }
        )

    for dep in parsed_deps:
        spec_label = dep.specifier if dep.specifier else "unpinned"
        bom_ref = f"pkg:pypi/{dep.normalized_name}@{spec_label}"
        depends_on.append(bom_ref)
        exact_match = _EXACT_PIN_RE.match(dep.specifier)
        purl = (
            f"pkg:pypi/{dep.normalized_name}@{exact_match.group(1)}"
            if exact_match
            else f"pkg:pypi/{dep.normalized_name}"
        )
        components.append(
            {
                "bom-ref": bom_ref,
                "name": dep.name,
                "properties": [
                    {"name": "gpai:dependency_spec", "value": dep.raw},
                    {"name": "gpai:pinned", "value": "true" if dep.is_pinned else "false"},
                ],
                "purl": purl,
                "type": "library",
                "version": dep.specifier,
            }
        )

    serial_number = _deterministic_serial_number(
        project_name=project_name,
        project_version=project_version,
        pyproject_sha256=pyproject_sha256,
        components=components,
    )

    root_component: dict[str, Any] = {
        "bom-ref": root_bom_ref,
        "hashes": [{"alg": "SHA-256", "content": pyproject_sha256}],
        "name": project_name,
        "purl": root_bom_ref,
        "type": "application",
        "version": project_version,
    }
    if project_description:
        root_component["description"] = project_description
    license_entries = _build_license_entries(detected_license)
    if license_entries:
        root_component["licenses"] = license_entries

    sbom: dict[str, Any] = {
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "components": components,
        "dependencies": [
            {
                "dependsOn": depends_on,
                "ref": root_bom_ref,
            }
        ],
        "metadata": {
            "component": root_component,
            "tools": {
                "components": [
                    {
                        "name": TOOL_NAME,
                        "type": "application",
                        "version": TOOL_VERSION,
                    }
                ]
            },
        },
        "serialNumber": serial_number,
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "version": 1,
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(serialize_sbom(sbom), encoding="utf-8")

    return sbom


def _check_license(
    root: Path,
    project: dict[str, Any],
) -> tuple[str | None, list[ComplianceFinding]]:
    findings: list[ComplianceFinding] = []
    license_file = root / "LICENSE"
    license_file_exists = license_file.is_file()
    license_file_text = (
        license_file.read_text(encoding="utf-8").strip() if license_file_exists else ""
    )
    detected_from_file = detect_spdx_license(license_file_text) if license_file_text else None

    if not license_file_exists:
        findings.append(
            ComplianceFinding(
                code="MISSING_LICENSE",
                severity="error",
                message="Repository root is missing a LICENSE file.",
                target="LICENSE",
            )
        )
    elif not license_file_text:
        findings.append(
            ComplianceFinding(
                code="EMPTY_LICENSE",
                severity="error",
                message="Repository LICENSE file is empty.",
                target="LICENSE",
            )
        )

    declared = project.get("license")
    if declared is None:
        findings.append(
            ComplianceFinding(
                code="MISSING_PYPROJECT_LICENSE",
                severity="error",
                message="pyproject.toml [project] table does not declare a license.",
                target="pyproject.toml",
            )
        )
        return detected_from_file, findings

    if isinstance(declared, dict):
        if "file" in declared:
            declared_rel = str(declared["file"])
            declared_path = (root / declared_rel).resolve()
            if not declared_path.is_file():
                findings.append(
                    ComplianceFinding(
                        code="LICENSE_FILE_NOT_FOUND",
                        severity="error",
                        message=(
                            f"pyproject.toml references license file '{declared_rel}', "
                            "which does not exist."
                        ),
                        target=declared_rel,
                    )
                )
            else:
                declared_text = declared_path.read_text(encoding="utf-8").strip()
                if not declared_text:
                    findings.append(
                        ComplianceFinding(
                            code="EMPTY_LICENSE",
                            severity="error",
                            message=f"Declared license file '{declared_rel}' is empty.",
                            target=declared_rel,
                        )
                    )
                elif license_file_exists and declared_path != license_file.resolve():
                    if declared_text != license_file_text:
                        findings.append(
                            ComplianceFinding(
                                code="LICENSE_MISMATCH",
                                severity="error",
                                message=(
                                    f"Declared license file '{declared_rel}' does not match "
                                    "root LICENSE content."
                                ),
                                target=declared_rel,
                            )
                        )
                if detected_from_file is None:
                    detected_from_file = detect_spdx_license(declared_text)
        elif "text" in declared:
            declared_id = _normalize_license_id(str(declared["text"]))
            if license_file_exists and license_file_text:
                if detected_from_file is None or detected_from_file.lower() != declared_id.lower():
                    findings.append(
                        ComplianceFinding(
                            code="LICENSE_MISMATCH",
                            severity="error",
                            message=(
                                f"pyproject.toml declares license '{declared_id}', "
                                f"but LICENSE detected as '{detected_from_file or 'unknown'}'."
                            ),
                            target="LICENSE",
                        )
                    )
            return declared_id, findings
        else:
            findings.append(
                ComplianceFinding(
                    code="INVALID_PYPROJECT_LICENSE",
                    severity="error",
                    message="pyproject.toml [project].license table must specify 'file' or 'text'.",
                    target="pyproject.toml",
                )
            )
    elif isinstance(declared, str):
        declared_id = _normalize_license_id(declared)
        if license_file_exists and license_file_text:
            if detected_from_file is None or detected_from_file.lower() != declared_id.lower():
                findings.append(
                    ComplianceFinding(
                        code="LICENSE_MISMATCH",
                        severity="error",
                        message=(
                            f"pyproject.toml declares license '{declared_id}', "
                            f"but LICENSE detected as '{detected_from_file or 'unknown'}'."
                        ),
                        target="LICENSE",
                    )
                )
        return declared_id, findings
    else:
        findings.append(
            ComplianceFinding(
                code="INVALID_PYPROJECT_LICENSE",
                severity="error",
                message="Unsupported [project].license value in pyproject.toml.",
                target="pyproject.toml",
            )
        )

    return detected_from_file, findings


def audit_supply_chain(
    repo_root: str | Path,
    *,
    sbom_output_path: str | Path | None = None,
) -> SupplyChainAuditReport:
    """Audit repository supply-chain compliance and emit a CycloneDX 1.5 SBOM.

    Checks performed:
    1. ``pyproject.toml`` presence and parseability.
    2. Deterministic SHA-256 hashing of all tracked Python modules under ``src/``.
    3. Dependency pinning check flagging any runtime dependency lacking a PEP 440
       version specifier.
    4. ``LICENSE`` presence and consistency with ``pyproject.toml``.
    """
    root = Path(repo_root).resolve()
    findings: list[ComplianceFinding] = []

    try:
        pyproject, _ = _load_pyproject(root)
    except FileNotFoundError:
        findings.append(
            ComplianceFinding(
                code="MISSING_PYPROJECT",
                severity="error",
                message="Repository root is missing pyproject.toml.",
                target="pyproject.toml",
            )
        )
        return SupplyChainAuditReport(
            compliant=False,
            project_name=root.name,
            project_version="0.0.0",
            license_id=None,
            module_count=0,
            dependency_count=0,
            unpinned_dependencies=(),
            findings=tuple(findings),
            sbom={},
        )

    project = pyproject.get("project", {})
    project_name = str(project.get("name", root.name))
    project_version = str(project.get("version", "0.0.0"))

    modules = _collect_source_modules(root)
    if not modules:
        findings.append(
            ComplianceFinding(
                code="NO_SOURCE_MODULES",
                severity="error",
                message="No Python source modules found under src/.",
                target="src/",
            )
        )

    raw_deps = [str(d) for d in project.get("dependencies", [])]
    parsed_deps = [parse_dependency_spec(d) for d in raw_deps]
    unpinned: list[str] = []
    for dep in parsed_deps:
        if not dep.is_pinned:
            unpinned.append(dep.raw)
            findings.append(
                ComplianceFinding(
                    code="UNPINNED_DEPENDENCY",
                    severity="error",
                    message=(
                        f"Runtime dependency '{dep.raw}' lacks a PEP 440 version specifier."
                    ),
                    target=dep.name,
                )
            )

    license_id, license_findings = _check_license(root, project)
    findings.extend(license_findings)

    sbom = generate_cyclonedx_sbom(root, output_path=sbom_output_path)
    compliant = all(f.severity != "error" for f in findings)

    return SupplyChainAuditReport(
        compliant=compliant,
        project_name=project_name,
        project_version=project_version,
        license_id=license_id,
        module_count=len(modules),
        dependency_count=len(parsed_deps),
        unpinned_dependencies=tuple(unpinned),
        findings=tuple(findings),
        sbom=sbom,
    )
