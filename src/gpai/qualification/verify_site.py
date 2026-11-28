"""Automated verifier for generated Executive Cockpit & qualification artifacts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

from gpai.harness.audit_ledger import AuditLedger


def verify_outputs(*, site_dir: Path, artifacts_dir: Path) -> None:
    index_html = site_dir / "index.html"
    readiness_json = artifacts_dir / "release_readiness.json"
    ledger_path = artifacts_dir / "audit_ledger.jsonl"

    for req in (index_html, readiness_json, ledger_path):
        if not req.is_file():
            raise FileNotFoundError(f"missing required output artifact: {req}")

    packet = json.loads(readiness_json.read_text(encoding="utf-8"))
    if not packet.get("overall_passed"):
        raise AssertionError("release_readiness.json reported overall_passed=False")
    if packet["claim_boundary"]["physical_execution_authorized"] is not False:
        raise AssertionError("physical_execution_authorized must remain False in software/HIL qualification")

    entries = AuditLedger(ledger_path).verify()
    if entries != packet["replay_verification"]["ledger_entries_verified"]:
        raise AssertionError("ledger count mismatch between audit_ledger.jsonl and release_readiness.json")

    html_text = index_html.read_text(encoding="utf-8")
    if "<!DOCTYPE html>" not in html_text or '<meta charset="utf-8">' not in html_text:
        raise AssertionError("site/index.html missing HTML5 boilerplate")
    if re.search(r"<(script|link)[^>]+https?://", html_text, flags=re.IGNORECASE):
        raise AssertionError("external CDN script/stylesheet detected in site/index.html")
    if re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+|98\.47\.", html_text):
        raise AssertionError("local path or IP leak detected in site/index.html")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site-dir", type=Path, default=Path("site"))
    parser.add_argument("--artifacts-dir", type=Path, default=Path("artifacts"))
    args = parser.parse_args()
    verify_outputs(site_dir=args.site_dir, artifacts_dir=args.artifacts_dir)
    print("SITE_AND_ARTIFACTS_VERIFIED_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
