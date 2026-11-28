"""Bounded-wave monorepo factory verifier and integrator for the 56 production streams."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "factory" / "manifest.json"
STATE_PATH = ROOT / "factory" / "state.json"


def load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def load_state() -> dict[str, Any]:
    return json.loads(STATE_PATH.read_text(encoding="utf-8"))


def verify_disjoint_ownership(manifest: dict[str, Any]) -> None:
    seen: dict[str, str] = {}
    for item in manifest["streams"]:
        sid = item["id"]
        for raw_path in item["owned_paths"]:
            norm = raw_path.rstrip("/")
            if norm in seen:
                raise ValueError(f"overlapping owned_path {norm!r} between {seen[norm]} and {sid}")
            if norm.startswith("site") or norm.startswith("factory") and sid != "factory-orchestrator-ci":
                raise ValueError(f"stream {sid} illegally claims protected path {norm!r}")
            seen[norm] = sid


def verify_done_streams(manifest: dict[str, Any], state: dict[str, Any]) -> int:
    by_id = {s["id"]: s for s in manifest["streams"]}
    verified = 0
    for sid, info in sorted(state["streams"].items()):
        if info.get("status") != "done":
            continue
        stream = by_id[sid]
        for rel in stream["owned_paths"]:
            target = ROOT / rel
            if not target.exists():
                raise FileNotFoundError(f"done stream {sid} missing owned path: {rel}")
        cmd = stream["acceptance_cmd"]
        proc = subprocess.run(cmd, cwd=ROOT, shell=True, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"acceptance_cmd failed for {sid}: {cmd}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        verified += 1
    return verified


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-only", action="store_true", help="Verify disjoint paths and all done streams")
    args = parser.parse_args()

    manifest = load_manifest()
    state = load_state()
    verify_disjoint_ownership(manifest)
    verified = verify_done_streams(manifest, state)
    total = len(manifest["streams"])
    print(
        json.dumps(
            {
                "factory_ok": True,
                "total_streams": total,
                "verified_done_streams": verified,
                "batch_size": manifest["batch_size"],
                "verify_only": args.verify_only,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
