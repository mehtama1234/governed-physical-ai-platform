"""Thread-safe, fsynced, O(1)-append SHA-256 hash-chained evidence ledger."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Mapping


GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class LedgerEntry:
    sequence: int
    timestamp_ms: float
    event_type: str
    previous_hash: str
    payload: dict[str, Any]
    event_hash: str


class AuditLedger:
    """Append-only tamper-evident JSONL ledger with cached tail hash and lock."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._tail_hash = GENESIS_HASH
        self._next_seq = 0
        self._hydrate_tail()

    def _hydrate_tail(self) -> None:
        if not self.path.exists():
            return
        last_line = ""
        count = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for raw in fh:
                stripped = raw.strip()
                if stripped:
                    last_line = stripped
                    count += 1
        if last_line:
            parsed = json.loads(last_line)
            self._tail_hash = str(parsed["event_hash"])
            self._next_seq = int(parsed.get("sequence", count - 1)) + 1

    def append(self, event_type: str, payload: Mapping[str, Any]) -> str:
        if not event_type:
            raise ValueError("event_type must be non-empty")
        with self._lock:
            seq = self._next_seq
            ts_ms = round(time.time() * 1000.0, 3)
            body = {
                "sequence": seq,
                "timestamp_ms": ts_ms,
                "event_type": event_type,
                "previous_hash": self._tail_hash,
                "payload": dict(payload),
            }
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            digest = hashlib.sha256(canonical).hexdigest()
            record = dict(body)
            record["event_hash"] = digest
            line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            self._tail_hash = digest
            self._next_seq = seq + 1
            return digest

    def verify_and_load(self) -> list[LedgerEntry]:
        with self._lock:
            entries: list[LedgerEntry] = []
            if not self.path.exists():
                return entries
            expected_prev = GENESIS_HASH
            expected_seq = 0
            with self.path.open("r", encoding="utf-8") as fh:
                for line_no, raw in enumerate(fh, 1):
                    stripped = raw.strip()
                    if not stripped:
                        continue
                    data = json.loads(stripped)
                    if data.get("sequence") != expected_seq:
                        raise ValueError(f"ledger sequence mismatch at line {line_no}")
                    if data.get("previous_hash") != expected_prev:
                        raise ValueError(f"ledger chain mismatch at line {line_no}")
                    stored_hash = data.pop("event_hash", None)
                    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    computed = hashlib.sha256(canonical).hexdigest()
                    if stored_hash != computed:
                        raise ValueError(f"ledger hash mismatch at line {line_no}")
                    entries.append(
                        LedgerEntry(
                            sequence=data["sequence"],
                            timestamp_ms=data["timestamp_ms"],
                            event_type=data["event_type"],
                            previous_hash=data["previous_hash"],
                            payload=data["payload"],
                            event_hash=computed,
                        )
                    )
                    expected_prev = computed
                    expected_seq += 1
            return entries

    def verify(self) -> int:
        return len(self.verify_and_load())
